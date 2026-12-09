package engine

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// waiter counts its tasks as the scheduler starts them (Expect), as a port scan
// does: the task of 127.0.0.1 lets go of its own count and waits for the others
// (Idle, then until none is counted); the task of 127.0.0.2 is held before it
// does anything and never lets go, so only the scheduler can.
type waiter struct {
	pending atomic.Int32
	mu      sync.Mutex
	own     map[string]func()
	hold    chan struct{}
	started chan struct{} // closed when the held task begins
	woke    chan struct{} // closed when the waiting task is let go
}

func (*waiter) Name() string             { return "waiter" }
func (*waiter) Inputs() []types.SeedType { return []types.SeedType{types.TypeIPAddress} }
func (*waiter) Outputs() []string        { return nil }
func (w *waiter) Expect(seed types.Seed) (func(context.Context) context.Context, func()) {
	w.pending.Add(1)
	var once sync.Once
	rel := func() { once.Do(func() { w.pending.Add(-1) }) }
	w.mu.Lock()
	w.own[seed.Key()] = rel
	w.mu.Unlock()
	return func(ctx context.Context) context.Context { return ctx }, rel
}
func (w *waiter) Run(ctx context.Context, seed types.Seed, _ func(types.Observation) error) (types.RunMeta, error) {
	if seed.Key() == "127.0.0.1" {
		w.mu.Lock()
		rel := w.own[seed.Key()]
		w.mu.Unlock()
		if rel != nil {
			rel()
		}
		catalog.Idle(ctx, "waiter")
		for w.pending.Load() > 0 {
			time.Sleep(5 * time.Millisecond)
		}
		close(w.woke)
	} else {
		close(w.started)
		<-w.hold
	}
	return types.RunMeta{Status: types.StatusOK}, nil
}

// A task that waits for the others of its collector (a second pass waiting for
// every first) finds the one the scheduler has just started counted, though its
// goroutine has not yet done anything: with one worker the waiting task gives
// its worker to the last task and nothing is queued, so the count is what holds
// it back. When that task ends, the scheduler lets go of the count.
func TestIdleWaitsForAStartedTaskThatHasNotWaited(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	w := &waiter{own: map[string]func(){}, hold: make(chan struct{}), started: make(chan struct{}), woke: make(chan struct{})}
	cat := catalog.New()
	cat.MustRegister(w)
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	seeds := []types.Seed{
		{Type: types.TypeIPAddress, Keys: map[string]string{"ip": "127.0.0.1"}},
		{Type: types.TypeIPAddress, Keys: map[string]string{"ip": "127.0.0.2"}},
	}
	e := &Engine{Cat: cat, Store: st}
	done := make(chan error, 1)
	var once sync.Once
	release := func() { once.Do(func() { close(w.hold) }) }
	t.Cleanup(release)
	go func() { done <- e.RunLocal(context.Background(), seeds, Budgets{MaxDepth: 1, Parallel: 1}) }()
	select {
	case <-w.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the second task never began")
	}
	select {
	case <-w.woke:
		t.Fatal("the waiting task was let go while a started task had not waited or ended")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not end after the held task did")
	}
	select {
	case <-w.woke:
	default:
		t.Fatal("the waiting task was never let go")
	}
}
