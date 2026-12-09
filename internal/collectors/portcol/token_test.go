package portcol

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/types"
)

func tokenSeed(ip string) types.Seed {
	return types.Seed{Type: types.TypeIPAddress, Keys: map[string]string{"ip": ip}}
}

func escalating() *Collector {
	c := New(nil, []int{80}, 0)
	c.Apply(Config{Escalate: true})
	return c
}

// waitFor says whether cond came true within a few seconds; it yields rather
// than sleeps, so it holds on one CPU.
func waitFor(cond func() bool) bool {
	end := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(end) {
			return false
		}
		runtime.Gosched()
	}
	return true
}

// The scheduler counts a task before its goroutine runs; the task takes the
// count as its first pass, and a later scan of it is counted of its own.
func TestExpectedTaskIsCountedFromTheStartToItsFirstPass(t *testing.T) {
	c := escalating()
	bind, release := c.Expect(tokenSeed("127.0.0.2"))
	if got := c.pass1.Load(); got != 1 {
		t.Fatalf("counted %d after Expect, want 1", got)
	}
	ctx := bind(context.Background())
	leave := c.enterPass1(ctx)
	if got := c.pass1.Load(); got != 1 {
		t.Fatalf("counted %d in the first pass, want the one count of the task", got)
	}
	leave()
	if got := c.pass1.Load(); got != 0 {
		t.Fatalf("counted %d after the first pass, want 0", got)
	}
	leave2 := c.enterPass1(ctx) // a second address of the same task
	if got := c.pass1.Load(); got != 1 {
		t.Fatalf("counted %d in a later scan of the task, want 1", got)
	}
	leave2()
	release()
	release()
	if got := c.pass1.Load(); got != 0 {
		t.Fatalf("counted %d after release, want 0", got)
	}
}

// Whatever a task does, its count is let go: before the second pass it waits
// for, and by the scheduler when Run never ran.
func TestExpectedTaskLetsGoBeforeItWaits(t *testing.T) {
	c := escalating()
	bind, release := c.Expect(tokenSeed("127.0.0.3"))
	ctx, cancel := context.WithTimeout(bind(context.Background()), 5*time.Second)
	defer cancel()
	c.beforePass2(ctx)
	if ctx.Err() != nil || c.pass1.Load() != 0 {
		t.Fatalf("the task waited for itself: counted %d, context %v", c.pass1.Load(), ctx.Err())
	}
	release()

	_, release = c.Expect(tokenSeed("127.0.0.3"))
	release() // Run never ran
	if got := c.pass1.Load(); got != 0 {
		t.Fatalf("counted %d after the scheduler let go, want 0", got)
	}
}

// Two live tasks of one seed (a regained sweep) each hold their own count: one
// that returns before Run lets go of its own and not the other's, which the
// other lets go of before it waits, so it never waits for itself.
func TestExpectedTasksOfOneSeedEachHoldTheirOwn(t *testing.T) {
	c := escalating()
	seed := tokenSeed("127.0.0.4")
	_, release1 := c.Expect(seed)
	bind2, release2 := c.Expect(seed)
	ctx2, cancel := context.WithTimeout(bind2(context.Background()), 5*time.Second)
	defer cancel()
	release1() // the first task returned before Run
	if got := c.pass1.Load(); got != 1 {
		t.Fatalf("counted %d after the first task ended, want the second's 1", got)
	}
	c.beforePass2(ctx2)
	if ctx2.Err() != nil || c.pass1.Load() != 0 {
		t.Fatalf("the second task waited for itself: counted %d, context %v", c.pass1.Load(), ctx2.Err())
	}
	release2()
}

// A task that finds an address claimed by another scan lets go of its count
// before it waits for that scan, which may be waiting for the first passes
// itself (a range going on to its second pass): on one CPU, with the claim held
// and the task not yet past it, the count is gone while the task waits.
func TestTaskLetsGoOfItsCountBeforeItWaitsOnAClaim(t *testing.T) {
	c := escalating()
	const ip = "127.0.0.7"
	held, mine := c.claim("range", ip) // another task's scan
	if !mine {
		t.Fatal("the address was claimed already")
	}
	bind, release := c.Expect(tokenSeed(ip))
	defer release()
	ctx := bind(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = c.once(ctx, "range", ip, onceJob{run: func() *scan { t.Error("the claimed address was scanned again"); return &scan{} }, wait: true})
	}()
	if !waitFor(func() bool { return c.pass1.Load() == 0 }) {
		t.Fatal("the task still counts itself as in its first pass while it waits on a claim")
	}
	select {
	case <-done:
		t.Fatal("the task did not wait for the claim")
	default:
	}
	held.fill(&scan{host: "range"})
	close(held.done)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the task did not go on after the claim was settled")
	}
}
