package fetch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// blackhole accepts connections and never answers them.
func blackhole(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conns = append(conns, c)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		for _, c := range conns {
			c.Close()
		}
	})
	return "http://" + ln.Addr().String(), &accepted
}

func slowClient() *http.Client {
	return &http.Client{Timeout: 150 * time.Millisecond}
}

// An origin that times out OriginTrips times in a row is not asked again:
// the rest is refused at once, as capped work for azhaq resume.
func TestOriginStopsAfterTimeouts(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	base, accepted := blackhole(t)
	ctx, stopped, _ := egress.WatchBudget(context.Background())
	for i := 0; i < OriginTrips; i++ {
		_, _, err := Do(ctx, slowClient(), fmt.Sprintf("%s/p%d", base, i))
		if err == nil || !neterr.Unanswered(err) {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if egress.Stopped(ctx) != nil {
		t.Fatal("refused before the origin tripped")
	}
	_, _, err := Do(ctx, slowClient(), base+"/after")
	if !errors.Is(err, neterr.ErrOriginDown) {
		t.Fatalf("after %d timeouts: %v", OriginTrips, err)
	}
	if err.Error() != fmt.Sprintf("not requested: %s stopped answering after %d timeouts", base, OriginTrips) {
		t.Errorf("reason %q", err)
	}
	if n := accepted.Load(); int(n) != OriginTrips {
		t.Errorf("connections %d, want %d", n, OriginTrips)
	}
	if egress.Stopped(ctx) == nil || stopped() {
		t.Error("the refusal is noted on the context as the origin's, not the budget's")
	}
	if got := OriginsDown(); len(got) != 1 || got[0] != base {
		t.Errorf("origins down %v", got)
	}
	// Another origin on the same host is not held to it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	if _, _, err := Do(ctx, srv.Client(), srv.URL+"/"); err != nil {
		t.Errorf("a live origin: %v", err)
	}
}

// An answer starts the count over, and a run that is itself ending does
// not count its cancelled requests against the origin.
func TestOriginAnswerResetsCount(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	var slow atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() {
			time.Sleep(400 * time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	c := &http.Client{Timeout: 100 * time.Millisecond}
	slow.Store(true)
	for i := 0; i < OriginTrips-1; i++ {
		if _, _, err := Do(ctx, c, fmt.Sprintf("%s/slow%d", srv.URL, i)); err == nil {
			t.Fatal("expected a timeout")
		}
	}
	slow.Store(false)
	if _, _, err := Do(ctx, c, srv.URL+"/quick"); err != nil {
		t.Fatalf("an answer: %v", err)
	}
	slow.Store(true)
	for i := 0; i < OriginTrips-1; i++ {
		if _, _, err := Do(ctx, c, fmt.Sprintf("%s/again%d", srv.URL, i)); errors.Is(err, neterr.ErrOriginDown) {
			t.Fatalf("request %d after an answer refused: %v", i, err)
		}
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, _, _ = Do(cctx, c, srv.URL+"/cancelled")
	if len(OriginsDown()) != 0 {
		t.Errorf("a cancelled request counted: %v", OriginsDown())
	}
}

// A task that takes an origin-stopped refusal another request had cached
// (it was waiting on the URL or the host slot when the origin tripped) is
// still marked for azhaq resume, not left to be recorded as seen.
func TestCachedOriginDownMarksTask(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	url := "http://127.0.0.1:9/p"
	down := &neterr.OriginDown{Origin: "http://127.0.0.1:9", Failures: OriginTrips}
	cacheMu.Lock()
	cache[url] = cacheEnt{err: down}
	cacheMu.Unlock()
	ctx, _, _ := egress.WatchBudget(context.Background())
	if _, cached, err := Do(ctx, slowClient(), url); !cached || !errors.Is(err, neterr.ErrOriginDown) {
		t.Fatalf("cached refusal: cached=%v err=%v", cached, err)
	}
	if egress.Stopped(ctx) == nil {
		t.Fatal("a task that took the cached origin-down refusal was not marked for resume")
	}
	// A plain cached timeout (not an origin-down refusal) does not mark it.
	cacheMu.Lock()
	cache[url] = cacheEnt{err: context.DeadlineExceeded}
	cacheMu.Unlock()
	ctx2, _, _ := egress.WatchBudget(context.Background())
	_, _, _ = Do(ctx2, slowClient(), url)
	if egress.Stopped(ctx2) != nil {
		t.Fatal("a cached timeout wrongly marked the task as its origin stopped")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The request whose timeout is the OriginTrips-th in a row counts it before
// it frees its host slot: a request waiting for that slot meets the stopped
// origin, not a count one short. Otherwise the waiter is sent, the run ends
// with every request asked and none left, and nothing says the origin was dead.
func TestOriginStopIsCountedBeforeTheHostSlotFrees(t *testing.T) {
	t.Cleanup(Reset)
	for round := 0; round < 2000; round++ {
		Reset()
		OriginTrips, HostParallel = 1, 1
		inA, release := make(chan struct{}), make(chan struct{})
		var sent atomic.Int32
		c := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/a" {
				close(inA)
				<-release
				return nil, context.DeadlineExceeded // no answer
			}
			sent.Add(1)
			return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
		})}
		ctx := context.Background()
		doneA := make(chan error, 1)
		go func() { _, _, err := Do(ctx, c, "http://127.0.0.1:1/a"); doneA <- err }()
		<-inA // A holds the only slot
		doneB := make(chan error, 1)
		go func() { _, _, err := Do(ctx, c, "http://127.0.0.1:1/b"); doneB <- err }()
		for { // B is past its first check of the origin: it waits for the slot
			cacheMu.Lock()
			n := len(inflight)
			cacheMu.Unlock()
			if n == 2 {
				break
			}
			runtime.Gosched()
		}
		close(release)
		if err := <-doneA; !neterr.Unanswered(err) {
			t.Fatalf("round %d: the first request: %v", round, err)
		}
		if err := <-doneB; !errors.Is(err, neterr.ErrOriginDown) || sent.Load() != 0 {
			t.Fatalf("round %d: the waiting request got %v and %d were sent: want the stopped origin and none sent", round, err, sent.Load())
		}
	}
}
