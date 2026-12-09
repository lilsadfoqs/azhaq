package fetch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// pathHits counts requests by path; the handlers and the test share it.
type pathHits struct {
	mu sync.Mutex
	m  map[string]int
}

func (h *pathHits) add(p string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]int{}
	}
	h.m[p]++
	return h.m[p]
}

func (h *pathHits) n(p string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[p]
}

// lateServer answers "/" at once. Its other paths do not answer a first
// request within the client's timeout; answerAfter is how many requests of
// a path are left unanswered (-1: all of them).
func lateServer(t *testing.T, answerAfter int, hits *pathHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.add(r.URL.Path)
		if r.URL.Path != "/" && (answerAfter < 0 || n <= answerAfter) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		fmt.Fprint(w, "ok "+r.Method)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A host that answered before and is late once: the second try is the
// answer and the origin's count starts over.
func TestLateAnswerIsAskedOnceMore(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Retry = 1
	hits := &pathHits{}
	srv := lateServer(t, 1, hits)
	if _, _, err := Do(context.Background(), slowClient(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	res, _, err := Do(context.Background(), slowClient(), srv.URL+"/late")
	if err != nil || res.Status != 200 {
		t.Fatalf("late: %v %d", err, res.Status)
	}
	if n := hits.n("/late"); n != 2 {
		t.Errorf("%d requests for /late, want 2", n)
	}
	if !strings.Contains(strings.Join(Notes(), "\n"), "1 requests got no answer from a host that had answered and were sent again; 1 of them then answered") {
		t.Errorf("the summary does not say it: %v", Notes())
	}
}

// -retry 0 is the failure on the first timeout, as before.
func TestRetryZeroLeavesALateAnswerAsTheFailure(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Retry = 0
	hits := &pathHits{}
	srv := lateServer(t, 1, hits)
	if _, _, err := Do(context.Background(), slowClient(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Do(context.Background(), slowClient(), srv.URL+"/late"); err == nil || !neterr.Unanswered(err) {
		t.Fatalf("late with -retry 0: %v", err)
	}
	if n := hits.n("/late"); n != 1 {
		t.Errorf("%d requests for /late, want 1", n)
	}
}

// A second timeout is the failure. The breaker counts the request that
// failed after its retries once, so the origin stops after OriginTrips
// such requests, which is twice as many attempts.
func TestSecondTimeoutIsTheFailureAndTheBreakerCountsRequests(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Retry = 1
	hits := &pathHits{}
	srv := lateServer(t, -1, hits)
	ctx, _, _ := egress.WatchBudget(context.Background())
	if _, _, err := Do(ctx, slowClient(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < OriginTrips; i++ {
		p := fmt.Sprintf("/dead%d", i)
		if _, _, err := Do(ctx, slowClient(), srv.URL+p); err == nil || !neterr.Unanswered(err) {
			t.Fatalf("%s: %v", p, err)
		}
		if n := hits.n(p); n != 2 {
			t.Errorf("%s asked %d times, want 2", p, n)
		}
	}
	if _, _, err := Do(ctx, slowClient(), srv.URL+"/after"); !errors.Is(err, neterr.ErrOriginDown) {
		t.Fatalf("after %d requests that failed twice: %v", OriginTrips, err)
	}
	if hits.n("/after") != 0 {
		t.Error("a request was sent to a stopped origin")
	}
}

// A request that was answered on its second try is an answer to the
// breaker: the count of silent requests starts over.
func TestAnswerOnTheSecondTryResetsTheBreaker(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Retry = 1
	hits := &pathHits{}
	srv := lateServer(t, 1, hits)
	if _, _, err := Do(context.Background(), slowClient(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2*OriginTrips; i++ {
		if _, _, err := Do(context.Background(), slowClient(), fmt.Sprintf("%s/p%d", srv.URL, i)); err != nil {
			t.Fatalf("p%d: %v", i, err)
		}
	}
	if len(OriginsDown()) != 0 {
		t.Errorf("origins down %v after requests that all answered", OriginsDown())
	}
}

// A host that never answered is asked once whatever -retry says: a dead
// host does not cost double.
func TestHostThatNeverAnsweredIsNotAskedAgain(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Retry = 1
	base, accepted := blackhole(t)
	if _, _, err := Do(context.Background(), slowClient(), base+"/x"); err == nil || !neterr.Unanswered(err) {
		t.Fatalf("%v", err)
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A request that may write is asked again only when -retry was given
// (RetryWrites); a read is asked again by the default.
func TestWriteIsAskedAgainOnlyWhenRetryWasGiven(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Retry = 1
	hits := &pathHits{}
	srv := lateServer(t, -1, hits)
	if _, _, err := Do(context.Background(), slowClient(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	post := func(p string) {
		_, _, err := DoReq(context.Background(), slowClient(), srv.URL+p, &Req{Method: http.MethodPost, Body: []byte("{}")})
		if err == nil {
			t.Fatalf("a silent POST to %s answered", p)
		}
	}
	post("/write")
	if n := hits.n("/write"); n != 1 {
		t.Errorf("a POST with the default was sent %d times, want 1", n)
	}
	RetryWrites = true
	post("/given")
	if n := hits.n("/given"); n != 2 {
		t.Errorf("a POST with -retry 1 given was sent %d times, want 2", n)
	}
	RetryWrites = false
	_, _, _ = Do(context.Background(), slowClient(), srv.URL+"/read")
	if n := hits.n("/read"); n != 2 {
		t.Errorf("a GET with the default was sent %d times, want 2", n)
	}
}
