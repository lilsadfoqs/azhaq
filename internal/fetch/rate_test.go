package fetch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/egress"
)

// arrivals sends n web requests to a loopback server under -rate (or -host-rate, when host is given), from
// several goroutines, and says when each reached the server (no ledger), and
// the most that reached it within any one second.
func arrivals(t *testing.T, rate, host float64, n int) (at []time.Time, most int) {
	t.Helper()
	Reset()
	defer Reset()
	egress.SetRate(rate)
	SetHostRate(host)
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	next := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if _, _, err := Do(context.Background(), srv.Client(), fmt.Sprintf("%s/p%d", srv.URL, i)); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
	slices.SortFunc(at, func(a, b time.Time) int { return a.Compare(b) })
	for i, j := 0, 0; i < len(at); i++ {
		for at[i].Sub(at[j]) >= time.Second {
			j++
		}
		most = max(most, i-j+1)
	}
	return at, most
}

// -rate is the user's limit for web requests: no second of them holds more
// than the rate and 5%, or one over it where that is more (the bucket holds
// one at the least: at -rate 10, 11). Only an upper bound is tried, which a slow or busy
// machine cannot break by being slow (a delay lengthens the run, and the
// bucket, 4% of a second, makes up for none of it); it is tried twice, since
// a stall of the machine can bunch the arrivals at the server once, and a
// bucket that is too big (a fifth of a second once) shows on both.
func TestWebRequestsHoldTheRateInEverySecond(t *testing.T) {
	for _, c := range []struct {
		rate, host float64
		n          int
	}{{10, 0, 35}, {50, 0, 130}, {1000, 0, 2600}, {5000, 0, 10000}, {0, 50, 130}, {0, 1000, 2600}} {
		given := c.rate + c.host
		var most int
		var at []time.Time
		for try := 0; try < 2; try++ {
			at, most = arrivals(t, c.rate, c.host, c.n)
			if limit := max(int(given*1.05), int(given)+1); most <= limit {
				break
			}
		}
		if limit := max(int(given*1.05), int(given)+1); most > limit {
			t.Errorf("rate %g, host rate %g: %d web requests reached the server within one second, want at most %d", c.rate, c.host, most, limit)
		}
		t.Logf("rate %g, host rate %g: %d requests in %s, %.0f/s achieved, at most %d in a second", c.rate, c.host, len(at), at[len(at)-1].Sub(at[0]).Round(time.Millisecond), float64(len(at)-1)/at[len(at)-1].Sub(at[0]).Seconds(), most)
	}
}
