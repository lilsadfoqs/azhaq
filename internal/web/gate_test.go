package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ask sends n requests from 40 at once and gives how many were answered.
func askAll(c *Client, at string, n int) (answered int64, took time.Duration) {
	u, _ := url.Parse(at)
	var wg sync.WaitGroup
	var left, ok atomic.Int64
	left.Store(int64(n))
	begin := time.Now()
	for range 40 {
		wg.Go(func() {
			for left.Add(-1) >= 0 {
				if c.get(context.Background(), "GET", u, "", nil).Status == 200 {
					ok.Add(1)
				}
			}
		})
	}
	wg.Wait()
	return ok.Load(), time.Since(begin)
}

// A server that does one thing after another and finishes what nobody waits
// for any more.
func TestGateBusy(t *testing.T) {
	var one sync.Mutex
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		one.Lock()
		time.Sleep(20 * time.Millisecond)
		one.Unlock()
	}))
	defer s.Close()
	c := NewClient(40, 0, http.Header{})
	c.HTTP.Timeout = 500 * time.Millisecond // 40 wait 800 ms
	askAll(c, s.URL, 150)
	if n, _ := askAll(c, s.URL, 200); n < 190 {
		t.Errorf("%d of 200 answered; %v", n, c.Failed)
	}
	u, _ := url.Parse(s.URL)
	if n := c.AtOnce(u.Host); n == 0 || n > 10 {
		t.Errorf("%d at once", n)
	}
	if c.Failed["too slow"] == 0 {
		t.Errorf("%v", c.Failed)
	}
}

// A server that takes its time but does everything at once is asked as before.
func TestGatePatient(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		time.Sleep(150 * time.Millisecond)
	}))
	defer s.Close()
	c := NewClient(40, 0, http.Header{})
	c.HTTP.Timeout = 500 * time.Millisecond
	n, took := askAll(c, s.URL, 1600) // 6 s with 40 at once
	if t.Logf("%d answered in %s", n, took); n != 1600 || took > 9*time.Second {
		t.Errorf("%d answered in %s", n, took)
	}
}
