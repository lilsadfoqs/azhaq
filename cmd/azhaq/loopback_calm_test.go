package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A loopback service answers some pages after the run's -request-timeout:
// with the product's breaker (5 timeouts in a row) the origin is stopped, with
// the one the lab tests run under (1000) it is not. It shows the breaker
// still works and that the test setting is what keeps the lab tests steady.
// Five requests are in flight at once, so the first five timeouts stop the
// origin before the other five are sent.
func TestLoopbackSlowAnswersTripOnlyWithDefaults(t *testing.T) {
	const slow = 10
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.HasPrefix(r.URL.Path, "/slow") {
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			fmt.Fprint(w, "<html><body>late</body></html>")
			return
		}
		var links strings.Builder
		for i := range slow {
			fmt.Fprintf(&links, `<a href="/slow%d">s%d</a>`, i, i)
		}
		fmt.Fprintf(w, "<html><head><title>home</title></head><body>%s</body></html>", links.String())
	}))
	t.Cleanup(srv.Close)

	args := func() []string {
		return []string{"run", "-url", srv.URL + "/", "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-no-tech", "-no-favicon",
			"-depth", "2", "-host-parallel", "5", "-request-timeout", "1s", "-ledger", "off", "-no-history", "-json", "-db", filepath.Join(t.TempDir(), "s.db")}
	}

	t.Run("test breaker", func(t *testing.T) {
		calmOrigins(t)
		_, errOut, err := captureBoth(t, func() error { return run(args()) })
		rep, _ := lastSummary(errOut)
		if code := exitCode(err); code != exitOK && code != exitPartial || rep.Stopped != "" {
			t.Errorf("exit %d, stopped %q: slow answers under the test breaker stopped the run", code, rep.Stopped)
		}
	})

	t.Run("product breaker", func(t *testing.T) {
		_, errOut, err := captureBoth(t, func() error { return run(args()) })
		rep, _ := lastSummary(errOut)
		if code := exitCode(err); code != exitLimit || !strings.Contains(rep.Stopped, "stopped answering after 5 timeouts") {
			t.Errorf("exit %d, stopped %q: want exit 4 and an origin that stopped answering after 5 timeouts", code, rep.Stopped)
		}
	})
}
