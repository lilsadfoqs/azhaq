package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pagedWayback serves a large domain's CDX answer by pages: 6 pages of
// 150 ms, slower in all (0.9 s) than a 500 ms -urls-timeout, fast for each.
// With badPage >= 0 that page answers 500.
func pagedWayback(t *testing.T, badPage int) []string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("showNumPages") == "true" {
			fmt.Fprintln(w, 6)
			return
		}
		page, _ := strconv.Atoi(q.Get("page"))
		time.Sleep(150 * time.Millisecond)
		if page == badPage {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, `[["timestamp","original"],["20240101000000","http://example.org/p%d/a"],["20240101000000","http://example.org/p%d/b"]]`, page, page)
	}))
	t.Cleanup(srv.Close)
	return []string{"-archive", "wayback=" + srv.URL}
}

func runPagedWayback(t *testing.T, badPage int) (int, report, string) {
	t.Helper()
	t.Chdir(t.TempDir())
	args := append([]string{"urls", "-d", "example.org", "-providers", "wayback", "-urls-pause", "0", "-retries", "0", "-json", "-urls-timeout", "500ms"}, pagedWayback(t, badPage)...)
	out, errOut, err := captureBoth(t, func() error { return run(args) })
	return exitCode(err), lastReport(t, errOut), out
}

// A large domain's answer that is longer than -urls-timeout in all, but
// not for any page, is read whole: every page's URLs are listed, the source
// is complete and the exit is 0.
func TestURLsWaybackLargeDomainReadByPagesExitsZero(t *testing.T) {
	code, rep, out := runPagedWayback(t, -1)
	if code != exitOK || !rep.Complete || rep.Failures != 0 || rep.Sources == nil || len(rep.Sources.PartialSources) != 0 {
		t.Errorf("exit %d, complete %v, failures %d, sources %+v: want exit 0, complete", code, rep.Complete, rep.Failures, rep.Sources)
	}
	for p := 0; p < 6; p++ {
		if !strings.Contains(out, fmt.Sprintf("http://example.org/p%d/b", p)) {
			t.Errorf("page %d is not listed:\n%s", p, out)
		}
	}
}

// One page that keeps failing makes the source partial, named as pages read
// of how many, and the run exits 3.
func TestURLsWaybackFailingPageExitsThree(t *testing.T) {
	code, rep, out := runPagedWayback(t, 3)
	if code != exitPartial || rep.Complete || len(rep.Sources.PartialSources) != 1 {
		t.Errorf("exit %d, complete %v, sources %+v: want exit 3, partial", code, rep.Complete, rep.Sources)
	}
	if !strings.Contains(out, "http://example.org/p5/b") || strings.Contains(out, "http://example.org/p3/") {
		t.Errorf("the pages around the failed one are not all listed:\n%s", out)
	}
}
