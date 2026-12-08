package urlcol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/types"
)

// cdxPaged stands in for the Wayback Machine's CDX server of a large
// domain: showNumPages answers the count, and each page takes pageTook, so
// the whole answer is slower than a short -urls-timeout while no page is.
// A page in bad answers 500.
type cdxPaged struct {
	*httptest.Server
	mu       sync.Mutex
	asked    []int
	pageSize []string
}

func newCDXPaged(t *testing.T, pages int, pageTook time.Duration, bad map[int]bool) *cdxPaged {
	c := &cdxPaged{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("showNumPages") == "true" {
			fmt.Fprintln(w, pages)
			return
		}
		page, _ := strconv.Atoi(q.Get("page"))
		c.mu.Lock()
		c.asked = append(c.asked, page)
		c.pageSize = append(c.pageSize, q.Get("pageSize"))
		c.mu.Unlock()
		time.Sleep(pageTook)
		if bad[page] {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, `[["timestamp","original"],["20240101000000","http://example.org/p%d/a"],["20240101000000","http://example.org/p%d/b"]]`, page, page)
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *cdxPaged) pages() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int(nil), c.asked...)
}

func (c *cdxPaged) sizes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.pageSize...)
}

func runPaged(t *testing.T, c *cdxPaged, o Options) (row map[string]any, urls []string, meta types.RunMeta) {
	t.Helper()
	o.Client, o.Only, o.Bases = c.Client(), []string{"wayback"}, map[string]string{"wayback": c.URL}
	o.OnURL = func(u, _ string) { urls = append(urls, u) }
	var summary map[string]any
	meta, _ = New(o).Run(context.Background(), types.Seed{Type: types.TypeDomain, Keys: map[string]string{"domain": "example.org"}}, func(ob types.Observation) error {
		if ob.Kind == "urls" {
			_ = json.Unmarshal(ob.Payload, &summary)
		}
		return nil
	})
	return summary["sources"].(map[string]any)["wayback"].(map[string]any), urls, meta
}

// A large domain is read by pages: -urls-timeout is the time of a page, so
// 8 pages of 150 ms are read whole under a 400 ms limit that one request for
// all of it (1.2 s) would not meet. Every page's URLs are kept and the
// source is complete.
func TestWaybackLargeDomainIsReadWholeByPages(t *testing.T) {
	c := newCDXPaged(t, 8, 150*time.Millisecond, nil)
	row, urls, meta := runPaged(t, c, Options{Timeout: 400 * time.Millisecond})
	if row["error"] != nil || row["partial"] != nil {
		t.Fatalf("row %v: want a complete source", row)
	}
	if len(urls) != 16 || row["pages"].(float64) != 8 || row["count"].(float64) != 16 {
		t.Errorf("%d urls, row %v: want the 16 URLs of the 8 pages", len(urls), row)
	}
	if meta.Status != types.StatusOK {
		t.Errorf("status %v, want ok", meta.Status)
	}
	if fmt.Sprint(c.pages()) != "[0 1 2 3 4 5 6 7]" {
		t.Errorf("pages asked %v", c.pages())
	}
	if c.sizes()[0] != strconv.Itoa(waybackPageSize) {
		t.Errorf("pageSize %q", c.sizes()[0])
	}
}

// A page that keeps failing makes the source partial and names how many
// pages were read of how many; the pages after it are still read.
func TestWaybackFailingPageIsNamedOfHowMany(t *testing.T) {
	c := newCDXPaged(t, 5, 0, map[int]bool{2: true})
	zero := 0
	row, urls, meta := runPaged(t, c, Options{Retries: &zero})
	if len(urls) != 8 {
		t.Errorf("%d urls, want 8 (4 pages of 2)", len(urls))
	}
	why, _ := row["error"].(string)
	if !strings.Contains(why, "4 of 5 pages read; page 2 failed") || row["partial"] != true {
		t.Errorf("row %v: want partial with %q", row, "4 of 5 pages read; page 2 failed")
	}
	if meta.Status != types.StatusDegraded {
		t.Errorf("status %v", meta.Status)
	}
}

// An archive that fails every page is left after three in a row.
func TestWaybackThreeFailedPagesInARowEndTheReading(t *testing.T) {
	c := newCDXPaged(t, 9, 0, map[int]bool{1: true, 2: true, 3: true, 4: true})
	zero := 0
	row, _, _ := runPaged(t, c, Options{Retries: &zero})
	if fmt.Sprint(c.pages()) != "[0 1 2 3]" || !strings.Contains(fmt.Sprint(row["error"]), "1 of 9 pages read; page 1 failed") {
		t.Errorf("asked %v, row %v", c.pages(), row)
	}
}

// A page that takes more than the user's -urls-timeout is named, and the
// source is partial.
func TestWaybackPageOverUrlsTimeoutIsNamed(t *testing.T) {
	c := newCDXPaged(t, 4, 600*time.Millisecond, nil)
	row, _, _ := runPaged(t, c, Options{Timeout: 200 * time.Millisecond})
	why := fmt.Sprint(row["error"])
	if !strings.Contains(why, "0 of 4 pages read") || !strings.Contains(why, "-urls-timeout") || len(c.pages()) != 1 {
		t.Errorf("asked %v, row %v", c.pages(), row)
	}
}

// The run's own limit still cuts the source and says so.
func TestWaybackRunLimitCutsPagedReading(t *testing.T) {
	c := newCDXPaged(t, 50, 100*time.Millisecond, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	o := Options{Client: c.Client(), Only: []string{"wayback"}, Bases: map[string]string{"wayback": c.URL}}
	var summary map[string]any
	_, _ = New(o).Run(ctx, types.Seed{Type: types.TypeDomain, Keys: map[string]string{"domain": "example.org"}}, func(ob types.Observation) error {
		if ob.Kind == "urls" {
			_ = json.Unmarshal(ob.Payload, &summary)
		}
		return nil
	})
	row, _ := summary["sources"].(map[string]any)["wayback"].(map[string]any)
	if row == nil || row["partial"] != true || !strings.Contains(fmt.Sprint(row["error"]), types.CutShort) {
		t.Errorf("row %v: want partial, cut by the run", row)
	}
}
