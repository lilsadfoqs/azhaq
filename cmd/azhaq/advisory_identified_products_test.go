package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
)

// A product the index had no map line for is named by a page of its own markup, with a
// version, and the run lists the advisories of that version (#709). Each page is what the
// product's own wappalyzer rule reads (a header, a generator tag, a script path with
// ?ver=); the version and the CVE are read off the NVD record, and the comment gives the
// record's range for the product's CPE.
func TestRunNamesTheAdvisoriesOfProductsThatHadNoMapLine(t *testing.T) {
	useBuiltinIndex(t)
	for _, c := range []struct {
		product, version, id, label, header, html string
	}{
		// boldgrid:w3_total_cache, CVE-2012-6077: versionEndExcluding 0.9.2.5
		{"W3 Total Cache", "0.9.2.4", "CVE-2012-6077", "affected", "W3 Total Cache/0.9.2.4", `<html><head><title>Blog</title></head><body>hello</body></html>`},
		// eprints:eprints, CVE-2021-26475: 3.4.2 listed
		{"EPrints", "3.4.2", "CVE-2021-26475", "affected", "", `<html><head><title>Repository</title><meta name="generator" content="EPrints 3.4.2"></head><body>hello</body></html>`},
		// thimpress:learnpress, CVE-2018-16173: versionEndExcluding 3.1.0, on the wordpress platform (so conditional)
		{"ThimPress LearnPress", "3.0.9", "CVE-2018-16173", "conditional", "", `<html><head><title>Courses</title></head><body><script src="/wp-content/plugins/learnpress/assets/js/frontend.js?ver=3.0.9"></script></body></html>`},
	} {
		t.Run(c.product, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c.header != "" {
					w.Header().Set("X-Powered-By", c.header)
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, c.html)
			}))
			defer srv.Close()
			egress.Reset()
			db := filepath.Join(t.TempDir(), "w.db")
			_, errOut, err := captureBoth(t, func() error {
				return cmdRun([]string{"-url", srv.URL + "/", "-db", db, "-json", "-depth", "0", "-no-paths", "-no-favicon"})
			})
			if err != nil {
				t.Fatalf("run: %v\n%s", err, errOut)
			}
			rep := lastReport(t, errOut)
			var lead *advRow
			rows := advRows(rep)
			for i := range rows {
				if rows[i].Product == c.product {
					lead = &rows[i]
				}
			}
			if lead == nil || lead.Version != c.version {
				t.Fatalf("no lead for %s %s among %+v", c.product, c.version, rows)
			}
			// The stored lead holds the whole list.
			if r := ref(advRows(withStoredAdvisories(t, db, rep)), c.id); r == nil || r.Label != c.label {
				t.Errorf("%s is %+v, want %s", c.id, r, c.label)
			}
			// report -findings lists the identification and its advisories as well.
			out, _, err := captureBoth(t, func() error {
				return run([]string{"report", "-findings", "-db", db, "-format", "jsonl"})
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, c.id) {
				t.Errorf("report -findings does not name %s:\n%s", c.id, out)
			}
		})
	}
}
