package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
)

// A server that says only Server: Werkzeug/2.2.3 is Werkzeug 2.2.3 and Python:
// Flask is not named at all, and no Flask advisory is matched to it (#631).
func TestRunNamesAWerkzeugServerHeaderAsWerkzeugAndPython(t *testing.T) {
	useBuiltinIndex(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Werkzeug/2.2.3 Python/3.10.12")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head><title>app</title></head><body>hello</body></html>"))
	}))
	t.Cleanup(srv.Close)
	egress.Reset()
	db := filepath.Join(t.TempDir(), "w.db")
	text, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-db", db, "-depth", "0", "-no-paths", "-no-favicon"})
	})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	h, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db}) })
	if err != nil {
		t.Fatal(err)
	}
	row := ""
	for _, l := range strings.Split(h, "\n") {
		if strings.Contains(l, "identified: Werkzeug 2.2.3, named by header Server; ") {
			row = l // the row also says the page's title, before the advisory
		}
	}
	if !strings.Contains(row, "; advisory: ") || !strings.Contains(text, "advisory: Werkzeug 2.2.3 on 127.0.0.1:") {
		t.Errorf("hunt and the run do not name Werkzeug 2.2.3 with its advisories:\n%s\n%s", text, h)
	}
	if !strings.Contains(h, "identified: Python 3.10.12, named by technology") {
		t.Errorf("hunt does not name Python 3.10.12:\n%s", h)
	}
	for _, out := range []string{text, h} {
		if strings.Contains(out, "Flask") || strings.Contains(out, "CVE-2023-30861") {
			t.Errorf("Flask is named from a Werkzeug header, or a Flask advisory is matched:\n%s", out)
		}
	}
}
