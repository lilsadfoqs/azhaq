package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A hostname's proof names the listener its status and title came from. Two
// listeners are mapped, one is closed and the same database is mapped
// again: the proof then holds the remaining listener's title with its
// port, and never the closed one's.
func TestRunHostnameProofNamesOnlyTheListenerThatIsOpen(t *testing.T) {
	site := func(title string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><head><title>" + title + "</title></head><body>x</body></html>"))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	port := func(s *httptest.Server) string {
		u, _ := url.Parse(s.URL)
		return u.Port()
	}
	first, second := site("first listener"), site("second listener")
	t.Chdir(t.TempDir())
	if err := os.WriteFile("targets.txt", []byte("localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "w.db")
	mapIt := func(open ...*httptest.Server) string {
		var ports []string
		for _, s := range open {
			ports = append(ports, port(s))
		}
		p := strings.Join(ports, ",")
		_, errOut, code := cli(t, "run", "-list", "targets.txt", "-allow", "localhost", "-allow", "127.0.0.1", "-ports", p, "-web-ports", p,
			"-sources", "none", "-no-paths", "-no-favicon", "-no-tech", "-db", db, "-quiet", "-ledger", "off")
		if code != exitOK {
			t.Fatalf("run exit %d\n%s", code, errOut)
		}
		out, _, _ := cli(t, "query", "-db", db, "-type", "hostname", "-json")
		var row struct{ Proof string }
		if err := json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[0]), &row); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return row.Proof
	}
	low, high := first, second
	if port(low) > port(high) {
		low, high = high, low
	}
	title := func(s *httptest.Server) string {
		return map[bool]string{true: "first listener", false: "second listener"}[s == first]
	}
	if p := mapIt(low, high); !strings.Contains(p, "title="+title(low)+" on :"+port(low)+" ") {
		t.Fatalf("both open, the lower port answers: %q", p)
	}
	low.Close()
	p := mapIt(high)
	if !strings.Contains(p, "title="+title(high)+" on :"+port(high)+" ") || strings.Contains(p, title(low)) || strings.Contains(p, port(low)) {
		t.Errorf("after closing %s: %q", port(low), p)
	}
}
