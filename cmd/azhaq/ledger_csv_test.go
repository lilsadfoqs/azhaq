package main

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// dropLogProxy is a stand-in proxy that logs the method and URL of each request
// it gets, in order, and drops the first try of the paths in dropFirst
// without an answer. Every answer closes its connection, so a dropped try is
// on a connection of its own and nothing but fetch asks again.
type dropLogProxy struct {
	*httptest.Server
	mu        sync.Mutex
	log       []string
	dropFirst map[string]bool
}

func newDropLogProxy(t *testing.T, dropFirst ...string) *dropLogProxy {
	t.Helper()
	p := &dropLogProxy{dropFirst: map[string]bool{}}
	for _, d := range dropFirst {
		p.dropFirst[d] = true
	}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.String()
		if !r.URL.IsAbs() { // a request addressed to the proxy itself
			u = "http://" + r.Host + u
		}
		p.mu.Lock()
		p.log = append(p.log, r.Method+" "+u)
		drop := p.dropFirst[r.URL.Path]
		delete(p.dropFirst, r.URL.Path)
		p.mu.Unlock()
		if drop {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.Header().Set("Connection", "close")
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(p.Close)
	return p
}

// A user diffs a run's ledger with their proxy's log on method and URL:
// -csv holds the request lines in the order they were sent, a request sent
// again says so in attempt, and the proxy's own log has the same lines.
func TestLedgerCSVMatchesAProxyLogOnMethodURLAndOrder(t *testing.T) {
	fetch.Reset()
	defer fetch.Reset()
	fetch.Retry = 1
	defer func() { fetch.Retry = 0 }()
	proxy := newDropLogProxy(t, "/b")
	pu, _ := url.Parse(proxy.URL)
	egress.SetTargetProxy(pu)
	defer egress.Reset()

	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(l)
	defer ledger.Use(nil)
	c := egress.TargetClient(egress.TargetOptions{})
	for _, p := range []string{"/a", "/b", "/c"} {
		ctx := ledger.WithPurpose(context.Background(), ledger.PurposeControls)
		if res, _, err := fetch.Do(ctx, c, "http://example.com"+p); err != nil || res.Status != 200 {
			t.Fatalf("%s: %v %d", p, err, res.Status)
		}
	}
	l.Close()

	out, err := captureStdout(t, func() error { return ledgerCSV(path) })
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	for _, name := range []string{"purpose", "vhost", "body", "attempt", "conn"} {
		if _, ok := col[name]; !ok {
			t.Fatalf("no %s column in %v", name, rows[0])
		}
	}
	if got := strings.Join(rows[0][:12], ","); got != "seq,time,class,kind,method,target,host,rule,collector,hash,proto,not_sent" {
		t.Errorf("the first columns moved: %s", got)
	}
	var csvLog, attempts []string
	targets := 0
	for _, r := range rows[1:] {
		csvLog = append(csvLog, r[col["method"]]+" "+r[col["target"]])
		attempts = append(attempts, r[col["attempt"]])
		if r[col["class"]] == "target" {
			targets++
			if r[col["purpose"]] != ledger.PurposeControls || r[col["conn"]] != "new" {
				t.Errorf("row %v: purpose and conn", r)
			}
		}
	}
	// The proxy's own ask (class proxy) is the first line; the four after it are
	// the three requests and the retried one.
	want := []string{"GET " + proxy.URL + "/", "GET http://example.com/a", "GET http://example.com/b", "GET http://example.com/b", "GET http://example.com/c"}
	if strings.Join(csvLog, "\n") != strings.Join(want, "\n") {
		t.Errorf("csv:\n%s\nwant:\n%s", strings.Join(csvLog, "\n"), strings.Join(want, "\n"))
	}
	proxy.mu.Lock()
	got := strings.Join(proxy.log, "\n")
	proxy.mu.Unlock()
	if got != strings.Join(csvLog, "\n") {
		t.Errorf("the proxy's log:\n%s\nthe csv:\n%s", got, strings.Join(csvLog, "\n"))
	}
	if targets != 4 {
		t.Errorf("%d target lines, want 4", targets)
	}
	if strings.Join(attempts, ",") != "1,1,1,2,1" {
		t.Errorf("attempts %v, want 1,1,1,2,1", attempts)
	}
}

// attempt is 1 on a request line that was sent, and empty on the lines that
// are not a request made: a not_sent line, a tcp line. A ledger from before
// the field reads 1 on its http lines, as the docs say.
func TestLedgerCSVAttemptDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://example.com/a"})
	l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://example.com/b", Attempt: 3})
	l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://example.com/c", NotSent: true})
	l.Record(ledger.Entry{Kind: "tcp", Target: "127.0.0.1:80"})
	l.Close()
	out, err := captureStdout(t, func() error { return ledgerCSV(path) })
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(strings.NewReader(out)).ReadAll()
	var got []string
	for _, r := range rows[1:] {
		got = append(got, r[15])
	}
	if strings.Join(got, ",") != "1,3,," {
		t.Errorf("attempt column %q, want 1,3 and two empty", got)
	}
}
