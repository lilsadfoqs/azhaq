package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// pagesSite is a few linked pages on a server that counts the connections it
// accepts. The client keeps them alive, so later pages reuse one.
func pagesSite(t *testing.T) (*httptest.Server, *atomic.Int64) {
	var accepted atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/a">a</a> <a href="/b">b</a> <a href="/c">c</a> <a href="/d">d</a></body></html>`)
		case "/a", "/b", "/c", "/d":
			fmt.Fprint(w, `<html><body>`+r.URL.Path+`</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			accepted.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, &accepted
}

// The summary says how many HTTP connections the requests opened, apart from
// the connects of ports: together they are the connections the server
// accepted, and with keep-alive they are fewer than the requests.
func TestSummaryCountsHTTPConnectionsApartFromConnects(t *testing.T) {
	for _, cmd := range []string{"run", "crawl", "run with ports"} {
		t.Run(cmd, func(t *testing.T) {
			srv, accepted := pagesSite(t)
			u, _ := url.Parse(srv.URL)
			dir := t.TempDir()
			led := filepath.Join(dir, "w.db.ledger.jsonl")
			flag := map[string]string{"run": "-url", "run with ports": "-url", "crawl": "-u"}[cmd]
			args := []string{strings.Fields(cmd)[0], flag, srv.URL + "/", "-allow", "127.0.0.1", "-parallel", "1", "-db", filepath.Join(dir, "w.db"), "-json"}
			if cmd != "crawl" {
				args = append(args, "-sources", "none", "-no-paths")
			}
			if cmd == "run with ports" {
				// The port scan's own connects are tcp lines, not http_connections.
				args = append(args, "-ports", u.Port(), "-port-detect", "none")
			}
			_, errOut, code := cli(t, args...)
			rep := lastReport(t, errOut)
			if code != exitOK {
				t.Fatalf("exit %d: %+v", code, rep)
			}
			// Accept runs in the server's goroutine: wait for it to count.
			want := rep.HTTPConns + rep.Connections
			for deadline := time.Now().Add(3 * time.Second); accepted.Load() < want && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			new, lines := 0, 0
			_ = ledger.Read(led, func(e ledger.Entry) error {
				if e.Kind == "http" && e.Class == ledger.ClassTarget {
					lines++
					if e.Conn == ledger.ConnNew {
						new++
					}
				}
				return nil
			})
			if rep.HTTPConns == 0 || int(rep.HTTPConns) != new {
				t.Errorf("http_connections %d, the ledger's http lines say conn new %d times", rep.HTTPConns, new)
			}
			if got := accepted.Load(); got != rep.HTTPConns+rep.Connections {
				t.Errorf("the server accepted %d connections, the summary says http_connections %d and connections %d", got, rep.HTTPConns, rep.Connections)
			}
			if cmd == "run with ports" && rep.Connections == 0 {
				t.Errorf("the port scan made no connect: %+v", rep.Counts)
			}
			if lines < 5 || rep.HTTPConns >= int64(lines) {
				t.Errorf("%d http lines on %d new connections: keep-alive did not reuse one", lines, rep.HTTPConns)
			}
			if cmd != "crawl" {
				// The cost's actual names the same connections, in total and not added to its requests.
				cost, _ := sumMap(t, errOut)["cost"].(map[string]any)
				actual, _ := cost["actual"].(map[string]any)
				if actual["http_connections"] != float64(rep.HTTPConns) {
					t.Errorf("cost.actual.http_connections %v, the summary says %d: %v", actual["http_connections"], rep.HTTPConns, actual)
				}
			}
			if !strings.Contains(errOut, `"http_connections":`) {
				t.Errorf("the JSON summary has no http_connections: %s", errOut)
			}
		})
	}
}

// The text summary and the cost line say them next to the requests.
func TestTextSummaryAndCostLineNameHTTPConnections(t *testing.T) {
	srv, _ := pagesSite(t)
	dir := t.TempDir()
	_, errOut, code := cli(t, "run", "-url", srv.URL+"/", "-allow", "127.0.0.1", "-parallel", "1", "-db", filepath.Join(dir, "w.db"), "-sources", "none", "-no-paths")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var head, cost string
	for _, l := range strings.Split(errOut, "\n") {
		switch {
		case strings.HasPrefix(l, "azhaq run:"):
			head = l
		case strings.HasPrefix(strings.TrimSpace(l), "cost: "):
			cost += l + "\n"
		}
	}
	if !strings.Contains(head, " requests (") || !strings.Contains(head, " HTTP connection") || !strings.Contains(head, " opened)") {
		t.Errorf("the head line does not name the HTTP connections: %q", head)
	}
	if !strings.Contains(cost, " requests (") || !strings.Contains(cost, " HTTP connection") || !strings.Contains(cost, " opened)") {
		t.Errorf("the cost line does not name the HTTP connections: %q", cost)
	}
}

// The cost line puts the connections of the web requests next to the
// requests and leaves the connects in their own place.
func TestCostLineSaysHTTPConnectionsNextToTheRequests(t *testing.T) {
	for _, c := range []struct {
		a    amount
		want string
	}{
		{amount{Requests: 1332, Connects: 1, HTTPConns: 41}, "1332 requests (41 HTTP connections opened), 1 connect"},
		{amount{Requests: 3, HTTPConns: 1}, "3 requests (1 HTTP connection opened)"},
		{amount{Requests: 3, Connects: 2}, "3 requests, 2 connects"},
	} {
		if got := c.a.String(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.a, got, c.want)
		}
	}
}
