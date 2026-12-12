package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// slowHost is what mapping one web service costs when the time is the
// waiting: a local app that takes slowAnswer to answer each request and
// answers any number at once, as a host across a network does. The shop app
// of the run row answers one request at a time, so its time follows how many
// requests a run sends and says nothing of how many it keeps in flight.
type slowHost struct {
	AnswerMS int       `json:"answer_ms"`
	Runs     int       `json:"runs"`
	Wall     float64   `json:"azhaq_seconds"`
	Requests int       `json:"azhaq_requests"`
	Also     []slowRef `json:"also,omitempty"`
	Before   string    `json:"before,omitempty"`
}

type slowRef struct {
	Ref      string  `json:"ref"`
	Wall     float64 `json:"seconds"`
	Requests int     `json:"requests"`
}

const (
	slowAnswer = 50 * time.Millisecond
	slowRuns   = 3
)

// slowApp is a single-page app shaped like the shop: one page for every
// path, a script that names three API routes, and routes that want a token.
func slowApp(asked *atomic.Int64) http.Handler {
	index := `<!doctype html><html><head><title>shop</title><script src="/main.js"></script></head><body><app-root></app-root>` + strings.Repeat("<!-- pad -->", 150) + "</body></html>"
	js := `fetch("/api/Products");fetch("/rest/user/login");fetch("/api/Users/"+id);` + strings.Repeat("var a=1;", 2000)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		time.Sleep(slowAnswer)
		switch {
		case r.URL.Path == "/main.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, js) //nolint:errcheck // The client can disconnect before reading the fixture response.
		case strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/rest/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"no token"}`) //nolint:errcheck // The client can disconnect before reading the fixture response.
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, index) //nolint:errcheck // The client can disconnect before reading the fixture response.
		}
	})
}

// benchSlowHost takes the row: azhaq run on the slow app, and azhaq built at
// each other ref (-also-ref, -before) in the same turns.
func benchSlowHost() *slowHost {
	row := &slowHost{AnswerMS: int(slowAnswer.Milliseconds()), Runs: slowRuns}
	name := fmt.Sprintf("a host that answers in %d ms: time ≤ 1.05× the release before's on this machine", row.AnswerMS)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		addCheck(name, false, "%v", err)
		return row
	}
	var asked atomic.Int64
	srv := &http.Server{Handler: slowApp(&asked)}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close() //nolint:errcheck // Best-effort resource teardown.
	dir, err := os.MkdirTemp(work, "slowhost")
	if err != nil {
		addCheck(name, false, "%v", err)
		return row
	}
	defer os.RemoveAll(dir) //nolint:errcheck // Best-effort cleanup of temporary data.
	url := "http://" + ln.Addr().String() + "/"
	run := func(bin, tag string) (wall float64, requests int, err error) {
		db := filepath.Join(dir, tag+".db")
		for _, f := range []string{db, db + ".ledger.jsonl", db + ".stop"} {
			_ = os.Remove(f)
		}
		before := asked.Load()
		_, _, wall, err = cpuCmd(dir, bin, "run", "-url", url, "-db", db, "-quiet")
		return wall, int(asked.Load() - before), err
	}
	var walls, reqs []float64
	alsoWalls, alsoReqs := make([][]float64, len(alsoBins)), make([][]float64, len(alsoBins))
	for i := 0; i < slowRuns; i++ {
		w, n, err := run(azhaq, "now")
		if err != nil {
			addCheck(name, false, "azhaq failed: %v", err)
			return row
		}
		walls, reqs = append(walls, w), append(reqs, float64(n))
		for j, b := range alsoBins {
			if w, n, err := run(b.Path, refName(b.Ref)); err == nil {
				alsoWalls[j], alsoReqs[j] = append(alsoWalls[j], w), append(alsoReqs[j], float64(n))
			} else {
				logf("azhaq at %s failed on the slow app: %v", b.Ref, err)
			}
		}
	}
	row.Wall, row.Requests = median(walls), int(median(reqs))
	for j, b := range alsoBins {
		a := slowRef{Ref: b.Ref}
		if len(alsoWalls[j]) > 0 {
			a.Wall, a.Requests = median(alsoWalls[j]), int(median(alsoReqs[j]))
		}
		row.Also = append(row.Also, a)
	}
	for _, a := range row.Also {
		if a.Ref != beforeRef {
			continue
		}
		row.Before = a.Ref
		if a.Wall == 0 {
			addCheck(name, false, "azhaq at %s gave no run to compare with | %s", a.Ref, cmdLine(azhaq, "run", "-url", url, "-quiet"))
			break
		}
		addCheck(name, !slowerThanBefore(row.Wall, a.Wall), "azhaq %.1f s for %d requests, azhaq at %s %.1f s for %d (%.2f×, the median of %d runs in turn) | %s",
			row.Wall, row.Requests, a.Ref, a.Wall, a.Requests, row.Wall/a.Wall, slowRuns, cmdLine(azhaq, "run", "-url", url, "-quiet"))
		break
	}
	return row
}
