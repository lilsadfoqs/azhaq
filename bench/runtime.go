package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// runStage is the share of one run a collector sent: its requests to the
// target and the time between its first and its last.
type runStage struct {
	Collector string  `json:"collector"`
	Requests  int     `json:"requests"`
	Seconds   float64 `json:"seconds"`
}

// appReplay is the app answering one run's requests again with no tool
// between: its GETs in the ledger's order, Flight at a time, each answer read
// to its end. A run that sends them cannot take less.
type appReplay struct {
	Flight   int     `json:"in_flight"`
	Requests int     `json:"requests"`
	Answered int     `json:"answered"`
	Seconds  float64 `json:"seconds"`
}

// replayFlights: one at a time is the app's own cost of an answer; 10 and 25
// are what a sweep kept in flight on a host before #1008 and keeps since.
var replayFlights = []int{1, 10, 25}

// runStages groups a run's ledger by collector, in the order each began.
func runStages(es []ledger.Entry) []runStage {
	type span struct{ first, last time.Time }
	spans := map[string]*span{}
	count := map[string]int{}
	var order []string
	for _, e := range es {
		s := spans[e.Collector]
		if s == nil {
			s = &span{e.Time, e.Time}
			spans[e.Collector] = s
			order = append(order, e.Collector)
		}
		if e.Time.Before(s.first) {
			s.first = e.Time
		}
		if e.Time.After(s.last) {
			s.last = e.Time
		}
		count[e.Collector]++
	}
	sort.SliceStable(order, func(i, j int) bool { return spans[order[i]].first.Before(spans[order[j]].first) })
	var out []runStage
	for _, c := range order {
		out = append(out, runStage{c, count[c], spans[c].last.Sub(spans[c].first).Seconds()})
	}
	return out
}

// replayGETs are the URLs of the GETs a run sent its target, one for each time it asked.
func replayGETs(es []ledger.Entry) []string {
	var out []string
	for _, e := range es {
		if e.Kind == "http" && e.Method == http.MethodGet && e.IsTarget() && !e.NotSent {
			out = append(out, e.Target)
		}
	}
	return out
}

// replayApp asks urls in order, flight at a time, on connections kept open.
func replayApp(urls []string, flight int) appReplay {
	r := appReplay{Flight: flight, Requests: len(urls)}
	client := &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{MaxIdleConnsPerHost: flight, MaxConnsPerHost: flight},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	next := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	t0 := time.Now()
	for i := 0; i < flight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range next {
				resp, err := client.Get(u)
				if err != nil {
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close() //nolint:errcheck // Response cleanup after the read.
				mu.Lock()
				r.Answered++
				mu.Unlock()
			}
		}()
	}
	for _, u := range urls {
		next <- u
	}
	close(next)
	wg.Wait()
	r.Seconds = time.Since(t0).Seconds()
	return r
}

// runPart is one run of the whole map with a group of its checks turned off:
// what the group costs (requests, seconds) and what the run still finds.
type runPart struct {
	Ref             string  `json:"ref,omitempty"` // an earlier release's binary; "" for this build
	Flags           string  `json:"flags"`         // "" for the default run
	Requests        int     `json:"requests"`
	Seconds         float64 `json:"seconds"`
	Results         int     `json:"results"`
	Findings        int     `json:"findings"`
	Identifications int     `json:"identifications"`
	Leads           int     `json:"leads"`
}

// runPartFlags are the runs compared: the default, without the product
// checks, and without any of the path, product and exposure checks.
var runPartFlags = []string{"", "-no-tech", "-no-paths"}

// summaryPart reads a run's JSON summary on stderr into a runPart.
func summaryPart(flags, stderr string, seconds float64) runPart {
	p := runPart{Flags: flags, Seconds: seconds}
	ls := strings.Split(stderr, "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		l := strings.TrimSpace(ls[i])
		if !strings.HasPrefix(l, "{") {
			continue
		}
		var s struct {
			Requests *int `json:"requests"`
			Results  int  `json:"results"`
			Tiers    struct {
				Findings        int `json:"findings"`
				Identifications int `json:"identifications"`
				Leads           int `json:"leads"`
			} `json:"tiers"`
		}
		if json.Unmarshal([]byte(l), &s) != nil || s.Requests == nil {
			continue
		}
		p.Requests, p.Results = *s.Requests, s.Results
		p.Findings, p.Identifications, p.Leads = s.Tiers.Findings, s.Tiers.Identifications, s.Tiers.Leads
		break
	}
	return p
}

// runParts runs the whole map of app once for each of runPartFlags, the app
// started anew each time.
func runParts(app, dir string) []runPart {
	var out []runPart
	for i, f := range runPartFlags {
		db := filepath.Join(dir, fmt.Sprintf("part%d.db", i))
		args := []string{"run", "-url", app, "-db", db, "-json"}
		if f != "" {
			args = append(args, f)
		}
		freshApp(app)
		r := azExec(dir, 10*time.Minute, append(args, azPace(app)...)...)
		out = append(out, summaryPart(f, r.stderr, r.seconds))
	}
	// The same map by each earlier release the row compares with: what its
	// requests found, beside what this build's find.
	for i, b := range alsoBins {
		db := filepath.Join(dir, fmt.Sprintf("part-also%d.db", i))
		freshApp(app)
		stderr, seconds := runStderr(dir, 10*time.Minute, b.Path, append([]string{"run", "-url", app, "-db", db, "-json"}, azPace(app)...)...)
		p := summaryPart("", stderr, seconds)
		p.Ref = b.Ref
		out = append(out, p)
	}
	return out
}

// runStderr runs a binary to its end and returns its stderr and the seconds
// it took; a run past the timeout is killed.
func runStderr(dir string, timeout time.Duration, bin string, args ...string) (string, float64) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &stderr
	t0 := time.Now()
	_ = cmd.Run()
	return stderr.String(), time.Since(t0).Seconds()
}
