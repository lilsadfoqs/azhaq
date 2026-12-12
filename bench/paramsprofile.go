package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// paramsProfile runs the same params once more, untimed, with its ledger and
// its JSON summary on, and says where the time went: when each request left,
// how long its URL was, which try it was, and what the summary says failed.
func paramsProfile(dir, page, words string) string {
	led := filepath.Join(dir, "params-profile.ledger.jsonl")
	_ = os.Remove(led)
	r := azStart(dir, "params", "-u", page, "-w", words, "-json", "-ledger", led).wait(20 * time.Minute)
	return fmt.Sprintf("the same again with its ledger on: %s; %s",
		ledgerTimeline(readLedger(led), time.Duration(r.seconds*float64(time.Second)), 16), summaryFailures(r.stderr))
}

// ledgerTimeline is the requests of a ledger in the order sent, each with
// the seconds since the first, its method, the length of its URL and its
// try when it is not the first; at most max of them, the first and the last.
func ledgerTimeline(es []ledger.Entry, ran time.Duration, max int) string {
	if len(es) == 0 {
		return "no request in the ledger"
	}
	sort.SliceStable(es, func(i, j int) bool { return es[i].Time.Before(es[j].Time) })
	one := func(e ledger.Entry) string {
		s := fmt.Sprintf("+%.1fs %s %d chars", e.Time.Sub(es[0].Time).Seconds(), e.Method, len(e.Target))
		if e.Attempt > 1 {
			s += fmt.Sprintf(" (try %d)", e.Attempt)
		}
		return s
	}
	var parts []string
	if len(es) <= max {
		for _, e := range es {
			parts = append(parts, one(e))
		}
	} else {
		for _, e := range es[:max/2] {
			parts = append(parts, one(e))
		}
		parts = append(parts, fmt.Sprintf("… %d more …", len(es)-max))
		for _, e := range es[len(es)-max/2:] {
			parts = append(parts, one(e))
		}
	}
	return fmt.Sprintf("%d requests: %s; the run ended at +%.1fs", len(es), strings.Join(parts, "; "), ran.Seconds())
}

// summaryFailures is what the last JSON summary on stderr says of a run that
// did not do its job: its exit, requests, seconds, why it stopped, the errors
// of what failed and its notes.
func summaryFailures(stderr string) string {
	ls := strings.Split(stderr, "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		l := strings.TrimSpace(ls[i])
		if !strings.HasPrefix(l, "{") {
			continue
		}
		var s struct {
			Exit     int     `json:"exit"`
			Requests int     `json:"requests"`
			Seconds  float64 `json:"seconds"`
			Stopped  string  `json:"stopped"`
			Failed   []struct {
				Error string `json:"error"`
			} `json:"failed"`
			Notes []string `json:"notes"`
		}
		if json.Unmarshal([]byte(l), &s) != nil {
			continue
		}
		out := fmt.Sprintf("the summary: exit %d, %d requests, %.1f s", s.Exit, s.Requests, s.Seconds)
		if s.Stopped != "" {
			out += ", stopped: " + clip(s.Stopped, 160)
		}
		for i, f := range s.Failed {
			if i == 2 {
				out += fmt.Sprintf(", and %d more failed", len(s.Failed)-2)
				break
			}
			out += ", failed: " + clip(f.Error, 200)
		}
		for i, n := range s.Notes {
			if i == 3 {
				break
			}
			out += ", note: " + clip(n, 200)
		}
		return out
	}
	return "no JSON summary on stderr"
}
