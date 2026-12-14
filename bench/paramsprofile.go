package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
	es := readLedger(led)
	return fmt.Sprintf("the same again with its ledger on: %s; %s; %s",
		ledgerTimeline(es, time.Duration(r.seconds*float64(time.Second)), 16), summaryFailures(r.stderr), slowestAnswers(replayEach(replayGETs(es)), 3))
}

// settleQuick is how many plain GETs in a row must each be answered within a
// second for an app to count as settled, and settlePause the wait between them:
// an app that answers one request between two long jobs is not settled.
const (
	settleQuick = 5
	settlePause = 200 * time.Millisecond
)

// appSettled asks url plainly until settleQuick answers in a row each come
// within a second, or limit passes, and returns the seconds that took. A
// timing taken while the app is still busy with the run before it measures
// that run, not the tool being timed.
func appSettled(url string, limit time.Duration) (float64, bool) {
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	t0 := time.Now()
	for quick := 0; time.Since(t0) < limit; {
		t := time.Now()
		resp, err := client.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close() //nolint:errcheck // Response cleanup after the read.
		}
		if err == nil && time.Since(t) < time.Second {
			if quick++; quick == settleQuick {
				// The pauses of a settled app are the check's own, not the app's.
				return max(0, time.Since(t0).Seconds()-float64(settleQuick-1)*settlePause.Seconds()), true
			}
		} else {
			quick = 0
		}
		time.Sleep(settlePause)
	}
	return time.Since(t0).Seconds(), false
}

// settledNote says how long the app took to settle before a tool's timed run.
func settledNote(tool string, waited float64, ok bool) string {
	if !ok {
		return fmt.Sprintf("the app had not settled %.0fs before %s's run", waited, tool)
	}
	return fmt.Sprintf("the app settled in %.1fs before %s's run", waited, tool)
}

// oneAnswer is how long one replayed request took, and whether it was answered.
type oneAnswer struct {
	n        int // its place among the requests, from 1
	chars    int // the length of its URL
	seconds  float64
	answered bool
}

// replayEach asks urls in order, one at a time, with no tool between: the
// seconds each took are the app's own.
func replayEach(urls []string) []oneAnswer {
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	out := make([]oneAnswer, 0, len(urls))
	for i, u := range urls {
		a := oneAnswer{n: i + 1, chars: len(u)}
		t0 := time.Now()
		if resp, err := client.Get(u); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close() //nolint:errcheck // Response cleanup after the read.
			a.answered = true
		}
		a.seconds = time.Since(t0).Seconds()
		out = append(out, a)
	}
	return out
}

// slowestAnswers says how long the replay took in all and names its top
// slowest requests.
func slowestAnswers(as []oneAnswer, top int) string {
	if len(as) == 0 {
		return "nothing to replay"
	}
	total, unanswered := 0.0, 0
	for _, a := range as {
		total += a.seconds
		if !a.answered {
			unanswered++
		}
	}
	by := slices.Clone(as)
	sort.SliceStable(by, func(i, j int) bool { return by[i].seconds > by[j].seconds })
	var parts []string
	for _, a := range by[:min(top, len(by))] {
		s := fmt.Sprintf("%.1fs for request %d (%d chars)", a.seconds, a.n, a.chars)
		if !a.answered {
			s += ", not answered"
		}
		parts = append(parts, s)
	}
	return fmt.Sprintf("its %d GETs asked again one at a time with no tool between: %.1fs in all, %d not answered, the slowest %s",
		len(as), total, unanswered, strings.Join(parts, ", "))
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
