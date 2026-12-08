package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// pathCheck is what became of the built-in path checks of one web service:
// listed = sent + already_answered + skipped (with a sweep on record). A check is answered when a
// request sent before (the page, the favicon) already had its answer, so none
// is sent again.
type pathCheck struct {
	Service  string `json:"service"`
	Listed   int    `json:"listed"`
	Sent     *int   `json:"sent,omitempty"` // absent when no sweep of the service is on record
	Answered int    `json:"already_answered,omitempty"`
	Skipped  int    `json:"skipped,omitempty"`
	Reason   string `json:"reason,omitempty"` // why the skipped were, with how many each
	// Controls is the requests the wildcard guard sent for the service (a
	// path that cannot exist, its root page); they are in the ledger's
	// controls lines, not in sent. Dropped is, of the checks sent, the
	// answers the guard judged to say nothing of their path, by reason.
	Controls int            `json:"controls,omitempty"`
	Dropped  map[string]int `json:"dropped,omitempty"`
	left     bool           // its sweep is among the work the run left for azhaq resume
}

// pathChecks says, for each web service the run reached, what became of the
// checks the plan lists for it (list). A service whose sweep left no record
// says so: its checks were listed and no request of the sweep is on record.
func pathChecks(obs []types.StoredObservation, list []string, failed map[string]string, left map[string]bool) []pathCheck {
	if len(list) == 0 {
		return nil
	}
	by := map[string]*pathCheck{}
	var order []string
	add := func(origin string) *pathCheck {
		if c := by[origin]; c != nil {
			return c
		}
		by[origin] = &pathCheck{Service: origin}
		order = append(order, origin)
		return by[origin]
	}
	// The guard's records first: a service's drops are known even when its sweep left no record.
	// Of the guard rows of one task (the URL that owns the sweep) the latest counts: a run a
	// limit stopped and its resumes each leave one, of the same answers. The tasks of one
	// service (the root sweep, an API base's) are summed.
	type guardRow struct {
		Origin   string         `json:"origin"`
		Controls int            `json:"controls"`
		Dropped  map[string]int `json:"dropped"`
	}
	latest := map[string]guardRow{}
	var tasks []string
	for _, o := range obs {
		if o.Collector != pathscol.Name || o.Kind != pathscol.GuardKind {
			continue
		}
		var p guardRow
		if json.Unmarshal(o.Payload, &p) != nil || p.Origin == "" {
			continue
		}
		key := p.Origin + "\x00" + o.Source
		if _, ok := latest[key]; !ok {
			tasks = append(tasks, key)
		}
		latest[key] = p
	}
	guarded := map[string]*pathCheck{}
	for _, key := range tasks {
		p := latest[key]
		c := guarded[p.Origin]
		if c == nil {
			c = &pathCheck{Service: p.Origin, Dropped: map[string]int{}}
			guarded[p.Origin] = c
		}
		c.Controls += p.Controls
		for r, n := range p.Dropped {
			c.Dropped[r] += n
		}
	}
	for _, o := range obs {
		if o.Collector != pathscol.Name || o.Kind != pathscol.SweepKind {
			continue
		}
		var p struct {
			Origin    string         `json:"origin"`
			Planned   int            `json:"planned"`
			Sent      int            `json:"sent"`
			Answered  int            `json:"answered"`
			Described int            `json:"described"`
			Refused   map[string]int `json:"refused"`
		}
		if json.Unmarshal(o.Payload, &p) != nil || p.Origin == "" {
			continue
		}
		c := add(p.Origin)
		if g := guarded[p.Origin]; g != nil {
			c.Controls = g.Controls
			if len(g.Dropped) > 0 {
				c.Dropped = g.Dropped
			}
		}
		sent := p.Sent
		c.Listed, c.Sent, c.Answered = p.Planned, &sent, p.Answered
		var why []string
		if p.Described > 0 {
			why = append(why, fmt.Sprintf("an API description was already found (%d)", p.Described))
		}
		left := p.Planned - p.Sent - p.Answered - p.Described
		for _, r := range sortedStringKeys(p.Refused) {
			why = append(why, fmt.Sprintf("%s (%d)", r, p.Refused[r]))
			left -= p.Refused[r]
		}
		if left > 0 {
			why = append(why, fmt.Sprintf("the sweep was stopped before it asked them (%d)", left))
		}
		c.Skipped = p.Planned - p.Sent - p.Answered
		c.Reason = strings.Join(why, "; ")
	}
	// The web services that answered and have no sweep on record.
	for _, o := range obs {
		if o.Collector != "azhaq-http" || o.Kind != "application" {
			continue
		}
		p, err := httprow.ParseRow(o.Payload)
		if err != nil || p.URL == "" {
			continue
		}
		u, err := url.Parse(p.URL)
		if err != nil || u.Host == "" || by[u.Scheme+"://"+u.Host] != nil {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		c := add(origin)
		if g := guarded[origin]; g != nil {
			c.Controls, c.Dropped = g.Controls, g.Dropped
		}
		locs, descs := pathscol.Sweep(origin+"/", list)
		c.Listed = len(locs) + len(descs)
		c.Reason = "its sweep left no record: it did not run, or the run ended before it finished (see stopped and failed)"
		if left[origin] {
			c.Reason, c.left = "its sweep is among the work the run left (found past -depth or over a cap, see notes): azhaq resume sweeps it", true
		}
		if e := failed[origin]; e != "" {
			c.Reason = "its sweep failed: " + e
		}
	}
	sort.Strings(order)
	out := make([]pathCheck, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	return out
}

func sortedStringKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pathCheckNotes name the services that did not get all their checks for a
// reason the description note does not give: its count is of the checks an
// API description made unnecessary.
func pathCheckNotes(cs []pathCheck) []string {
	var out []string
	for _, c := range cs {
		if n := droppedTotal(c.Dropped); n > 0 {
			var why []string
			for _, r := range sortedStringKeys(c.Dropped) {
				why = append(why, fmt.Sprintf("%s (%d)", r, c.Dropped[r]))
			}
			out = append(out, fmt.Sprintf("path checks on %s: %d answers dropped, they say nothing of their path: %s", c.Service, n, strings.Join(why, "; ")))
		}
		switch {
		case c.Sent == nil:
			out = append(out, fmt.Sprintf("path checks on %s: %d listed; %s", c.Service, c.Listed, c.Reason))
		case c.Skipped > 0 && (!strings.HasPrefix(c.Reason, "an API description was already found") || strings.Contains(c.Reason, "; ")):
			out = append(out, fmt.Sprintf("path checks on %s: %d of the %d listed were not sent: %s", c.Service, c.Skipped, c.Listed, c.Reason))
		}
	}
	return out
}

func droppedTotal(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// unrecorded says the sweep was listed and left no record, and did not fail
// or wait for azhaq resume.
func (c pathCheck) unrecorded() bool {
	return c.Sent == nil && !c.left && !strings.HasPrefix(c.Reason, "its sweep failed")
}

// sweepNoRecord is the error of a listed sweep that left no record.
const sweepNoRecord = "its sweep left no record, and no limit stopped the run: it did not run"

// sweepsKey is the meta key holding the services of a run whose sweep was
// listed and left no record (one per line): azhaq resume -retry-failed asks
// them again.
func sweepsKey(run string) string { return "sweeps:" + run }

// unrecordedSweeps are the services whose listed sweep left no record, with
// no stop to explain it. A stopped run has the work left to resume instead.
func (r *report) unrecordedSweeps() []string {
	if r.Stopped != "" {
		return nil
	}
	named := map[string]bool{}
	for _, f := range r.Failed {
		if f.Collector == pathscol.Name {
			for _, t := range f.Targets {
				named[t] = true
			}
		}
	}
	var out []string
	for _, c := range r.PathChecks {
		if c.unrecorded() && !named[c.Service] {
			out = append(out, c.Service)
		}
	}
	return out
}

// failUnrecordedSweeps fails closed: an unrecorded sweep is a failure that
// makes the run incomplete (exit 3).
func (r *report) failUnrecordedSweeps() {
	for _, svc := range r.unrecordedSweeps() {
		r.Failed = append(r.Failed, engine.Failure{
			Collector: pathscol.Name, Error: sweepNoRecord, Retryable: true, Count: 1, Targets: []string{svc},
		})
		r.warned = true
	}
}

// storedSweeps are the services the run left with an unrecorded sweep, as
// the run recorded them at its end; resume asks them again (engine.RetryTasks).
func storedSweeps(st *store.Store, run string) []engine.FailedTarget {
	var out []engine.FailedTarget
	for _, svc := range strings.Fields(st.GetMeta(sweepsKey(run))) {
		out = append(out, engine.FailedTarget{Target: svc, Collector: pathscol.Name, Error: sweepNoRecord, Retryable: true})
	}
	return out
}

// leftOrigins are the web services with a URL among the work a run left
// (past -depth, over a cap): their sweep is for azhaq resume, not missing.
func leftOrigins(left []types.Seed) map[string]bool {
	out := map[string]bool{}
	for _, s := range left {
		if s.Type != types.TypeURL {
			continue
		}
		if u, err := url.Parse(s.Keys["url"]); err == nil && u.Host != "" {
			out[u.Scheme+"://"+u.Host] = true
		}
	}
	return out
}

// failedPaths are the errors of the path sweeps that failed, by origin.
func failedPaths(failed []engine.Failure) map[string]string {
	out := map[string]string{}
	for _, f := range failed {
		if f.Collector != pathscol.Name {
			continue
		}
		for _, t := range f.Targets {
			if u, err := url.Parse(t); err == nil && u.Host != "" {
				out[u.Scheme+"://"+u.Host] = f.Error
			}
		}
	}
	return out
}
