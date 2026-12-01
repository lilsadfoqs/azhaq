package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"github.com/lilsadfoqs/azhaq/types"
)

// sourceHealth is the summary's answer to "did the sources answer": how
// many were asked (a source for each domain counts once), how many
// answered, which failed and why, and what each gave. It is for a caller
// that reads exit 0 as "all of them did".
type sourceHealth struct {
	Asked              int `json:"asked"`
	Answered           int `json:"answered"`
	Failed             int `json:"failed"`
	OffByDefaultFailed int `json:"off_by_default_failed,omitempty"` // ran only because of -all-sources
	// Running: sources still asking when the run stopped. They are neither
	// answered nor failed: Asked = Answered + Failed + OffByDefaultFailed + Running.
	Running int `json:"still_running,omitempty"`
	// Names is what each source gave, names for subs and URLs for urls, before
	// any DNS check or filter.
	Names map[string]int `json:"names,omitempty"`
	URLs  map[string]int `json:"urls,omitempty"`
	// Records is where every record an archive gave went (urls), summed over
	// the domains: Read = Kept + Duplicates + Junk + Outside + OverCap.
	Records map[string]*archiveRecords `json:"records,omitempty"`
	// Requests is what each source was sent, retries included, summed over
	// the domains. They go to third parties, so the run's own requests count
	// leaves them out.
	Requests map[string]int `json:"requests,omitempty"`
	// Seconds is how long each source took (the longest over the domains): the
	// one that set the run's time is the largest.
	Seconds map[string]float64 `json:"seconds,omitempty"`
	// FailedSources has the reason of each failure; with several domains each
	// reason names its domain.
	FailedSources map[string]string `json:"failed_sources,omitempty"`
	// Queries is what each archive was asked for (urls): the host pattern,
	// the indicator or the search. With several domains each is led by its
	// domain.
	Queries map[string]string `json:"queries,omitempty"`
	// PartialSources are the archives that failed after giving URLs: what
	// they gave is in the set, the rest of what they hold is not.
	PartialSources []string `json:"partial_sources,omitempty"`
}

// archiveRecords is what became of the records one archive gave.
type archiveRecords struct {
	Read       int `json:"read"`
	Kept       int `json:"kept"`
	Duplicates int `json:"duplicates"`
	Junk       int `json:"junk"`
	Outside    int `json:"outside"`
	OverCap    int `json:"over_cap,omitempty"`
}

// healthTally collects sourceHealth from the per-domain payloads.
type healthTally struct {
	h       sourceHealth
	reasons map[string][]string // source → "domain: reason"
	queries map[string][]string // source → "domain\x00what it was asked for"
	partial map[string]bool
	// down is what made the run degraded: a source of the default set that
	// failed, with its short reason and for how many domains.
	down    map[string]*degradedBy
	domains map[string]bool
	urls    bool
}

func newHealthTally(urls bool) *healthTally {
	t := &healthTally{reasons: map[string][]string{}, queries: map[string][]string{}, partial: map[string]bool{}, down: map[string]*degradedBy{}, domains: map[string]bool{}, urls: urls}
	t.h.Seconds = map[string]float64{}
	t.h.Requests = map[string]int{}
	if urls {
		t.h.URLs = map[string]int{}
	} else {
		t.h.Names = map[string]int{}
	}
	return t
}

// add reads one domain's source rows.
func (t *healthTally) add(domain string, srcs map[string]any) {
	for name, v := range srcs {
		row, _ := v.(map[string]any)
		if row["skipped"] != nil || name == "history" {
			continue // not asked: a key it lacks, a local file
		}
		t.domains[domain] = true
		t.h.Asked++
		gave := t.h.Names
		if t.urls {
			gave = t.h.URLs
		}
		gave[name] += intOf(row["count"])
		if _, ok := row["read"]; ok && t.urls {
			if t.h.Records == nil {
				t.h.Records = map[string]*archiveRecords{}
			}
			r := t.h.Records[name]
			if r == nil {
				r = &archiveRecords{}
				t.h.Records[name] = r
			}
			r.Read += intOf(row["read"])
			r.Kept += intOf(row["kept"])
			r.Duplicates += intOf(row["duplicates"])
			r.Junk += intOf(row["junk"])
			r.Outside += intOf(row["outside"])
			r.OverCap += intOf(row["over_cap"])
		}
		if q, _ := row["asked"].(string); q != "" && t.urls {
			t.queries[name] = append(t.queries[name], domain+"\x00"+q)
		}
		if row["partial"] == true && row["error"] != nil {
			t.partial[name] = true
		}
		if n := intOf(row["requests"]); n > 0 {
			t.h.Requests[name] += n
		}
		if sec, ok := row["seconds"].(float64); ok {
			t.h.Seconds[name] = max(t.h.Seconds[name], sec)
		}
		if row["error"] == nil {
			t.h.Answered++
			continue
		}
		if row["running"] == true {
			t.h.Running++ // the stop caught it asking: not a failure of the source
			continue
		}
		if row["default"] == false {
			t.h.OffByDefaultFailed++
		} else {
			t.h.Failed++
			d := t.down[name]
			if d == nil {
				d = &degradedBy{Source: name, Error: engine.ShortError(fmt.Sprint(row["error"]))}
				t.down[name] = d
			}
			d.Domains++
		}
		t.reasons[name] = append(t.reasons[name], domain+"\x00"+fmt.Sprint(row["error"]))
	}
}

// result is the block, nil when no source was asked.
func (t *healthTally) result() *sourceHealth {
	if t.h.Asked == 0 {
		return nil
	}
	h := t.h
	if len(h.Requests) == 0 {
		h.Requests = nil
	}
	if len(t.reasons) > 0 {
		h.FailedSources = map[string]string{}
		for name, rs := range t.reasons {
			sort.Strings(rs)
			var parts []string
			for _, r := range rs {
				domain, why, _ := strings.Cut(r, "\x00")
				if len(t.domains) > 1 {
					why = domain + ": " + why
				}
				parts = append(parts, why)
			}
			h.FailedSources[name] = strings.Join(parts, "; ")
		}
	}
	if len(t.queries) > 0 {
		h.Queries = map[string]string{}
		for name, qs := range t.queries {
			sort.Strings(qs)
			var parts []string
			for _, q := range qs {
				domain, what, _ := strings.Cut(q, "\x00")
				if len(t.domains) > 1 {
					what = domain + ": " + what
				}
				parts = append(parts, what)
			}
			h.Queries[name] = strings.Join(parts, "; ")
		}
	}
	if len(t.partial) > 0 {
		h.PartialSources = slices.Sorted(maps.Keys(t.partial))
	}
	return &h
}

// failures is how many asks failed, off-by-default ones included.
func (h *sourceHealth) failures() int { return h.Failed + h.OffByDefaultFailed }

// line is the sentence that says what the exit code means for the sources:
// "23 of 33 sources answered, 10 failed (listed above); exit 3 because …".
func (h *sourceHealth) line(exit int, archives bool) string {
	what := "sources"
	if archives {
		what = "archives"
	}
	s := fmt.Sprintf("%d of %d %s answered, %d failed (listed above)", h.Answered, h.Asked, what, h.failures())
	if h.Running > 0 {
		s += fmt.Sprintf(", %d still running when the run stopped", h.Running)
	}
	switch {
	case exit == exitPartial && strictExit:
		s += "; exit 3 because -strict-exit makes a failed source a failure even when others answered for the same domain: the names they gave stand, and the failed source's may be missing"
	case exit == exitPartial && h.Answered == 0:
		s += "; exit 3 because no source answered"
	case exit == exitPartial && len(h.PartialSources) > 0:
		s += "; exit 3 because the results are short: " + strings.Join(h.PartialSources, ", ") + " failed after giving URLs, so what only it holds is missing"
	case exit == exitOK:
		s += "; exit 0 because the run did its job: the names the others gave stand, and a failed source's may be missing (-strict-exit makes it 3)"
	}
	return s
}

// complete says every source asked answered: one that failed (a cut by
// -source-timeout included) or was still running at the stop did not.
func (h *sourceHealth) complete() bool {
	return h == nil || h.failures()+h.Running == 0
}

// allFailed says sources were asked and none answered: the results are short.
func (h *sourceHealth) allFailed() bool {
	return h != nil && h.Asked > 0 && h.Answered == 0 && h.failures() > 0
}

// incompleteLine names the sources that did not answer, for the summary.
func (h *sourceHealth) incompleteLine() string {
	names := slices.Sorted(maps.Keys(h.FailedSources))
	if len(names) > 5 {
		names = append(names[:5], fmt.Sprintf("+%d more", len(names)-5))
	}
	s := strings.Join(names, ", ")
	if len(names) > 0 {
		s += " failed"
	}
	if h.Running > 0 {
		if s != "" {
			s += "; "
		}
		s += fmt.Sprintf("%d still running when the run stopped", h.Running)
	}
	return s
}

// runSourceKinds is the health of the subdomain sources and of the archives
// a run asked, one for each kind that was asked. A domain whose summary row
// the stop lost has its sources in subcol.Live.
func runSourceKinds(seeds []types.Seed, obs []types.StoredObservation) []*sourceHealth {
	subs, arch := newHealthTally(false), newHealthTally(true)
	have := map[string]bool{}
	for _, p := range subdomainPayloads(obs) {
		d, _ := p["domain"].(string)
		have[d] = true
		srcs, _ := p["sources"].(map[string]any)
		subs.add(d, srcs)
	}
	for _, s := range seeds {
		if d := s.Key(); s.Type == types.TypeDomain && !have[d] {
			if rows, ok := subcol.Live(d); ok {
				have[d] = true
				subs.add(d, rows)
			}
		}
	}
	for _, o := range obs {
		var p map[string]any
		if o.Collector != "azhaq-urls" || o.Kind == "error" || json.Unmarshal(o.Payload, &p) != nil {
			continue
		}
		d, _ := p["domain"].(string)
		srcs, _ := p["sources"].(map[string]any)
		arch.add(d, srcs)
	}
	var out []*sourceHealth
	for _, t := range []*healthTally{subs, arch} {
		if h := t.result(); h != nil {
			out = append(out, h)
		}
	}
	return out
}

// archiveDomains counts the domains of a urls run and those no archive
// answered for: every archive asked for it failed.
func archiveDomains(ps []map[string]any) (domains, silent int) {
	for _, p := range ps {
		srcs, ok := p["sources"].(map[string]any)
		if !ok {
			continue // a url row of the archives, not a domain's source block
		}
		asked, failed := 0, 0
		for name, v := range srcs {
			row, _ := v.(map[string]any)
			if row["skipped"] != nil || name == "history" {
				continue
			}
			asked++
			if row["error"] != nil {
				failed++
			}
		}
		domains++
		if asked > 0 && failed == asked {
			silent++
		}
	}
	return domains, silent
}

// archiveHealth is the block for urls: its archives are the sources.
func archiveHealth(ps []map[string]any) *sourceHealth {
	t := newHealthTally(true)
	for _, p := range ps {
		domain, _ := p["domain"].(string)
		srcs, _ := p["sources"].(map[string]any)
		t.add(domain, srcs)
	}
	return t.result()
}

// recordsNote says where every record of each archive went, so the URLs
// printed, the junk and the rest add up to the records read.
func (h *sourceHealth) recordsNote() string {
	if h == nil || len(h.Records) == 0 {
		return ""
	}
	var parts []string
	for _, n := range slices.Sorted(maps.Keys(h.Records)) {
		r := h.Records[n]
		p := fmt.Sprintf("%s %d = %d kept + %d duplicates + %d junk + %d outside the domain or filtered", n, r.Read, r.Kept, r.Duplicates, r.Junk, r.Outside)
		if r.OverCap > 0 {
			p += fmt.Sprintf(" + %d past -urls-max", r.OverCap)
		}
		parts = append(parts, p)
	}
	return "records read by archive: " + strings.Join(parts, "; ")
}

// archivesNote says what each archive gave, and why one that failed gave
// less, so a result that came from one archive is read as that.
func (h *sourceHealth) archivesNote() string {
	if h == nil || len(h.URLs) == 0 || (len(h.URLs) == 1 && h.failures() == 0) {
		return ""
	}
	names := make([]string, 0, len(h.URLs))
	for n := range h.URLs {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if h.URLs[names[i]] != h.URLs[names[j]] {
			return h.URLs[names[i]] > h.URLs[names[j]]
		}
		return names[i] < names[j]
	})
	parts := make([]string, 0, len(names))
	for _, n := range names {
		p := fmt.Sprintf("%s %d", n, h.URLs[n])
		if why := h.FailedSources[n]; why != "" {
			p += " (" + why + ")"
		}
		parts = append(parts, p)
	}
	note := "URLs by archive: " + strings.Join(parts, ", ")
	if h.failures() > 0 {
		var failed []string
		for _, n := range slices.Sorted(maps.Keys(h.FailedSources)) {
			failed = append(failed, n)
		}
		if h.Answered > 0 {
			// "partial" is what complete:false means: an archive cut after it
			// gave URLs. One that failed at once left nothing in doubt.
			var atOnce []string
			for _, n := range failed {
				if !slices.Contains(h.PartialSources, n) {
					atOnce = append(atOnce, n)
				}
			}
			if len(atOnce) > 0 {
				note += fmt.Sprintf("; %s failed and gave nothing, so the URLs only they hold are missing and those of the others are listed (complete stays true: no URL given is in doubt)", strings.Join(atOnce, ", "))
			}
			if len(h.PartialSources) > 0 {
				note += fmt.Sprintf("; the set is partial: %s failed after giving URLs, so what they gave is listed and the rest of what they hold is missing", strings.Join(h.PartialSources, ", "))
			}
		} else {
			note += fmt.Sprintf("; the set is partial: no archive answered in full (%s failed), so what they gave before failing is listed and the rest of what they hold is missing", strings.Join(failed, ", "))
		}
	}
	return note
}

// requestsNote says what the archives were sent: the summary's own
// requests count is what reached the targets, and urls sends none.
func (h *sourceHealth) requestsNote() string {
	if h == nil || len(h.Requests) == 0 {
		return ""
	}
	var parts []string
	total := 0
	for _, n := range slices.Sorted(maps.Keys(h.Requests)) {
		parts = append(parts, fmt.Sprintf("%s %d", n, h.Requests[n]))
		total += h.Requests[n]
	}
	return fmt.Sprintf("%d requests to archives, retries included (%s): third parties, not in the requests count, which is what reached the targets", total, strings.Join(parts, ", "))
}

// degradedBy is a source of the default set that failed: why the names may
// be incomplete.
type degradedBy struct {
	Source  string `json:"source"`
	Error   string `json:"error"`
	Domains int    `json:"domains"`
}

// degradedBy lists the failed sources of the default set, the one that
// failed for most domains first.
func (t *healthTally) degradedBy() []degradedBy {
	var out []degradedBy
	for _, d := range t.down {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domains != out[j].Domains {
			return out[i].Domains > out[j].Domains
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// text is the sources and their reasons as the first line of a summary
// names them: "crtsh (HTTP 502, 2 domains), hackertarget (HTTP 429)".
func degradedText(by []degradedBy) string {
	var parts []string
	for i, d := range by {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("+%d more", len(by)-3))
			break
		}
		why := d.Error
		if d.Domains > 1 {
			why += fmt.Sprintf(", %d domains", d.Domains)
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", d.Source, why))
	}
	return strings.Join(parts, ", ")
}
