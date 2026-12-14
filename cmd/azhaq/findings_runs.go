package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// readGraphRuns reads a workspace for hunt and report -findings: every run of
// it, unless want names one. A follow-up run into the same workspace adds to
// the list, so each run is built on its own (its rows, its command) and the
// records are merged by mergedFindings.
func readGraphRuns(path, want string) (*graphView, error) {
	st, err := store.OpenExisting(path)
	if err != nil {
		return nil, err
	}
	runs, err := st.Runs()
	st.Close() //nolint:errcheck // a read handle: nothing is lost if its close fails
	if err != nil || len(runs) == 0 {
		return readGraphRun(path, want)
	}
	if want != "" {
		run, err := pickRun(runs, want)
		if err != nil {
			return nil, err
		}
		runs = runs[:0]
		runs = append(runs, run)
	}
	var parts []*graphView
	for _, r := range runs {
		p, err := readGraphRun(path, r.ID)
		if err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return mergeGraphs(parts), nil
}

// mergeGraphs is the view of several runs, oldest first: the newest run's row
// for a name, the rows only an earlier run has, and every observation.
func mergeGraphs(parts []*graphView) *graphView {
	newest := parts[len(parts)-1]
	g := *newest
	g.parts = parts
	if len(parts) == 1 {
		return &g
	}
	g.run = ""
	g.rows, g.obs = nil, nil
	seen := map[string]bool{}
	for i := len(parts) - 1; i >= 0; i-- {
		for _, r := range parts[i].rows {
			k := string(r.Entity.Type) + "\x00" + r.Entity.Key
			if !seen[k] {
				seen[k] = true
				g.rows = append(g.rows, r)
			}
		}
		g.obs = append(g.obs, parts[i].obs...)
	}
	sort.SliceStable(g.obs, func(i, j int) bool { return g.obs[i].ObservedAt.Before(g.obs[j].ObservedAt) })
	return &g
}

// runNote says which runs a merged view read, "" for a workspace of one.
func (g *graphView) runNote() string {
	if len(g.parts) < 2 {
		return ""
	}
	return fmt.Sprintf("read the %d runs of the workspace, each row naming the run that found it; -run ID reads one", len(g.parts))
}

// recordKey is what makes two records one row: the same thing about the same
// place, whatever run found it.
func recordKey(r findingRecord) string {
	k := []string{r.Tier, r.Kind, r.Host, strconv.Itoa(r.Port), r.URL, r.Product, r.Version, r.AdvisoryID, r.Template, r.Component}
	if r.Proof != nil && r.Excerpt != "" {
		k = append(k, r.Excerpt)
	} else {
		k = append(k, r.Evidence)
	}
	return strings.Join(k, "\x00")
}

// mergedFindings builds each run's records and keeps one row for each thing
// found: the first run that found it names it. A run's own records are all
// kept, as buildFindings lists them.
func mergedFindings(g *graphView) findingSet {
	if g.merged != nil {
		return *g.merged // built for these roles already (hunt names each row's run from it)
	}
	var out findingSet
	lists := []*[]findingRecord{&out.Findings, &out.Identifications, &out.Leads}
	at := map[string]string{} // what a record is -> the run that first held it
	adv := advisoryRuns{}
	for _, p := range g.parts {
		part := *p
		part.roles = nil // a roles verdict is no run's: added once below
		set := buildFindings(&part)
		for li, recs := range [][]findingRecord{set.Findings, set.Identifications, set.Leads} {
			for _, r := range recs {
				r.Run = p.run
				if r.AdvisoryID != "" {
					adv.add(li, r)
					continue
				}
				k := recordKey(r)
				if first, ok := at[k]; ok && first != r.Run {
					continue
				}
				at[k] = r.Run
				*lists[li] = append(*lists[li], r)
			}
		}
	}
	adv.keep(lists)
	if len(g.roles) > 0 {
		only := graphView{roles: g.roles, args: g.args} // no rows, so only the verdicts' records
		out.Findings = append(out.Findings, buildFindings(&only).Findings...)
	}
	// The hints are folded over the rows of every run, each URL once.
	whole := *g
	whole.parts, whole.roles = nil, nil
	out.Folds = buildFindings(&whole).Folds
	// The order buildFindings gives one run.
	sort.SliceStable(out.Findings, func(i, j int) bool { return findingLess(out.Findings[i], out.Findings[j]) })
	sort.SliceStable(out.Identifications, func(i, j int) bool { return findingLess(out.Identifications[i], out.Identifications[j]) })
	sort.SliceStable(out.Leads, func(i, j int) bool {
		if out.Leads[i].URL != out.Leads[j].URL {
			return out.Leads[i].URL < out.Leads[j].URL
		}
		return out.Leads[i].Kind < out.Leads[j].Kind
	})
	g.merged = &out
	return out
}

// advisoryRuns holds the records of each advisory of a service, by the run
// that made them. A later run may read what an earlier one only matched, so
// the run whose label is strongest keeps the advisory (the earlier on a tie),
// with every record that run made for it.
type advisoryRuns struct {
	order []string
	by    map[string]map[string][]advisoryRec
	runs  map[string][]string
}

type advisoryRec struct {
	tier int
	rec  findingRecord
}

func (a *advisoryRuns) add(tier int, r findingRecord) {
	if a.by == nil {
		a.by, a.runs = map[string]map[string][]advisoryRec{}, map[string][]string{}
	}
	k := strings.Join([]string{r.AdvisoryID, r.Host, strconv.Itoa(r.Port), advisory.ProductKey(r.Product), r.Component}, "\x00")
	if a.by[k] == nil {
		a.by[k] = map[string][]advisoryRec{}
		a.order = append(a.order, k)
	}
	if _, ok := a.by[k][r.Run]; !ok {
		a.runs[k] = append(a.runs[k], r.Run)
	}
	a.by[k][r.Run] = append(a.by[k][r.Run], advisoryRec{tier, r})
}

func (a *advisoryRuns) keep(lists []*[]findingRecord) {
	for _, k := range a.order {
		best, bestRank := "", 1<<30
		for _, run := range a.runs[k] {
			for _, x := range a.by[k][run] {
				if rank := labelRank[x.rec.Label]; rank < bestRank {
					best, bestRank = run, rank
				}
			}
		}
		for _, x := range a.by[k][best] {
			*lists[x.tier] = append(*lists[x.tier], x.rec)
		}
	}
}

// rowRuns is the run each hunt row names, by the name it shows: the run whose
// records name its URL, else the first run whose map holds it, else the run
// whose records name its host.
type rowRuns map[string]string

func huntRowRuns(g *graphView, set findingSet) rowRuns {
	out := rowRuns{}
	add := func(k, run string) {
		if _, ok := out[k]; !ok && k != "" && run != "" {
			out[k] = run
		}
	}
	recs := [][]findingRecord{set.Findings, set.Identifications, set.Leads}
	for _, rs := range recs {
		for _, r := range rs {
			add(r.URL, r.Run)
		}
	}
	// The run that mapped an entity, oldest first; a row that folds several
	// URLs shows their template, which the first run to map one of them names.
	for _, p := range g.parts {
		for _, r := range p.rows {
			add(r.Entity.Key, p.run)
			switch r.Entity.Type {
			case types.TypeURL:
				add(hunt.GroupKey(r.Entity.Key, r.Role == "client-route"), p.run)
			case types.TypePort:
				if host, _, ok := strings.Cut(r.Entity.Key, "/"); ok {
					add(host, p.run) // a service row is named HOST:PORT, without the protocol
				}
			}
		}
	}
	for _, rs := range recs {
		for _, r := range rs {
			add(r.Host, r.Run)
			if r.Port > 0 {
				add(r.Host+":"+strconv.Itoa(r.Port), r.Run)
			}
		}
	}
	return out
}

// runHuntLine is the next line a run names first. A workspace of several runs
// counts what hunt then lists, every run; the run's own rows otherwise.
func runHuntLine(path string, st *store.Store, obs []types.StoredObservation, rows []engine.MapEntry) string {
	if runs, err := st.Runs(); err == nil && len(runs) > 1 {
		if g, err := readGraphRuns(path, ""); err == nil {
			return huntLine(path, huntRows(g, path, nil, 7*24*time.Hour))
		}
	}
	return huntLine(path, huntRows(&graphView{obs: obs, rows: rows, args: []string{}}, path, nil, 7*24*time.Hour))
}
