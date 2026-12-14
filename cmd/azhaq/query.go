package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/collectors/jscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/urlcol"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// cmdQuery answers one question about a database: the map rows that
// match, best first, with the fields asked for.
func cmdQuery(args []string) error {
	fs := newFlags("query")
	db := fs.String("db", "", "the database (default: the last run's)")
	typ := fs.String("type", "", "entity types, comma-separated: URL, Hostname, Domain, IPAddress, …")
	roleF := fs.String("role", "", "roles, comma-separated: app, auth, forbidden, api, page, client-route, websocket, live, sibling, unresolved, dead, …")
	evid := fs.String("evidence", "", "how the route is known, comma-separated: answered, browser, described, called, linked, archived, guessed, given")
	cov := fs.String("coverage", "", "coverage, comma-separated: visited, catchall, error, gone, hint, skipped, capped (a templated row holding a capped URL matches capped)")
	status := fs.String("status", "", "statuses, comma-separated: 200, 401, 4xx, 5xx")
	method := fs.String("method", "", "routes with this method: GET, POST, …")
	host := fs.String("host", "", "entities on this host or under this domain")
	match := fs.String("match", "", "keys that contain this text (case-insensitive), or match it as a regular expression with -re")
	re := fs.Bool("re", false, "-match is a regular expression")
	scopeF := fs.String("scope", "", "target (what was asked about) or fanout (found on the way)")
	isNew := fs.Bool("new", false, "only what the last run saw that the run before it did not (a workspace)")
	since := fs.Duration("since", 0, "only what was first seen within this long")
	fields := fs.String("fields", "", "print only these fields, comma-separated: key, type, role, coverage, status, answer, evidence, evidence_from, response_file, title, state, names, service, product, version, methods, params, body, scope, first_seen, found_in, watch, guard, protocol, namespace; headers, body_excerpt, body_length, body_cut, body_url, asked_at are the answer a web row kept")
	limit := fs.Int("limit", 0, "rows at most, best first (default 0: all)")
	asJSON := fs.Bool("json", false, "one JSON object per row, and the summary as JSON on stderr")
	failed := fs.Bool("failed", false, "list every target whose work failed (timeouts, refusals, a source's errors): the list to retry")
	failedRun := fs.String("run", "", "the run to read, by the run_id of its summary (default: the newest run of the workspace)")
	runsF := fs.Bool("runs", false, "list the runs the workspace holds, newest first, with the run_id each is read by")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := checkCoverage(*cov); err != nil {
		return err
	}
	path := *db
	if path == "" {
		if path = readLastDB(); path == "" {
			return usagef("give -db FILE: %s", noLastText())
		}
	}
	rep := newReport("query")
	rep.what = "rows"
	if *isNew && *failedRun != "" {
		return usagef("-new compares the last two runs: it cannot be read from one named run")
	}
	if *runsF {
		return queryRuns(path, *asJSON, rep)
	}
	if *failed {
		return queryFailed(path, *failedRun, *asJSON, rep)
	}
	g, err := readGraphRun(path, *failedRun)
	if err != nil {
		return err
	}
	rows := g.rows
	var matchRE *regexp.Regexp
	if *re && *match != "" {
		if matchRE, err = regexp.Compile("(?i)" + *match); err != nil {
			return usagef("-match: %v", err)
		}
	}
	var fresh map[string]bool
	if *isNew {
		if fresh, err = newKeys(path); err != nil {
			return err
		}
	}
	keep := func(r engine.MapEntry) bool {
		e := r.Entity
		switch {
		case !inList(*typ, string(e.Type)), !inList(*roleF, r.Role), !inList(*evid, r.Evidence), !inList(*cov, r.Coverage) && (r.Capped <= 0 || !inList(*cov, "capped")), !inList(*scopeF, r.Scope):
			return false
		case *status != "" && !statusIn(*status, r.Status):
			return false
		case *method != "" && !hasMethod(r, *method):
			return false
		case *host != "" && !onHost(e, *host):
			return false
		case matchRE != nil && !matchRE.MatchString(e.Key):
			return false
		case matchRE == nil && *match != "" && !strings.Contains(strings.ToLower(e.Key), strings.ToLower(*match)):
			return false
		case fresh != nil && !fresh[string(e.Type)+"\x00"+e.Key]:
			return false
		case *since > 0 && e.FirstSeen.Before(time.Now().Add(-*since)):
			return false
		}
		return true
	}
	var out []engine.MapEntry
	matched := 0
	// The stored rows the filters match, before templates fold and -limit cuts: the number
	// the summaries of the commands that wrote them give for the same rows.
	for _, r := range rows {
		if keep(r) {
			rep.Stored++
		}
	}
	for _, r := range engine.GroupURLTemplates(rows) {
		if !keep(r) {
			continue
		}
		matched++
		if *limit == 0 || len(out) < *limit {
			out = append(out, r)
		}
	}
	cols := splitList(*fields)
	for _, r := range out {
		row := mapRowJSON(r)
		if wantsResponse(cols) {
			addResponse(row, r, !*asJSON)
		}
		switch {
		case *asJSON && len(cols) > 0:
			sub := map[string]any{}
			for _, c := range cols {
				if v, ok := row[c]; ok {
					sub[c] = v
				}
			}
			raw, _ := json.Marshal(sub)
			fmt.Println(string(raw))
		case *asJSON:
			raw, _ := json.Marshal(row)
			fmt.Println(string(raw))
		case len(cols) > 0:
			vals := make([]string, len(cols))
			for i, c := range cols {
				vals[i] = cell(row[c])
			}
			fmt.Println(strings.Join(vals, "\t"))
		default:
			fmt.Println(r.Line())
			for _, d := range r.Details() {
				fmt.Printf("    %s\n", d)
			}
		}
	}
	rep.Results = len(out)
	rep.Counts = portStates(out)
	rep.DB = path
	if matched > len(out) {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d rows matched; -limit %d printed the first %d (best first)", matched, *limit, len(out)))
	}
	if inList(*typ, string(types.TypeURL)) {
		if n := urlcol.Held(g.obs, archiveListed(path, g.run)); n != "" {
			rep.Notes = append(rep.Notes, n)
		}
	}
	return rep.finish(*asJSON, false)
}

// queryRuns lists the runs a workspace holds, newest first: each is read by
// its run_id (query -run, show -run, diff -run).
func queryRuns(path string, asJSON bool, rep *report) error {
	st, err := store.OpenExisting(path)
	if err != nil {
		return err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	runs, err := st.Runs()
	if err != nil {
		return err
	}
	for i := len(runs) - 1; i >= 0; i-- {
		r := runs[i]
		if asJSON {
			raw, _ := json.Marshal(map[string]any{"run_id": r.ID, "started": r.Started.UTC(), "entities": r.Entities, "requests": r.Requests})
			fmt.Println(string(raw))
			continue
		}
		fmt.Printf("%s\t%s\t%d entities\t%d requests\n", r.ID, r.Started.Local().Format(time.DateTime), r.Entities, r.Requests)
	}
	rep.what = "runs"
	rep.Results = len(runs)
	rep.DB = path
	return rep.finish(asJSON, false)
}

// queryFailed prints every failed target of a run (the newest, unless one
// is named), one per line: target, who failed, the error, and whether
// retrying may help. A run with none says which runs of the workspace have.
func queryFailed(path, want string, asJSON bool, rep *report) error {
	st, err := store.OpenExisting(path)
	if err != nil {
		return err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	runs, err := st.Runs()
	if err != nil {
		return err
	}
	run, err := pickRun(runs, want)
	if err != nil {
		return err
	}
	list, err := failuresOf(st, run.ID)
	if err != nil {
		return err
	}
	for _, f := range list {
		if asJSON {
			raw, _ := json.Marshal(f)
			fmt.Println(string(raw))
			continue
		}
		who := f.Collector
		if f.Source != "" {
			who += " source " + f.Source
		}
		line := f.Target + "\t" + who + "\t" + f.Error
		if f.Retryable {
			line += "\tretryable"
		}
		if f.Repeatable {
			line += "\trepeatable"
		}
		fmt.Println(line)
	}
	rep.what = "failed targets"
	rep.Results = len(list)
	rep.DB = path
	which := "the newest run"
	if want != "" {
		which = "the run named"
	}
	rep.Notes = append(rep.Notes, fmt.Sprintf("read run %s (%s of %d in the workspace); -run ID reads another", run.ID, which, len(runs)))
	if len(list) == 0 && len(runs) > 1 {
		if n := otherRunsNote(path, earlierFailures(st, runs, run.ID), false); n != "" {
			rep.Notes = append(rep.Notes, "no failed target in this run, but "+n)
		}
	}
	return rep.finish(asJSON, false)
}

// mapRows is the map of a database's newest run.
func mapRows(path string) ([]engine.MapEntry, error) {
	g, err := readGraph(path)
	if err != nil {
		return nil, err
	}
	return g.rows, nil
}

// newKeys are the entities the last run of a workspace saw and the run
// before it did not.
func newKeys(path string) (map[string]bool, error) {
	old, err := store.OpenExisting(path)
	if err != nil {
		return nil, err
	}
	defer old.Close() //nolint:errcheck // Release the database handle after the operation.
	neu, err := store.OpenExisting(path)
	if err != nil {
		return nil, err
	}
	defer neu.Close() //nolint:errcheck // Release the database handle after the operation.
	runs, err := old.Runs()
	if err != nil || len(runs) == 0 {
		return nil, err
	}
	neu.UseRun(runs[len(runs)-1].ID)
	if len(runs) == 1 {
		old.UseRun("\x00none")
	} else {
		old.UseRun(runs[len(runs)-2].ID)
	}
	d, err := store.Compare(old, neu)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, e := range d.Added {
		out[string(e.Type)+"\x00"+e.Key] = true
	}
	return out, nil
}

func inList(list, v string) bool {
	if list == "" {
		return true
	}
	for _, x := range splitList(list) {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func statusIn(list string, st int) bool {
	for _, x := range splitList(list) {
		x = strings.ToLower(x)
		if strings.HasSuffix(x, "xx") && len(x) == 3 && st/100 == int(x[0]-'0') {
			return true
		}
		if n, err := strconv.Atoi(x); err == nil && n == st {
			return true
		}
	}
	return false
}

func hasMethod(r engine.MapEntry, m string) bool {
	for _, x := range r.Methods {
		if strings.EqualFold(x, m) {
			return true
		}
	}
	return strings.EqualFold(m, "GET") && len(r.Methods) == 0 && r.Entity.Type == types.TypeURL && r.Coverage == "visited"
}

func onHost(e types.Entity, h string) bool {
	h = normalize.Hostname(h)
	k := e.Key
	if e.Type == types.TypeURL {
		k = normalize.HostFromURL(k)
	}
	return k == h || strings.HasSuffix(k, "."+h)
}

func cell(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case []string:
		return strings.Join(t, ",")
	default:
		raw, _ := json.Marshal(t)
		return string(raw)
	}
}

// portLabelRow is the port row a listener label names, as hunt prints it:
// host:port with the host an address or a name that points to it (by the
// port row's own names, or addrs, the run's name → address rows), and the
// protocol after a slash when given (tcp before udp when not). nil when the
// label is not one or no port row holds it.
func portLabelRow(rows []engine.MapEntry, addrs map[string]string, label string) *engine.MapEntry {
	label = strings.TrimSpace(label)
	proto := ""
	if i := strings.LastIndex(label, "/"); i > 0 && (label[i+1:] == "tcp" || label[i+1:] == "udp") {
		label, proto = label[:i], label[i+1:]
	}
	host, port, err := net.SplitHostPort(label)
	if err != nil || host == "" || port == "" {
		return nil
	}
	host = strings.ToLower(host)
	addr := addrs[host]
	var found *engine.MapEntry
	for i, r := range rows {
		if r.Entity.Type != types.TypePort {
			continue
		}
		rhost, rport, err := net.SplitHostPort(strings.TrimSuffix(strings.TrimSuffix(r.Entity.Key, "/tcp"), "/udp"))
		if err != nil || rport != port {
			continue
		}
		rproto := "tcp"
		if strings.HasSuffix(r.Entity.Key, "/udp") {
			rproto = "udp"
		}
		if proto != "" && proto != rproto {
			continue
		}
		if !strings.EqualFold(rhost, host) && !strings.EqualFold(rhost, addr) && !slices.ContainsFunc(r.Names, func(n string) bool { return strings.EqualFold(n, host) }) {
			continue
		}
		if found == nil || rproto == "tcp" && strings.HasSuffix(found.Entity.Key, "/udp") {
			found = &rows[i]
		}
	}
	return found
}

// cmdShow prints everything a database knows about one entity: its row
// in the map, what found it, what it leads to, and every observation.
func cmdShow(args []string) error {
	fs := newFlags("show")
	db := fs.String("db", "", "the database (default: the last run's)")
	asJSON := fs.Bool("json", false, "one JSON object")
	runF := fs.String("run", "", "the run to read, by the run_id of its summary (default: the newest run of the workspace that has it)")
	body := fs.Bool("body", false, "also print the code of a source map's own files, from the answer the run stored with its store-responses option (a run without it keeps none)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("give one URL, hostname, address or domain after the flags")
	}
	path := *db
	if path == "" {
		if path = readLastDB(); path == "" {
			return usagef("give -db FILE: %s", noLastText())
		}
	}
	g, err := readGraphRun(path, *runF)
	if err != nil {
		return err
	}
	want := fs.Arg(0)
	var keys []string
	if strings.Contains(want, "://") {
		// A view of the app's router is its hash route's row first.
		if n, err := normalize.ClientURL(want); err == nil {
			keys = append(keys, n)
		}
		if n, err := normalize.URL(want); err == nil {
			keys = append(keys, n)
		}
	}
	keys = append(keys, normalize.Hostname(want), want)
	find := func(g *graphView) *engine.MapEntry {
		for _, k := range keys {
			for i := range g.rows {
				if g.rows[i].Entity.Key == k {
					return &g.rows[i]
				}
			}
		}
		return portLabelRow(g.rows, advisory.NameAddrs(g.obs), want)
	}
	row := find(g)
	newest := g.run
	if row == nil && *runF == "" {
		// Not in the newest run: the newest earlier run of the workspace that has it.
		for _, id := range earlierRuns(path, g.run) {
			if g2, err := readGraphRun(path, id); err == nil {
				if row = find(g2); row != nil {
					g = g2
					break
				}
			}
		}
	}
	if row != nil && g.run != newest {
		fmt.Fprintf(os.Stderr, "azhaq show: not in the newest run (%s): read from run %s, the newest that has it; -run ID reads another\n", newest, g.run)
	}
	if row == nil {
		var near []string
		for _, r := range g.rows {
			if strings.Contains(strings.ToLower(r.Entity.Key), strings.ToLower(want)) {
				near = append(near, r.Entity.Key)
			}
		}
		sort.Strings(near)
		if len(near) > 10 {
			near = append(near[:10], fmt.Sprintf("… %d more", len(near)-10))
		}
		if len(near) == 0 {
			return fmt.Errorf("%s is not in %s", want, path)
		}
		return usagef("%s is not in %s; did you mean one of:\n  %s", want, path, strings.Join(near, "\n  "))
	}
	st, err := store.OpenExisting(path)
	if err != nil {
		return err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	if g.run != "" {
		st.UseRun(g.run)
	}
	ents, _ := st.Entities()
	edges, _ := st.Edges()
	byID := map[string]types.Entity{}
	for _, e := range ents {
		byID[e.ID] = e
	}
	type link struct {
		Rel  string `json:"rel"`
		Dir  string `json:"dir"` // in: the other entity points here
		Type string `json:"type"`
		Key  string `json:"key"`
	}
	var links []link
	for _, e := range edges {
		switch row.Entity.ID {
		case e.From:
			if o, ok := byID[e.To]; ok {
				links = append(links, link{e.Type, "out", string(o.Type), o.Key})
			}
		case e.To:
			if o, ok := byID[e.From]; ok {
				links = append(links, link{e.Type, "in", string(o.Type), o.Key})
			}
		}
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].Dir != links[j].Dir {
			return links[i].Dir < links[j].Dir
		}
		if links[i].Rel != links[j].Rel {
			return links[i].Rel < links[j].Rel
		}
		return links[i].Key < links[j].Key
	})
	var mine []types.StoredObservation
	for _, o := range g.obs {
		if o.EntityID == row.Entity.ID && o.Kind != jscol.MapKind || (o.Kind == "url" || o.Kind == jscol.MapKind) && payloadURLIs(o.Payload, row.Entity.Key) {
			mine = append(mine, o)
		}
	}
	// A name's web services: what was asked on it, and how it answered
	// or failed.
	type service struct {
		URL      string `json:"url"`
		Coverage string `json:"coverage"`
		Status   int    `json:"status,omitempty"`
		Title    string `json:"title,omitempty"`
		Error    string `json:"error,omitempty"`
	}
	var services []service
	if row.Entity.Type == types.TypeHostname {
		errs := map[string]string{}
		for _, f := range engine.FailedTargets(ents, g.obs) {
			if errs[f.Target] == "" {
				errs[f.Target] = f.Error
			}
		}
		for _, r := range g.rows {
			if r.Entity.Type != types.TypeURL || normalize.HostFromURL(r.Entity.Key) != row.Entity.Key {
				continue
			}
			if u, err := url.Parse(r.Entity.Key); err != nil || u.Path != "" && u.Path != "/" {
				continue
			}
			services = append(services, service{URL: r.Entity.Key, Coverage: r.Coverage, Status: r.Status, Title: r.Title, Error: errs[r.Entity.Key]})
		}
	}
	if *asJSON {
		obs := make([]map[string]any, 0, len(mine))
		for _, o := range mine {
			obs = append(obs, map[string]any{"collector": o.Collector, "kind": o.Kind, "source": o.Source, "observed_at": o.ObservedAt, "payload": o.Payload})
		}
		out := map[string]any{"row": mapRowJSON(*row), "links": links, "observations": obs}
		if _, ok := row.Response(); ok {
			resp := map[string]any{}
			addResponse(resp, *row, false)
			out["response"] = resp
		}
		if *body && row.Role == "sourcemap" {
			code, why := mapCodeFrom(row.ResponseFile)
			if why != "" {
				out["source_code_note"] = why
			} else {
				out["source_code"] = code
			}
		}
		if g.run != "" {
			out["run"] = g.run
		}
		if len(services) > 0 {
			out["services"] = services
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	fmt.Println(row.Line())
	for _, d := range row.Details() {
		fmt.Printf("    %s\n", d)
	}
	fmt.Printf("first seen %s, last seen %s\n", row.Entity.FirstSeen.Local().Format(time.DateTime), row.Entity.LastSeen.Local().Format(time.DateTime))
	if len(row.Found) > 0 {
		fmt.Println("found in")
		for _, s := range row.Found {
			fmt.Printf("  %s\n", s)
		}
	}
	if len(links) > 0 {
		fmt.Println("links")
		for i, l := range links {
			if i == 40 {
				fmt.Printf("  … %d more (-json lists all)\n", len(links)-40)
				break
			}
			arrow := "→"
			if l.Dir == "in" {
				arrow = "←"
			}
			fmt.Printf("  %s %s %s %s\n", arrow, l.Rel, l.Type, l.Key)
		}
	}
	if len(services) > 0 {
		fmt.Println("web services")
		for _, sv := range services {
			line := fmt.Sprintf("  %s  %s", sv.URL, sv.Coverage)
			if sv.Status != 0 {
				line += fmt.Sprintf("  status=%d", sv.Status)
			}
			if sv.Title != "" {
				line += "  " + sv.Title
			}
			if sv.Error != "" {
				line += "  ! " + sv.Error
			}
			fmt.Println(line)
		}
	}
	if ev, ok := row.Response(); ok {
		printResponse(ev)
	}
	printSourceMap(mine, row.ResponseFile, *body)
	fmt.Println("observations")
	for _, o := range mine {
		fmt.Printf("  %s %s %s\n", o.Collector, o.Kind, compact(o.Payload))
	}
	return nil
}

// earlierRuns are the run ids of a workspace before the one named, newest first.
func earlierRuns(path, before string) []string {
	st, err := store.OpenExisting(path)
	if err != nil {
		return nil
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	runs, _ := st.Runs()
	var out []string
	for i := len(runs) - 1; i >= 0; i-- {
		if runs[i].ID != before {
			out = append(out, runs[i].ID)
		}
	}
	return out
}

func payloadURLIs(raw json.RawMessage, key string) bool {
	var p struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(raw, &p) != nil || p.URL == "" {
		return false
	}
	n, err := normalize.URL(p.URL)
	return err == nil && n == key
}

// portStates counts the port rows of out by state, so a summary never
// reads UDP open|filtered ports as open ones.
func portStates(rows []engine.MapEntry) map[string]int {
	var open, filtered int
	for _, r := range rows {
		switch {
		case r.Entity.Type != types.TypePort:
		case r.State == "open|filtered":
			filtered++
		default:
			open++
		}
	}
	if open+filtered == 0 {
		return nil
	}
	counts := map[string]int{"open ports": open}
	if filtered > 0 {
		counts["open|filtered ports"] = filtered
	}
	return counts
}

// archiveListed: the workspace keeps the list of every archived URL of the run.
func archiveListed(db, run string) bool {
	found := false
	_ = urlcol.ReadArchive(urlcol.ArchivePath(db), run, func(string, string) { found = true })
	return found
}
