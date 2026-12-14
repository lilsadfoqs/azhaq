package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/takeover"
	"github.com/lilsadfoqs/azhaq/types"
)

// cmdHunt ranks a workspace's surface: where to look first, and why.
func cmdHunt(args []string) error {
	fs := newFlags("hunt")
	db := fs.String("db", "", "workspace database; a run that is still going may be writing it (default: the last run's)")
	var roles stringsFlag
	fs.Var(&roles, "roles", "the JSONL `azhaq roles -json` printed: rows where one role reached another's data rank first (repeatable)")
	since := fs.Duration("since", 7*24*time.Hour, "first seen within this long is new: a bonus, never the reason a row ranks")
	limit := fs.Int("limit", 0, "rows at most, best first (default: every finding, name an outsider can register and identification with an advisory, 49 rows at most, one identification for each service not named yet, then the best other rows up to 25 rows)")
	asJSON := fs.Bool("json", false, "one JSON object per row, and the summary as JSON on stderr")
	runID := fs.String("run", "", "the one run to rank, by the run_id of its summary (default: every run of the workspace, each row naming the run that found it)")
	if err := parse(fs, args); err != nil {
		return err
	}
	path := *db
	if path == "" {
		if path = readLastDB(); path == "" {
			return usagef("give -db FILE: %s", noLastText())
		}
	}
	limitSet := false
	fs.Visit(func(f *flag.Flag) { limitSet = limitSet || f.Name == "limit" })
	if limitSet && *limit < 1 {
		return usagef("-limit: need at least 1")
	}
	rows, err := readRolesFiles(roles)
	if err != nil {
		return err
	}
	g, err := readGraphRuns(path, *runID)
	if err != nil {
		return err
	}
	g.roles = rows
	all := huntRows(g, path, rows, *since)
	runs := huntRowRuns(g, buildFindings(g))
	multi := len(g.parts) > 1
	// Without -limit the list is the headline; with it, the best rows.
	list, rest := hunt.Headline(all)
	if limitSet {
		list, rest = all, nil
		if len(all) > *limit {
			list, rest = all[:*limit], all[*limit:]
		}
	}
	enc := json.NewEncoder(os.Stdout)
	tiers := countRows(list)
	// A lead whose name an outsider can register stands right after the findings,
	// so it has its own header: it is not a finding, and not among the other leads.
	claimable := 0
	for _, r := range list {
		if r.Claimable() {
			claimable++
		}
	}
	group := ""
	for _, r := range list {
		if *asJSON {
			if err := enc.Encode(struct {
				hunt.Row
				Run string `json:"run,omitempty"`
			}{r, runs[r.Key]}); err != nil {
				return err
			}
			continue
		}
		g := r.Tier
		if r.Claimable() {
			g = "claimable"
		}
		if g != group {
			// Findings first, then the leads whose name can be registered, then the identifications, then the other leads, each with the check that would prove it.
			group = g
			switch group {
			case "finding":
				fmt.Printf("findings (%d): what the answer itself shows, as measured\n", tiers.Findings)
			case "claimable":
				fmt.Printf("leads ranked ahead of the identifications (%d of %d): the target is under a zone where an outsider can register a name; each names the check that would prove it\n", claimable, tiers.Leads)
			case "identification":
				fmt.Printf("identifications (%d): what the run named on each listener; the label says how far a read settled the advisory (version-only: the version is in range, nothing checked; named: no advisory matched)\n", tiers.Identifications)
			default:
				if claimable > 0 {
					fmt.Printf("leads (%d of %d): inferred from a name, a path or a guess; each names the check that would prove it\n", tiers.Leads-claimable, tiers.Leads)
				} else {
					fmt.Printf("leads (%d): inferred from a name, a path or a guess; each names the check that would prove it\n", tiers.Leads)
				}
			}
		}
		parts := make([]string, len(r.Reasons))
		for i, x := range r.Reasons {
			parts[i] = x.Signal + ": " + x.Detail
		}
		key := r.Key
		if multi && runs[r.Key] != "" {
			key += " [run " + runs[r.Key] + "]"
		}
		line := fmt.Sprintf("%3d  %3d  %s  %s", r.Rank, r.Score, key, strings.Join(parts, "; "))
		if r.Tier == "lead" {
			line += "  → check: " + r.Check
		}
		fmt.Printf("%s  → next: %s\n", line, r.Next)
	}
	rep := newReport("hunt")
	rep.what = "rows"
	rep.Results = len(list)
	rep.DB = path
	rep.Tiers = &tiers
	if len(rest) > 0 {
		printed := fmt.Sprintf("-limit %d printed the first %d (best first)", *limit, len(list))
		if !limitSet {
			printed = fmt.Sprintf("the list is the %d to read first (%s)", len(list), headlineSays)
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d rows have a signal (%s); %s, %d are left out (%s): -limit %d prints them all",
			len(all), countRows(all), printed, len(rest), restByLabel(rest), len(all)))
	}
	if line := hunt.JoinedNote(all); line != "" {
		rep.Notes = append(rep.Notes, line)
	}
	if n := g.runNote(); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	if line := secretsLeftOutRuns(g); line != "" {
		rep.Notes = append(rep.Notes, line)
	}
	if len(roles) == 0 && signedWorkspace(path) {
		rep.hint(rolesHint)
	}
	return rep.finish(*asJSON, false)
}

// huntRows ranks a workspace's surface, best first and before any -limit: the
// routes and hosts the map holds, and what the run named on each listener (the
// records of `report -findings`, one row for each listener and product).
func huntRows(g *graphView, path string, roles []hunt.RoleRow, since time.Duration) []hunt.Row {
	in := hunt.Input{DB: path, Rows: g.rows, Obs: g.obs, Roles: roles, Now: time.Now(), Since: since}
	for _, s := range secretRows(g.obs) {
		in.Secrets = append(in.Secrets, hunt.Secret{Kind: s.Kind, Severity: s.Severity, Where: s.Where, Name: s.Name, Preview: s.Redacted, Rule: s.Rule, Entropy: s.Entropy,
			Known: s.Rule == "known key format" && s.Severity != "info"})
	}
	ents := make([]types.Entity, 0, len(g.rows))
	for _, r := range g.rows {
		ents = append(ents, r.Entity)
	}
	in.Addrs = advisory.NameAddrs(g.obs)
	withRoles := *g
	withRoles.roles = roles
	set := buildFindings(&withRoles)
	// A name whose CNAME dangles is one lead row: the measured record, with what
	// the takeover check added of the service when it has an unverified entry.
	danglingLead := map[string]findingRecord{}
	for _, r := range set.Leads {
		if r.Kind == danglingKind {
			danglingLead[r.Host] = r
		}
	}
	danglingMore := map[string]string{}
	for _, t := range takeovers(ents, g.obs) {
		verified := t.Settled().Status == takeover.Verified
		if _, merged := danglingLead[t.Host]; merged && !verified {
			danglingMore[t.Host] = takeoverDetail(t.Finding)
			continue
		}
		in.Takeovers = append(in.Takeovers, hunt.Takeover{Host: t.Host, Strong: t.Strength == "strong" && verified, Dangling: t.Strength == "dangling" || (t.Strength == "strong" && !verified), Detail: takeoverDetail(t.Finding)})
	}
	in.Listeners = listenersOf(set, rootTitles(g.obs))
	in.Leads = iconLeads(set)
	for _, r := range set.Findings {
		switch {
		case r.Kind == danglingKind:
			in.Measured = append(in.Measured, hunt.Measured{Kind: r.Kind, Host: r.Host, Severity: r.Severity, Evidence: r.Evidence, Command: r.Command, Proof: r.Proof})
		case webMeasuredKinds[r.Kind]:
			// One row per record, as report lists it: an answer that held a trace, SQL
			// error text, a debug page, a listing or a GraphQL schema, from any stage,
			// and a roles verdict.
			in.Measured = append(in.Measured, hunt.Measured{Kind: r.Kind, Type: "URL", Host: r.URL, Severity: r.Severity, Evidence: r.Evidence,
				Command: r.Command, Proof: r.Proof, Score: r.rank, Next: r.next})
		case r.Kind == "exposed-file" && r.Template != "":
			// A file the exposure pack read: a finding of its own by URL, the template named in its evidence.
			in.Measured = append(in.Measured, hunt.Measured{Kind: r.Kind, Type: "URL", Host: r.URL, Severity: r.Severity, Evidence: r.Evidence,
				Command: r.Command, Proof: r.Proof})
		case r.Kind == certKind:
			in.Measured = append(in.Measured, hunt.Measured{Kind: r.Kind, Type: "Service", Host: net.JoinHostPort(r.Host, strconv.Itoa(r.Port)), Severity: r.Severity, Evidence: r.Evidence, Command: r.Command, Proof: r.Proof})
		}
	}
	for _, r := range danglingLead {
		ev := r.Evidence
		if more := danglingMore[r.Host]; more != "" {
			ev += "; " + more
		}
		in.Measured = append(in.Measured, hunt.Measured{Kind: r.Kind, Host: r.Host, Severity: r.Severity, Evidence: ev, Command: r.Command, Proof: r.Proof, Lead: true, Check: r.Check, Claimable: danglingMore[r.Host] != ""})
	}
	return hunt.Build(in)
}

// listenersOf are the listener rows of a findings set: each listener's
// identification for each product, from its best record (a read's label before
// a range match, the exploited and best scored advisory first: the order the
// set is already in), with how many advisories the version matches; and the
// findings a read proved on a listener. Nothing here is a record the findings
// output does not list.
func listenersOf(set findingSet, titles map[string]string) []hunt.Listener {
	var out []hunt.Listener
	for _, p := range listenerPairs(set, titles) {
		out = append(out, p.l)
	}
	return out
}

// rootTitles are the titles of the root pages that answered, by host:port:
// what a page calls itself, which a row shows beside the product a rule named.
func rootTitles(obs []types.StoredObservation) map[string]string {
	out := map[string]string{}
	for _, o := range obs {
		if o.Collector != "azhaq-http" || o.Kind != "application" {
			continue
		}
		row, err := httprow.ParseRow(o.Payload)
		if err != nil || row.Title == "" {
			continue
		}
		status := row.Status
		if row.FinalStatus != 0 {
			status = row.FinalStatus
		}
		u, err := url.Parse(row.URL)
		if err != nil || status < 200 || status > 299 || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			continue
		}
		at := hostPortOf(u)
		// A root that redirects to another origin shows that origin's page.
		if f, err := url.Parse(row.FinalURL); row.FinalURL != "" && (err != nil || hostPortOf(f) != at) {
			continue
		}
		if _, ok := out[at]; !ok {
			out[at] = strings.Join(strings.Fields(row.Title), " ")
		}
	}
	return out
}

// hostPortOf is a URL's lower-case host and port, the scheme's port when none is written.
func hostPortOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// pageTitleOf is the root page title of a listener: its own host's, else the
// first of its other names that has one.
func pageTitleOf(titles map[string]string, host string, port int, also []string) string {
	for _, h := range append([]string{host}, also...) {
		if t := titles[strings.ToLower(h)+":"+strconv.Itoa(port)]; t != "" {
			return t
		}
	}
	return ""
}

// listenerPair is a listener row with the record it is read from.
type listenerPair struct {
	rec findingRecord
	l   hunt.Listener
}

func listenerPairs(set findingSet, titles map[string]string) []listenerPair {
	var out []listenerPair
	toListener := func(r findingRecord, kind string) hunt.Listener {
		l := hunt.Listener{Ident: hunt.Ident{Kind: kind, What: r.Kind, Host: r.Host, Port: r.Port, Product: r.Product, Version: r.Version, Source: r.Source, DetectedBy: r.DetectedBy,
			AdvisoryID: r.AdvisoryID, AdvisoryURL: r.AdvisoryURL, Label: r.Label, Severity: r.Severity, KEV: r.KEV, CVSS: r.CVSS,
			Remediation: r.Remediation, Precondition: r.Precondition, Settled: r.Settled, Evidence: r.Evidence, Command: r.Command, Also: otherNames(r)}, Proof: r.Proof}
		// A product the title itself named says the title already.
		if r.Source != advisory.SourceTitle {
			l.PageTitle = pageTitleOf(titles, r.Host, r.Port, l.Also)
		}
		return l
	}
	for _, r := range set.Findings {
		if r.Collector == "azhaq-verify" {
			out = append(out, listenerPair{r, toListener(r, proof.TierFinding)})
		}
	}
	at := map[string]int{}
	for _, r := range set.Identifications {
		k := targetOf(r) + "\x00" + advisory.ProductKey(r.Product)
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, listenerPair{r, toListener(r, proof.TierIdentification)})
			i = at[k]
		}
		if r.AdvisoryID != "" {
			l := &out[i].l
			l.Advisories++
			switch {
			case l.Advisories == 1:
			case len(l.Next) < advisory.TopAdvisories-1:
				l.Next = append(l.Next, hunt.NextAdvisory{Remediation: r.Remediation, Settled: r.Settled, ID: r.AdvisoryID, Label: r.Label, Needs: r.Needs, KEV: r.KEV, CVSS: r.CVSS})
			default:
				if l.Others == nil {
					l.Others = map[string]int{}
				}
				l.Others[r.Label]++
			}
		}
	}
	return out
}

// headlineSays is what the default list holds, in the words of its note.
const headlineSays = "every finding, every name an outsider can register and every identification with an advisory, 49 rows and 19 version-only advisory candidates at most, one identification for each service the list does not name yet, then the best other rows up to 25 rows"

// huntLine is the next line a run names first: hunt, with the rows of the
// workspace by tier and, when its default list leaves some out, how many it
// lists to read first.
func huntLine(db string, rows []hunt.Row) string {
	list, rest := hunt.Headline(rows)
	if len(rest) == 0 {
		return fmt.Sprintf("azhaq hunt -db %s   (%s)", db, countRows(rows).String())
	}
	return fmt.Sprintf("azhaq hunt -db %s   (%s; it lists %d to read first)", db, countRows(rows).String(), len(list))
}

// restByLabel counts the rows a list left out by what each is, the most
// first: an identification by its label, any other row by its heaviest signal.
func restByLabel(rest []hunt.Row) string {
	n := map[string]int{}
	for _, r := range rest {
		n[r.RestLabel()]++
	}
	labels := make([]string, 0, len(n))
	for l := range n {
		labels = append(labels, l)
	}
	sort.Slice(labels, func(i, j int) bool {
		if n[labels[i]] != n[labels[j]] {
			return n[labels[i]] > n[labels[j]]
		}
		return labels[i] < labels[j]
	})
	for i, l := range labels {
		labels[i] = fmt.Sprintf("%d %s", n[l], l)
	}
	return strings.Join(labels, ", ")
}

// countRows counts hunt's rows by tier, with countTiers, the count report
// -findings uses.
func countRows(rows []hunt.Row) tierCounts {
	rs := make([]tierRow, len(rows))
	for i, r := range rows {
		rs[i] = tierRow{Tier: r.Tier}
	}
	return countTiers(rs, huntIdentificationsOf, huntLeadsOf)
}

// rolesDirFor finds the directory of the roles run behind a -roles file
// that does not name it: the file's own folder when it holds roles.db,
// else the newest azhaq-roles-* folder of the current directory that does.
func rolesDirFor(file string) string {
	holds := func(dir string) bool {
		st, err := os.Stat(filepath.Join(dir, evidenceFile))
		return err == nil && !st.IsDir()
	}
	abs := func(dir string) string {
		if a, err := filepath.Abs(dir); err == nil {
			return a
		}
		return dir
	}
	if d := filepath.Dir(file); holds(d) {
		return abs(d)
	}
	dirs, _ := filepath.Glob("azhaq-roles-*")
	sort.Strings(dirs) // the names end in a timestamp
	for i := len(dirs) - 1; i >= 0; i-- {
		if holds(dirs[i]) {
			return abs(dirs[i])
		}
	}
	return ""
}

func takeoverDetail(f takeover.Finding) string {
	if f.Strength == "dangling" {
		// What the claim rests on, and where to check it.
		return "unverified who can claim " + f.Target + ": NXDOMAIN does not show the name is free (" + f.Service + " candidate; " + f.List + ")"
	}
	d := f.Service + " takeover, " + f.Strength + ", " + f.Settled().Status
	if f.Target != "" {
		d += ": CNAME " + f.Target
	}
	if f.Evidence != "" {
		d += " (" + f.Evidence + ")"
	}
	return d
}

// otherNames are the other host strings whose own answer named the record's
// product and version, besides the one it is named by.
func otherNames(r findingRecord) []string {
	var out []string
	for _, n := range r.names {
		if !strings.EqualFold(n, r.Host) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
