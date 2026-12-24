package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/browser"
	"github.com/lilsadfoqs/azhaq/internal/collectors/dirscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/jscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/portcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/takeover"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/types"
)

// report is what every command prints last, on stderr: what came out,
// what failed, what was left alone and why, and whether the work is
// complete. With -json it is one JSON object with "type":"summary".
type report struct {
	Type            string             `json:"type"`
	Command         string             `json:"command"`
	Version         string             `json:"version"`
	Complete        bool               `json:"complete"`
	SourcesComplete *bool              `json:"sources_complete,omitempty"` // false when an asked source failed or was still running at the stop; absent when none was asked
	Exit            int                `json:"exit"`
	Results         int                `json:"results"`
	LeftOut         int                `json:"left_out,omitempty"` // run -no-catchall: stored rows left out of the output and of results
	Stored          int                `json:"stored,omitempty"`   // run: the map rows the database holds, before templates fold; the counts add up to it. query: the stored rows its filters match
	Folded          *int               `json:"folded,omitempty"`   // run: stored rows a printed row holds (templated URLs, dead names): results + folded + left_out = stored
	Counts          map[string]int     `json:"counts,omitempty"`
	Folds           []engine.FoldGroup `json:"folds,omitempty"` // run: the rows by fold class, with the control a catch-all answer was compared with
	// Tiers counts the rows of the findings output by tier, apart: findings
	// (what the answer itself shows), identifications (a product and version, with the advisory match
	// where there is one) and leads (inferred from a name, a path or a guess).
	// run counts the findings output of its workspace; hunt, the rows it printed.
	Tiers       *tierCounts      `json:"tiers,omitempty"`
	Seconds     float64          `json:"seconds"`
	Requests    int64            `json:"requests"`                   // sent to targets, connections and datagrams included
	Connections int64            `json:"connections,omitempty"`      // of requests: the connects of ports, TLS reads and login checks (tcp lines), not the web client's
	HTTPConns   int64            `json:"http_connections,omitempty"` // http lines to targets that opened a connection (conn new); in requests, not in connections
	Datagrams   int64            `json:"datagrams,omitempty"`        // of requests: the UDP datagrams
	Probes      int64            `json:"probes,omitempty"`           // written on a connection, one ledger line each; not in requests
	DNSQueries  int64            `json:"dns_queries,omitempty"`      // sent to resolvers, retries and wildcard probes included; the ledger's dns lines
	DB          string           `json:"db,omitempty"`
	RunID       string           `json:"run_id,omitempty"`
	Unreachable []string         `json:"unreachable,omitempty"`
	Failures    int              `json:"failures"`             // the sum of count over failed, plus unreachable targets it does not name: see decide
	Repeatable  int              `json:"repeatable,omitempty"` // of failures: those that came the same way again (a read cut at the same length twice); not retryable, not asked by -retry-failed
	Failed      []engine.Failure `json:"failed,omitempty"`
	Skipped     []engine.Skip    `json:"skipped,omitempty"`
	Takeover    []takeoverRow    `json:"takeover,omitempty"`    // names another party may take over: each is a candidate or verified
	Degraded    bool             `json:"degraded,omitempty"`    // a source the run depends on failed (subs); the exit code is 3
	DegradedBy  []degradedBy     `json:"degraded_by,omitempty"` // with degraded: each failed source, its reason and how many domains
	Junk        map[string]int   `json:"junk,omitempty"`        // urls: URLs left out as junk, by reason (-raw keeps them)
	Sources     *sourceHealth    `json:"sources,omitempty"`     // subs and urls: how many sources answered, which failed and why, what each gave
	Stopped     string           `json:"stopped,omitempty"`     // the limit that stopped the work
	Resume      string           `json:"resume,omitempty"`
	Notes       []string         `json:"notes,omitempty"`
	Next        []string         `json:"next,omitempty"`
	Error       string           `json:"error,omitempty"` // an internal error: the summary disagrees with its rows (audit.go); exit 1
	// StateChanging are the GET requests whose own path (or API operation)
	// declares a state change: the ones among the targets, named before
	// anything was sent, and the ones found on the way (an API
	// description's operation, a link named /logout). Each says what became
	// of it: sent (this run recorded a request for it), held back (found on
	// the way, not sent: -send-state-changing sends it) or not requested.
	StateChanging []stateChangeEntry `json:"state_changing,omitempty"`

	// Cost is what the run was estimated to send before it started, by
	// stage, beside what each stage sent (see cost.go).
	Cost *costReport `json:"cost,omitempty"`
	// ConnectRate is how fast the port scan connected, counted in the ledger's
	// tcp lines by one-second window, beside the pace the plan states.
	ConnectRate *connectRate `json:"connect_rate,omitempty"`
	// Advisories are the -advisories leads: one per stored advisory row,
	// each with its advisory id and URL, its match label and, when a
	// confirmation ran, its confidence. They are leads, not map rows:
	// Counts still adds up to Stored without them, and the notes say
	// how their counts are derived (one lead per line printed).
	Advisories []advisory.Lead `json:"advisories,omitempty"`
	// Verify are the -verify results: one per stored verify row, each
	// labelled proved, observed, handshake, version-read, version-only or conditional with the exact
	// request sent and an excerpt of the answer. Like the advisory
	// leads they are not map rows: Counts still adds up to Stored
	// without them, and the notes say how their counts are derived.
	Verify []verify.Result `json:"verify,omitempty"`
	// PortsLeftOut is the service ports -p default asks that a named set narrower
	// than default (top-100, top-1000) does not hold: nothing was added for them.
	PortsLeftOut *portsLeftOut `json:"ports_left_out,omitempty"`
	// StateChangingHeld is how many of those were held back, not sent: the
	// skipped list names each, and the flag that sends them (see settleStateChanges).
	StateChangingHeld int `json:"state_changing_held,omitempty"`
	// SessionLost is how a signed-in run's session ended when it could not
	// be renewed: the first answer that looked like its end, the GETs that
	// were already in flight when it was read, and how many were asked
	// since the last check that held.
	SessionLost *sessionLossReport `json:"session_lost,omitempty"`

	estimate  *costEstimate             // what the command was estimated to send, for Cost
	dnsFrom   int64                     // egress.DNSTotal when the command began: dns_queries are its own
	chromeAt  ledger.ChromeTally        // ledger.ChromeOutcomes when it began
	spentFrom map[ledger.SpentKey]int64 // ledger.Account when it began: the cost is what it sent since

	what string // the unit of Results: "names", "web services"

	connectPace  string // the connect pace the plan states (stagePaces), for ConnectRate
	backoffsFrom int64  // portscan.Backoffs when the command began: its back-offs are those since

	// What the summary is audited against (audit.go): the rows the command
	// emitted, the counts of rows it left out, the identities it states and the
	// disagreements found.
	rows      *tally
	leftOutBy map[string]int
	sums      []sum
	problems  []string
	audited   bool

	srcKinds []*sourceHealth // run: the subdomain sources and the archives, a block for each kind asked

	warned bool // a note says the results mislead (a role's dead session): exit 3
	// failedRows, when set, is `failures`: probe counts its rows without an answer.
	failedRows *int
	targets    targetTally // the targets the run was given and how many of them got no answer (exit.go)

	noCatchAll bool // run -no-catchall: its rows of the catch-all page are left out of results
	foldView   bool // run's text view: the folded rows are counted in a line of their class each, and results counts those lines
	start      time.Time

	// hints are measured suggestions, printed as "next:" lines for a person
	// (see hints.go); they are never in the JSON summary.
	hints              []string
	late               []func() string
	hintsOff, hintsVrb bool

	hushCost  bool     // an embedded run: the command that owns it says the cost
	refusedBy []string // run: the collectors whose work the request budget refused, first first

	// TakeoverCandidates and TakeoverVerified split len(Takeover): a candidate is
	// what was observed (a target that does not resolve); verified, the service
	// itself answered that nothing is there.
	TakeoverCandidates int `json:"takeover_candidates,omitempty"`
	TakeoverVerified   int `json:"takeover_verified,omitempty"`

	// RequestsBy is what the requests and connections to targets were for:
	// pages, scripts, assets, controls, description checks… They add up to
	// Requests, and each ledger line names its purpose.
	RequestsBy map[string]int `json:"requests_by_purpose,omitempty"`

	// PathChecks is, for each web service, what became of the built-in path
	// checks the plan lists for it: sent, answered by an earlier request, or
	// skipped with the reason. The ones sent are in requests_by_purpose.
	PathChecks  []pathCheck     `json:"path_checks,omitempty"`
	pathList    []string        // the built-in path checks the run plans for each service; none when the sweep does not run
	leftOrigins map[string]bool // the services with a URL among the work the run left for azhaq resume
	// BrowserRequests is what became of the requests Chrome was asked to send
	// (commands that drive it): the ledger's Chrome lines, split into answered and
	// unanswered, and the requests it was not let send (see browser_requests.go).
	BrowserRequests *browserRequests `json:"browser_requests,omitempty"`

	// Wrote are the files the run wrote besides its database and the ones
	// the user named with -o and the like (run lists its -o file): the ledger,
	// the name history, the pointers to the last workspace, the archived URLs.
	Wrote []string `json:"wrote,omitempty"`

	// NotAsked is what a port scan stopped by a limit left: the addresses that
	// still have ports not asked, those ports, and the azhaq resume command that
	// asks them. It is the first line of the text summary too.
	NotAsked *notAsked `json:"not_asked,omitempty"`

	// LookupsHeld counts the lookups the scope kept from being sent, by kind:
	// names, reverse_names, cname_targets, wildcard_zones and redirects. A kind
	// that held none is absent, and so is the field when none was held.
	LookupsHeld map[string]int `json:"lookups_held,omitempty"`

	// AddressesScanned and AddressesOpen are run -ports: the distinct addresses
	// the port scan asked, and those it found a port open on. counts.addresses
	// is another count, the address rows the map holds.
	AddressesScanned *int `json:"addresses_scanned,omitempty"`
	AddressesOpen    *int `json:"addresses_open,omitempty"`
}

// wrote lists a file the run wrote besides its database.
func (r *report) wrote(paths ...string) {
	for _, p := range paths {
		if p != "" && !slices.Contains(r.Wrote, p) {
			r.Wrote = append(r.Wrote, p)
		}
	}
}

func newReport(command string) *report {
	return &report{Type: "summary", Command: command, Version: version, start: time.Now(), dnsFrom: egress.DNSTotal(), spentFrom: ledger.Account(), chromeAt: ledger.ChromeOutcomes()}
}

// settle fills the exit code and seconds.
func (r *report) settle() {
	if r.start.IsZero() {
		r.start = time.Now()
	}
	r.Seconds = float64(time.Since(r.start).Milliseconds()) / 1000
	if ks := r.sourceKinds(); len(ks) > 0 {
		ok := true
		for _, h := range ks {
			ok = ok && h.complete()
		}
		r.SourcesComplete = &ok
	}
	r.DNSQueries = egress.DNSTotal() - r.dnsFrom
	r.noteHeldLookups()
	r.BrowserRequests = browserRequestsSince(r.spentFrom, r.chromeAt)
	r.failUnrecordedSweeps()
	r.Notes = onceEach(r.Notes)
	r.Failures = r.failureCount()
	r.Repeatable = 0
	for _, f := range r.Failed {
		if f.Repeatable {
			r.Repeatable += f.Count
		}
	}
	r.TakeoverCandidates, r.TakeoverVerified = 0, 0
	for i, t := range r.Takeover {
		r.Takeover[i].Finding = t.Settled()
		if r.Takeover[i].Status == takeover.Verified {
			r.TakeoverVerified++
		} else {
			r.TakeoverCandidates++
		}
	}
	r.audit()
	switch {
	case len(r.problems) > 0:
		r.Error = r.internalError()
		r.Exit = exitError
	case r.SessionLost != nil:
		r.Exit = exitPartial // a lost session says more than a limit that came with it
	case r.Stopped != "":
		r.Exit = exitLimit
	default:
		r.Exit = r.decide()
		if r.Exit == exitPartial && strictExit && !r.jobFailed() && !slices.Contains(r.Notes, strictExitNote) {
			// The flag alone made it 3: the summary says so, so no exit 3 comes without its reason.
			r.Notes = append(r.Notes, strictExitNote)
		}
	}
	r.Complete = r.Exit == exitOK
}

// err is the command's result for main: nil, or the exit code the
// summary explained.
func (r *report) err() error {
	if r.Exit == exitOK {
		return nil
	}
	if r.Error != "" {
		return exitErr{code: r.Exit, msg: r.Error}
	}
	return exitErr{code: r.Exit}
}

// finish prints the summary: always with asJSON, otherwise unless silent
// and complete. It returns the command's error.
func (r *report) finish(asJSON, silent bool) error {
	r.settle()
	recordSummary(r)
	r.hintsOff = r.hintsOff || asJSON || silent
	switch {
	case asJSON:
		raw, _ := json.Marshal(r)
		fmt.Fprintf(os.Stderr, "%s\n", raw)
	case silent && r.Exit == exitOK && r.Failures == 0 && (r.Sources == nil || r.Sources.failures() == 0):
		// A source that failed is something that failed: it is said under -silent too.
		// So is a takeover candidate: a finding, not a note.
		for _, t := range r.Takeover {
			fmt.Fprintln(os.Stderr, takeoverLine(t))
		}
	default:
		r.print(os.Stderr)
	}
	return r.err()
}

// requestsText is the head line's requests, with what is in them that is
// not a web request: the connects and UDP datagrams (`connections`
// and `datagrams`), and the HTTP connections the web requests opened.
func (r *report) requestsText() string {
	n := nOf(int(r.Requests), "request", "requests")
	var in []string
	if r.Connections > 0 {
		in = append(in, nOf(int(r.Connections), "connect", "connects"))
	}
	if r.Datagrams > 0 {
		in = append(in, nOf(int(r.Datagrams), "UDP datagram", "UDP datagrams"))
	}
	if r.HTTPConns > 0 {
		in = append(in, nOf(int(r.HTTPConns), "HTTP connection", "HTTP connections")+" opened")
	}
	if len(in) > 0 {
		n += " (" + strings.Join(in, ", ") + ")"
	}
	return n
}

// A complete run can still have partial answers or missing sources.
func (r *report) failureHeadline() string {
	var parts []string
	var asked, failed, running, cut, sourceErrors int
	for _, h := range r.sourceKinds() {
		asked += h.Asked
		failed += h.failures()
		running += h.Running
	}
	for _, f := range r.Failed {
		switch {
		case f.Source != "":
			sourceErrors += f.Count
		case strings.HasPrefix(f.Error, "closed after "), strings.HasPrefix(f.Error, "cut at "):
			cut += f.Count
		}
	}
	if cut > 0 {
		parts = append(parts, nOf(cut, "answer", "answers")+" cut short")
	}
	if failed > 0 && !r.Degraded {
		parts = append(parts, fmt.Sprintf("%d of %d sources failed", failed, asked))
	}
	if running > 0 {
		parts = append(parts, nOf(running, "source", "sources")+" still running at stop")
	}
	if failed+running == 0 && r.SourcesComplete != nil && !*r.SourcesComplete {
		parts = append(parts, "sources incomplete")
	}
	if other := r.Failures - cut - min(sourceErrors, failed); other > 0 {
		parts = append(parts, nOf(other, "failure", "failures"))
	}
	return strings.Join(parts, ", ")
}

func (r *report) print(w io.Writer) {
	var head []string
	what := r.what
	if what == "" {
		what = "results"
	}
	head = append(head, fmt.Sprintf("%d %s", r.Results, what))
	if r.Command == "query" && r.Stored != r.Results {
		head[0] += fmt.Sprintf(" (%s match, before templates fold and -limit cuts)", nOf(r.Stored, "stored row", "stored rows"))
	}
	if len(r.Counts) > 0 {
		var parts []string
		for _, k := range sortedCountKeys(r.Counts) {
			name := k
			if r.Counts[k] == 1 {
				name = countName(k)
			}
			parts = append(parts, fmt.Sprintf("%d %s", r.Counts[k], name))
		}
		list := strings.Join(parts, ", ")
		if r.LeftOut > 0 {
			list += fmt.Sprintf("; %d left out (-no-catchall)", r.LeftOut)
		}
		if r.Stored > r.Results && r.Folded != nil {
			// A templated row holds many URLs, a dead-names row many names:
			// the counts are of the stored rows, so they add up to more.
			list = fmt.Sprintf("%d stored: %s; %d folded into templated rows", r.Stored, list, *r.Folded)
			if r.foldView && len(r.Folds) > 0 {
				list += ", and into the lines of the folded classes"
			}
		}
		head[0] += " (" + list + ")"
	}
	if r.Degraded {
		// The summary opens with it, naming the sources and why.
		d := fmt.Sprintf("DEGRADED: %d of %d sources failed", r.Counts["sources failed"], r.Counts["sources asked"])
		if len(r.DegradedBy) > 0 {
			d += ": " + degradedText(r.DegradedBy)
		}
		head = append([]string{d + ", the names may be incomplete"}, head...)
	}
	if failures := r.failureHeadline(); failures != "" {
		head = append(head, failures)
	}
	if r.NotAsked != nil {
		head = append(head, r.NotAsked.line())
	}
	if r.Requests > 0 {
		head = append(head, r.requestsText())
	}
	if r.Probes > 0 {
		head = append(head, fmt.Sprintf("%d probes (not in the requests)", r.Probes))
	}
	if r.DNSQueries > 0 {
		head = append(head, fmt.Sprintf("%d DNS queries", r.DNSQueries))
	}
	head = append(head, fmt.Sprintf("%.1f s", r.Seconds))
	if r.DB != "" {
		head = append(head, "db "+r.DB)
	}
	cliOutput.wrote(fmt.Fprintf(w, "azhaq %s: %s\n", r.Command, strings.Join(head, " · ")))
	if r.Tiers != nil {
		cliOutput.wrote(fmt.Fprintf(w, "  tiers: %s\n", r.Tiers))
		if c := r.Tiers.Counted(); c != "" {
			cliOutput.wrote(fmt.Fprintf(w, "    counted: %s\n", c))
		}
	}
	for _, u := range r.Unreachable {
		cliOutput.wrote(fmt.Fprintf(w, "  ! did not answer: %s\n", u))
	}
	for i, f := range r.Failed {
		if i == 8 {
			cliOutput.wrote(fmt.Fprintf(w, "  ! … %d more kinds of failure (-json lists them)\n", len(r.Failed)-8))
			break
		}
		who := f.Collector
		if f.Source != "" {
			who += " source " + f.Source
		}
		line := fmt.Sprintf("  ! %s failed: %s", who, f.Error)
		if f.Count > 1 {
			line += fmt.Sprintf(" ×%d", f.Count)
		}
		if len(f.Targets) > 0 {
			line += " (" + strings.Join(f.Targets[:min(len(f.Targets), 2)], ", ")
			if f.Count > 2 {
				line += ", …"
			}
			line += ")"
		}
		var tags []string
		if f.Retryable {
			tags = append(tags, "retryable")
		}
		if f.Repeatable {
			tags = append(tags, "repeatable: asking again gives the same")
		}
		if f.Fanout {
			tags = append(tags, "fan-out, not your target")
		}
		if f.Partial && !f.Fanout {
			tags = append(tags, "other sources answered")
		}
		if len(tags) > 0 {
			line += " [" + strings.Join(tags, "; ") + "]"
		}
		cliOutput.wrote(fmt.Fprintln(w, line))
	}
	if len(r.Skipped) > 0 {
		byReason := map[string][]string{}
		var reasons []string
		for _, s := range r.Skipped {
			if _, ok := byReason[s.Reason]; !ok {
				reasons = append(reasons, s.Reason)
			}
			byReason[s.Reason] = append(byReason[s.Reason], s.Target)
		}
		for _, why := range reasons {
			ts := byReason[why]
			line := fmt.Sprintf("  - not requested, %s: %s", why, strings.Join(ts[:min(len(ts), 3)], ", "))
			if len(ts) > 3 {
				line += fmt.Sprintf(" and %d more", len(ts)-3)
			}
			cliOutput.wrote(fmt.Fprintln(w, line))
		}
	}
	for _, t := range r.Takeover {
		line := fmt.Sprintf("  ! takeover %s (%s): %s · %s", t.Status, t.Strength, t.Host, t.Evidence)
		if t.List != "" {
			line += " [" + t.List + "]"
		}
		cliOutput.wrote(fmt.Fprintln(w, line))
	}
	for _, n := range r.Notes {
		cliOutput.wrote(fmt.Fprintf(w, "  note: %s\n", n))
	}
	if len(r.RequestsBy) > 0 && (r.Command == "crawl" || r.Command == "run" && !r.hushCost) {
		cliOutput.wrote(fmt.Fprintf(w, "  requests by purpose: %s\n", purposeLine(r.RequestsBy)))
	}
	if b := r.BrowserRequests; b != nil {
		cliOutput.wrote(fmt.Fprintf(w, "  %s\n", b.line()))
	}
	if r.ConnectRate != nil {
		cliOutput.wrote(fmt.Fprintf(w, "  %s\n", r.ConnectRate.line()))
	}
	if len(r.Wrote) > 0 {
		cliOutput.wrote(fmt.Fprintf(w, "  wrote: %s\n", strings.Join(r.Wrote, ", ")))
	}
	if r.Cost != nil && !r.hushCost && (r.Command == "run" || r.Command == "roles") {
		for _, l := range r.Cost.lines() {
			cliOutput.wrote(fmt.Fprintf(w, "  cost: %s\n", l))
		}
	}
	if r.Stopped != "" {
		line := "  stopped: " + r.Stopped
		if r.Resume != "" {
			line += "; " + r.Resume + " continues"
		}
		cliOutput.wrote(fmt.Fprintln(w, line))
	}
	for _, n := range r.Next {
		cliOutput.wrote(fmt.Fprintf(w, "  next: %s\n", n))
	}
	for _, h := range r.shownHints() {
		cliOutput.wrote(fmt.Fprintf(w, "  next: %s\n", h))
	}
	if r.Sources != nil && r.Sources.failures() > 0 {
		cliOutput.wrote(fmt.Fprintf(w, "  %s\n", r.Sources.line(r.Exit, r.Command == "urls")))
	}
	if r.SourcesComplete != nil && !*r.SourcesComplete {
		for _, h := range r.sourceKinds() {
			if !h.complete() {
				cliOutput.wrote(fmt.Fprintf(w, "  sources incomplete: %s\n", h.incompleteLine()))
			}
		}
	}
	switch r.Exit {
	case exitError:
		if r.Error != "" {
			cliOutput.wrote(fmt.Fprintf(w, "  ERROR: %s\n", r.Error))
		}
	case exitOK:
		if r.hasFailure() {
			cliOutput.wrote(fmt.Fprintf(w, "  exit 0: %s; the results are usable (-strict-exit makes any failure exit 3)\n", r.doneWith()))
		}
	case exitPartial:
		cliOutput.wrote(fmt.Fprintf(w, "  exit 3: %s\n", r.failedBecause()))
	case exitLimit:
		cliOutput.wrote(fmt.Fprintf(w, "  exit 4: stopped by a limit with work left\n"))
	}
}

func sortedCountKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if m[out[i]] != m[out[j]] {
			return m[out[i]] > m[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

// runEmbedded maps with args for a command built on run (watch, roles):
// no map on stdout, the run's summary on stderr. Failures and limits are
// in the summary it returns, not errors.
func runEmbedded(args []string) (*report, error) {
	return runEmbeddedAs(args, false)
}

// runEmbeddedAs is runEmbedded with the summary as one JSON line when
// asJSON is set.
func runEmbeddedAs(args []string, asJSON bool) (*report, error) {
	rep := newReport("run")
	out := runOut{embedded: true}
	if err := mapTarget(args, rep, &out); err != nil {
		return nil, err
	}
	rep.settle()
	if asJSON {
		raw, _ := json.Marshal(rep)
		fmt.Fprintf(os.Stderr, "%s\n", raw)
	} else {
		rep.print(os.Stderr)
	}
	return rep, nil
}

// fillReport adds what a run's database says to rep: failures, skips,
// targets that did not answer, notes and counts.
func fillReport(rep *report, path string, seeds []types.Seed, ents []types.Entity, obs []types.StoredObservation, rows []engine.MapEntry) {
	rep.DB = path
	rep.Failed = engine.MarkPartial(engine.MarkFanout(engine.Failures(ents, obs), seeds), ents, obs)
	rep.Skipped = append(rep.Skipped, engine.Skips(ents, obs)...)
	rep.PathChecks = pathChecks(obs, rep.pathList, failedPaths(rep.Failed), rep.leftOrigins)
	if n := len(retried); n > 0 {
		now := map[string]bool{}
		for _, f := range engine.FailedTargets(ents, obs) {
			now[f.Collector+"\x00"+f.Target] = true
		}
		for _, c := range rep.PathChecks {
			if c.unrecorded() {
				now[pathscol.Name+"\x00"+c.Service] = true // a sweep asked again that still left no record
			}
		}
		still := 0
		for _, f := range retried {
			if now[f.Collector+"\x00"+f.Target] {
				still++
			}
		}
		retried = nil
		rep.Notes = append(rep.Notes, fmt.Sprintf("-retry-failed: %d failed targets of run %s asked again, %d still fail (azhaq query -db %s -failed -run %s lists them)", n, retriedRun, still, path, retriedRun))
	}
	rep.Unreachable = engine.Unreachable(seeds, ents, obs)
	rep.targets = tallySeeds(rep.Command, seeds, rep.Unreachable, rep.Failed)
	if rep.Command == "run" {
		rep.srcKinds = runSourceKinds(seeds, obs)
	}
	rep.Notes = append(rep.Notes, engine.Notes(obs)...)
	rep.Notes = append(rep.Notes, portcol.Notes(obs)...)
	if rep.Command == "run" {
		rep.Notes = append(rep.Notes, historyNotes(subdomainPayloads(obs))...)
		rep.wrote(historyWrote(subdomainPayloads(obs))...)
	}
	if n := engine.NoWebNote(obs); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	if n := engine.NotHTTPNote(obs); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	rep.Notes = append(rep.Notes, engine.CatchAllNotes(rows)...)
	rep.Notes = append(rep.Notes, engine.CatchAllHeldNotes(rows, obs)...)
	if n := engine.PrefixCatchAllNote(rows); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	rep.Notes = append(rep.Notes, portcol.StoppedNotes()...)
	rep.Notes = append(rep.Notes, engine.GraphQLNotes(obs)...)
	rep.Notes = append(rep.Notes, pathscol.Notes(obs)...)
	rep.Notes = append(rep.Notes, pathCheckNotes(rep.PathChecks)...)
	if notes, loose := dirscol.Notes(obs); len(notes) > 0 {
		rep.Notes = append(rep.Notes, notes...)
		rep.warned = rep.warned || loose // wildcard answers among the paths: not a calibrated list
	}
	rep.Notes = append(rep.Notes, fetch.Notes()...)
	rep.Notes = append(rep.Notes, egress.GuessNotes()...)
	rep.wrote(shotFiles(obs, rep.start.Truncate(time.Second))...) // a stored time may keep whole seconds only
	if partialShots(obs) {
		rep.warned = true // a picture short of its page is not a result to take as whole
	}
	rep.Notes = append(rep.Notes, pageFaultNotes(obs)...)
	rep.Notes = append(rep.Notes, interactNotes(obs, rows)...)
	rep.Takeover = takeovers(ents, obs)
	if path != "" && !strings.HasPrefix(path, os.TempDir()) && len(rep.Failed) > 0 {
		rep.Next = append(rep.Next, "azhaq query -db "+path+" -failed   (every failed target, the list to retry)")
	}
	if rep.Command != "run" {
		return // the command counts its own results
	}
	counts := map[string]int{}
	for _, r := range rows {
		counts[countKey(r)]++
	}
	// What run prints is what results counts: with -no-catchall the rows
	// that answered with the catch-all page, or were not asked for it, are
	// stored and counted, and left out of both the output and results.
	shown := rows
	if rep.noCatchAll {
		shown = withoutCatchAll(rows, engine.CatchAllHeldIDs(obs))
	}
	folder := engine.NewFolder(obs)
	if rep.foldView { // as the text map folds: see run
		folder.Behind(findingURLs(rows, obs))
		folder.FoldAnswered()
	}
	listed, foldedRows := folder.Split(shown)
	rep.Folds = folder.Groups(foldedRows)
	if rep.foldView {
		rep.Results = len(engine.GroupTemplates(listed)) + len(rep.Folds)
	} else {
		rep.Results = len(engine.GroupURLTemplates(shown))
	}
	if len(foldedRows) > 0 {
		var parts []string
		for _, class := range engine.FoldClasses {
			n := 0
			for _, g := range rep.Folds {
				if g.Class == class {
					n += g.Count
				}
			}
			if n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, class))
			}
		}
		how := fmt.Sprintf("%d rows are counted in %d lines of the output", len(foldedRows), len(rep.Folds))
		if !rep.foldView {
			how = "each row's fold names its class"
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("folded by what the run's requests measured: %s (%s; -all-rows lists every row; the summary's folds name the control each catch-all answer matched)", strings.Join(parts, ", "), how))
	}
	if rep.noCatchAll {
		shownBy := map[string]int{}
		for _, r := range shown {
			shownBy[countKey(r)]++
		}
		rep.leftOutBy = map[string]int{}
		for k, n := range counts {
			if d := n - shownBy[k]; d > 0 {
				rep.leftOutBy[k] = d
			}
		}
	}
	folded := len(shown) - rep.Results
	rep.Folded = &folded
	rep.Stored = len(rows)
	rep.LeftOut = len(rows) - len(shown)
	rep.what = "map rows"
	rep.Counts = counts
	if hint := engine.BrowserHint(rows, obs); hint != "" {
		rep.Next = append(rep.Next, hint)
	}
	if path == "" {
		return
	}
	if counts["auth"]+counts["forbidden"] > 0 {
		rep.Next = append(rep.Next, "azhaq query -db "+path+" -role auth,forbidden   (what needs a session)")
	}
	if counts["api"] > 0 {
		rep.Next = append(rep.Next, "azhaq query -db "+path+" -role api -fields key,methods,params,body",
			"azhaq export -db "+path+" -format openapi > api.json   (for Burp, Postman, ZAP)")
	}
	if counts["auth"] > 0 {
		rep.Next = append(rep.Next, "azhaq roles -role anon -role 'user=Authorization: Bearer …' -- RUN FLAGS   (who may read what)")
	}
}

// countKey is the one count a stored map row belongs to: the counts of a
// run are disjoint and cover every row, so they add up to Stored. Each key
// is a `query` filter (docs/OUTPUT.md lists them).
func countKey(r engine.MapEntry) string {
	switch r.Entity.Type {
	case types.TypeURL:
		switch r.Coverage {
		case "catchall":
			return "catchall" // the page every unknown path gets: apart from the kind of URL it is named as
		case "skipped":
			return "skipped" // named and not asked: a -deny-path rule, or an origin that answers every path alike
		}
		switch r.Role {
		case "api", "auth", "forbidden":
			return r.Role
		case "websocket":
			return "websockets"
		case "client-route":
			return "client routes"
		case "script":
			return "scripts"
		case "asset":
			return "assets"
		case "sourcemap":
			return "source maps"
		case "manifest":
			return "manifests"
		}
		return "pages"
	case types.TypeHostname:
		switch r.Role {
		case "dead", "wildcard":
			return r.Role + " hostnames"
		}
		return "hostnames"
	case types.TypePort:
		if r.State == "open|filtered" {
			return "open|filtered ports"
		}
		return "ports"
	case types.TypeIPAddress:
		return "addresses"
	case types.TypeDomain:
		return "domains"
	case types.TypeOrganization:
		return "organizations"
	case types.TypePrefix:
		return "prefixes"
	case types.TypeCloudAccount:
		return "cloud accounts"
	}
	return strings.ToLower(string(r.Entity.Type)) + "s"
}

// countName is a count's name for one: "1 websocket", "1 address".
func countName(k string) string {
	switch {
	case k == "api" || k == "auth" || k == "forbidden":
		return k
	case strings.HasSuffix(k, "sses") || strings.HasSuffix(k, "xes"):
		return strings.TrimSuffix(k, "es")
	}
	return strings.TrimSuffix(k, "s")
}

// mapRowJSON is one row of the map for -json output and azhaq query.
func mapRowJSON(r engine.MapEntry) map[string]any {
	key := r.Entity.Key
	if r.Count > 1 {
		key = r.Template
	}
	row := map[string]any{"type": r.Entity.Type, "key": key, "scope": r.Scope}
	set := func(k string, v any, ok bool) {
		if ok {
			row[k] = v
		}
	}
	set("coverage", r.Coverage, r.Coverage != "")
	set("role", r.Role, r.Role != "")
	set("status", r.Status, r.Status != 0)
	set("answer", r.Answer, r.Answer != "")
	set("evidence", r.Evidence, r.Evidence != "")
	set("evidence_from", r.EvidenceFrom, len(r.EvidenceFrom) > 0)
	set("response_file", r.ResponseFile, r.ResponseFile != "" && r.Count <= 1)
	set("title", r.Title, r.Title != "")
	set("state", r.State, r.State != "")
	set("names", r.Names, len(r.Names) > 0)
	set("service", r.Service, r.Service != "")
	set("product", r.Product, r.Product != "")
	set("version", r.Version, r.Version != "")
	set("methods", r.Methods, len(r.Methods) > 0)
	set("params", r.Params, len(r.Params) > 0)
	set("body", r.Body, len(r.Body) > 0)
	set("ops", r.Ops, len(r.Ops) > 0)
	set("forms", r.Forms, len(r.Forms) > 0)
	set("found_in", r.Found, len(r.Found) > 0)
	w := engine.Watch(r)
	set("watch", w, len(w) > 0)
	set("guard", r.Guard, r.Guard != "")
	set("protocol", r.Protocol, r.Protocol != "")
	set("namespace", r.Namespace, r.Namespace != "")
	set("template", r.Template, r.Template != "")
	set("count", r.Count, r.Count > 1)
	set("not_asked", r.NotAsked, r.NotAsked > 0)
	set("capped", r.Capped, r.Capped > 0)
	set("folded", r.Folded, r.Folded > 0)
	set("proof", r.Proof, r.Proof != "")
	set("first_seen", r.Entity.FirstSeen.UTC().Format(time.RFC3339), !r.Entity.FirstSeen.IsZero())
	return row
}

// progressMode says how a command that works for long reports it on stderr:
// "" for none (-quiet, unless -v), "json" with -json, else "text". forced is
// what a drop-in decided for itself ("json" for its -json).
func progressMode(quiet, verbose, asJSON bool, forced string) string {
	switch {
	case forced != "":
		return forced
	case quiet && !verbose:
		return ""
	case asJSON:
		return "json"
	}
	return "text"
}

// stillWaiting names the subdomain sources that have not answered, for the
// progress line: a run held by one (crt.sh on a large domain) says so.
func stillWaiting() string {
	ws := subcol.Waiting()
	if len(ws) == 0 {
		return ""
	}
	var parts []string
	for i, w := range ws {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("%d more", len(ws)-3))
			break
		}
		p := fmt.Sprintf("%s (%s", w.Source, w.Longest.Round(time.Second))
		if w.Domains > 1 {
			p += fmt.Sprintf(", %d domains", w.Domains)
		}
		parts = append(parts, p+")")
	}
	return "; still waiting for " + strings.Join(parts, ", ") + " (-source-timeout bounds each source)"
}

// takeoverLine is a candidate as -silent prints it on stderr, one per line:
// [takeover] name -> cname (service, strength, status).
func takeoverLine(t takeoverRow) string {
	line := "[takeover] " + t.Host
	if t.Target != "" {
		line += " -> " + t.Target
	}
	return line + " (" + t.Service + ", " + t.Strength + ", " + t.Status + ")"
}

// takeoverRow is a name another party may take over, and why.
type takeoverRow struct {
	Host string `json:"host"`
	takeover.Finding
	at time.Time // when the answer that showed it was received
}

// takeovers are the names whose DNS answer (a CNAME to something gone) or
// front page (a service's page for a name nobody claimed) says another
// party may take them, one each, the strongest finding kept.
func takeovers(ents []types.Entity, obs []types.StoredObservation) []takeoverRow {
	keys := map[string]string{}
	for _, e := range ents {
		keys[e.ID] = e.Key
	}
	type finding struct {
		FQDN     string            `json:"fqdn"`
		URL      string            `json:"url"`
		CNAMEs   []string          `json:"cnames"`
		Takeover *takeover.Finding `json:"takeover"`
		Page     *takeover.Page    `json:"takeover_page"` // a provider's page, judged beside the host's CNAME
		at       time.Time
	}
	var found []finding
	chains := map[string][]string{} // host → its CNAME chain, from DNS
	for _, o := range obs {
		if o.Collector != "azhaq-dns" && o.Collector != "azhaq-http" {
			continue
		}
		var p finding
		if o.Collector == "azhaq-http" {
			row, err := httprow.ParseRow(o.Payload)
			if err != nil {
				continue
			}
			p = finding{URL: row.URL, Takeover: row.Takeover, Page: row.TakeoverPage}
		} else if json.Unmarshal(o.Payload, &p) != nil {
			continue
		}
		if p.FQDN == "" && p.URL == "" {
			p.FQDN = normalize.Hostname(keys[o.EntityID])
		}
		if len(p.CNAMEs) > 0 {
			chains[normalize.Hostname(p.FQDN)] = p.CNAMEs
		}
		if p.Takeover != nil || p.Page != nil {
			p.at = o.ObservedAt
			found = append(found, p)
		}
	}
	byHost := map[string]takeoverRow{}
	for _, p := range found {
		host := normalize.Hostname(p.FQDN)
		if host == "" {
			host = normalize.HostFromURL(p.URL)
		}
		var f takeover.Finding
		var v takeover.Finding
		var held bool
		if p.Page != nil {
			v, held = p.Page.Beside(chains[host])
		}
		if held {
			// The provider's own page beside a CNAME to it, with the status and
			// headers its template names.
			f = v
		} else if p.Takeover == nil {
			continue
		} else if f = p.Takeover.Settled(); f.Strength == "page" {
			// A service's page, judged again by where DNS says the name
			// points: to that service, strong; elsewhere, nothing.
			if chain := chains[host]; len(chain) > 0 {
				var ok bool
				if f, ok = takeover.ByPage(chain, []byte(pageWords(f))); !ok {
					continue
				}
			}
		}
		if old, ok := byHost[host]; ok && old.Strength == "strong" {
			continue
		}
		byHost[host] = takeoverRow{Host: host, Finding: f, at: p.at}
	}
	out := make([]takeoverRow, 0, len(byHost))
	for _, t := range byHost {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// pageWords is the quoted page text a page finding rests on, to judge
// again beside a CNAME chain.
func pageWords(f takeover.Finding) string {
	if i := strings.Index(f.Evidence, `"`); i >= 0 {
		if j := strings.Index(f.Evidence[i+1:], `"`); j >= 0 {
			return f.Evidence[i+1 : i+1+j]
		}
	}
	return ""
}

// partialShots says a screenshot was taken before its page was loaded. A
// picture that is partial only because the scope blocked assets of other
// hosts is not one: the scope is the user's, and the row and a note say so.
// shotFiles are the screenshot files (and their saved HTML) this run wrote:
// the screenshots it observed since it started, not an earlier run's of the
// same workspace.
func shotFiles(obs []types.StoredObservation, since time.Time) []string {
	var out []string
	for _, o := range obs {
		if o.Collector != "azhaq-shots" || o.Kind != "screenshot" || o.ObservedAt.Before(since) {
			continue
		}
		var p struct {
			File     string `json:"file"`
			HTMLFile string `json:"html_file"`
		}
		if json.Unmarshal(o.Payload, &p) == nil {
			for _, f := range []string{p.File, p.HTMLFile} {
				if f != "" {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func partialShots(obs []types.StoredObservation) bool {
	for _, o := range obs {
		if o.Collector != "azhaq-shots" || o.Kind != "screenshot" {
			continue
		}
		var p struct {
			Partial  bool
			Unloaded int
			Blocked  int
		}
		if json.Unmarshal(o.Payload, &p) == nil && (p.Unloaded > 0 || p.Partial && p.Blocked == 0) {
			return true
		}
	}
	return false
}

// interactNotes say what -interact did: the clicks made, the candidates
// not clicked (downloads, mail and phone links), the routes found and the
// writes the clicks would have sent.
func interactNotes(obs []types.StoredObservation, rows []engine.MapEntry) []string {
	var pages, clicks, skipped, writes int
	threw := ""
	for _, o := range obs {
		if o.Kind != "interact" {
			continue
		}
		var p struct {
			Clicks, Skipped int
			Writes          int `json:"writes_mapped"`
			Threw           string
		}
		if json.Unmarshal(o.Payload, &p) != nil {
			continue
		}
		pages++
		clicks += p.Clicks
		skipped += p.Skipped
		writes += p.Writes
		if p.Clicks == 0 && threw == "" {
			threw = p.Threw
		}
	}
	if pages == 0 {
		return nil
	}
	routes, left := clickRoutes(obs, rows)
	note := fmt.Sprintf("-interact: %d clicks on %d pages found %d routes only a click named; %d downloads and mail or phone links not clicked; the %d writes the clicks tried were mapped, not sent", clicks, pages, routes, skipped, writes)
	if left > 0 {
		note += fmt.Sprintf("; %d more addresses the clicks reached are not counted: a route already listed (a trailing slash makes no other route) or the catch-all page", left)
	}
	if clicks == 0 {
		note += "; no button, link or menu showed on a page that had settled: it may draw them only after a slower answer than the page waits for, or need a sign-in (-login)"
		if threw != "" {
			note += "; a script of the page threw: " + threw
		}
	}
	return []string{note}
}

// pageFaultNotes say which pages Chrome rendered without their scripts: a
// script that failed, or that was answered with an HTML page (what an app
// server does for an address it cannot map, or a proxy that sends the
// origin the full address instead of the path), runs nothing, and the page
// draws no menu and calls no route.
func pageFaultNotes(obs []types.StoredObservation) []string {
	var pages, scripts int
	var first []string
	for _, o := range obs {
		if o.Kind != "pagefault" {
			continue
		}
		var p struct {
			Scripts []browser.ScriptFault
		}
		if json.Unmarshal(o.Payload, &p) != nil || len(p.Scripts) == 0 {
			continue
		}
		pages++
		scripts += len(p.Scripts)
		for _, s := range p.Scripts {
			if len(first) < 3 {
				first = append(first, s.URL+" "+s.Why)
			}
		}
	}
	if pages == 0 {
		return nil
	}
	return []string{fmt.Sprintf("-browser: %d scripts on %d pages did not load as JavaScript (%s), so those pages' apps could not start and Chrome saw none of their calls; ask a script by its address with curl, and through -proxy: a proxy must send the origin the path, not the full address", scripts, pages, strings.Join(first, "; "))}
}

// withoutCatchAll is the rows that did not answer with the page every
// unknown path gets, and the URLs not asked because that was the answer.
func withoutCatchAll(rows []engine.MapEntry, held map[string]bool) []engine.MapEntry {
	out := make([]engine.MapEntry, 0, len(rows))
	for _, r := range rows {
		if r.Entity.Type == types.TypeURL && (r.Coverage == "catchall" || r.Coverage == "skipped" && held[r.Entity.ID]) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// onceEach keeps the first of notes that say the same: two paths that reach
// one fact (a collector's note and the command's) say it once.
func onceEach(notes []string) []string {
	seen := make(map[string]bool, len(notes))
	out := notes[:0]
	for _, n := range notes {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// notAsked is the ports a limit left unasked, counted from the rows of the
// scans it stopped (portcol.NotAsked).
type notAsked struct {
	Addresses int    `json:"addresses"`
	Ports     int    `json:"ports"`
	Resume    string `json:"resume"`
}

func (n notAsked) line() string {
	addrs := fmt.Sprintf("%d addresses", n.Addresses)
	if n.Addresses == 1 {
		addrs = "1 address"
	}
	return fmt.Sprintf("stopped: %s of %s not asked; %s asks them", plural(n.Ports, "port"), addrs, n.Resume)
}

// scriptCapStop says what a page's caps left unread, for the summary's
// stopped line with -fail-on-capped; "" when they left nothing.
func scriptCapStop(obs []types.StoredObservation) string {
	short, perPage := jscol.ShortOf(obs)
	if len(short) == 0 {
		return ""
	}
	var what []string
	pages := 0
	for _, s := range short {
		what = append(what, fmt.Sprintf("%d %s (limit %d)", s.Left, s.What, s.Limit))
		pages = max(pages, s.Pages)
	}
	page := "1 page"
	if pages > 1 {
		page = fmt.Sprintf("%d pages", pages)
	}
	return fmt.Sprintf("-max-scripts %d reached on %s, left unread: %s (a larger -max-scripts reads them)", perPage, page, strings.Join(what, ", "))
}

// heldKeys names each kind of lookup the scope holds in lookups_held.
var heldKeys = map[string]string{egress.HeldName: "names", egress.HeldReverse: "reverse_names", egress.HeldTarget: "cname_targets",
	egress.HeldZone: "wildcard_zones", egress.HeldRedirect: "redirects"}

// noteHeldLookups fills lookups_held from what the scope held, and says the
// kinds no other note says: a name, a reverse name and a redirect hop. The
// CNAME targets and the wildcard zones have notes of their own (dnsr).
func (r *report) noteHeldLookups() {
	counts, samples := egress.Held()
	r.LookupsHeld = nil
	for _, kind := range egress.HeldKinds {
		n := counts[kind]
		if n == 0 {
			continue
		}
		if r.LookupsHeld == nil {
			r.LookupsHeld = map[string]int{}
		}
		r.LookupsHeld[heldKeys[kind]] = n
		at := strings.Join(samples[kind], ", ")
		switch kind {
		case egress.HeldName:
			r.Notes = append(r.Notes, fmt.Sprintf("not asked: %s about names outside the scope (%s): a name outside -allow or -scope is never looked up, a record's target included (the name servers of a name in scope are); add it to -allow to ask it",
				plural(n, "question"), at))
		case egress.HeldReverse:
			r.Notes = append(r.Notes, fmt.Sprintf("not asked: %s about the reverse name of an address outside the scope (%s): add the address to -allow to ask it",
				plural(n, "question"), at))
		case egress.HeldRedirect:
			r.Notes = append(r.Notes, fmt.Sprintf("not followed: %s to a host outside the scope (%s): the redirect is recorded with its Location and the host is not requested or looked up; add the host to -allow to follow it",
				plural(n, "redirect"), at))
		}
	}
}
