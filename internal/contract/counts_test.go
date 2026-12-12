package contract

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A summary says nothing that cannot be derived from the rows and the
// ledger: the counts of crawl and run add up to the rows they printed and
// stored, and what a rule left out is a number, never a gap.

var leftOutNote = []*regexp.Regexp{
	regexp.MustCompile(`(\d+) hints? and (\d+) named URLs? (?:was|were) left out of the list`),
	regexp.MustCompile(`(\d+) rows? (?:was|were) left out of the list by the default extension list`),
	regexp.MustCompile(`(\d+) rows? (?:was|were) left out of the list by -em, -ef, -mr or -fr`),
	regexp.MustCompile(`(\d+) rows? (?:was|were) left out of the list: a route with a parameter`),
}

// leftOutOfList is how many URL rows the notes say the list does not hold.
func leftOutOfList(notes []string) int {
	n := 0
	for _, note := range notes {
		for _, re := range leftOutNote {
			if m := re.FindStringSubmatch(note); m != nil {
				for _, d := range m[1:] {
					k, _ := strconv.Atoi(d)
					n += k
				}
			}
		}
	}
	return n
}

func TestCrawlCountsAddUpToTheRows(t *testing.T) {
	for _, c := range []struct {
		name  string
		known string
		flags []string
		all   bool // every URL row is printed: -hints and -assets
	}{
		{"default", "", nil, false},
		{"-hints", "", []string{"-hints"}, false},
		{"-hints -assets", "", []string{"-hints", "-assets"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLabs(t)
			r := l.Cmd(append([]string{"crawl", "-u", l.Site.URL, "-d", "3"}, c.flags...)...)
			s := r.Summary
			rows := len(r.Rows(t))
			v := newInv(t, c.known)
			v.Equal("results, against the rows printed", int64(s.Results), int64(rows))
			byClass := s.Counts["observed routes"] + s.Counts["linked routes"] + s.Counts["hint routes"] + s.Counts["named strings"]
			byRequest := s.Counts["requested"] + s.Counts["not requested"] + s.Counts["templates"]
			v.Equal("observed + linked + hint + named routes, against requested + not requested + templates", int64(byClass), int64(byRequest))
			// The rows the list left out are counted where the notes say them.
			v.Equal("the rows printed and the rows the notes say were left out, against the URL rows counted by class",
				int64(rows+leftOutOfList(s.Notes)), int64(byClass))
			if c.all {
				v.Equal("with every row listed, results against the URL rows counted", int64(s.Results), int64(byClass))
			}
			v.Done()
		})
	}
}

func TestRunCountsAddUpToTheRows(t *testing.T) {
	for _, c := range []struct {
		name  string
		spa   bool
		flags []string
	}{
		{"templated pages", false, nil},
		{"-no-catchall", true, []string{"-no-catchall"}},
		{"-deny-path", false, []string{"-deny-path", "^/item/1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLabs(t)
			if c.spa {
				l.Site.SetSPA()
			}
			r := l.Cmd(append([]string{"run", "-url", l.Site.URL, "-allow", l.Allow(), "-sources", "none", "-db", "w.db"}, c.flags...)...)
			s := r.Summary
			var sum int
			for _, n := range s.Counts {
				sum += n
			}
			t.Run("counts add up to stored", func(t *testing.T) {
				v := newInv(t, "")
				v.Equal("the counts' sum, against stored", int64(sum), int64(s.Stored))
				v.Done()
			})
			t.Run("results are the rows printed", func(t *testing.T) {
				v := newInv(t, "")
				v.Equal("results, against the rows printed", int64(s.Results), int64(len(r.Rows(t))))
				v.Done()
			})
			t.Run("results + folded + left_out = stored", func(t *testing.T) {
				v := newInv(t, "")
				if s.Folded == nil {
					v.Errorf("the JSON summary has no folded: results %d + left_out %d does not give stored %d without the docs", s.Results, s.LeftOut, s.Stored)
				} else {
					v.Equal(fmt.Sprintf("results %d + folded %d + left_out %d, against stored", s.Results, *s.Folded, s.LeftOut), int64(s.Results+*s.Folded+s.LeftOut), int64(s.Stored))
				}
				v.Done()
			})
			t.Run("each count is what query lists", func(t *testing.T) {
				v := newInv(t, "")
				// query's own summary says `stored`: the rows a template folds are in it.
				for key, filter := range map[string][]string{
					"catchall":  {"-type", "URL", "-coverage", "catchall"},
					"auth":      {"-type", "URL", "-role", "auth"},
					"scripts":   {"-type", "URL", "-role", "script"},
					"assets":    {"-type", "URL", "-role", "asset"},
					"addresses": {"-type", "IPAddress"},
					"pages":     {"-type", "URL", "-role", "page,app"},
				} {
					if key != "catchall" && key != "addresses" {
						filter = append(filter, anyCoverage...) // the other URL keys are the rows that are not catch-all or skipped
					}
					q := RunRaw(t, l.Dir, nil, append([]string{"query", "-db", "w.db", "-json"}, filter...)...)
					v.Equal(fmt.Sprintf("counts[%q], against the rows azhaq query %v lists", key, filter), int64(s.Counts[key]), int64(q.Summary.Stored))
				}
				v.Done()
			})
		})
	}
}

// -stream prints one found line per map row, ports included: the keys of the
// found lines are the keys of the rows, each once. (URLs the map folds into a
// template are left out of the comparison: their lines are the rows folded.)
func TestRunStreamFoundLinesAreMapRows(t *testing.T) {
	l := newLabs(t)
	l.Ports = newPortLab(t)
	r := l.Cmd("run", "-url", l.Site.URL, "-ports", l.Ports.List(), "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-depth", "0", "-stream", "-db", "w.db")
	found := map[string]int{}
	named := map[string]int{}
	rows := map[string]bool{}
	for _, row := range r.Rows(t) {
		key, _ := row["key"].(string)
		switch row["type"] {
		case "found":
			// A listener named or proved is hunt's row, keyed as hunt keys
			// it: it is checked against hunt in cmd/azhaq, not the map.
			if k, _ := row["kind"].(string); k == "identified" || k == "finding" {
				named[fmt.Sprint(k, " ", key, " ", row["product"], " ", row["version"], " ", row["label"])]++
				continue
			}
			found[key]++
		case "summary":
		default:
			rows[key] = true
		}
	}
	v := newInv(t, "")
	ports := 0
	for key, n := range found {
		if strings.HasPrefix(key, "http") && !rows[key] {
			continue
		}
		if n != 1 {
			v.Errorf("found key %q printed %d times", key, n)
		}
		if !rows[key] {
			v.Errorf("found key %q is no map row", key)
		}
		if strings.Contains(key, "/tcp") {
			ports++
		}
	}
	for key, n := range named {
		if n != 1 {
			v.Errorf("found line %q printed %d times", key, n)
		}
	}
	for key := range rows {
		if strings.Contains(key, "/tcp") && found[key] == 0 {
			v.Errorf("port row %q has no found line", key)
		}
	}
	if ports < 2 {
		v.Errorf("%d port lines for a lab with open ports: %v", ports, found)
	}
	v.Done()
}

// Every number a summary prints is a count of one thing a reader can list: the
// stored rows `azhaq query` gives for a filter, the lines of the ledger by class
// and kind, the rows the command printed, or a block of the same summary. A count
// of what no row or ledger line holds (the names a lookup dropped) says so in
// docs/OUTPUT.md. A count with no such mapping fails here, so a new number cannot
// be printed without saying what it counts.

// countEnv is what one command's counts are compared with.
type countEnv struct {
	t    *testing.T
	l    *Labs
	r    Result
	rows []map[string]any // the rows the command printed
	db   string
	file string // the ledger
	led  []ledgerLine
}

// qrows are the rows `azhaq query -json` lists for the filter.
func (e *countEnv) qrows(filter ...string) []map[string]any {
	e.t.Helper()
	q := RunRaw(e.t, e.l.Dir, nil, append([]string{"query", "-db", e.db, "-json"}, filter...)...)
	if !q.Has {
		e.t.Fatalf("query %v: no summary\n%s", filter, q.Stderr)
	}
	return q.Rows(e.t)
}

// q is how many stored rows query says its filter matches (`stored`: the
// rows a template folds are in it).
func (e *countEnv) q(filter ...string) int {
	e.t.Helper()
	q := RunRaw(e.t, e.l.Dir, nil, append([]string{"query", "-db", e.db, "-json"}, filter...)...)
	if !q.Has {
		e.t.Fatalf("query %v: no summary\n%s", filter, q.Stderr)
	}
	return q.Summary.Stored
}

// counted says what one printed count is the count of.
type counted struct {
	want func(e *countEnv) int
	// none: the count is of what no row or ledger line holds; this says what it counts instead.
	none string
}

func viaQuery(filter ...string) counted {
	return counted{want: func(e *countEnv) int { return e.q(filter...) }}
}

// viaRows counts the rows the command printed that pred holds for.
func viaRows(pred func(map[string]any) bool) counted {
	return counted{want: func(e *countEnv) int {
		n := 0
		for _, row := range e.rows {
			if pred(row) {
				n++
			}
		}
		return n
	}}
}

func allRows() counted { return viaRows(func(map[string]any) bool { return true }) }

func none(why string) counted { return counted{none: why} }

// viaQueryRows counts the rows of a query that pred holds for.
func viaQueryRows(pred func(map[string]any) bool, filter ...string) counted {
	return counted{want: func(e *countEnv) int {
		n := 0
		for _, row := range e.qrows(filter...) {
			if pred(row) {
				n++
			}
		}
		return n
	}}
}

// minus is a count less others.
func minus(a counted, rest ...counted) counted {
	return counted{want: func(e *countEnv) int {
		n := a.want(e)
		for _, c := range rest {
			n -= c.want(e)
		}
		return n
	}}
}

func rowField(k, v string) func(map[string]any) bool {
	return func(m map[string]any) bool { return rowStr(m, k) == v }
}

var anyCoverage = []string{"-coverage", "visited,error,gone,hint,capped"}

func urlRole(roles string) counted {
	return viaQuery(append([]string{"-type", "URL", "-role", roles}, anyCoverage...)...)
}

// runCounts maps the keys of a run's counts to the rows they count (docs/OUTPUT.md, Run counts).
func runCounts() map[string]counted {
	portState := func(open bool) counted {
		return viaQueryRows(func(m map[string]any) bool { return (rowStr(m, "state") == "open|filtered") != open }, "-type", "Port")
	}
	return map[string]counted{
		"pages": urlRole("page,app"), "api": urlRole("api"), "auth": urlRole("auth"), "forbidden": urlRole("forbidden"),
		"client routes": urlRole("client-route"), "websockets": urlRole("websocket"), "scripts": urlRole("script"),
		"assets": urlRole("asset"), "source maps": urlRole("sourcemap"), "manifests": urlRole("manifest"),
		"catchall": viaQuery("-type", "URL", "-coverage", "catchall"), "skipped": viaQuery("-type", "URL", "-coverage", "skipped"),
		"hostnames":          minus(viaQuery("-type", "Hostname"), viaQuery("-type", "Hostname", "-role", "dead"), viaQuery("-type", "Hostname", "-role", "wildcard")),
		"dead hostnames":     viaQuery("-type", "Hostname", "-role", "dead"),
		"wildcard hostnames": viaQuery("-type", "Hostname", "-role", "wildcard"),
		"ports":              portState(true), "open|filtered ports": portState(false),
		"addresses": viaQuery("-type", "IPAddress"), "domains": viaQuery("-type", "Domain"),
		"prefixes": viaQuery("-type", "Prefix"), "organizations": viaQuery("-type", "Organization"),
	}
}

// crawlCounts maps the keys of a crawl's counts. The crawl lists every URL
// row here (-hints -assets), so each coverage is the rows query lists.
func crawlCounts() map[string]counted {
	m := map[string]counted{}
	for _, cov := range []string{"visited", "catchall", "error", "gone", "hint", "skipped", "capped"} {
		m[cov] = viaQuery("-type", "URL", "-coverage", cov)
	}
	asked := func(cov ...string) counted { return viaQuery("-type", "URL", "-coverage", strings.Join(cov, ",")) }
	template := viaRows(func(row map[string]any) bool { return strings.Contains(rowStr(row, "url"), "{") })
	m["requested"] = asked("visited", "gone", "catchall", "error")
	m["answered"] = asked("visited", "gone", "catchall")
	m["templates"] = template
	m["not requested"] = minus(viaQuery("-type", "URL"), m["requested"], template)
	m["assets"] = urlRole("asset,sourcemap,manifest")
	// query has no class: the rows crawl prints say it, and together they are every URL row.
	for key, class := range map[string]string{"observed routes": "observed", "linked routes": "linked", "hint routes": "hint", "named strings": "named"} {
		m[key] = viaRows(rowField("class", class))
	}
	// Where a row's URL comes from is a field of the rows crawl prints, one word each, and none for a row no word places.
	for key, word := range map[string]string{"from_given": "given", "from_answered": "answered", "from_linked": "linked", "from_script": "named-by-script", "from_archive": "archived", "from_none": ""} {
		m[key] = viaRows(rowField("provenance", word))
	}
	why := "URL rows that are in the map and left out of the list: query lists them, the list does not"
	m["left out as not URLs"], m["left out by the extension list"], m["left out by -em, -ef, -mr, -fr"] = none(why), none(why), none(why)
	m["rejected strings"] = none("strings read from scripts and pages and kept out of the URLs: `-rejected` lists them, no map row holds them")
	return m
}

func countCases() []struct {
	name, ledger, db string
	cmd              func(l *Labs) []string
	results          counted
	keys             map[string]counted
} {
	type c = struct {
		name, ledger, db string
		cmd              func(l *Labs) []string
		results          counted
		keys             map[string]counted
	}
	words := "admin\nbackup\nabout\nnope\nold\nrobots.txt\n"
	return []c{
		{name: "run", ledger: "w.db.ledger.jsonl", db: "w.db", results: allRows(), keys: runCounts(),
			cmd: func(l *Labs) []string {
				l.Ports = newPortLab(l.T)
				return []string{"run", "-url", l.Site.URL, "-ports", l.Ports.List(), "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-db", "w.db"}
			}},
		{name: "crawl", ledger: "c.jsonl", db: "c.db", results: allRows(), keys: crawlCounts(),
			cmd: func(l *Labs) []string {
				return []string{"crawl", "-u", l.Site.URL, "-d", "3", "-hints", "-assets", "-ledger", "c.jsonl", "-db", "c.db"}
			}},
		{name: "dirs", ledger: "d.jsonl", db: "d.db", results: viaQuery("-type", "URL", "-coverage", "visited"),
			cmd: func(l *Labs) []string {
				return []string{"dirs", "-u", l.Site.URL, "-w", l.File("words.txt", words), "-ledger", "d.jsonl", "-db", "d.db"}
			}},
		{name: "params", ledger: "p.jsonl", db: "p.db",
			results: viaQueryRows(func(m map[string]any) bool { return m["params"] != nil }, "-type", "URL"),
			keys:    map[string]counted{"parameters found": {want: paramNames}},
			cmd: func(l *Labs) []string {
				return []string{"params", "-u", paramServer(l.T) + "/search", "-w", l.File("pw.txt", paramWords()), "-rate", "0", "-ledger", "p.jsonl", "-db", "p.db"}
			}},
		// A URL with a query: its stored row lists the name the URL gave and the ones the
		// search found on its path, the same as the printed rows.
		{name: "params, a name given in the URL", ledger: "p.jsonl", db: "p.db",
			results: viaQueryRows(func(m map[string]any) bool { return m["params"] != nil }, "-type", "URL"),
			keys: map[string]counted{
				"parameters found": {want: func(e *countEnv) int { return paramNames(e) - given(e) }},
				"given in the URL": {want: given},
			},
			cmd: func(l *Labs) []string {
				return []string{"params", "-u", paramServer(l.T) + "/search?q=apple", "-w", l.File("pw.txt", paramWords()), "-rate", "0", "-ledger", "p.jsonl", "-db", "p.db"}
			}},
		{name: "subs", ledger: "s.jsonl", db: "s.db", results: viaQuery("-type", "Hostname"),
			keys: map[string]counted{
				"DNS-confirmed":         viaRows(func(m map[string]any) bool { return rowStr(m, "tier") == "dns" || rowStr(m, "tier") == "http" }),
				"private answers":       viaRows(func(m map[string]any) bool { return m["private_answer"] == true }),
				"found by guessing":     viaRows(func(m map[string]any) bool { return rowStr(m, "source") == "dns-brute" }),
				"sources asked":         {want: func(e *countEnv) int { return sourcesOf(e).Asked }},
				"sources answered":      {want: func(e *countEnv) int { return sourcesOf(e).Answered }},
				"sources failed":        {want: func(e *countEnv) int { return sourcesOf(e).Failed }},
				"off-by-default failed": none("sources the run did not rely on that failed: the `sources` block names them"),
				"from sources":          none("names the sources gave, stored or not: the `count:` note adds them up to the names printed"),
				"raw candidates":        none("names the sources gave, less the domain itself: a tier of the `tiers:` note"),
				"collected":             none("names the sources gave before DNS: the `count:` note adds them up to the names printed"),
				"resolved from sources": none("names from the sources that DNS answered for: the `count:` note adds them up to the names printed"),
				"asked by guessing":     none("words asked in DNS: the ledger holds the queries, not the words"),
				"did not resolve":       none("names a lookup dropped: no row or ledger line holds them"),
			},
			cmd: func(l *Labs) []string {
				l.Resolver = newResolver(l.T, "lab.test", "www", "api")
				return []string{"subs", "-d", "lab.test", "-sources", "none", "-w", l.File("sw.txt", "www\napi\nnope\nfoo\n"), "-live", "-resolvers", l.Resolver.Addr,
					"-no-history", "-ledger", "s.jsonl", "-db", "s.db"}
			}},
		{name: "urls", ledger: "u.jsonl", db: "u.db", results: viaQuery("-type", "URL"),
			keys: map[string]counted{
				"static files listed": urlRole("asset"),
				"duplicates":          {want: func(e *countEnv) int { return recordsOf(e, func(r recordCounts) int { return r.Duplicates }) }},
				"dropped as junk":     {want: func(e *countEnv) int { return recordsOf(e, func(r recordCounts) int { return r.Junk }) }},
			},
			cmd: func(l *Labs) []string {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("page") != "0" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					fmt.Fprint(w, `[["original"],["http://example.org/a?x=1"],["http://example.org/a?x=1"],["http://example.org/b"],["http://example.org/logo.png"],["http://example.org/x/%3Cscript%3Ealert(1)%3C/script%3E"]]`)
				}))
				l.T.Cleanup(srv.Close)
				return []string{"urls", "-d", "example.org", "-urls-pause", "0", "-providers", "wayback", "-archive", "wayback=" + srv.URL + "/wayback", "-ledger", "u.jsonl", "-db", "u.db"}
			}},
		{name: "ports", ledger: "o.jsonl", db: "o.db", results: viaQuery("-type", "Port"), keys: portsCounts(),
			cmd: func(l *Labs) []string {
				l.Ports = newPortLab(l.T)
				l.UDP = listenUDP(l.T, l.Ports.Wire)
				return []string{"ports", "-host", "127.0.0.1", "-p", l.Ports.List(), "-pu", portOf(l.UDP), "-allow", "127.0.0.1", "-ledger", "o.jsonl", "-db", "o.db"}
			}},
		{name: "ports, one closed UDP port and no TCP", ledger: "o.jsonl", db: "o.db", results: viaQuery("-type", "Port"), keys: portsCounts(),
			cmd: func(l *Labs) []string {
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				must(l.T, err)
				port := portOf(pc.LocalAddr().String())
				pc.Close()
				return []string{"ports", "-host", "127.0.0.1", "-p", "none", "-pu", port, "-detect", "none", "-allow", "127.0.0.1", "-ledger", "o.jsonl", "-db", "o.db"}
			}},
	}
}

type recordCounts = struct {
	Read       int `json:"read"`
	Kept       int `json:"kept"`
	Duplicates int `json:"duplicates"`
	Junk       int `json:"junk"`
	Outside    int `json:"outside"`
}

// recordsOf sums a field of the archives' records block of the summary.
func recordsOf(e *countEnv, pick func(recordCounts) int) int {
	n := 0
	if e.r.Summary.Sources != nil {
		for _, rec := range e.r.Summary.Sources.Records {
			n += pick(rec)
		}
	}
	return n
}

func sourcesOf(e *countEnv) (s struct{ Asked, Answered, Failed int }) {
	if e.r.Summary.Sources != nil {
		s.Asked, s.Answered, s.Failed = e.r.Summary.Sources.Asked, e.r.Summary.Sources.Answered, e.r.Summary.Sources.Failed
	}
	return s
}

// paramNames is every name the stored URL rows list: the ones found and the ones the URL gave.
func paramNames(e *countEnv) int {
	n := 0
	for _, row := range e.qrows("-type", "URL") {
		if ps, ok := row["params"].([]any); ok {
			n += len(ps)
		}
	}
	return n
}

// paramServer is a page that reads `q` and `zebra`: the search finds `zebra`.
func paramServer(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := "<html>" + strings.Repeat("all products ", 500)
		if r.URL.Query().Has("q") {
			body = "<html>" + strings.Repeat("a ", 100)
		}
		if r.URL.Query().Has("zebra") {
			body += strings.Repeat(" zebra stripes", 80)
		}
		fmt.Fprint(w, body+"</html>")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func paramWords() string {
	list := "zebra\n"
	for i := range 60 {
		list += fmt.Sprintf("noise%d\n", i)
	}
	return list
}

// given is the names of the printed rows that the URL gave.
func given(e *countEnv) int {
	n := 0
	for _, row := range e.rows {
		if gs, ok := row["given"].([]any); ok {
			n += len(gs)
		}
	}
	return n
}

func portsCounts() map[string]counted {
	state := func(s string) counted {
		return viaQueryRows(func(m map[string]any) bool { return rowStr(m, "state") == s }, "-type", "Port")
	}
	return map[string]counted{
		"open": state("open"), "open|filtered": state("open|filtered"),
		// The addresses a connect or a datagram went to: the lines of the ledger.
		"addresses": {want: func(e *countEnv) int {
			hosts := map[string]bool{}
			for _, l := range e.led {
				if l.toTarget() && (l.Kind == "tcp" || l.Kind == "udp") {
					hosts[l.Host] = true
				}
			}
			return len(hosts)
		}},
		"advisory leads":  {want: func(e *countEnv) int { return len(e.r.Summary.Advisories) }},
		"verify results":  {want: func(e *countEnv) int { return len(e.r.Summary.Verify) }},
		"declined":        none("verifications the run did not make, and why: the `verify` block of the summary says each"),
		"did not resolve": none("host names that gave no address: no row or ledger line holds them"),
	}
}

// ledgerCountsMatch checks the summary's numbers of requests against what the
// ledger lists for the run, by class and kind, and against the ledger's own summary.
func ledgerCountsMatch(v *Inv, e *countEnv) {
	s := e.r.Summary
	sent := ledgerSent(e.led)
	v.Equal("requests, against the ledger's lines to targets and the -proxy, probes left out", s.Requests, int64(sent.N))
	var tcp, udp, probes, dns, httpNew int64
	for _, l := range e.led {
		switch {
		case l.Kind == "probe" && (l.Class == "" || l.Class == "target"):
			probes++
		case l.Class == "dns":
			dns++
		case l.toTarget() && l.Kind == "tcp":
			tcp++
		case l.toTarget() && l.Kind == "udp":
			udp++
		}
		if l.toTarget() && l.Kind == "http" && l.Class != "proxy" && l.Conn == "new" {
			httpNew++
		}
	}
	v.Equal("connections, against the ledger's tcp lines to targets", s.Connections, tcp)
	v.Equal("datagrams, against the ledger's udp lines to targets", s.Datagrams, udp)
	v.Equal("probes, against the ledger's probe lines", s.Probes, probes)
	v.Equal("dns_queries, against the ledger's lines to resolvers", s.DNSQueries, dns)
	v.Equal("http_connections, against the ledger's http lines to targets that say conn new", s.HTTPConns, httpNew)
	// The ledger's own summary gives the same requests, and its `target` count is those and the probes.
	out := RunRaw(e.t, e.l.Dir, nil, "ledger", "-summary", e.file, "-json")
	var led struct {
		Requests int            `json:"requests"`
		Probes   int            `json:"probes"`
		Classes  map[string]int `json:"classes"`
	}
	if err := json.Unmarshal([]byte(out.Stdout), &led); err != nil {
		v.Errorf("ledger -summary -json: %v: %q", err, out.Stdout)
		return
	}
	v.Equal("requests, against ledger -summary's requests", s.Requests, int64(led.Requests))
	v.Equal("probes, against ledger -summary's probes", s.Probes, int64(led.Probes))
	v.Equal("requests + probes, against ledger -summary's target and proxy lines", s.Requests+s.Probes, int64(led.Classes["target"]+led.Classes["proxy"]))
	// The note says the same split.
	re := regexp.MustCompile(`: (\d+) to targets \((\d+) web requests?, (\d+) connections?(?:, (\d+) UDP datagrams?)?`)
	for _, n := range s.Notes {
		if m := re.FindStringSubmatch(n); m != nil {
			atoi := func(x string) int64 { k, _ := strconv.Atoi(x); return int64(k) }
			v.Equal("the ledger note's lines to targets, against requests", atoi(m[1]), s.Requests)
			v.Equal("the ledger note's web requests, against requests less connections and datagrams", atoi(m[2]), s.Requests-s.Connections-s.Datagrams)
			v.Equal("the ledger note's connections, against connections", atoi(m[3]), s.Connections)
			v.Equal("the ledger note's UDP datagrams, against datagrams", atoi(m[4]), s.Datagrams)
		}
		if strings.Contains(n, "the summary counts") {
			v.Errorf("a note says the summary and the ledger differ: %s", n)
		}
	}
}

// outputDocCounts is the part of docs/OUTPUT.md that says what each printed count is.
func outputDocCounts(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(moduleRoot(), "docs", "OUTPUT.md"))
	must(t, err)
	doc := string(raw)
	// The run counts, and the section that says what each other count is of.
	i, j := strings.Index(doc, "### Run counts"), strings.Index(doc, "### takeover")
	if i < 0 || j < i || !strings.Contains(doc[i:j], "### What each count is of") {
		t.Fatal("docs/OUTPUT.md has no section `What each count is of` after `Run counts`")
	}
	return doc[i:j]
}

func TestEveryPrintedCountMapsToARowOrLedgerCount(t *testing.T) {
	section := outputDocCounts(t)
	for _, c := range countCases() {
		t.Run(c.name, func(t *testing.T) {
			l := newLabs(t)
			r := l.Cmd(c.cmd(l)...)
			e := &countEnv{t: t, l: l, r: r, rows: r.Rows(t), db: c.db, file: filepath.Join(l.Dir, c.ledger)}
			e.led = readLedger(t, e.file)
			t.Logf("results %d, counts %v, requests %d (connections %d, datagrams %d, http_connections %d), stored by query %d", r.Summary.Results, r.Summary.Counts, r.Summary.Requests, r.Summary.Connections, r.Summary.Datagrams, r.Summary.HTTPConns, e.q())
			v := newInv(t, "")
			ledgerCountsMatch(v, e)
			if c.results.want != nil {
				v.Equal("results, against the rows it is the count of", int64(r.Summary.Results), int64(c.results.want(e)))
			}
			for _, key := range slices.Sorted(maps.Keys(r.Summary.Counts)) {
				n := r.Summary.Counts[key]
				m, ok := c.keys[key]
				switch {
				case !ok:
					v.Errorf("counts[%q] = %d has no query, ledger or printed-row count: map it in internal/contract/counts_test.go and say what it counts in docs/OUTPUT.md", key, n)
					continue
				case !strings.Contains(section, "`"+key+"`"):
					v.Errorf("counts[%q] is not named in `Run counts` or `What each count is of` of docs/OUTPUT.md", key)
				}
				if m.want != nil {
					v.Equal(fmt.Sprintf("counts[%q], against the rows or ledger lines it is the count of", key), int64(n), int64(m.want(e)))
				}
			}
			if c.name == "crawl" {
				s := r.Summary.Counts
				v.Equal("observed + linked + hint + named routes, against every URL row query lists",
					int64(s["observed routes"]+s["linked routes"]+s["hint routes"]+s["named strings"]), int64(e.q("-type", "URL")))
				v.Equal("the from_* counts, against every URL row query lists",
					int64(s["from_given"]+s["from_answered"]+s["from_linked"]+s["from_script"]+s["from_archive"]+s["from_none"]), int64(e.q("-type", "URL")))
				v.Equal("stored, against every URL row query lists", int64(r.Summary.Stored), int64(e.q("-type", "URL")))
			}
			v.Done()
		})
	}
}

// `ports` with only a UDP port prints "N requests": its datagrams are requests
// (the summary's `requests` is every request, connection and datagram sent to
// targets), and the head line says what is in them.
func TestPortsRequestsOfAUDPOnlyScanAreItsDatagrams(t *testing.T) {
	l := newLabs(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(t, err)
	port := portOf(pc.LocalAddr().String())
	pc.Close()
	r := RunRaw(t, l.Dir, nil, "ports", "-host", "127.0.0.1", "-p", "none", "-pu", port, "-detect", "none", "-allow", "127.0.0.1")
	head := strings.SplitN(r.Stderr, "\n", 2)[0]
	note := regexp.MustCompile(`(\d+) to targets \((\d+) web requests?, (\d+) connections?, (\d+) UDP datagrams?`).FindStringSubmatch(r.Stderr)
	req := regexp.MustCompile(`(\d+) requests? \(([^)]*)\)`).FindStringSubmatch(head)
	if note == nil || req == nil {
		t.Fatalf("the head line names no composition of its requests, or the ledger note is missing:\n%s", r.Stderr)
	}
	if req[1] != note[1] || note[2] != "0" || !strings.Contains(req[2], note[4]+" UDP datagram") {
		t.Errorf("the head line says %q, the ledger note %q: the requests are %s datagrams", head, note[0], note[4])
	}
}
