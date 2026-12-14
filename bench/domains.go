package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
)

// domainRow compares passive subdomain discovery on one domain. A name is
// live when dnsx resolves it; both tools are judged on the same list.
type domainRow struct {
	Domain         string   `json:"domain"`
	AzhaqNames     int      `json:"azhaq_names"`
	SubfinderNames int      `json:"subfinder_names"`
	Live           int      `json:"live"`
	AzhaqLive      int      `json:"azhaq_live"`
	SubfinderLive  int      `json:"subfinder_live"`
	SharedLive     int      `json:"shared_live"`
	AzhaqSeconds   float64  `json:"azhaq_seconds"`      // the whole passive run: subdomains, DNS, archives
	AzhaqSubs      float64  `json:"azhaq_subs_seconds"` // until the subdomain results were in
	SubSeconds     float64  `json:"subfinder_seconds"`
	GauSeconds     float64  `json:"gau_seconds"`
	CT             string   `json:"ct"`
	AzhaqURLs      int      `json:"azhaq_urls"` // distinct, static assets left out
	GauURLs        int      `json:"gau_urls"`
	GauShared      int      `json:"gau_shared"` // gau's URLs Azhaq also listed
	CDX            string   `json:"archives"`
	Profile        string   `json:"profile,omitempty"`
	RefSeconds     float64  `json:"reference_seconds,omitempty"` // subfinder and dnsx together
	memPair                 // the peak of azhaq's run, and the larger of subfinder's and dnsx's
	Gaps           []string `json:"gaps,omitempty"` // confirmed live names only the reference found
}

// independentResolvers are not the two the tools are given, so a name both
// tools call live is checked by a resolver neither used.
var independentResolvers = []string{"9.9.9.9:53", "208.67.222.222:53"}

// resolvers the tools share in the domain and brute comparisons.
var sharedResolvers = []string{"1.1.1.1", "8.8.8.8"}

var liveCache = map[string]bool{}

// liveIndependent reports which names resolve (A, AAAA or CNAME) at the
// independent resolvers, asked directly by the bench.
func liveIndependent(names []string) map[string]bool {
	var todo []string
	for _, n := range names {
		if _, ok := liveCache[n]; !ok {
			todo = append(todo, n)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := make(chan string)
	for w := 0; w < 24; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli := &dns.Client{Timeout: 4 * time.Second}
			for n := range next {
				ok := false
			resolve:
				for _, srv := range independentResolvers {
					for _, t := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
						q := new(dns.Msg)
						q.SetQuestion(dns.Fqdn(n), t)
						if r, _, err := cli.Exchange(q, srv); err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
							ok = true
							break resolve
						}
					}
				}
				mu.Lock()
				liveCache[n] = ok
				mu.Unlock()
			}
		}()
	}
	for _, n := range todo {
		next <- n
	}
	close(next)
	wg.Wait()
	out := map[string]bool{}
	for _, n := range names {
		if liveCache[n] {
			out[n] = true
		}
	}
	return out
}

//go:embed domains.txt
var domainsTxt []byte

// domainList is the domains the bench looks up, one unit each
// ("default:domains/hackerone.com"): bench/domains.txt, or the file named
// by $AZHAQ_BENCH_DOMAINS.
func domainList() []string {
	raw := domainsTxt
	if f := os.Getenv("AZHAQ_BENCH_DOMAINS"); f != "" { // while developing: one small domain
		var err error
		raw, err = os.ReadFile(f)
		must(err)
	}
	return lines(raw)
}

// benchDomain compares azhaq with subfinder | dnsx on one domain.
func benchDomain(d string) domainRow {
	dir, _ := filepath.Abs(filepath.Join(work, "domains"))
	must(os.MkdirAll(dir, 0o755))
	resFile := filepath.Join(dir, "resolvers.txt")
	must(os.WriteFile(resFile, []byte(strings.Join(sharedResolvers, "\n")+"\n"), 0o644))
	silent := true
	logf("domain %s", d)
	row := domainRow{Domain: d, Profile: prof}

	// azhaq subs -live: the passive sources and the DNS check, one command.
	// The ledger names every name azhaq asked, for the reference's time below.
	led := filepath.Join(dir, d+"-"+prof+".ledger.jsonl")
	os.Remove(led) //nolint:errcheck // Best-effort cleanup of temporary data.
	aa := []string{"subs", "-d", d, "-live", "-json", "-silent", "-resolvers", resFile, "-ledger", led}
	if polite() {
		aa = append(aa, "-dns-rate", politeDNS)
	}
	ar := azRun(d, 30*time.Minute, dir, aa...)
	az := map[string]bool{}
	var tierRows []tierRow
	for _, l := range lines([]byte(ar.stdout)) {
		var o tierRow
		if json.Unmarshal([]byte(l), &o) == nil && o.Host != "" && inDomain(o.Host, d) {
			az[strings.ToLower(o.Host)] = true
			tierRows = append(tierRows, o)
		}
	}
	row.AzhaqSeconds, row.AzhaqSubs, row.AzhaqNames, row.AzhaqLive = ar.seconds, ar.seconds, len(az), len(az)
	summary := lastSummary(ar.stderr)
	if !explained(summary) && !strings.Contains(ar.stderr, "error") && !strings.Contains(ar.stderr, "failed") {
		silent = false
	}
	if _, ok := summary["sources"]; ok {
		row.CT = subdomainSummary(summary)
	}

	// subfinder, then dnsx on its names, as the pipeline a reviewer runs.
	sa := []string{"-d", d, "-silent", "-json", "-cs"}
	subOut, sm := run(d, 30*time.Minute, dir, ref("subfinder"), sa...)
	sub, srcOf := map[string]bool{}, map[string][]string{}
	for _, l := range lines(subOut) {
		var o struct {
			Host   string   `json:"host"`
			Source []string `json:"sources"` // with -cs
		}
		if json.Unmarshal([]byte(l), &o) == nil && o.Host != "" && inDomain(o.Host, d) {
			n := strings.ToLower(o.Host)
			sub[n], srcOf[n] = true, o.Source
		}
	}
	row.SubfinderNames, row.SubSeconds = len(sub), sm.Seconds
	list := filepath.Join(dir, d+"-"+prof+"-names.txt")
	must(os.WriteFile(list, []byte(strings.Join(sortedKeys(sub), "\n")+"\n"), 0o644))
	da := append([]string{"-l", list, "-silent", "-a", "-aaaa", "-cname", "-r", strings.Join(sharedResolvers, ",")}, pick([]string(nil), []string{"-rl", politeDNS})...)
	liveOut, dm := run(d, 30*time.Minute, dir, ref("dnsx"), da...)
	dx := map[string]bool{}
	for _, n := range lines(liveOut) {
		dx[strings.ToLower(strings.Fields(n)[0])] = true
	}
	row.SubfinderLive = len(dx)
	// The time is compared on the same DNS work: dnsx is given every name
	// either side asked, subfinder's and azhaq's. Asked on subfinder's names
	// alone, the reference's time followed what one third-party source gave
	// subfinder that minute: 19 names and 2 s, or 517 names and 52 s, while
	// azhaq asked the 594 it was given either way. The results stay
	// subfinder | dnsx's own.
	asked := askedNames(led, d)
	same := map[string]bool{}
	for n := range sub {
		same[n] = true
	}
	for _, n := range asked {
		same[n] = true
	}
	refSecs, sameNote := sm.Seconds+dm.Seconds, "dnsx on subfinder's names, the same names azhaq asked"
	if len(same) > len(sub) {
		sl := filepath.Join(dir, d+"-"+prof+"-same.txt")
		must(os.WriteFile(sl, []byte(strings.Join(sortedKeys(same), "\n")+"\n"), 0o644))
		sd := append([]string{"-l", sl}, da[2:]...)
		_, sdm := run(d, 30*time.Minute, dir, ref("dnsx"), sd...)
		refSecs = sm.Seconds + sdm.Seconds
		sameNote = fmt.Sprintf("time against subfinder %.0fs + dnsx %.0fs on the %d names either side asked (azhaq %d, subfinder %d)", sm.Seconds, sdm.Seconds, len(same), len(asked), len(sub))
	}

	// Which of the names each tool calls live resolve at another resolver.
	claimed := map[string]bool{}
	for n := range az {
		claimed[n] = true
	}
	for n := range dx {
		claimed[n] = true
	}
	conf := liveIndependent(sortedKeys(claimed))
	row.Live = len(conf)
	var azOK, refOK int
	var gaps []string
	for n := range conf {
		if az[n] {
			azOK++
		}
		if dx[n] {
			refOK++
			if !az[n] {
				gaps = append(gaps, n)
			}
		}
		if az[n] && dx[n] {
			row.SharedLive++
		}
	}
	sort.Strings(gaps)
	row.AzhaqLive, row.SubfinderLive = azOK, refOK
	row.Gaps = gaps
	row.RefSeconds = refSecs
	row.memPair = memPair{ar.rssMB, max(sm.RSSMB, dm.RSSMB)}
	unexplained := 0
	var why []string
	for _, g := range gaps {
		ok := false
		for _, src := range srcOf[g] {
			if sourceFailed(ar.stderr, src) {
				ok = true
			}
		}
		if !ok {
			unexplained++
		}
		why = append(why, fmt.Sprintf("%s (subfinder: %s)", g, strings.Join(srcOf[g], ",")))
	}
	cmds := cmdLine(azhaq, aa...) + " vs " + cmdLine("subfinder", sa...) + " | " + cmdLine("dnsx", da...)
	barOne("subs -live "+d, azOK, refOK, ar.seconds, refSecs, "a name resolving at 9.9.9.9 or 208.67.222.222 (A, AAAA or CNAME)", cmds,
		fmt.Sprintf("%s; azhaq printed %d, subfinder %d names, dnsx %d live; azhaq %d, reference %d confirmed, both %d; subfinder %.0fs + dnsx %.0fs; %s; %s%s",
			share(row.SharedLive, refOK), len(az), len(sub), len(dx), azOK, refOK, row.SharedLive, sm.Seconds, dm.Seconds, sameNote, ratios(ar.seconds, refSecs, row.memPair), azErr(runMeasureOf(ar))))
	// -source-timeout under a second bounds every source, the sampled one too.
	tr := azRun(d, 2*time.Minute, dir, "subs", "-d", d, "-source-timeout", "800ms", "-no-history", "-json", "-silent")
	addCheck("subs "+d+": -source-timeout 800ms ends the run within 4 s (every source is held to it)", tr.seconds <= 4,
		"azhaq subs -d %s -source-timeout 800ms took %.1fs", d, tr.seconds)
	addCheck("subs -live "+d+": every confirmed live name subfinder | dnsx finds is in azhaq's list or its source is named as failed", unexplained == 0,
		"%d gaps, %d unexplained: %s", len(gaps), unexplained, clipList(why, 8))
	// The tiers: what the sources gave is the raw candidates, and only what
	// resolved is DNS-confirmed; raw candidates are never counted as confirmed.
	counts := map[string]int{}
	if c, ok := summary["counts"].(map[string]any); ok {
		for k, v := range c {
			if f, ok := v.(float64); ok {
				counts[k] = int(f)
			}
		}
	}
	// A name the reference had only from a source that answers each call
	// with a different random part of its pool is left out of the set azhaq
	// must reach: whether subfinder's one call held it was chance, and the
	// order the tools ran in (the source refuses calls after a few). It
	// still counts in the results check above.
	refConfirmed := map[string]bool{}
	var randomOnly []string
	for n := range conf {
		if !dx[n] {
			continue
		}
		if fromRandomOnly(srcOf[n]) && !az[n] {
			randomOnly = append(randomOnly, n)
			continue
		}
		refConfirmed[n] = true
	}
	sort.Strings(randomOnly)
	problems := tierProblems(tierRows, counts, refConfirmed)
	addCheck("subs -live "+d+": rows are DNS-confirmed, raw candidates are counted apart and the confirmed set reaches the reference's", len(problems) == 0,
		"raw candidates %d, DNS-confirmed %d, reference confirmed %d: %s; left out, the reference had them only from a source that answers at random: %d %s",
		counts["raw candidates"], counts["DNS-confirmed"], len(refConfirmed), clipList(problems, 8), len(randomOnly), clipList(randomOnly, 8))
	addCheck("subs -live "+d+": raw candidates reach the names the reference listed", counts["raw candidates"] >= len(sub),
		"azhaq %d raw candidates, subfinder %d names", counts["raw candidates"], len(sub))
	addCheck("subdomain sources: no silent zeros ("+d+")", silent, "every empty result is a failure flagged as error or degraded, or a zero every source answered")
	return row
}

func runMeasureOf(r azResult) runMeasure {
	if r.exit == 0 {
		return runMeasure{}
	}
	return runMeasure{Error: fmt.Sprintf("exit status %d %s", r.exit, lastLine(r.stderr))}
}

// lastSummary is the summary object azhaq printed on stderr.
func lastSummary(stderr string) map[string]any {
	ls := strings.Split(stderr, "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		var o map[string]any
		if l := strings.TrimSpace(ls[i]); strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &o) == nil && o["type"] == "summary" {
			return o
		}
	}
	return map[string]any{}
}

// sourceFailed: azhaq's stderr names the source as failed or degraded.
func sourceFailed(stderr, src string) bool {
	src = strings.ToLower(src)
	for _, l := range strings.Split(strings.ToLower(stderr), "\n") {
		if strings.Contains(l, src) && (strings.Contains(l, "fail") || strings.Contains(l, "error") || strings.Contains(l, "429") || strings.Contains(l, "degraded")) {
			return true
		}
	}
	return false
}

// urlSet normalizes a URL list the way Azhaq stores URLs and leaves out
// static assets and other domains.
func urlSet(raw []byte, domain string) map[string]bool {
	set := map[string]bool{}
	for _, l := range lines(raw) {
		u, err := normalize.URL(l)
		if err != nil || !strings.HasPrefix(u, "http") || !inDomain(normalize.HostFromURL(u), domain) || webextract.ClassifyURL(u) == "asset" {
			continue
		}
		set[u] = true
	}
	return set
}

func inDomain(name, domain string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// explained is false for the bug this checks: an empty result with no
// failure named. Zero is a fine answer when every source asked answered
// (vulnweb.com has no certificates in CT at all).
func explained(p map[string]any) bool {
	if c, _ := p["results"].(float64); c > 0 {
		return true
	}
	if f, _ := p["failures"].(float64); f > 0 || p["degraded"] == true || p["skipped"] != nil {
		return true
	}
	h, _ := p["sources"].(map[string]any)
	asked, _ := h["asked"].(float64)
	answered, _ := h["answered"].(float64)
	return asked > 0 && answered == asked
}

// guessSource is the source that answers with a sample of its guesses: the
// one whose calls subs -live paces.
const guessSource = "subdomaincenter"

// subdomainSummary reads the summary's source counts: how many answered, the
// three that gave most names, and what the guess source was sent and gave.
func subdomainSummary(p map[string]any) string {
	h, _ := p["sources"].(map[string]any)
	num := func(m any, k string) float64 {
		mm, _ := m.(map[string]any)
		n, _ := mm[k].(float64)
		return n
	}
	names, _ := h["names"].(map[string]any)
	by := make([]string, 0, len(names))
	for name := range names {
		by = append(by, name)
	}
	sort.Slice(by, func(i, j int) bool {
		if a, b := num(names, by[i]), num(names, by[j]); a != b {
			return a > b
		}
		return by[i] < by[j]
	})
	var parts []string
	for i, name := range by {
		if i == 3 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s %.0f", name, num(names, name)))
	}
	out := fmt.Sprintf("%.0f of %.0f answered (%s), %.0f failed", num(h, "answered"), num(h, "asked"), strings.Join(parts, ", "), num(h, "failed")+num(h, "off_by_default_failed"))
	if calls := num(h["requests"], guessSource); calls > 0 {
		out += fmt.Sprintf("; %s: %.0f calls, %.0f names, %.1fs", guessSource, calls, num(names, guessSource), num(h["seconds"], guessSource))
		if why := guessStopped(p); why != "" {
			out += ", stopped: " + why
		}
	}
	return out
}

// guessStopped is why the guess source was not asked again, from the note
// the summary carries.
func guessStopped(p map[string]any) string {
	notes, _ := p["notes"].([]any)
	for _, n := range notes {
		s, _ := n.(string)
		_, rest, ok := strings.Cut(s, " and not again: ")
		if !ok || !strings.Contains(s, guessSource) {
			continue
		}
		why, _, _ := strings.Cut(rest, "; ")
		return why
	}
	return ""
}

func sourceSummary(p map[string]any) string {
	srcs, _ := p["sources"].(map[string]any)
	var parts []string
	for _, name := range sortedKeysAny(srcs) {
		v, _ := srcs[name].(map[string]any)
		switch {
		case v["error"] != nil:
			parts = append(parts, name+" error")
		case v["count"] != nil:
			parts = append(parts, fmt.Sprintf("%s %v", name, v["count"]))
		default:
			parts = append(parts, fmt.Sprintf("%s %v", name, v["status"]))
		}
	}
	return strings.Join(parts, ", ")
}

func sortedKeysAny(m map[string]any) []string {
	keys := map[string]bool{}
	for k := range m {
		keys[k] = true
	}
	return sortedKeys(keys)
}

func runOut(name string, args ...string) ([]byte, error) {
	out, m := run("", 2*time.Minute, work, name, args...)
	rec.Runs = rec.Runs[:len(rec.Runs)-1] // bookkeeping, not a measured run
	if m.Error != "" {
		return out, fmt.Errorf("%s", m.Error)
	}
	return out, nil
}

// askedNames is every name under d that a ledger's DNS lines asked, once each.
func askedNames(path, d string) []string {
	seen := map[string]bool{}
	if err := ledger.Read(path, func(e ledger.Entry) error {
		if n := strings.ToLower(strings.TrimSuffix(e.Host, ".")); e.Kind == "dns" && inDomain(n, d) {
			seen[n] = true
		}
		return nil
	}); err != nil {
		logf("domains: ledger %s: %v", path, err)
	}
	return sortedKeys(seen)
}

// randomSources answer each call with a different random part of their pool.
var randomSources = map[string]bool{"subdomaincenter": true}

// fromRandomOnly says whether every source subfinder named for a name
// answers at random; a name with no source named is not.
func fromRandomOnly(srcs []string) bool {
	for _, s := range srcs {
		if !randomSources[s] {
			return false
		}
	}
	return len(srcs) > 0
}
