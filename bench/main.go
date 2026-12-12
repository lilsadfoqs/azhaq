// Command bench measures Azhaq against the tools it replaces.
//
//	go run ./bench                 # apps and domains
//	go run ./bench -domains=false  # local apps and ginandjuice.shop only
//	go run ./bench -crapi          # also OWASP crAPI
//
// Apps run in docker (bench/compose.yaml). Reference tools are downloaded
// to bench/.work/bin at pinned versions. Public domains get passive
// lookups, and the live names of the bug bounty domains one probe each
// (GET / and the favicon) from each tool. Results print as a table and are saved as JSON in
// bench/history.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type record struct {
	Date    string `json:"date"`
	Commit  string `json:"commit"`
	Version string `json:"version,omitempty"` // azhaq version of the binary measured
	Go      string `json:"go"`
	Tools   []tool `json:"tools"`
	Profile string `json:"profile,omitempty"` // default, polite or both
	// The default profile's comparison rows are the top level, as before.
	profileSet
	Polite   *profileSet  `json:"polite,omitempty"`
	Dropin   *dropinRow   `json:"dropin,omitempty"`
	Scope    *scopeRow    `json:"scope,omitempty"`
	Network  *networkRow  `json:"network,omitempty"`
	Secrets  *secretsRow  `json:"secrets,omitempty"`
	Tenants  *tenantsRow  `json:"tenants,omitempty"`
	Scale    *scaleRow    `json:"scale,omitempty"`
	Claims   *claimsRow   `json:"claims,omitempty"`
	Regress  *regressRow  `json:"regress,omitempty"`
	Lab      *labRow      `json:"lab,omitempty"`
	Docs     *docsRow     `json:"docs,omitempty"`
	OpenAPI  *openAPIRow  `json:"openapi,omitempty"`
	Exposure *exposureRow `json:"exposure,omitempty"`
	Checks   []check      `json:"checks"`
	Runs     []runMeasure `json:"runs"`
	Units    []unitSpan   `json:"units,omitempty"` // what each unit wrote, in order (units.go)
}

// check is one pass/fail condition the run must meet.
type check struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
	// Skipped is a check that did not run (pass is false, and the detail says why):
	// a report lists it apart from the failures.
	Skipped bool `json:"skipped,omitempty"`
}

// runMeasure is the cost of one tool invocation.
type runMeasure struct {
	Tool    string  `json:"tool"`
	Target  string  `json:"target"`
	Seconds float64 `json:"seconds"`
	RSSMB   float64 `json:"rss_mb"`
	AnonMB  float64 `json:"anon_mb,omitempty"` // the peak private memory (RssAnon), sampled
	Error   string  `json:"error,omitempty"`
	Cached  bool    `json:"cached,omitempty"`  // replayed from today's run (refcache.go)
	Profile string  `json:"profile,omitempty"` // default or polite, for a comparison
	// Samples is the seconds of every run a median was taken of.
	Samples []float64 `json:"samples,omitempty"`
}

// sections are what -only picks from; dockerParts need the docker apps.
var (
	sections    = []string{"apps", "dropin", "dirs", "fuzz", "scope", "secrets", "tenants", "scale", "claims", "regress", "deploy", "checklist", "shots", "params", "domains", "urls", "brute", "dns", "lab", "ports", "services", "network", "probe", "notify", "openapi", "exposure", "docs"}
	dockerParts = []string{"dropin", "dirs", "fuzz", "scope", "scale", "shots", "params", "openapi", "exposure", "probe"}
	// perProfile sections compare azhaq with a reference tool and run once
	// for each profile; the others run once.
	perProfile = map[string]bool{"apps": true, "dirs": true, "fuzz": true, "shots": true, "params": true, "domains": true, "urls": true,
		"brute": true, "dns": true, "ports": true, "services": true, "probe": true, "notify": true}
)

var (
	fresh   bool
	work    string
	binDir  string
	azhaq   string
	rec     record
	verbose bool
)

func main() {
	apps := flag.Bool("apps", true, "run the app benchmark (docker apps and ginandjuice.shop)")
	domains := flag.Bool("domains", true, "run the passive domain benchmark")
	brute := flag.Bool("brute", true, "run the DNS brute-force, wildcard and permutation benchmark (the DNS lab)")
	ports := flag.Bool("ports", true, "compare the port scan with naabu on this machine (127.0.0.1 and 127.0.0.0/28)")
	probe := flag.Bool("probe", true, "compare probing with httpx: the local apps, a fleet of local servers and three low-rate public test sites")
	network := flag.Bool("network", true, "compare ASN prefixes with RADb and reverse DNS with dnsx -ptr (needs the domain benchmark's DNS)")
	crapi := flag.Bool("crapi", false, "also run OWASP crAPI (seven containers, about 2 GB of images)")
	flag.Bool("keep", true, "leave the docker apps running (the default: shared containers are never stopped)")
	down := flag.Bool("down", false, "stop the bench's own docker apps (azhaq-bench) afterwards")
	only := flag.String("only", "", "run only these sections, comma-separated: "+strings.Join(sections, ", ")+"; the default runs them all")
	profile := flag.String("profile", "both", "default, polite or both: every comparison runs with the default flags of both tools and at a polite rate (HTTP "+politeHTTP+"/s, DNS "+politeDNS+"/s, ports "+politePort+"/s)")
	flag.IntVar(&politeWords, "polite-words", 250, "words a polite path or fuzz sweep sends (at 5 requests per second the whole list takes 16 minutes a tool and app)")
	pd := flag.String("polite-domains", "hackerone.com,vulnweb.com", "domains the polite profile looks up (at 10 DNS queries per second each takes minutes; the default profile runs bench/domains.txt)")
	flag.StringVar(&refBin, "refbin", os.Getenv("AZHAQ_REFBIN"), "a folder of reference tool binaries to use before bench/.work/bin (env AZHAQ_REFBIN)")
	flag.StringVar(&nmapAt, "nmap", os.Getenv("AZHAQ_NMAP"), "nmap, or a script that runs an unpacked one (env AZHAQ_NMAP; else nmap in PATH)")
	checklistRun := flag.Bool("checklist", false, "run the review checklist as commands (the units "+strings.Join(checklistUnits, ", ")+") against the labs and stand-in servers; it fails on any broken check")
	readme := flag.Bool("readme", false, "rewrite the benchmark table in README.md from the newest record in -out, and exit")
	merge := flag.Bool("merge", false, "join the records named as arguments (units run apart) into one record in -out, print it, and exit")
	expect := flag.String("expect", "", "with -merge: the units the joined record must hold; each one missing becomes a failed check")
	alsoRef := flag.String("also-ref", "", "build azhaq at these git refs too, comma-separated, and time each beside this build in the same turns, where a row supports it (the juice-shop run's CPU row)")
	before := flag.String("before", "", "the release before this build, a git ref: azhaq built at it is timed in the same turns of the juice-shop run row, and this build's whole map may take 1.05 times its time (default: the newest v* tag behind HEAD; none: no such check)")
	unitList := flag.String("units", "", "run only these units of the selection, comma-separated (default:apps, polite:dirs, claims:5, once:dropin; -list-units shows them)")
	listUnits := flag.Bool("list-units", false, "print the units this run's flags select, one per line, and exit")
	toolsOnly := flag.Bool("tools-only", false, "install the reference tools (and arjun) into -work/bin and exit: for a machine that runs them by hand")
	flag.BoolVar(&fresh, "fresh", false, "run the reference tools again instead of reusing today's cached results")
	out := flag.String("out", "bench/history", "directory for the JSON record")
	flag.StringVar(&work, "work", "bench/.work", "scratch directory")
	flag.BoolVar(&verbose, "v", false, "print each command")
	flag.Parse()
	if _, err := os.Stat("go.mod"); err != nil {
		fatal("run from the repository root: go run ./bench")
	}
	if *readme {
		must(writeReadme(*out))
		return
	}
	if *merge {
		want, err := parseUnits(*expect)
		must(err)
		must(mergeRecords(flag.Args(), *out, want))
		for _, c := range rec.Checks {
			if !c.Pass {
				os.Exit(1)
			}
		}
		return
	}
	if *checklistRun {
		*only, *unitList = "claims,lab,deploy,checklist", strings.Join(checklistUnits, ",")
	}
	politeDomains = strings.Split(*pd, ",")
	var profiles []string
	switch *profile {
	case "both":
		profiles = []string{profDefault, profPolite}
	case profDefault, profPolite:
		profiles = []string{*profile}
	default:
		fatal("-profile: default, polite or both, not %q", *profile)
	}
	sel := map[string]bool{}
	for _, s := range strings.Split(*only, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if !slices.Contains(sections, s) {
			fatal("-only: no section %q (sections: %s)", s, strings.Join(sections, ", "))
		}
		sel[s] = true
	}
	if sel["probe"] && !sel["domains"] {
		logf("-only probe without domains: the hosts are the local apps, the fleet and the three test sites")
	}
	// The flags that gate a section when no -only names one.
	gate := map[string]bool{"apps": *apps, "dropin": *apps, "dirs": *apps, "fuzz": *apps, "scope": *apps, "secrets": *apps, "tenants": *apps,
		"scale": *apps, "claims": *apps, "shots": *apps, "params": *apps, "domains": *domains, "urls": *domains, "brute": *brute,
		"dns": true, "lab": true, "ports": *ports, "services": *ports, "network": *domains && *network, "probe": *probe,
		"notify": true, "openapi": *apps, "exposure": *apps, "docs": true, "deploy": true}
	// -units narrows what the flags select: a unit runs when both agree.
	var only1 map[string]bool
	if *unitList != "" {
		us, err := parseUnits(*unitList)
		must(err)
		only1 = map[string]bool{}
		for _, u := range us {
			only1[u] = true
		}
	}
	// on: the section runs; without -only, as its own flag says.
	on := func(unit, name string) bool {
		if only1 != nil && !only1[unit] {
			return false
		}
		if len(sel) == 0 {
			return gate[name]
		}
		return sel[name]
	}
	if *listUnits {
		for _, u := range plannedUnits(profiles, on) {
			fmt.Println(u)
		}
		return
	}
	planned := plannedUnits(profiles, on)
	hasUnit := func(section string) bool {
		return slices.ContainsFunc(planned, func(u string) bool { return unitSection(u) == section })
	}

	work, _ = filepath.Abs(work)
	if refBin != "" {
		refBin, _ = filepath.Abs(refBin)
	}
	binDir = filepath.Join(work, "bin")
	azhaq = filepath.Join(binDir, "azhaq")
	rec = record{
		Date:    time.Now().UTC().Format(time.RFC3339),
		Commit:  commit(),
		Go:      runtime.Version(),
		Tools:   append(append([]tool(nil), tools...), builtTools...),
		Profile: *profile,
	}

	must(os.MkdirAll(binDir, 0o755))
	// A fresh name history per bench run: one-shot, as the reference tools are.
	must(os.Setenv("AZHAQ_DATA_DIR", filepath.Join(work, "data-"+time.Now().UTC().Format("20060102T150405"))))
	logf("building azhaq")
	if built, err := exec.Command("go", "build", "-o", azhaq, "./cmd/azhaq").CombinedOutput(); err != nil {
		setupFailed(*out, "go build", err, built, planned)
	}
	must(freshCopy(azhaq))
	if *alsoRef != "" {
		if err := buildAlso(*alsoRef); err != nil {
			setupFailed(*out, "building -also-ref", err, nil, planned)
		}
	}
	if slices.Contains(planned, "default:apps") && *before != "none" {
		ref := *before
		if ref == "" {
			ref = releaseBefore()
		}
		switch {
		case ref == "":
			logf("no release tag behind HEAD: the whole map is not timed against the release before")
		case !slices.ContainsFunc(alsoBins, func(b alsoBin) bool { return b.Ref == ref }):
			if err := buildAlso(ref); err != nil {
				setupFailed(*out, "building -before", err, nil, planned)
			}
			fallthrough
		default:
			beforeRef = ref
		}
	}
	if v, err := exec.Command(azhaq, "version").Output(); err == nil {
		rec.Version = strings.TrimSpace(string(v))
	}
	if (len(sel) != 1 || !sel["regress"]) && !*checklistRun { // regress uses what $AZHAQ_REFBIN holds; the checklist uses no reference tool
		if err := installTools(binDir); err != nil {
			setupFailed(*out, "installing the reference tools", err, nil, planned)
		}
		if err := installBuilt(binDir); err != nil {
			setupFailed(*out, "building the reference tools", err, nil, planned)
		}
	}
	if *toolsOnly {
		a, err := installArjun()
		must(err)
		link := filepath.Join(binDir, "arjun")
		_ = os.Remove(link)
		must(os.Symlink(a, link))
		fmt.Println(binDir)
		return
	}

	docker := false
	for _, s := range append([]string{"apps"}, dockerParts...) {
		docker = docker || hasUnit(s)
	}
	if docker {
		must(startApps())
		if *down {
			defer stopApps()
		}
	}
	if *crapi {
		must(startCrapi())
		if *down {
			defer stopCrapi()
		}
	}
	local := []string{juiceURL, vampiURL}
	if *crapi {
		local = append(local, crapiURL)
	}
	probeLocal := []string{"127.0.0.1:3101", "127.0.0.1:5102"}
	if *crapi {
		probeLocal = append(probeLocal, "127.0.0.1:8888")
	}

	// Comparison sections: each profile in turn.
	cmp := map[string]func(unit string){
		"apps": func(string) {
			cur.Apps = benchApps()
			if *crapi && !polite() {
				cur.Apps = append(cur.Apps, benchCrapi())
			}
			if len(cur.Apps) > 0 && !polite() {
				appChecks(cur.Apps)
			}
		},
		"dirs":   func(string) { cur.Dirs = benchDirs(local) },
		"fuzz":   func(string) { cur.Fuzz = benchFuzz([]string{juiceURL, vampiURL}) },
		"shots":  func(string) { cur.Shots = benchShots() },
		"params": func(string) { cur.Params = benchParams() },
		"domains": func(u string) { // one domain a unit
			_, d, _ := strings.Cut(u, "/")
			cur.Domains = append(cur.Domains, benchDomain(d))
		},
		"urls":     func(string) { cur.URLs = benchURLs() },
		"brute":    func(string) { cur.Brute = benchBrute() },
		"dns":      func(string) { cur.DNS = benchDNS() },
		"ports":    func(string) { cur.Ports = benchPorts() },
		"services": func(string) { cur.Services = benchServices() },
		"probe":    func(string) { cur.Probe = benchProbe(probeLocal) },
		"notify":   func(string) { cur.Notify = benchNotify() },
	}
	for _, p := range profiles {
		prof = p
		if p == profDefault {
			cur = &rec.profileSet
		} else {
			rec.Polite = &profileSet{}
			cur = rec.Polite
		}
		for _, name := range cmpSections {
			for _, u := range cmpUnitNames(p, name, false) {
				if !on(u, name) {
					continue
				}
				if docker {
					ensureApps()
				}
				logf("%s: %s", p, strings.TrimPrefix(u, p+":"))
				runUnit(u, func() { cmp[name](u) })
			}
		}
	}
	prof, cur = "", nil

	// The rest run once.
	if docker {
		ensureApps()
	}
	var cases []string // the claims cases to run
	for _, id := range claimCaseIDs() {
		if on("claims:"+id, "claims") {
			cases = append(cases, id)
		}
	}
	all := len(cases) == len(claimCaseIDs())
	if all {
		cases = nil // every case; CLAIMS_ONLY still narrows a development run
	}
	once := map[string]func(){
		"dropin":    func() { rec.Dropin = benchDropin(*crapi) },
		"scope":     func() { rec.Scope = benchScope(juiceURL) },
		"secrets":   func() { rec.Secrets = benchSecrets() },
		"tenants":   func() { rec.Tenants = benchTenants() },
		"scale":     func() { rec.Scale = benchScale(juiceURL) },
		"regress":   func() { rec.Regress = benchRegress() },
		"network":   func() { rec.Network = benchNetwork() },
		"lab":       func() { rec.Lab = benchLab() },
		"openapi":   func() { rec.OpenAPI = benchOpenAPI() },
		"exposure":  func() { rec.Exposure = benchExposure() },
		"docs":      func() { rec.Docs = benchDocs() },
		"deploy":    benchDeploy,
		"checklist": benchChecklist,
	}
	for _, name := range onceSections {
		if name == "claims" { // its cases are units of their own
			if all || len(cases) > 0 {
				rec.Claims = benchClaims(cases)
			}
		} else if u := "once:" + name; on(u, name) {
			runUnit(u, once[name])
		}
	}

	stopLab()
	printReport()
	must(os.MkdirAll(*out, 0o755))
	name := filepath.Join(*out, recordName(time.Now().UTC().Format(time.RFC3339), rec.Commit))
	raw, _ := json.MarshalIndent(rec, "", "  ")
	must(os.WriteFile(name, append(raw, '\n'), 0o644))
	fmt.Printf("\nrecord %s\n", name)
	for _, c := range rec.Checks {
		if !c.Pass {
			os.Exit(1)
		}
	}
}

func commit() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	if st, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(bytes.TrimSpace(st)) > 0 {
		c += "-dirty"
	}
	return c
}

// run executes a command with stdin closed (katana waits on a non-terminal
// stdin otherwise), records its wall time and peak memory, and returns
// stdout.
func run(target string, timeout time.Duration, dir string, name string, args ...string) ([]byte, runMeasure) {
	var key string
	var before map[string]bool
	if refCacheable(name) {
		key = refKey(target, dir, name, args)
		if out, m, ok := replayRef(key); ok {
			if verbose {
				logf("$ %s %s (today's run, replayed)", filepath.Base(name), strings.Join(args, " "))
			}
			m.Target, m.Profile = target, prof
			rec.Runs = append(rec.Runs, m)
			return out, m
		}
		before = existing(dir, args)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if verbose {
		logf("$ %s %s", filepath.Base(name), strings.Join(args, " "))
	}
	t0 := time.Now()
	m := runMeasure{Tool: filepath.Base(name), Target: target, Profile: prof}
	err := cmd.Start()
	if err != nil && name != azhaq {
		markGone(filepath.Base(name), err.Error()) // a reference that cannot start has no time to compare
	}
	if err == nil {
		done := make(chan struct{})
		peak := make(chan [2]int64)
		go func() { hwm, anon := watchMem(cmd.Process.Pid, done); peak <- [2]int64{hwm, anon} }()
		err = cmd.Wait()
		close(done)
		p := <-peak
		m.RSSMB, m.AnonMB = float64(p[0])/1024, float64(p[1])/1024
	}
	m.Seconds = time.Since(t0).Seconds()
	if err != nil {
		m.Error = strings.ReplaceAll(strings.TrimSpace(err.Error()+" "+lastLine(stderr.String())), work, "bench/.work")
	}
	rec.Runs = append(rec.Runs, m)
	if key != "" {
		keepRef(key, dir, args, before, stdout.Bytes(), m)
	}
	return stdout.Bytes(), m
}

// freshCopy rewrites the file at path as a plain copy of itself. A binary the
// linker has just written is mapped much more of (the kernel maps whole
// folios of the cache around each fault, and counts them in the process's
// resident size): the same azhaq measured 30 MB resident as built and 14 MB
// as copied, as a downloaded or unpacked release, or a reference tool, is.
// The memory the bench compares must not depend on how a file got to disk.
func freshCopy(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	tmp := path + ".copy"
	if err := os.WriteFile(tmp, raw, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// watchMem samples a running process's peak resident size (VmHWM, KB) and
// its peak private memory (RssAnon, KB: the resident size less the pages of
// files, such as the binary's own, that the system shares and can drop).
// rusage is no use here: a child started with vfork inherits the parent's
// high-water mark at exec. RssAnon has no high-water mark, so it is read
// every 2 ms for the first 2 s (a small job's whole life), every 20 ms after.
func watchMem(pid int, done <-chan struct{}) (hwm, anon int64) {
	path := fmt.Sprintf("/proc/%d/status", pid)
	fast := time.Now().Add(2 * time.Second)
	for {
		if raw, err := os.ReadFile(path); err == nil {
			for _, l := range strings.Split(string(raw), "\n") {
				for _, f := range []struct {
					key  string
					peak *int64
				}{{"VmHWM:", &hwm}, {"RssAnon:", &anon}} {
					if strings.HasPrefix(l, f.key) {
						var kb int64
						fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, f.key)), "%d", &kb) //nolint:errcheck // An unparseable value leaves the default in place.
						*f.peak = max(*f.peak, kb)
					}
				}
			}
		}
		wait := 20 * time.Millisecond
		if time.Now().Before(fast) {
			wait = 2 * time.Millisecond
		}
		select {
		case <-done:
			return hwm, anon
		case <-time.After(wait):
		}
	}
}

// ref is the path of a reference tool: -refbin's, else the pinned one in bench/.work/bin.
func ref(name string) string {
	if refBin != "" {
		if p := filepath.Join(refBin, name); fileExists(p) {
			return p
		}
	}
	return filepath.Join(binDir, name)
}

// addCheck records a pass/fail condition; a comparison's name carries its
// profile, so the same check in both profiles reads as two.
func addCheck(name string, pass bool, format string, a ...any) {
	if prof != "" {
		name = "[" + prof + "] " + name
	}
	rec.Checks = append(rec.Checks, check{Name: name, Pass: pass, Detail: fmt.Sprintf(format, a...)})
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "bench: "+format+"\n", a...)
}

func fatal(format string, a ...any) {
	logf(format, a...)
	if inUnit != "" {
		panic(unitStop{fmt.Sprintf(format, a...)}) // trackUnit ends the unit, not the run
	}
	os.Exit(2)
}

func must(err error) {
	if err != nil {
		fatal("%v", err)
	}
}
