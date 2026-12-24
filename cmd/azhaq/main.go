package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/lilsadfoqs/azhaq/internal/collectors/portcol"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/collectors"
	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/browser"
	"github.com/lilsadfoqs/azhaq/internal/collectors/apicol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/asncol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/brutecol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/dirscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/gqlcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/httpcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/paramcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/rendercol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/urlcol"
	"github.com/lilsadfoqs/azhaq/internal/connector"
	"github.com/lilsadfoqs/azhaq/internal/crawlscope"
	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/fuzz"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/internal/timing"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/scope"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

const lastDBFile = ".azhaq-last"

// version is set at release time (-ldflags "-X main.version=0.4.0"); a
// go install of a tagged version reports the module version instead.
var version = "dev"

func init() {
	// The standard library logs a host's stray bytes on an idle connection
	// ("Unsolicited response received"): noise on a quiet command's stderr.
	log.SetOutput(io.Discard)
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
			version = strings.TrimPrefix(bi.Main.Version, "v")
		}
	}
	fetch.ToolAgent = "azhaq/" + version + " (+https://github.com/lilsadfoqs/azhaq)"
}

func main() {
	args := os.Args[1:]
	err := run(args)
	os.Exit(finishCommand(args, err, cliOutput.err()))
}

// Keep partial and capped exit codes. reportError handles exitErr and help
// specially, so joining either with an output error would hide the latter.
func finishCommand(args []string, err, outputErr error) int {
	if outputErr != nil {
		var ee exitErr
		switch {
		case errors.Is(err, flag.ErrHelp):
			err = outputErr
		case errors.As(err, &ee):
			code := ee.code
			if code == exitOK {
				code = exitCode(outputErr)
			}
			if ee.msg != "" {
				outputErr = errors.Join(errors.New(ee.msg), outputErr)
			}
			reportErrorCode(args, outputErr, code)
			return code
		default:
			err = errors.Join(err, outputErr)
		}
	}
	reportError(args, err)
	return exitCode(err)
}

// reportError says on stderr why run failed, unless a summary already did.
func reportError(args []string, err error) {
	reportErrorCode(args, err, exitCode(err))
}

func reportErrorCode(args []string, err error, code int) {
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		var ee exitErr
		switch {
		case errors.As(err, &ee):
			if ee.msg != "" {
				fmt.Fprintf(os.Stderr, "azhaq: %s\n", ee.msg)
			}
		case wantsJSON(args):
			// The caller reads stderr as JSON: the error is a summary too.
			cmd := ""
			if len(args) > 0 {
				cmd = args[0]
			}
			raw, _ := json.Marshal(map[string]any{"type": "summary", "command": cmd, "version": version, "complete": false, "exit": code, "error": err.Error()})
			fmt.Fprintf(os.Stderr, "%s\n", raw)
		default:
			fmt.Fprintf(os.Stderr, "azhaq: %v\n", err)
			var ue usageErr
			if errors.As(err, &ue) && len(args) > 0 {
				if _, ok := lookup(args[0]); ok {
					fmt.Fprintf(os.Stderr, "azhaq: azhaq help %s shows its flags and examples\n", args[0])
				}
			}
		}
	}
}

// wantsJSON says whether a command line asks for JSON output.
func wantsJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		switch strings.TrimLeft(a, "-") {
		case "json", "jsonl", "json=true", "jsonl=true":
			return strings.HasPrefix(a, "-")
		}
	}
	return false
}

func run(args []string) error {
	if len(args) == 0 {
		printOverview(os.Stderr, false)
		return usagef("need a command")
	}
	switch args[0] {
	case "-h", "-help", "--help":
		return cmdHelp(args[1:])
	case "-v", "-V", "-version", "--version":
		return cmdVersion(args[1:])
	}
	c, ok := lookup(args[0])
	if !ok {
		if _, _, isTarget := guidedTarget(args[0]); isTarget {
			if err := startRun("quickstart", args); err != nil {
				return err
			}
			err := cmdQuickstart(args)
			endRun(args, err)
			return err
		}
		if near := suggest(args[0]); len(near) > 0 {
			return usagef("unknown command %q; did you mean %s? (azhaq help lists every command)", args[0], strings.Join(near, " or "))
		}
		return usagef("unknown command %q (azhaq help lists every command)", args[0])
	}
	strictExit = false // this command's own -strict-exit sets it
	if err := startRun(c.name, args[1:]); err != nil {
		return err
	}
	err := c.run(args[1:])
	endRun(args[1:], err)
	return err
}

func cmdRun(args []string) error { return cmdRunAs("run", args) }

// cmdRunAs is run for the resume of a run another command started: the
// summary names that command, and the rows are the map's, as run prints
// them.
func cmdRunAs(command string, args []string) error {
	rep := newReport("run")
	var out runOut
	out.retryOnce = !slices.Contains([]string{"run", "crawl"}, command)
	if err := mapTarget(args, rep, &out); err != nil {
		return err
	}
	if command != "run" {
		rep.Command = command
		rep.Notes = append(rep.Notes, fmt.Sprintf("a resumed %s run prints the rows of the map, as run does, not %s's own rows: azhaq query -db %s lists what the run found", command, command, rep.DB))
	}
	return rep.finish(out.json, false)
}

// resumeHint is the command that continues a stopped run. The sign-in is
// not stored (no password on disk): resume signs in again, so the hint
// carries the credential flags. A cut task runs again whole, so the same
// -timeout would cut it again.
func resumeHint(db string, cut, signedIn bool, user string) string {
	hint := "azhaq resume -db " + db
	if cut {
		hint += " -timeout 0"
	}
	if signedIn {
		hint += " -login-user " + user + " -login-pass PASS"
	}
	return hint
}

// runOut is how a run prints its map: text, JSON lines, or not at all.
// embedded: a command built on run owns stdout.
// runOut is how a run prints; scratch says its database is temporary,
// so nothing is kept for azhaq resume.
type runOut struct {
	json, quiet, embedded, plan, scratch bool
	retryOnce                            bool     // -retry stays 0 unless given: a command built on run, not run or crawl
	dropin                               bool     // a drop-in command's run: its own -passive keeps the web collectors off, whatever it asks
	estimated                            bool     // the command already said the estimate: run does not say it again
	planInto                             *runPlan // plan: the plan is put here, not printed
	axfr                                 bool     // plan: also the zone transfers of dns -axfr
	keepOpen                             bool     // leave the workspace of a run without an error open, in st: its command reads it
	st                                   *store.Store
	// progress is how a drop-in wants the lines of a long run: "json" for
	// its -json, which hushes the run itself; empty, as run's own flags say.
	progress string
}

// observer, when set, sees every observation of the next run as it is
// stored: the drop-in commands print their results as they come.
var observer func(types.Entity, types.Observation)

// urlSink and urlscanKey are what the urls command hands the archive
// collector in this process: a function that gets each URL as it
// arrives, and a urlscan.io key from a config file.
var (
	urlSink    func(urlcol.Row)
	urlscanKey string
)

// mapTarget runs the engine as azhaq run does and fills rep; run and the
// commands built on it print rep.
func mapTarget(args []string, rep *report, out *runOut) (runErr error) {
	subcol.ForgetLive() // the sources of an earlier run in this process are not this run's
	fs := newFlags("run")
	var runOpts runOptions
	runOpts.register(fs)
	if err := parse(fs, args); err != nil {
		return err
	}
	if *runOpts.limits.retryFailed || *runOpts.limits.retryRun != "" {
		return usagef("-retry-failed and -retry-run continue a run: give them to azhaq resume -db FILE")
	}
	if err := runOpts.checks.advFlags.check(); err != nil {
		return err
	}
	if err := scope.CompilePaths(runOpts.access.denyPath); err != nil {
		return usagef("%v", err)
	}
	if *runOpts.browser.sessionEvery < 1 {
		return usagef("-session-every wants at least 1 request between checks, got %d", *runOpts.browser.sessionEvery)
	}
	if *runOpts.limits.passive && !out.dropin {
		// -passive sends nothing to the targets: a flag that asks them would end as a send or a no-op.
		if f, what := askedUnderPassive(fs); f != "" {
			return usagef("-passive sends nothing to the targets, and -%s needs to (%s): give one of them", f, what)
		}
	}
	out.json, out.quiet = *runOpts.output.jsonOut, *runOpts.output.quiet
	var rowsOut *rowsFile
	if *runOpts.output.outFile != "" && !out.plan && !out.embedded {
		var err error
		if rowsOut, err = openRunOut(*runOpts.output.outFile); err != nil {
			return err
		}
		rep.wrote(*runOpts.output.outFile)
		defer func() {
			if err := rowsOut.close(); err != nil && runErr == nil {
				runErr = err
			}
		}()
	}
	rep.hintsOff, rep.hintsVrb = *runOpts.output.jsonOut, *runOpts.output.verbose
	// Port lists are checked before anything is sent (a sign-in comes first).
	if _, err := portscan.Ports(*runOpts.ports.portsSpec); *runOpts.ports.portsSpec != "" && err != nil {
		return usagef("-ports: %v", err)
	}
	if _, err := portscan.UDPPorts(*runOpts.ports.portsUDP); *runOpts.ports.portsUDP != "" && err != nil {
		return usagef("-ports-udp: %v", err)
	}
	portCfg, err := portConfig(portFlags{minRate: *runOpts.ports.portMinRate, timeout: *runOpts.ports.portTimeout, retries: *runOpts.ports.portRetries, workers: *runOpts.ports.portWorkers,
		skip: *runOpts.ports.portSkip, order: *runOpts.ports.portOrder, seed: *runOpts.ports.portSeed, threshold: *runOpts.ports.portThreshold, unnamed: *runOpts.ports.portUnnamed, detect: *runOpts.ports.portDetect, cdnFull: *runOpts.ports.portCDNFull, excludeCDN: *runOpts.ports.portExcludeCDN, discover: *runOpts.ports.portDiscover,
		ip: *runOpts.ports.portIP, allIPs: *runOpts.ports.portAllIPs, source: *runOpts.ports.portSource, payload: *runOpts.ports.portPayload, on: runOpts.ports.portsOn, proxy: *runOpts.ports.portProxy, proxyAuth: *runOpts.ports.portProxyAuth})
	if err != nil {
		return err
	}

	fetch.Reset()
	fetch.Delay = *runOpts.limits.delay
	fetch.NoFollow = *runOpts.limits.noFollow
	crawlscope.Reset()
	if *runOpts.output.storeResp && !out.plan {
		answers, err := newAnswerStore(*runOpts.output.storeRespDir, *runOpts.output.omitBody, *runOpts.limits.resumeRun != "")
		if err != nil {
			return err
		}
		answerTap = answers.tap
		answerDir, _ = filepath.Abs(*runOpts.output.storeRespDir)
		defer func() {
			answerTap, answerDir = nil, ""
			if err := answers.close(); err != nil {
				rep.Notes = append(rep.Notes, fmt.Sprintf("answers written to %s: %v", *runOpts.output.storeRespDir, err))
				return
			}
			rep.Notes = append(rep.Notes, fmt.Sprintf("%d answers written to %s", answers.n, *runOpts.output.storeRespDir))
		}()
	}
	fetch.Tap = answerTap
	// -retry's default of 1 is for run, crawl, plan and quickstart; the commands
	// built on run keep their own (probe's -retries) and ask once. A request
	// that may write is asked again only when -retry was given.
	retry, retryGiven := *runOpts.limits.retryFlag, false
	fs.Visit(func(f *flag.Flag) { retryGiven = retryGiven || f.Name == "retry" })
	if !retryGiven && out.retryOnce {
		retry = 0
	}
	fetch.Retry, fetch.RetryWrites, fetch.Backoff = retry, retryGiven, *runOpts.limits.backoff
	fetch.UseJar(*runOpts.limits.cookieJar)
	fetch.SetHostRate(*runOpts.limits.hostRate)
	fetch.MaxPerHost = *runOpts.limits.maxHostReq
	egress.SetHostGuesses(*runOpts.limits.hostGuesses)
	defer egress.SetHostGuesses(0)
	fetch.RequestTimeout = *runOpts.limits.reqTimeout
	if *runOpts.limits.maxResp > 0 {
		fetch.MaxBody = *runOpts.limits.maxResp
	}
	if *runOpts.limits.maxScripts < 0 {
		return usagef("-max-scripts %d: give a number of scripts, 256 by default", *runOpts.limits.maxScripts)
	}
	if *runOpts.access.proxyFlag != "" {
		pu, err := parseProxy(*runOpts.access.proxyFlag)
		if err != nil {
			return err
		}
		egress.SetTargetProxy(pu)
	}
	var spec *httpcol.Spec
	if *runOpts.limits.probeOpts != "" {
		spec = new(httpcol.Spec)
		if err := json.Unmarshal([]byte(*runOpts.limits.probeOpts), spec); err != nil {
			return usagef("-probe-opts: %v", err)
		}
		if err := spec.Apply(); err != nil {
			return usageErr{err}
		}
		probeSeeding = true
		defer func() { probeSeeding = false }()
	}
	if *runOpts.limits.hostParallel > 0 {
		fetch.HostParallel = *runOpts.limits.hostParallel
		fetch.SweepParallel = 0 // a given cap is the host's only one
	}
	if err := applyExtra(runOpts.access.cookies, append(runOpts.access.headers, workerHeaders...)); err != nil {
		return err
	}

	var client *http.Client
	var seeds []types.Seed
	// -ports as the run has it: a range or an address among the targets and no -ports is -ports default.
	portsEff := *runOpts.ports.portsSpec
	defaulted := func() string {
		if (rep.Command != "run" && !out.plan) || out.embedded && !out.plan || *runOpts.output.demo {
			return *runOpts.ports.portsSpec
		}
		return defaultedPorts(*runOpts.ports.portsSpec, *runOpts.ports.portsUDP, *runOpts.limits.passive, seeds)
	}
	var listLines []string // kept in the workspace, for azhaq resume
	if *runOpts.output.demo {
		if len(runOpts.inputs.urls) > 0 || *runOpts.inputs.org != "" || *runOpts.inputs.in != "" {
			fmt.Fprintln(os.Stderr, "azhaq: -demo ignores -url/-org/-in")
		}
		srv := demoServer()
		defer srv.Close()
		client = srv.Client()
		seeds = []types.Seed{{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}}
	} else {
		var err error
		seeds, err = loadSeeds(runOpts.inputs.urls, *runOpts.inputs.org, *runOpts.inputs.in)
		if err != nil {
			return err
		}
		if *runOpts.inputs.list != "" {
			more, lines, err := loadList(*runOpts.inputs.list)
			if err != nil {
				return err
			}
			seeds = append(seeds, more...)
			listLines = lines
		}
		for _, a := range runOpts.inputs.asns {
			n, ok := asncol.NormalizeASN(a)
			if !ok {
				return usagef("-asn wants a number such as AS64500, got %q", a)
			}
			seeds = append(seeds, types.Seed{Type: types.TypeASN, Keys: map[string]string{"asn": n}})
		}
		for _, c := range runOpts.inputs.cidrs {
			pf, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil {
				return usagef("-cidr: %v", err)
			}
			seeds = append(seeds, types.Seed{Type: types.TypePrefix, Keys: map[string]string{"prefix": pf.Masked().String()}})
		}
		for _, d := range runOpts.access.domains {
			h := normalize.Hostname(d)
			if h == "" || strings.ContainsAny(h, "/: ") {
				return usagef("-domain wants a bare domain such as example.com, got %q", d)
			}
			seeds = append(seeds, types.Seed{Type: types.TypeDomain, Keys: map[string]string{"domain": h}})
		}
		if *runOpts.scope.scopeSpec != "" {
			sc, err := loadScope(*runOpts.scope.scopeSpec, *runOpts.scope.program)
			if err != nil {
				return err
			}
			more, err := scopeSeeds(sc)
			if err != nil {
				return err
			}
			if len(seeds) == 0 {
				seeds = append(seeds, more...)
			} else {
				// Targets were given: the program's scope filters them,
				// it adds none of its own.
				rep.Notes = append(rep.Notes, fmt.Sprintf("-scope %s filters the %d targets given; without targets it maps the program's own (%d)", sc.Program, len(seeds), len(more)))
			}
			runOpts.access.allow = append(runOpts.access.allow, sc.Allow...)
			runOpts.access.deny = append(runOpts.access.deny, sc.Deny...)
			if !*runOpts.output.quiet && !*runOpts.output.jsonOut {
				fmt.Fprintf(os.Stderr, "scope %s: %d rules in, %d out, %d domains, %d targets, %d entries skipped\n",
					sc.Program, len(sc.Allow), len(sc.Deny), len(sc.Domains), len(sc.Targets), len(sc.Skipped))
			}
			for _, e := range sc.Skipped {
				rep.Skipped = append(rep.Skipped, engine.Skip{Target: e, Reason: "a scope entry a run cannot use"})
			}
		}
		portsEff = defaulted()
		if *runOpts.scope.sweep {
			more, v6, err := sweepSeeds(runOpts.access.allow, seeds)
			if err != nil {
				return err
			}
			for _, pf := range v6 {
				rep.Notes = append(rep.Notes, fmt.Sprintf("-sweep leaves the IPv6 range %s alone: name it as a target to scan it", pf))
			}
			seeds = append(seeds, more...)
			portsEff = defaulted()
		} else if lead := sweepLead(runOpts.access.allow, runOpts.access.deny, namedAddrs(seeds), portsRangeAsked(portsEff)); lead != "" {
			rep.Notes = append(rep.Notes, lead)
		}
		if len(seeds) == 0 && *runOpts.output.factsPath == "" && *runOpts.output.execCmd == "" && *runOpts.limits.workerOf == "" {
			return usagef("need a target: -url, -domain, -list, -scope, -asn, -cidr, -org, -in, -facts, -exec or -demo")
		}
		if *runOpts.output.execCmd != "" && len(seeds) == 0 {
			return usagef("-exec needs a seed (-url, -org or -in)")
		}
	}

	// Everything that can make this a usage error is checked before a
	// database is created.
	scopeNamed := len(runOpts.access.allow) > 0
	// -dns-brute none says no guessing; a file or "default" asks for it.
	bruteNone := *runOpts.names.bruteFile == "none"
	bruteGiven := *runOpts.names.bruteFile != "" && !bruteNone
	active := bruteGiven || *runOpts.names.permute || *runOpts.checks.graphql || portsEff != "" || *runOpts.ports.portsUDP != "" || *runOpts.checks.dirsFile != "" || *runOpts.checks.paramsFile != "" || runOpts.checks.advFlags.confirm || runOpts.checks.verifyLoginsFl.on
	if *runOpts.checks.paramsFile != "" {
		switch m := strings.ToUpper(*runOpts.checks.paramsMethod); m {
		case "GET":
		case "POST", "JSON", "XML":
			if !*runOpts.checks.paramsWrites {
				return usagef("-params-method %s sends bodies that may change data on the target: add -params-writes to say that is wanted", m)
			}
			if !scopeNamed && len(seeds) != 1 {
				return usagef("-params-method %s needs the targets named: give -allow or -scope, or run on one target", m)
			}
		default:
			return usagef("-params-method %q: use GET, POST, JSON or XML", *runOpts.checks.paramsMethod)
		}
	}
	// With no -allow and no -scope the URL targets hold their hosts to their ports
	// (a port scan is asked for every port of the host, so it lifts the hold).
	var targetPorts map[string]map[string]bool
	if len(runOpts.access.allow) == 0 && portsEff == "" && *runOpts.ports.portsUDP == "" {
		targetPorts = targetPortsOf(seeds)
	}
	fence := fenceOf(runOpts.access.allow, runOpts.access.deny, runOpts.access.denyPath)
	if active && len(runOpts.access.allow) == 0 {
		noRule := len(runOpts.access.deny) == 0 && *runOpts.scope.scopeSpec == ""
		runOpts.access.allow = seedScope(seeds) // the targets given are the scope, as in the drop-ins
		if noRule {
			// With no rule, what the command line names is the authorization:
			// a host a -header names joins the targets.
			runOpts.access.allow = append(runOpts.access.allow, headerHosts(fetch.Extra)...)
		}
	}
	rules := scope.Rules{Allow: append([]string(nil), runOpts.access.allow...), Deny: append([]string(nil), runOpts.access.deny...), DenyPath: append([]string(nil), runOpts.access.denyPath...)}.Compile()
	if err := hostHeadersInScope(fetch.Extra, rules); err != nil {
		return err
	}
	// What a request file, a page list or a probe line brings is held to it too.
	if *runOpts.checks.paramsFile != "" && *runOpts.checks.paramsTargets != "" {
		if err := paramsTargetsInScope(*runOpts.checks.paramsTargets, rules); err != nil {
			return err
		}
	}
	if err := probeSpecInScope(spec, rules); err != nil {
		return err
	}
	if !rules.Empty() {
		// What the scope excludes is never touched, even when it was given
		// as a target: it is listed in the summary instead.
		kept := seeds[:0]
		var outside []string // the targets no address of can pass, as given
		viaPort := false     // some are outside only for their port
		reachable := 0
		for _, s := range seeds {
			switch {
			case !rules.AllowsSeed(s):
				reason := "outside the scope"
				if u, err := url.Parse(s.Key()); err == nil && s.Type == types.TypeURL && rules.OnlyOtherPort(u.Hostname(), scope.URLPort(u)) {
					reason, viaPort = neterr.OutOfPortReason, true
				}
				rep.Skipped = append(rep.Skipped, engine.Skip{Target: s.Key(), Reason: reason})
				outside = append(outside, s.Key())
			case seedOutsideRange(rules, s):
				// Kept: its addresses are each refused and counted in the summary.
				kept = append(kept, s)
				outside = append(outside, s.Key())
			default:
				kept = append(kept, s)
				reachable++
			}
		}
		seeds = kept
		if reachable == 0 && *runOpts.output.factsPath == "" && *runOpts.output.execCmd == "" && *runOpts.limits.workerOf == "" && !*runOpts.output.demo {
			if viaPort {
				return outsideScope(outside, " (an -allow entry lists a host with a port: name the target with it, such as -url http://HOST:PORT/)")
			}
			return outsideScope(outside)
		}
	}
	if fi, err := os.Stat(*runOpts.browser.shots); *runOpts.browser.shots != "" && err == nil && !fi.IsDir() {
		return usagef("the screenshot directory %s is a file: -dir (shots) or -screenshots (run) names a directory", *runOpts.browser.shots)
	}
	if active && len(runOpts.access.allow) == 0 {
		return usagef("-dns-brute, -permute, -graphql, -ports, -dirs, -params, -advisories-confirm and -verify-logins need a target that names a host, domain or address (an ASN or organisation does not), or -allow / -scope")
	}
	if runOpts.checks.advFlags.confirm && rules.Empty() {
		return usagef("-advisories-confirm sends its reads only inside a scope: give -allow, -scope or a target that names a host or address")
	}
	if runOpts.checks.verifyLoginsFl.on && rules.Empty() {
		return usagef("-verify-logins sends its sign-in attempts and reads only inside a scope: give -allow, -scope or a target that names a host or address")
	}
	ports, err := parsePorts(*runOpts.web.webPorts)
	if err != nil {
		return usageErr{err}
	}
	seeds = bareAddressPorts(seeds, ports)

	// A URL the user gave with a path is swept from that path (-dirs).
	for _, sd := range seeds {
		if sd.Type == types.TypeURL && sd.Keys != nil {
			sd.Keys[types.StartKey] = "1"
		}
	}
	input := store.SeedsKey(normalizeSeeds(seeds))
	var path string
	var remember bool
	if out.plan {
		// A plan writes nothing: its database is a scratch one.
		dir, err := os.MkdirTemp("", "azhaq-plan-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir) //nolint:errcheck // Best-effort cleanup of temporary data.
		path = filepath.Join(dir, "plan.db")
	} else {
		path, remember = resolveDB(*runOpts.output.dbPath)
		if remember {
			// A run refused for its options leaves no database behind.
			defer func() {
				var u usageErr
				if errors.As(runErr, &u) {
					for _, f := range []string{path, path + "-wal", path + "-shm"} {
						_ = os.Remove(f)
					}
				}
			}()
		}
	}
	prevDB := ""
	if remember {
		prevDB = previousRun(input)
		if err := writeHomeFile(lastDBPath(), []byte(path+"\n")); err != nil {
			return err
		}
		rep.wrote(lastDBPath())
	}

	open := store.Open
	if out.scratch || out.plan {
		open = store.OpenScratch // deleted when the command ends: nothing to keep durable
	}
	st, err := open(path)
	if err != nil {
		return err
	}
	defer func() {
		if out.keepOpen && runErr == nil {
			out.st = st
			return
		}
		st.Close() //nolint:errcheck // Release the database handle after the operation.
	}()
	if input != "" && !*runOpts.output.demo {
		if err := st.SaveInput(input); err != nil {
			return err
		}
	}
	budgets := engine.DefaultBudgets()
	budgets.FailOnCapped = *runOpts.output.failCapped
	budgets.Passive = *runOpts.limits.passive
	budgets.Scope = rules
	if *runOpts.limits.depth == 0 {
		budgets.MaxDepth = 1
	} else {
		budgets.MaxDepth = *runOpts.limits.depth
	}
	if *runOpts.limits.maxItems > 0 {
		budgets.MaxItems = *runOpts.limits.maxItems
	}
	budgets.PerTemplate = *runOpts.limits.perTmpl
	budgets.CatchAllStop = max(*runOpts.limits.catchAfter, 0)
	if *runOpts.limits.maxNames > 0 {
		budgets.MaxNames = *runOpts.limits.maxNames
	}
	if *runOpts.limits.parallel > 0 {
		budgets.Parallel = *runOpts.limits.parallel
	}
	budgets.Skip = map[string]bool{}
	if *runOpts.checks.noPaths {
		budgets.Skip["azhaq-paths"] = true
	}
	skipped, err := resolveSkip(splitList(*runOpts.checks.skip))
	if err != nil {
		return usagef("-skip: %v", err)
	}
	for _, name := range skipped {
		budgets.Skip[name] = true
	}
	budgets.Active = map[string]bool{}
	// A domain target the scope names is guessed from the built-in list, unless
	// -dns-brute says otherwise, and the run sends nothing at all to targets
	// under -passive or -probe unless the flag asks.
	bruteBuiltin := *runOpts.names.bruteFile == "default" || (*runOpts.names.bruteFile == "" && scopeNamed && !*runOpts.limits.passive && !*runOpts.scope.probe && domainInScope(seeds, rules))
	if bruteGiven || bruteBuiltin {
		budgets.Active["dns-brute"] = true
	}
	if *runOpts.names.noVhost || !scopeNamed {
		budgets.Skip["azhaq-vhost"] = true // asked unless -no-vhost, once a scope names the hosts
	}
	if *runOpts.names.permute {
		budgets.Active["permute"] = true
	}
	if *runOpts.checks.graphql {
		budgets.Active["graphql"] = true
	}
	if portsEff != "" || *runOpts.ports.portsUDP != "" {
		budgets.Active["ports"] = true
	}
	if *runOpts.checks.dirsFile != "" {
		budgets.Active["dirs"] = true
	}
	if *runOpts.checks.paramsFile != "" {
		budgets.Active["params"] = true
	}
	if !budgets.Scope.Empty() {
		egress.SetScope(budgets.Scope.Allows)
		egress.SetScopeAddr(budgets.Scope.AllowsAddr)
	}
	if len(budgets.Scope.DenyPath) > 0 {
		egress.SetDenyPath(budgets.Scope.DeniedPath)
	}
	egress.SetTargetPorts(targetPorts)
	if !out.plan {
		holdStateChanging(seeds, !*runOpts.limits.sendState, holdGivenTargets(*runOpts.limits.sendState))
		defer egress.SetStateWords(nil, nil, false)
	}
	if *runOpts.access.crawlScope != "" || *runOpts.access.crawlAny || len(runOpts.access.crawlIn) > 0 || len(runOpts.access.crawlOut) > 0 {
		var roots []string
		for _, sd := range seeds {
			if sd.Type == types.TypeURL {
				roots = append(roots, sd.Key())
			}
		}
		if err := crawlscope.Set(crawlscope.Config{Field: *runOpts.access.crawlScope, Any: *runOpts.access.crawlAny, In: runOpts.access.crawlIn, Out: runOpts.access.crawlOut, Roots: roots}); err != nil {
			return usagef("%v", err)
		}
	}
	doneBefore := 0
	if *runOpts.limits.resumeRun != "" {
		st.UseRun(*runOpts.limits.resumeRun)
		budgets.Resume = true
		doneBefore = st.TasksDone()
	} else {
		if err := st.BeginRun(newRunID(), *runOpts.limits.depth, budgets.MaxItems); err != nil {
			return err
		}
		if err := st.SetRunArgs(keptArgs(keepInputs(args, path))); err != nil {
			return err
		}
		if signedIn(*runOpts.browser.login, runOpts.access.cookies, runOpts.access.headers) {
			// The sign-in itself is not kept; hunt reads that the run had one.
			_ = st.SetMeta(signedInKey(st.RunID()), "1")
		}
		if rep.Command != "run" {
			// The command that started the run: azhaq resume prints as it does.
			_ = st.SetMeta("command:"+st.RunID(), rep.Command)
		}
		if listLines != nil {
			if err := st.SetMeta("list:"+st.RunID(), strings.Join(listLines, "\n")); err != nil {
				return err
			}
		}
		if !rules.Empty() {
			// The scope as resolved now: a program's scope changes, and the
			// export of this run describes this run's.
			raw, _ := json.Marshal(rules)
			_ = st.SetMeta("scope:"+st.RunID(), string(raw))
		}
	}
	if answerDir != "" {
		// Where query finds the stored answer of a row.
		_ = st.SetMeta(responsesKey(st.RunID()), answerDir)
	}
	// The catch-all checks of a resumed run ask for the same names as
	// before, so their kept answers serve.
	if *runOpts.limits.resumeRun != "" {
		fetch.SetProbeToken(st.GetMeta("probe:" + *runOpts.limits.resumeRun))
		markDescribed(st) // the description guesses already answered stay answered
	} else {
		_ = st.SetMeta("probe:"+st.RunID(), fetch.ProbeToken())
		_ = st.DropResponses(st.RunID())
	}
	egress.SetRate(*runOpts.limits.rateFlag)
	rep.connectPace, rep.backoffsFrom = stagePacesVia(*runOpts.limits.rateFlag, *runOpts.ports.portRate, *runOpts.ports.portMinRate, *runOpts.limits.hostRate, *runOpts.ports.portProxy != "")["connects-pace"], portscan.Backoffs()
	egress.SetMaxRequests(*runOpts.limits.maxRequests)
	if *runOpts.limits.daily > 0 {
		key := *runOpts.scope.program
		if key == "" {
			key = input
		}
		day := time.Now().UTC().Format(time.DateOnly)
		left := *runOpts.limits.daily - st.Spent(key, day)
		if left <= 0 {
			return fmt.Errorf("-daily-requests: the %d requests of %s are spent (resets at 00:00 UTC)", *runOpts.limits.daily, day)
		}
		if egress.MaxRequests() == 0 || left < egress.MaxRequests() {
			egress.SetMaxRequests(left)
		}
		defer func() { _ = st.AddSpent(key, day, egress.Sent()) }()
	}
	cat := catalog.New()
	if *runOpts.browser.webScheme != "" && *runOpts.browser.webScheme != "http" && *runOpts.browser.webScheme != "https" {
		return usagef("-web-scheme is http or https, got %q", *runOpts.browser.webScheme)
	}
	opts := collectors.Options{Client: client, HTTP: spec, WebPorts: ports, WebScheme: *runOpts.browser.webScheme, NoTech: *runOpts.scope.noTech, NoTakeover: *runOpts.scope.noTakeover, NoFavicon: *runOpts.scope.noFavicon, NoProductReads: budgets.Skip["azhaq-paths"], Probe: *runOpts.scope.probe, PortRate: portPace(*runOpts.limits.rateFlag, *runOpts.ports.portRate), MaxIPs: *runOpts.scope.maxIPs, Shots: *runOpts.browser.shots, Render: *runOpts.browser.render, KnownFiles: *runOpts.checks.knownFiles, FillForms: *runOpts.limits.fillForms, NoMapGuess: *runOpts.limits.noMapGuess, MaxScripts: *runOpts.limits.maxScripts, SubmitForms: *runOpts.limits.submitForms, PathClimb: *runOpts.limits.pathClimb}
	opts.ShotHTML, opts.AskedOnly = *runOpts.browser.shotHTML, askedOnly
	if *runOpts.browser.browserWrites && *runOpts.browser.shots == "" && !*runOpts.browser.render {
		return usagef("-browser-writes lets the pages Chrome loads send writes: give it with -browser or -screenshots")
	}
	if *runOpts.browser.interact && !*runOpts.browser.render {
		return usagef("-interact clicks the pages Chrome loads: give it with -browser")
	}
	if !out.plan {
		led, err := startLedger(*runOpts.limits.ledgerFlag, *runOpts.limits.killFile, path, out.scratch, rules, *runOpts.limits.sealTo)
		if err != nil {
			return err
		}
		defer led.close(rep)
		if *runOpts.limits.resumeRun != "" {
			led.holdWrites(st, *runOpts.limits.resumeRun)
		}
	}
	if (*runOpts.browser.shots != "" || *runOpts.browser.render) && out.plan {
		opts.Browser = &browser.Browser{} // never started: the collectors that need Chrome are listed
	}
	if *runOpts.browser.chromeSandbox && *runOpts.browser.chromeNoSandbox {
		return usagef("-chrome-require-sandbox and -chrome-no-sandbox contradict each other: drop one")
	}
	browser.RequireSandbox, browser.AllowNoSandbox = *runOpts.browser.chromeSandbox, *runOpts.browser.chromeNoSandbox // for the sign-in's Chrome too
	if (*runOpts.browser.shots != "" || *runOpts.browser.render) && !out.plan {
		if *runOpts.browser.chromePath != "" {
			if st, err := os.Stat(*runOpts.browser.chromePath); err != nil || st.IsDir() {
				return usagef("-chrome %s: not a file", *runOpts.browser.chromePath)
			}
		} else if _, err := browser.Find(); err != nil {
			return fmt.Errorf("-screenshots and -browser: %w", err)
		}
		hdr := map[string]any{}
		for k, vs := range fetch.Extra {
			if len(vs) > 0 && !strings.EqualFold(k, "User-Agent") {
				hdr[k] = strings.Join(vs, ", ")
			}
		}
		waitGiven := false
		fs.Visit(func(f *flag.Flag) { waitGiven = waitGiven || f.Name == "shot-wait" })
		bb, err := shotBrowser(shotOptions{size: *runOpts.browser.shotSize, full: *runOpts.browser.shotFull, wait: *runOpts.browser.shotWait, waitGiven: waitGiven, timeout: *runOpts.browser.shotTimeout, format: *runOpts.browser.shotFormat,
			quality: *runOpts.browser.shotQuality, js: *runOpts.browser.shotJS, codes: *runOpts.browser.shotCodes, chrome: *runOpts.browser.chromePath, proxy: *runOpts.browser.chromeProxy, profile: *runOpts.browser.chromeProfile, ports: *runOpts.browser.unsafePorts})
		if err != nil {
			return err
		}
		bb.Tabs, bb.UserAgent, bb.Header, bb.Writes = *runOpts.browser.tabs, browserAgent(), hdr, *runOpts.browser.browserWrites
		opts.Browser = bb
		if *runOpts.browser.interact {
			opts.Browser.Interact = *runOpts.browser.interactClicks
		}
		defer opts.Browser.Close()
		if err := opts.Browser.Start(); err != nil {
			return chromeStartErr(fmt.Errorf("-screenshots and -browser: %w", err))
		}
	}
	resolvers, err := dnsr.ParseResolvers(*runOpts.names.resolversFile)
	if err != nil {
		return usagef("-resolvers: %v", err)
	}
	// In force before the sign-in: Chrome's connections dial through them too.
	opts.DNS = useResolvers(resolvers, *runOpts.names.dnsRate)
	probePool = opts.DNS
	var loginHome string
	var loginRenew func(context.Context) error
	var loginLanded *landing
	if *runOpts.browser.login != "" && out.plan {
		rep.Notes = append(rep.Notes, fmt.Sprintf("the run signs in at %s as %s with Chrome first", *runOpts.browser.login, *runOpts.browser.loginUser))
	} else if *runOpts.browser.login != "" {
		base := fetch.CurrentExtra().Clone()
		if base == nil {
			base = http.Header{} // not nil: signIn reads nil as "the headers now sent"
		}
		landed, err := signIn(opts.Browser, *runOpts.browser.login, *runOpts.browser.loginUser, *runOpts.browser.loginPass, rep, base)
		if err != nil {
			return err
		}
		home := landed.URL
		loginHome, loginLanded = home, &landed
		loginRenew = func(context.Context) error {
			// The requests going on meanwhile keep the old session until the
			// new one is set: a stripped one would answer them as a visitor.
			_, err := signIn(opts.Browser, *runOpts.browser.login, *runOpts.browser.loginUser, *runOpts.browser.loginPass, rep, base)
			return err
		}
		// The page the login ended on is the signed-in app.
		if home != *runOpts.browser.login && hasHost(seeds, home) {
			seeds = append(seeds, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": home}})
		}
	}
	if portsEff != "" {
		if opts.Ports, err = portscan.Ports(portsEff); err != nil {
			return fmt.Errorf("-ports: %w", err)
		}
		if *runOpts.ports.portSkip != "" {
			if opts.Ports, err = portscan.Exclude(opts.Ports, *runOpts.ports.portSkip); err != nil {
				return usagef("-port-skip: %v", err)
			}
		}
	}
	if portsEff != "" && *runOpts.ports.portsSpec == "" {
		// The ports -web-ports asks of an address are asked in pass 1 too: an answer there is the address's.
		if wp, err := parsePorts(*runOpts.web.webPorts); err == nil && len(wp) > 0 {
			opts.Ports = unionInts(opts.Ports, wp)
		}
		rep.Notes = append(rep.Notes, "no -ports given, and a range or an address is among the targets: -ports default, the "+plural(len(opts.Ports), "port")+" of the first pass on every address, then every TCP port of each address that answered it (-ports none turns it off)")
	}
	portsLeft := leftOutOf(portsEff, opts.Ports, *runOpts.ports.portSkip)
	if portsLeft != nil && !out.plan && !out.embedded {
		rep.PortsLeftOut = portsLeft
		rep.Notes = append(rep.Notes, portsLeft.line("-ports", portsEff))
	}
	portCfg.Escalate = portscan.Escalates(portsEff)
	if rep.Command == "ports" {
		portCfg.PortsFlag = "-p"
	}
	if portCfg.Escalate && *runOpts.ports.portsSpec == "" {
		portCfg.Also = urlPortsOn(seeds)
	}
	if *runOpts.ports.portsUDP != "" {
		if opts.UDPPorts, err = portscan.UDPPorts(*runOpts.ports.portsUDP); err != nil {
			return fmt.Errorf("-ports-udp: %w", err)
		}
	}
	opts.PortConfig = portCfg
	opts.PortConfig.WebCost = webServiceCost(budgets.Skip, opts.Paths, *runOpts.scope.noFavicon, *runOpts.checks.knownFiles)
	if len(opts.Ports) > 0 || len(opts.UDPPorts) > 0 {
		if obs, err := st.Observations(); err == nil {
			opts.PortConfig.Prior = portcol.Priors(obs) // scans a limit stopped: resume asks the rest
			if *runOpts.limits.resumeRun != "" {
				opts.PortConfig.Swept = portcol.Swept(obs, runStart(st, *runOpts.limits.resumeRun)) // and not the addresses it finished
			}
		}
	}
	if *runOpts.checks.paramsFile != "" {
		words, ok := paramcol.Builtin(*runOpts.checks.paramsFile)
		if !ok {
			var err error
			if words, err = loadLines(*runOpts.checks.paramsFile); err != nil {
				return err
			}
		}
		method := strings.ToUpper(*runOpts.checks.paramsMethod)
		var targets map[string]paramcol.Target
		if *runOpts.checks.paramsTargets != "" {
			raw, err := os.ReadFile(*runOpts.checks.paramsTargets)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &targets); err != nil {
				return fmt.Errorf("-params-targets %s: %w", *runOpts.checks.paramsTargets, err)
			}
			for u, t := range targets {
				if m := strings.ToUpper(t.Method); m != "" && m != "GET" && !*runOpts.checks.paramsWrites {
					return usagef("-params-targets %s: %s asks with %s, which may change data: add -params-writes", *runOpts.checks.paramsTargets, u, m)
				}
			}
		}
		opts.Params = paramcol.Options{Words: words, PerHost: *runOpts.checks.paramsPerHost, Rate: *runOpts.checks.paramsRate,
			Threads: *runOpts.checks.paramsThreads, Chunk: *runOpts.checks.paramsChunk, Method: method, Writes: *runOpts.checks.paramsWrites, Include: *runOpts.checks.paramsInclude,
			Delay: *runOpts.checks.paramsDelay, Stable: *runOpts.checks.paramsStable, Timeout: *runOpts.checks.paramsTimeout, Targets: targets, All: *runOpts.checks.paramsAll, KeepDir: *runOpts.checks.paramsOd}
		if *runOpts.checks.paramsOd != "" {
			if err := os.MkdirAll(*runOpts.checks.paramsOd, 0o750); err != nil {
				return usagef("-params-od %s: %v", *runOpts.checks.paramsOd, err)
			}
		}
	}
	if *runOpts.checks.dirsFile != "" {
		var words []string
		if *runOpts.checks.dirsFile == dirscol.Builtin {
			words = dirscol.DefaultWords()
		} else {
			var err error
			if words, err = loadWordlist(*runOpts.checks.dirsFile, *runOpts.checks.dirsIC); err != nil {
				return err
			}
		}
		opts.Dirs = dirscol.Options{Words: words, Extensions: splitList(*runOpts.checks.dirsExt), Depth: *runOpts.checks.dirsDepth, Threads: *runOpts.checks.dirsThreads, Rate: *runOpts.checks.dirsRate, KeepDir: *runOpts.checks.dirsOd}
		if *runOpts.checks.dirsOd != "" {
			if err := os.MkdirAll(*runOpts.checks.dirsOd, 0o750); err != nil {
				return usagef("-dirs-od %s: %v", *runOpts.checks.dirsOd, err)
			}
		}
		given := map[string]string{}
		for k, v := range runOpts.checks.dirsMatch {
			given[k] = *v
		}
		if opts.Dirs.Set, err = dirsSet(given, "-dirs-"); err != nil {
			return err
		}
		opts.Dirs.NoCalibration = !*runOpts.checks.dirsCal
	}
	if *runOpts.output.pathsFile != "" {
		if opts.Paths, err = loadPathList(*runOpts.output.pathsFile); err != nil {
			return err
		}
	}
	if *runOpts.checks.graphqlWordlist != "" {
		if opts.GraphQLWordlist, err = loadLines(*runOpts.checks.graphqlWordlist); err != nil {
			return err
		}
	}
	switch {
	case bruteBuiltin:
		opts.BruteWords = brutecol.DefaultWords()
	case bruteGiven:
		if opts.BruteWords, err = loadLines(*runOpts.names.bruteFile); err != nil {
			return err
		}
	}
	// A -max-names the user gave also caps the names guessing asks; the default
	// cap is for the names looked up, and never cuts a wordlist.
	guessBudget = brutecol.NewBudget(*runOpts.limits.maxNames)
	brutecol.ResetPermuteProgress()
	if *runOpts.limits.resumeRun != "" {
		if obs, err := st.ObservationsOf([]string{brutecol.PermuteName}, nil); err == nil {
			brutecol.ResumePermuteProgress(obs) // what the stopped run asked counts, and is not asked again
		}
	}
	if guessBudget != nil && *runOpts.limits.resumeRun != "" {
		if obs, err := st.Observations(); err == nil {
			guessBudget.AskedBefore(brutecol.Asked(obs)) // the stopped run's guesses: resume asks the rest
		}
	}
	opts.GuessBudget = guessBudget
	providerPaths := subcol.ProviderPaths()
	if *runOpts.names.providersFile != "" {
		providerPaths = []string{*runOpts.names.providersFile}
	}
	keys, _, err := subcol.LoadProviders(providerPaths...)
	if err != nil {
		return fmt.Errorf("provider keys: %w", err)
	}
	if unknown := subcol.Unknown(splitList(*runOpts.names.sourcesList)); len(unknown) > 0 && *runOpts.names.sourcesList != "none" { // none: no passive source
		msg := "no source named " + strings.Join(unknown, ", ") + " (azhaq subs -ls lists them)"
		if len(unknown) == len(splitList(*runOpts.names.sourcesList)) {
			return usagef("-sources: %s", msg)
		}
		rep.Notes = append(rep.Notes, msg)
	}
	if *runOpts.names.sourcesList == "none" {
		var conflict error
		asks := map[string]string{"urls-sources": "an archive", "urls-archive": "an archive", "asn": "RIPEstat"}
		fs.Visit(func(f *flag.Flag) {
			if what, ok := asks[f.Name]; ok && conflict == nil {
				conflict = usagef("-sources none asks no third party, and -%s asks %s: give one of them", f.Name, what)
			}
		})
		if conflict != nil {
			return conflict
		}
	}
	rates, err := parseSourceRates(*runOpts.names.sourceRates)
	if err != nil {
		return usagef("-source-rates: %v", err)
	}
	if *runOpts.names.extraWait < 0 {
		return usagef("-extra-wait is not negative")
	}
	if *runOpts.names.sourceRate < 0 || *runOpts.names.maxResults < 0 || *runOpts.names.maxBody < 0 || *runOpts.names.maxTime < 0 {
		return usagef("-source-rate, -max-results, -max-time and -max-body are not negative")
	}
	opts.Subdomains = subcol.Options{Keys: keys, Only: splitList(*runOpts.names.sourcesList), Exclude: splitList(*runOpts.names.excludeSources), All: *runOpts.names.allSources, NoHistory: *runOpts.names.noHistory, DataDir: historyDirOf(*runOpts.names.historyDir, path, out.scratch || out.plan), SourceTimeout: *runOpts.names.sourceTimeout, ExtraWait: extraWaitOf(*runOpts.names.extraWait),
		SourceRate: *runOpts.names.sourceRate, SourceRates: rates, MaxResults: *runOpts.names.maxResults, MaxTime: *runOpts.names.maxTime, MaxBody: *runOpts.names.maxBody, MaxNames: *runOpts.limits.maxNames, NoCheck: subsMode.NoCheck, GuessSamples: subsMode.GuessSamples, Recursive: subsMode.Recursive, Proxy: *runOpts.names.sourceProxy, NoGuessCheck: subsMode.NoGuessCheck}
	urlKeys := maps.Clone(keys)
	if urlKeys == nil {
		urlKeys = map[string][]string{}
	}
	if urlscanKey != "" {
		urlKeys["urlscan"] = []string{urlscanKey}
	}
	opts.URLs = urlcol.Options{Keys: urlKeys, Out: *runOpts.archive.urlsOut, OutFrom: *runOpts.archive.urlsFrom, Timeout: *runOpts.browser.urlsTimeout,
		Apex: !*runOpts.archive.urlsSubs, Only: splitList(*runOpts.archive.urlsSources), FirstPath: *runOpts.archive.urlsFP, Blacklist: splitList(*runOpts.archive.urlsBlacklist), Proxy: *runOpts.archive.urlsProxy,
		MaxPages: *runOpts.archive.urlsPages, MaxURLs: *runOpts.archive.urlsMax, Raw: *runOpts.archive.urlsRaw, AsGiven: *runOpts.archive.urlsRawURLs, KeepJunk: *runOpts.archive.urlsKeepJunk, OnRow: urlSink}
	if !rules.Empty() {
		// -allow www.example.org names a host and not its domain: no domain is
		// queued, so the archives are asked for the host itself.
		opts.URLs.Hosts = func(h string) bool {
			d := normalize.RegistrableDomain(h)
			return rules.Allows(h) && (d == "" || !rules.Allows(d))
		}
	}
	if *runOpts.archive.urlsPages == 0 {
		opts.URLs.MaxPages = math.MaxInt32
	}
	if *runOpts.archive.urlsMax == 0 {
		opts.URLs.MaxURLs = math.MaxInt32
	}
	if *runOpts.archive.urlsRetries < 0 {
		return usagef("-urls-retries %d: give 0 or more", *runOpts.archive.urlsRetries)
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "urls-pause":
			opts.URLs.Pause = runOpts.archive.urlsPause
		case "urls-retries":
			opts.URLs.Retries = runOpts.archive.urlsRetries // given: a count; not given: until the time is spent
		}
	})
	opts.URLs.Filters = urlcol.Filters{MatchStatus: splitList(*runOpts.archive.urlsMC), DropStatus: splitList(*runOpts.archive.urlsFC), MatchMime: splitList(*runOpts.archive.urlsMT), DropMime: splitList(*runOpts.archive.urlsFT), From: *runOpts.archive.urlsFrom2, To: *runOpts.archive.urlsTo}
	if err := opts.URLs.Filters.Validate(); err != nil {
		return usagef("-urls-*: %v", err)
	}
	if err := urlcol.CheckSources(opts.URLs.Only); err != nil {
		return usagef("-urls-sources: %v", err)
	}
	if *runOpts.archive.urlsProxy != "" {
		if _, err := urlcol.ParseProxy(*runOpts.archive.urlsProxy); err != nil {
			return usagef("-urls-proxy: %v", err)
		}
	}
	if !out.scratch {
		opts.URLs.Archive, opts.URLs.RunID = urlcol.ArchivePath(path), st.RunID()
	}
	if opts.URLs.Bases, err = archiveBases(runOpts.archive.urlsArchive); err != nil {
		return usagef("-urls-archive: %v", err)
	}
	if *runOpts.archive.urlsOut != "" && *runOpts.limits.resumeRun == "" {
		if err := os.WriteFile(*runOpts.archive.urlsOut, nil, 0o644); err != nil { // start empty; each domain appends
			return err
		}
	}
	collectors.Register(cat, opts)
	if extraCollectors != nil {
		extraCollectors(cat)
	}
	if *runOpts.names.sourcesList == "none" {
		// No passive source means no third party at all: the archives, RDAP, search
		// engines and RIPEstat are as much a source as crt.sh. Only the resolvers
		// and the targets are asked.
		for _, n := range cat.Names() {
			if engine.IsThirdParty(n) {
				budgets.Skip[n] = true
			}
		}
	}
	if *runOpts.scope.probe {
		budgets.MaxDepth = 1 // the listed targets only: no CNAME or redirect targets
		if spec != nil && (spec.TLSProbe || spec.CSPProbe) {
			budgets.MaxDepth = 4 // and the names their certificates or policies give
		}
		// What the command line asks for by name runs: a flag is never dropped.
		asked := map[string]bool{
			"azhaq-dirs": *runOpts.checks.dirsFile != "", "azhaq-params": *runOpts.checks.paramsFile != "", "azhaq-ports": portsEff != "" || *runOpts.ports.portsUDP != "",
			"azhaq-shots": *runOpts.browser.shots != "", "azhaq-render": *runOpts.browser.render, "azhaq-dns-brute": bruteGiven, "azhaq-permute": *runOpts.names.permute,
			"azhaq-graphql": *runOpts.checks.graphql, "azhaq-graphql-schema": *runOpts.checks.graphql,
		}
		for _, n := range cat.Names() {
			if n != "azhaq-dns" && n != "azhaq-http" && !asked[n] {
				budgets.Skip[n] = true
			}
		}
		// A flag only a collector -probe leaves out reads has nothing to act on.
		off := map[string]string{"fill-forms": "the crawl", "submit-forms": "the crawl", "path-climb": "the crawl", "known-files": "the path checks"}
		var conflict error
		fs.Visit(func(f *flag.Flag) {
			if what, ok := off[f.Name]; ok && conflict == nil && f.Value.String() != "" && f.Value.String() != "false" {
				conflict = usagef("-probe turns off %s, and -%s is for it: give one of them", what, f.Name)
			}
		})
		if conflict != nil {
			return conflict
		}
	}
	paths := append(append([]string{}, pathscol.DefaultWordlist...), opts.Paths...)
	if *runOpts.checks.knownFiles != "" {
		paths = pathscol.KnownFiles(*runOpts.checks.knownFiles) // these replace the built-in checks
	}
	send := sendLimits{noThirdParty: *runOpts.names.sourcesList == "none", max: *runOpts.limits.maxRequests, by: "-max-requests", noFavicon: *runOpts.scope.noFavicon, chrome: *runOpts.browser.shots != "" || *runOpts.browser.render, shots: *runOpts.browser.shots, render: *runOpts.browser.render, chromeWrites: *runOpts.browser.browserWrites,
		interact: *runOpts.browser.interact, dirs: *runOpts.checks.dirsFile != "", params: *runOpts.checks.paramsFile != "", login: *runOpts.browser.login, loginUser: *runOpts.browser.loginUser, graphql: *runOpts.checks.graphql, submitForms: *runOpts.limits.submitForms,
		portsOn: len(runOpts.ports.portsOn) > 0, portDetect: portCfg.Detect, portPayload: len(portCfg.Payload) > 0, portDiscover: portCfg.Discover}
	if m := strings.ToUpper(*runOpts.checks.paramsMethod); *runOpts.checks.paramsFile != "" && m != "GET" {
		send.paramsBody = m
	}
	send.tcpPorts, send.udpPorts = len(opts.Ports), len(opts.UDPPorts)
	send.portsLeft, send.portsSpec = portsLeft, portsEff
	send.portList, send.portUDPList, send.portsFor = opts.Ports, opts.UDPPorts, portCfg.PortsFor
	send.portExcludeCDN, send.portThreshold = portCfg.ExcludeCDN, portCfg.Threshold
	send.portEscalate, send.portAlso, send.portSkip = portCfg.Escalate, portCfg.Also, portCfg.NoPorts
	send.portPasses, send.portNameAddrs = portPasses(portCfg.Retries), portNameAddrs(portCfg)
	send.dirsDepth, send.paramsWrites = *runOpts.checks.dirsDepth, *runOpts.checks.paramsWrites
	send.dirsWordList, send.dirsExtList, send.guessBudget, send.bruteList = opts.Dirs.Words, opts.Dirs.Extensions, *runOpts.limits.maxNames, opts.BruteWords
	send.axfr, send.resolvers, send.dnsRate = out.axfr, resolvers, *runOpts.names.dnsRate
	send.noTakeover, send.noFollow = *runOpts.scope.noTakeover, *runOpts.limits.noFollow
	send.dirsWords, send.dirsExts, send.paramsN = len(opts.Dirs.Words), len(opts.Dirs.Extensions), len(opts.Params.Words)
	send.dirsNoCal = opts.Dirs.NoCalibration
	send.sendState, send.holdGiven = *runOpts.limits.sendState, holdGivenTargets(*runOpts.limits.sendState)
	if !*runOpts.limits.sendState {
		send.dirsHold = true
		send.dirsHeld = dirscol.HeldWords(opts.Dirs.Words, opts.Dirs.Extensions)
	}
	send.proxyAsk = asksProxy(*runOpts.access.proxyFlag)
	send.session, send.sessionEvery = fetch.HasSession(), *runOpts.browser.sessionEvery
	send.verify = runOpts.checks.verifyFl.on
	send.verifyLogins = runOpts.checks.verifyLoginsFl.on
	send.advisories = advisoryPlan(runOpts.checks.advFlags)
	send.hostGuesses = *runOpts.limits.hostGuesses
	send.bruteBuiltin = bruteBuiltin
	send.paramsWords, send.paramsPages = len(opts.Params.Words), *runOpts.checks.paramsPerHost
	// The GETs among the targets whose own name declares a state change
	// are named before anything is sent: in a plan's list, and in a run's
	// first lines and summary. Nothing is withheld by naming them.
	preState := stateChangesOfSeeds(seeds, rules, holdGivenTargets(*runOpts.limits.sendState))
	if !out.plan && len(preState) > 0 {
		rep.StateChanging = append(rep.StateChanging, preState...)
		for _, e := range preState {
			rep.Notes = append(rep.Notes, e.line())
			if !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded {
				fmt.Fprintf(os.Stderr, "azhaq %s: %s\n", rep.Command, e.line())
			}
		}
	}
	if !out.plan && !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded && rep.Command == "run" {
		fence.announce()
	}
	for _, n := range resolverDenyNotes(resolvers, rules, out.axfr) {
		rep.Notes = append(rep.Notes, n)
		if !out.plan && !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded {
			fmt.Fprintf(os.Stderr, "azhaq %s: %s\n", rep.Command, n)
		}
	}
	if !out.plan && !*runOpts.limits.sendState {
		dirsHeld, dirsAll, pathsHeld := send.dirsHeld, send.dirsWords*(1+send.dirsExts), 0
		if *runOpts.output.pathsFile != "" && !budgets.Skip["azhaq-paths"] {
			pathsHeld = pathscol.HeldWords(opts.Paths)
		}
		for _, n := range heldListNotes(dirsHeld, dirsAll, pathsHeld, send.dirsDepth) {
			rep.Notes = append(rep.Notes, n)
			if !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded {
				fmt.Fprintf(os.Stderr, "azhaq %s: %s\n", rep.Command, n)
			}
		}
	}
	if out.plan {
		if *runOpts.limits.daily > 0 && (send.max == 0 || *runOpts.limits.daily < send.max) {
			// A plan reads no database: what today's runs spent is not
			// taken off.
			send.max, send.by = *runOpts.limits.daily, "-daily-requests; what today's runs spent is not counted"
		}
		plan := buildPlan(cat, seeds, budgets, paths, paceLimits(limitsOf(budgets, *runOpts.limits.maxRequests, *runOpts.limits.rateFlag, *runOpts.output.timeout, *runOpts.limits.daily), *runOpts.limits.rateFlag, *runOpts.ports.portRate, *runOpts.ports.portMinRate, *runOpts.limits.hostRate, *runOpts.ports.portProxy != ""), send, rep)
		plan.Scope = fence
		rep.Results, rep.what = len(plan.Targets), "targets"
		if out.planInto != nil {
			*out.planInto = plan
			return nil
		}
		return printPlan(plan, *runOpts.output.jsonOut)
	}
	if *runOpts.limits.workerOf != "" {
		return runWorker(cat, *runOpts.limits.workerOf, *runOpts.limits.workerToken, budgets.Parallel)
	}
	var streamEnd func([]engine.MapEntry)
	var streamNamed func(kind, key, same, more, collector string, fields map[string]any) bool
	if *runOpts.output.stream && observer == nil {
		observer, streamEnd, streamNamed = newStreamLive(*runOpts.output.jsonOut)
		defer func() { observer = nil }()
	}
	eng := &engine.Engine{Cat: cat, Store: st, Observe: observer, Client: client}
	if *runOpts.limits.serve != "" {
		if *runOpts.limits.workerToken == "" {
			*runOpts.limits.workerToken = newToken()
		}
		cfg, err := forWorkers(fs, args, runOpts.access.allow, runOpts.access.deny)
		if err != nil {
			return err
		}
		cfg.DenyPath, cfg.SignIn, cfg.Given = budgets.Scope.DenyPath, *runOpts.browser.login, givenURLs(seeds)
		if bruteBuiltin && *runOpts.names.bruteFile == "" {
			cfg.Args = append(cfg.Args, "-dns-brute=default") // the guesses are lent too: the workers need the list
		}
		eng.Workers = engine.NewWorkers()
		stopServe, err := serveWorkers(*runOpts.limits.serve, *runOpts.limits.workerToken, eng.Workers, cfg, func(rep fetch.SessionReport) {
			// Made now, though the work is lent: the run's own requests would not.
			fetch.AbsorbReport(&rep, 0, true)
			_ = fetch.CheckDue(context.Background())
		})
		if err != nil {
			return fmt.Errorf("-serve: %w", err)
		}
		defer stopServe()
		fmt.Fprintf(os.Stderr, "azhaq: workers can join with: AZHAQ_WORKER_TOKEN=%s azhaq worker -server http://%s\n", *runOpts.limits.workerToken, *runOpts.limits.serve)
	}

	log := timing.New()

	ctx, stop := stopContext()
	defer stop()
	// The run's wall-clock bound: -timeout, or -max-time when that is shorter,
	// which then bounds every phase and not only the wait on the sources.
	bound, boundBy := *runOpts.output.timeout, "-timeout"
	if *runOpts.names.maxTime > 0 && (bound == 0 || *runOpts.names.maxTime < bound) {
		bound, boundBy = *runOpts.names.maxTime, "-max-time"
	}
	if bound > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, bound)
		defer cancel()
	}
	ctx = timing.With(ctx, log)
	// Under -json, stderr holds JSON only: failures and limits are in the
	// summary, not printed as they happen.
	hushed := (*runOpts.output.quiet || *runOpts.output.jsonOut) && !*runOpts.output.verbose
	switch {
	case hushed:
		ctx = engine.WithQuiet(ctx)
	case *runOpts.output.verbose:
		ctx = engine.WithVerbose(ctx)
	default:
		ctx = engine.WithProgress(ctx)
	}
	// A command that is still working says so every few seconds (not with
	// -quiet, which the commands built on run give; -silent is that): with
	// -json as JSON lines, as everything on stderr is.
	stopTicker := func() {}
	progMode := progressMode(*runOpts.output.quiet, *runOpts.output.verbose, *runOpts.output.jsonOut, out.progress)
	// The listeners the run names are read as they are stored: a stream prints
	// their lines, and a progress line says when hunt has rows to show.
	var live *liveHunt
	if streamNamed != nil || (progMode != "" && !out.scratch) {
		live = startLiveHunt(st, path, streamNamed)
		defer live.finish()
		ctx = withLiveHunt(ctx, live)
		prev := eng.Observe
		eng.Observe = func(e types.Entity, o types.Observation) {
			if prev != nil {
				prev(e, o)
			}
			live.note(o)
		}
	}
	// -verify reads each listener the moment a row names its service, while the
	// sweep goes on; verifyStage sends what is left after the stages.
	var early *earlyVerify
	if runOpts.checks.verifyFl.on && !out.plan && earlyVerifyOn {
		ctx, early = startEarlyVerify(ctx, st, "azhaq "+rep.Command+" -verify")
		defer early.abandon()
		prev := eng.Observe
		eng.Observe = func(e types.Entity, o types.Observation) {
			if prev != nil {
				prev(e, o)
			}
			early.note(o)
		}
	}
	if mode := progMode; mode != "" {
		cfg := progressCfg{JSON: mode == "json", Cap: egress.MaxRequests(), CapBy: "-max-requests", Timeout: bound, TimeoutBy: boundBy}
		if *runOpts.limits.daily > 0 && egress.MaxRequests() != *runOpts.limits.maxRequests {
			cfg.CapBy = "-daily-requests"
		}
		if !cfg.JSON {
			if l := cfg.paceLine(*runOpts.limits.rateFlag); l != "" {
				fmt.Fprintln(os.Stderr, l)
			}
		}
		t0 := time.Now()
		settled0 := portcol.Settled()
		stopTicker = startProgress(ctx, cfg, os.Stderr, func() progressSnap {
			snap := progressSnap{At: time.Since(t0), Sent: egress.Departed(), Done: st.TasksDone(), Left: st.TasksLeft()}
			if !out.scratch && live.Stored() {
				snap.Hunt = huntSoFar(path)
			}
			tasks, _ := st.TasksOf(portcol.Name)
			snap.Ports, snap.AddrDone, snap.AddrLeft = portProgress(tasks, int(portcol.Settled()-settled0))
			snap.PermAsked, snap.PermTotal = permuteProgress(st)
			snap.GuessTaken, snap.GuessCap, snap.GuessHeld = guessBudget.Use()
			if early != nil {
				snap.FirstProved, snap.FirstProvedAt = early.run.FirstProved()
			}
			return snap
		})
	}
	defer stopTicker()

	t0 := time.Now()
	if *runOpts.output.factsPath != "" {
		facts, err := connector.ReadFile(*runOpts.output.factsPath)
		if err != nil {
			return err
		}
		done := timing.Start(ctx, "ingest", *runOpts.output.factsPath)
		hints, err := eng.Ingest(ctx, facts)
		done()
		if err != nil {
			return err
		}
		seeds = append(seeds, hints...)
	}
	if *runOpts.output.execCmd != "" {
		argv, err := splitCmd(*runOpts.output.execCmd)
		if err != nil {
			return err
		}
		done := timing.Start(ctx, "connector", argv[0])
		facts, err := connector.Exec(ctx, argv, engine.ExpandSeeds(seeds))
		done()
		if err != nil {
			fmt.Fprintf(os.Stderr, "azhaq: connector %s: %v\n", argv[0], err)
			if recErr := eng.NoteExternalError(seeds, "connector", fmt.Errorf("%s: %w", argv[0], err)); recErr != nil {
				return recErr
			}
		} else if !*runOpts.output.quiet && !*runOpts.output.jsonOut {
			fmt.Fprintf(os.Stderr, "  . connector %s (%s)\n", argv[0], connector.Protocol)
		}
		if len(facts) > 0 {
			hints, err := eng.Ingest(ctx, facts)
			if err != nil {
				return err
			}
			seeds = append(seeds, hints...)
		}
	}
	if err := st.SaveSeeds(engine.ExpandSeeds(seeds)); err != nil {
		return err
	}
	stopKeep := func() {}
	if !out.scratch {
		stopKeep = engine.KeepResponses(st, *runOpts.limits.resumeRun != "")
	}
	if !out.plan {
		watchSession(ctx, seeds, loginHome, *runOpts.browser.login, loginRenew, loginLanded, rep, *runOpts.browser.sessionEvery)
	}
	// What the run will send, counted before it sends: said first when it is
	// not small, and kept for the summary to set beside what was sent.
	var estimate *costEstimate
	var portHosts []string // the names and addresses the port scan was planned on
	if *runOpts.limits.resumeRun == "" {
		pl := planFor(cat, seeds, budgets, paths, paceLimits(limitsOf(budgets, *runOpts.limits.maxRequests, *runOpts.limits.rateFlag, *runOpts.output.timeout, *runOpts.limits.daily), *runOpts.limits.rateFlag, *runOpts.ports.portRate, *runOpts.ports.portMinRate, *runOpts.limits.hostRate, *runOpts.ports.portProxy != ""), send, rep)
		ep := pl.Estimate
		estimate = &ep
		for _, t := range pl.Targets {
			if slices.Contains(t.Collectors, "azhaq-ports") {
				portHosts = append(portHosts, t.Key)
			}
		}
		if !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded && !out.estimated && ep.Total.contacts() > trivialRun {
			printEstimate(os.Stderr, "azhaq: before sending, the run's estimate is ", ep)
		}
	}
	// -max-requests is shared by stage: the sweep sends up to its share and
	// the rest is held for the pages and links the answers lead to.
	var shares budgetSplit
	if c := egress.MaxRequests(); c > 0 && !*runOpts.checks.noPaths {
		shares = splitBudget(c, webServices(seeds), !*runOpts.scope.noFavicon, pathscol.DescriptionChecks(paths), len(paths), sweepChecks(cat, paths))
		if shares.Binds {
			egress.SetSweepShare(shares.Sweep)
			defer egress.SetSweepShare(-1)
		}
	}
	localErr := eng.RunLocal(ctx, seeds, budgets)
	stopKeep()
	if localErr != nil && !errors.Is(localErr, context.Canceled) && !errors.Is(localErr, context.DeadlineExceeded) {
		return localErr
	}
	stopTicker()
	ents, _ := st.Entities()
	obs, _ := st.Observations()
	// -advisories: Part 1 matches what the run already confirmed and
	// sends nothing more; Part 2's reads, with -advisories-confirm, go
	// through egress here, while the run's ledger and budget are still
	// the run's, and count in rep.Requests below.
	var advLeads []advisory.Lead
	var advFailures []engine.Failure
	advNote := ""
	if runOpts.checks.advFlags.on {
		advLeads, advFailures, advNote = advisoryStage(ctx, st, obs, runOpts.checks.advFlags)
		liveWake(ctx)
		obs, _ = st.Observations()
	}
	// -verify: the data-store checks make their one read here, while
	// the run's ledger and budget are still the run's; the advisory
	// results label the leads above and send nothing more.
	var verifyResults []verify.Result
	var verifyFailures []engine.Failure
	verifyNote := ""
	if runOpts.checks.verifyFl.on {
		verifyResults, verifyFailures, verifyNote = verifyStage(ctx, st, obs, advLeads, "azhaq "+rep.Command+" -verify")
		obs, _ = st.Observations()
	}
	// -verify-logins: published default logins and unauthenticated
	// reads, a separate flag and a separate collector (azhaq-verify-
	// logins) since, unlike -verify's checks, these send writes.
	loginsNote := ""
	if runOpts.checks.verifyLoginsFl.on {
		var loginResults []verify.Result
		var loginFailures []engine.Failure
		loginResults, loginFailures, loginsNote = loginsStage(ctx, st, obs, "azhaq "+rep.Command+" -verify-logins")
		verifyResults = append(verifyResults, loginResults...)
		verifyFailures = append(verifyFailures, loginFailures...)
		obs, _ = st.Observations()
	}
	edges, _ := st.Edges()
	leftover, _ := st.LoadLeftover()
	scope := engine.ScopeSeeds(seeds, ents, edges)
	_ = st.SaveSeeds(scope)
	stats, err := st.Stats()
	if err != nil {
		return err
	}
	rows := engine.BuildMap(ents, scope, obs, leftover, stats.Capped)
	if *runOpts.output.verbose {
		fmt.Fprint(os.Stderr, log.Report(time.Since(t0)))
	}
	shown := rows
	if *runOpts.limits.noCatchAll {
		shown = withoutCatchAll(rows, engine.CatchAllHeldIDs(obs))
	}
	// The default text view counts the rows the run's own requests show
	// to say nothing of a route in a line of their class each.
	foldView := !*runOpts.limits.allRows && !*runOpts.output.jsonOut
	folder := engine.NewFolder(obs)
	var foldGroups []engine.FoldGroup
	if foldView {
		// The assets that answered are one line, and the routes and the rows
		// behind a finding come first (the summary folds the same way).
		folder.Behind(findingURLs(rows, obs))
		folder.FoldAnswered()
		var folded []engine.MapEntry
		shown, folded = folder.Split(shown)
		shown = folder.RoutesFirst(shown)
		foldGroups = folder.Groups(folded)
	}
	// The view that lists every row keeps each name its own row: only the
	// text map folds dead names into a summary row.
	group := engine.GroupTemplates
	if !foldView {
		group = engine.GroupURLTemplates
	}
	live.finish() // the lines of the listeners named, before the map's
	if streamEnd != nil {
		streamEnd(group(shown))
	}
	sink := runSink(!*runOpts.output.quiet && !out.embedded, rowsOut)
	switch {
	case sink == nil:
	case *runOpts.output.jsonOut:
		enc := json.NewEncoder(sink)
		for _, r := range group(shown) {
			row := mapRowJSON(r)
			if c := folder.Class(r); c != "" {
				row["fold"] = c
			}
			if err := enc.Encode(row); err != nil {
				return err
			}
			rep.emitted().add(countKey(r), heldBy(r))
		}
		// The advisory leads are not rows of the stream: each is a service's
		// whole list, held in the summary's advisories (and stored), so the
		// results the summary counts are the rows printed.
		for _, r := range verifyResults {
			if err := enc.Encode(verifyRow(r)); err != nil {
				return err
			}
		}
	case *runOpts.scope.probe:
		for _, r := range engine.ProbeRows(obs) {
			cliOutput.wrote(fmt.Fprintln(sink, r.Line()))
		}
		for _, r := range rows {
			if r.Entity.Type == types.TypePort {
				cliOutput.wrote(fmt.Fprintln(sink, r.Line()))
			}
		}
		for _, lead := range advLeads {
			cliOutput.wrote(fmt.Fprintln(sink, lead.Line()))
		}
		for _, r := range verifyResults {
			cliOutput.wrote(fmt.Fprintln(sink, r.Line()))
		}
	default:
		printMap(sink, shown, rep, group)
		for _, g := range foldGroups {
			rep.emitted().addGroup(g.Rows, countKey)
			cliOutput.wrote(fmt.Fprintf(sink, "  %s\n", g.Line()))
		}
		for _, lead := range advLeads {
			cliOutput.wrote(fmt.Fprintf(sink, "  %s\n", lead.Line()))
		}
		for _, r := range verifyResults {
			cliOutput.wrote(fmt.Fprintf(sink, "  %s\n", r.Line()))
		}
		if *runOpts.output.showObs {
			cliOutput.wrote(fmt.Fprintln(sink, "observations"))
			for _, o := range obs {
				cliOutput.wrote(fmt.Fprintf(sink, "  %s %s %s\n", o.Collector, o.Kind, compact(o.Payload)))
			}
		}
	}
	rep.noCatchAll = *runOpts.limits.noCatchAll
	rep.foldView = foldView
	if !out.embedded {
		c := buildFindings(&graphView{obs: obs, rows: rows, args: []string{}}).counts()
		rep.Tiers = &c
	}
	if col, ok := cat.Get("azhaq-paths"); ok && budgets.Allows(col, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": "https://service.invalid/"}}) {
		rep.pathList = paths
	}
	rep.leftOrigins = leftOrigins(leftover)
	fillReport(rep, path, seeds, ents, obs, rows)
	if !out.plan {
		// The ones found on the way: an API description's GET whose own
		// path, operationId or summary declares a state change, and a found
		// URL whose path does. Each says what became of it: held back, or
		// sent (a request this run recorded), never "sent" for one it did not.
		held := heldTargets(rep.Skipped)
		var likes []mapRowLike
		for _, r := range rows {
			if r.Entity.Type == types.TypeURL {
				_, isHeld := held[normKey(r.Entity.Key)]
				likes = append(likes, mapRowLike{key: r.Entity.Key, skipped: r.Coverage == "skipped", held: isHeld})
			}
		}
		settleStateChanges(rep, preState, mergeStateChanges(stateChangesOfOps(obs), stateChangesOfRows(likes)), rules, *runOpts.limits.serve != "")
	}
	if runOpts.checks.advFlags.on {
		rep.Advisories = make([]advisory.Lead, len(advLeads))
		for i, l := range advLeads {
			rep.Advisories[i] = l.WithoutList()
		}
		if len(advLeads) > 0 && path != "" {
			tally := advisory.Distinct(advLeads)
			rep.Notes = append(rep.Notes, fmt.Sprintf("advisory leads: this summary holds one line for each of the %d leads; their %d advisories (%d not affected, counted and not listed) are in azhaq report -findings -db %s and azhaq export -db %s -format findings",
				len(advLeads), tally.Advisories, tally.ByLabel[advisory.LabelNotAffected], path, path))
		}
		rep.Failed = append(rep.Failed, advFailures...)
		if advNote != "" {
			rep.Notes = append(rep.Notes, advNote)
		}
	}
	if runOpts.checks.verifyFl.on || runOpts.checks.verifyLoginsFl.on {
		rep.Verify = verifyResults
		rep.Failed = append(rep.Failed, verifyFailures...)
		if verifyNote != "" {
			rep.Notes = append(rep.Notes, verifyNote)
		}
		if loginsNote != "" {
			rep.Notes = append(rep.Notes, loginsNote)
		}
	}
	if n := opts.DNS.TakeoverNote("-no-takeover"); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	if n := opts.DNS.WildcardNote(); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	if n := opts.DNS.HeldNote(); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	if n := opts.DNS.HeldZoneNote(); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	// The URLs are those found past -depth that no collector asked (a -dirs
	// hit is visited): the engine's count, apart from what -max-items left.
	if c := eng.Caps(); c.DepthURLs+c.DepthNames > 0 {
		var what []string
		if c.DepthURLs > 0 {
			what = append(what, fmt.Sprintf("%d URLs", c.DepthURLs))
		}
		if c.DepthNames > 0 {
			what = append(what, fmt.Sprintf("%d names", c.DepthNames))
		}
		switch {
		case len(what) == 0:
		case *runOpts.scope.probe:
			// -probe fixes the depth: a resume keeps it, so there is nothing to offer.
			rep.Notes = append(rep.Notes, fmt.Sprintf("-depth %d: %s found past it were not asked (their rows are coverage capped); -probe fixes the depth, so azhaq resume -depth cannot ask them", budgets.MaxDepth, strings.Join(what, " and ")))
		default:
			rep.Notes = append(rep.Notes, fmt.Sprintf("-depth %d: %s found past it were not asked (their rows are coverage capped); azhaq resume -depth %d asks them", budgets.MaxDepth, strings.Join(what, " and "), budgets.MaxDepth+1))
		}
	}
	if *runOpts.names.permute {
		if n := unvaried(leftover); n > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("-permute did not vary %d names found past -depth %d: they were not resolved in this run (-depth %d reaches them)", n, budgets.MaxDepth, budgets.MaxDepth+1))
		}
	}
	if err := fetch.SessionLost(); err != nil {
		rep.SessionLost = sessionLoss(err)
		// Said once, as a failure of its own: exit 3, never a quiet anonymous run.
		if !slices.ContainsFunc(rep.Failed, func(f engine.Failure) bool { return strings.HasPrefix(f.Error, "the session ") }) {
			rep.Failed = append(rep.Failed, engine.Failure{Collector: "azhaq-session", Error: err.Error(), Count: 1})
		}
	}
	if *runOpts.browser.render {
		if n, pages := browserOnly(obs); pages > 0 && n == 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("-browser: Chrome rendered %d pages and found no URL the static pass had not; a run without it maps the same with fewer requests", pages))
		}
	}
	if opts.Browser != nil {
		chromeRefused(rep, opts.Browser)
	}
	schema, _ := cat.Get(gqlcol.SchemaName)
	if hint := engine.GraphQLHint(obs, func(raw string) bool {
		return schema != nil && budgets.Allows(schema, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": raw}})
	}); hint != "" {
		rep.Next = append(rep.Next, hint)
	}
	if *runOpts.browser.login == "" && len(runOpts.access.cookies) == 0 && len(runOpts.access.headers) == 0 {
		if hint := engine.LoginHint(rows); hint != "" {
			rep.Next = append(rep.Next, hint)
		}
	}
	if !out.embedded && !out.plan && !out.scratch && rep.Command == "run" && path != "" && len(rows) > 0 {
		// The first step after a run: hunt, with what it would show. Not a hint:
		// it is said whether stderr is a terminal or not.
		rep.Next = slices.Insert(rep.Next, 0, runHuntLine(path, st, obs, rows))
	}
	if !out.embedded && rep.Command == "run" {
		runHints(rep, rows, obs, *runOpts.browser.interact, signedIn(*runOpts.browser.login, runOpts.access.cookies, runOpts.access.headers))
	}
	rep.RunID = stats.RunID
	if runs, err := st.Runs(); err == nil && len(runs) > 1 && !out.embedded && !out.scratch {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s holds %d runs; this one is %s, and the counts above are its own (azhaq query -db %s -runs lists them; query, show and diff -run ID read an earlier one)", path, len(runs), stats.RunID, path))
	}
	if runs, err := st.Runs(); err == nil && len(runs) > 0 && runs[len(runs)-1].ID != stats.RunID {
		// A resumed earlier run: query -failed reads the newest unless told.
		for i, n := range rep.Next {
			rep.Next[i] = strings.Replace(n, " -failed   (", " -failed -run "+stats.RunID+"   (", 1)
		}
	}
	if opts.Browser != nil {
		// What Chrome still held waiting for the pace is given back first:
		// never sent, it is not counted.
		opts.Browser.Close()
	}
	rep.Requests = egress.Sent()
	if n := egress.ProxyAskNote(); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	rep.Notes = append(rep.Notes, egress.ProxyNotes()...)
	_ = st.AddRunRequests(rep.Requests)
	rep.estimate, rep.refusedBy = estimate, eng.Refused()
	rep.Cost = accountCostBy(estimate, rep.spentFrom, nil, true)
	rep.Cost.markRefused(rep.refusedBy)
	// A refusal of the sweep's share is not the whole budget spent.
	rep.Cost.shareSpent = !egress.Spent() && shares.Cap > 0
	rep.RequestsBy = purposesOf(accountSince(rep.spentFrom))
	if shares.Cap > 0 {
		if rep.Cost != nil {
			rep.Cost.shareNote = shares.spentNote(rep.Requests)
		}
	}
	rep.holds("requests by purpose, added together, against the requests", sumOf(rep.RequestsBy), int(rep.Requests))
	rep.hushCost = out.embedded
	// Work the -timeout cut short (a source still asking) is not done:
	// resume runs it again.
	cut := 0
	for _, f := range rep.Failed {
		if f.Error == types.CutShort {
			n, _ := st.Reopen(f.Collector, f.Targets)
			cut += n
		}
	}
	if left := st.TasksLeft(); left > 0 {
		// Tasks left counts what is known so far: the pages a resume reads
		// lead to more, so it can grow between resumes.
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded) || cut > 0:
			rep.Stopped = fmt.Sprintf("%s %s reached with %d tasks known and not done", boundBy, bound, left)
		case ctx.Err() != nil:
			rep.Stopped = fmt.Sprintf("interrupted with %d tasks known and not done", left)
		case egress.Killed() != nil:
			rep.Stopped = killStopped(left)
		case egress.Spent():
			rep.Stopped = fmt.Sprintf("the request budget of %d is spent%s, %d tasks known and not done (the cap holds for each run: azhaq resume sends up to %d more, or as many as its -max-requests says, 0 for no cap)", egress.MaxRequests(), stoppedIn(eng.Refused(), rep.Cost), left, egress.MaxRequests())
		case shares.Cap > 0 && func() bool { _, n := shares.refusedIn(); return n > 0 }():
			stage, n := shares.refusedIn()
			rep.Stopped = fmt.Sprintf("the sweep's share of the request budget (%d of %d) is spent, reached in the %s stage, %d checks not sent, %d tasks known and not done (the rest of the budget is held for the pages and links; azhaq resume asks them, or a larger -max-requests gives the sweep more)", shares.Sweep, shares.Cap, stage, n, left)
		case len(fetch.OriginsDown()) > 0:
			rep.Stopped = fmt.Sprintf("%s stopped answering after %d timeouts, %d tasks known and not done", strings.Join(fetch.OriginsDown(), ", "), fetch.OriginTrips, left)
		default:
			caps := eng.Caps()
			switch {
			case caps.NamesLeft > 0 && caps.ItemsLeft == 0:
				rep.Stopped = fmt.Sprintf("-max-names %d reached, %d names not looked up, %d tasks known and not done (-max-names raises it)", budgets.MaxNames, caps.NamesLeft, left)
			case budgets.MaxItems > 0:
				rep.Stopped = fmt.Sprintf("-max-items %d reached, %d tasks known and not done (-max-items raises it)", budgets.MaxItems, left)
			case guessBudget.Held() > 0:
				rep.Stopped = fmt.Sprintf("-max-names %d reached, %d guesses not asked, %d tasks known and not done (azhaq resume asks them)", *runOpts.limits.maxNames, guessBudget.Held(), left)
			default:
				rep.Stopped = fmt.Sprintf("%d tasks known and not done", left)
			}
		}
		if n := shares.leavesNothing("-max-requests", rep.RequestsBy); n != "" && egress.Killed() == nil {
			rep.Stopped += "; " + n
		}
		if portCfg.Escalate {
			// The summary says which pass the limit cut and what was left of it.
			if all, err := st.Observations(); err == nil {
				if note := portcol.CutNote(all, len(opts.Ports)); note != "" {
					rep.Stopped += "; " + note
				}
			}
		}
		rep.Resume = resumeHint(path, cut > 0, *runOpts.browser.login != "", *runOpts.browser.loginUser)
		if len(opts.Ports) > 0 && rep.Resume != "" {
			// What the port scans the limit stopped have not asked: the first line says so.
			if all, err := st.Observations(); err == nil {
				if a, p := portcol.NotAsked(all, len(opts.Ports)); a > 0 {
					rep.NotAsked = &notAsked{Addresses: a, Ports: p, Resume: rep.Resume}
				}
			}
		}
		if *runOpts.limits.resumeRun != "" && rep.Requests == 0 && strings.HasPrefix(rep.Stopped, "-max-items ") {
			// The cap holds for each run: this one spent it on tasks that
			// asked nothing, and the next goes on from them.
			rep.Notes = append(rep.Notes, fmt.Sprintf("this resume sent no request: -max-items %d was spent on tasks that sent none (azhaq resume goes on from them; a larger -max-items reaches the tasks that ask)", budgets.MaxItems))
		}
		// A task too big for the budget (a sweep of a thousand words) is not
		// finished by any one process, but each keeps its answers and the
		// next asks only the rest: that is progress, not a budget too small.
		if *runOpts.limits.resumeRun != "" && st.TasksDone() == doneBefore && egress.Spent() && egress.Killed() == nil && engine.AnswersKept() == 0 {
			rep.Notes = append(rep.Notes, noTaskFinished(rep.Command, egress.MaxRequests()))
		}
	} else {
		// Nothing left to resume: the kept answers have served.
		_ = st.DropResponses("")
		if *runOpts.limits.resumeRun != "" {
			_ = st.SetMeta(unsentKey(*runOpts.limits.resumeRun), "")
		}
		if *runOpts.output.failCapped {
			var caps []string
			if stats.Capped {
				caps = append(caps, fmt.Sprintf("-depth %d reached with hints left", stats.Depth))
			}
			if c := scriptCapStop(obs); c != "" {
				caps = append(caps, c)
			}
			rep.Stopped = strings.Join(caps, "; ")
		}
	}
	if *runOpts.browser.interact {
		if n := interactNotRun(obs, rep.Stopped); n != "" {
			rep.Notes = append(rep.Notes, n)
		}
	}
	// The guesses a wildcard answered are not names: said apart from the ones that did not resolve.
	var wild wildAnswers
	for _, o := range obs {
		if o.Collector == brutecol.BruteName || o.Collector == brutecol.PermuteName {
			var p map[string]any
			if json.Unmarshal(o.Payload, &p) == nil {
				wild.addPayload(p)
			}
		}
	}
	rep.Notes = append(rep.Notes, wild.notes()...)
	if !out.plan {
		rep.Notes = append(rep.Notes, permuteNotes(st, *runOpts.names.dnsRate, resolvers, rep.Stopped != "")...)
	}
	if n := guessBudget.Held(); n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("-max-names %d held back %d guesses: the -w words and -permute variations beyond it were not asked; azhaq resume asks them, up to its own -max-names", *runOpts.limits.maxNames, n))
		if rep.Stopped == "" {
			rep.Stopped = fmt.Sprintf("-max-names %d reached, %d guesses not asked (azhaq resume asks them)", *runOpts.limits.maxNames, n)
		}
	}
	// What resume -retry-failed asks again of the sweeps this run left unrecorded.
	_ = st.SetMeta(sweepsKey(st.RunID()), strings.Join(rep.unrecordedSweeps(), "\n"))
	if !out.embedded && rep.Command == "run" && len(opts.Ports) > 0 {
		if obs, err := st.Observations(); err == nil {
			if scanned, open := portAddresses(obs); scanned > 0 {
				rep.AddressesScanned, rep.AddressesOpen = &scanned, &open
			}
		}
	}
	if rep.Stopped == "" && !out.embedded && !out.plan && !out.scratch && rep.Command == "run" && !runOpts.checks.verifyLoginsFl.on && (!rules.Empty() || len(seedScope(seeds)) > 0) {
		if obs, err := st.Observations(); err == nil {
			if why, _ := loginsPass(obs); why != "" {
				rep.nextPass(loginsPassCommand(args, path), why)
			}
		}
	}
	if rep.Stopped == "" && !out.embedded && rep.Command == "run" && len(opts.Ports) > 0 {
		// The ports were asked of the addresses the run scanned: the rest of the range is the next pass.
		addresses := 0
		if rep.AddressesScanned != nil {
			addresses = *rep.AddressesScanned
		}
		if obs, err := st.Observations(); err == nil && !runOpts.checks.verifyFl.on {
			if why, _ := verifyPass(obs); why != "" {
				cmd := "azhaq run " + shellJoin(append(slices.Clone(args), "-verify", "-db", path))
				rep.nextPass(cmd, why)
			}
		}
		if left := catalogLeft(opts.Ports, *runOpts.ports.portSkip); len(left) > 0 {
			if why, _ := catalogPass(left, addresses); why != "" {
				// Only the ports left out, so the command sends what the count says.
				spec := portscan.Compact(left)
				cmd := "azhaq run " + shellJoin(append(withoutFlag(args, "ports"), "-ports", spec, "-db", path))
				if n := len(portHosts); n > 0 && n <= 8 {
					cmd = "azhaq ports -host " + hostsOf(portHosts) + " -p " + spec + " -db " + path
				}
				rep.nextPass(cmd, why)
			}
		}
		// With a second pass, the addresses that answered have had every port: the rest is the others'.
		unanswered, firstPass := addresses, len(opts.Ports)
		if portCfg.Escalate && rep.AddressesOpen != nil {
			unanswered = max(addresses-*rep.AddressesOpen, 0)
		}
		// The command asks every address scanned, less the ports asked: printed
		// only when that is what the count says (no address had a second pass).
		// The command asks the rest of the range, less the ports asked, of the
		// addresses the count is of: every one scanned, or with a second pass
		// the ones that showed nothing (listed when they are few).
		if why, _ := portsPass(firstPass, unanswered, rep.Counts["ports"]); why != "" {
			skip := portscan.Compact(opts.Ports)
			if *runOpts.ports.portSkip != "" {
				skip = *runOpts.ports.portSkip + "," + skip
			}
			var cmd string
			switch unanswered {
			case addresses:
				cmd = "azhaq run " + shellJoin(append(withoutFlag(withoutFlag(args, "ports"), "port-skip"), "-ports", "full", "-port-skip", skip, "-db", path))
				if n := len(portHosts); n > 0 && n <= 8 {
					cmd = "azhaq ports -host " + hostsOf(portHosts) + " -p full -ep " + skip + " -db " + path
				}
			default:
				obs, _ := st.Observations()
				if quiet := quietAddrs(obs, 256); len(quiet) == unanswered {
					cmd = "azhaq ports -host " + hostsOf(quiet) + " -p full -ep " + skip + " -db " + path
				}
			}
			if cmd != "" {
				rep.nextPass(cmd, why)
			}
		}
	}
	if remember && !*runOpts.output.demo && input != "" {
		if recordRun(input, path) == nil {
			rep.wrote(runIndexPath())
		}
	}
	if !out.scratch && !out.plan {
		if fi, err := os.Stat(urlcol.ArchivePath(path)); err == nil && !fi.ModTime().Before(rep.start) {
			rep.wrote(urlcol.ArchivePath(path))
		}
	}
	if !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded && !*runOpts.output.demo && prevDB != "" && prevDB != path {
		if err := printDiff(prevDB, path, diffOpts{}); err != nil {
			fmt.Fprintf(os.Stderr, "azhaq: diff vs %s: %v\n", prevDB, err)
		}
	}
	if !*runOpts.output.quiet && !*runOpts.output.jsonOut && !out.embedded && !*runOpts.output.demo && !remember {
		// -db names a workspace: compare with its previous run, if any.
		if err := printRunDiff(path, "", diffOpts{}); err != nil {
			fmt.Fprintf(os.Stderr, "azhaq: diff vs the previous run in %s: %v\n", path, err)
		}
	}
	return nil
}

// noTaskFinished is the note of a resume that ended with the budget spent and
// no task done: what a task left costs, in the command's own terms.
func noTaskFinished(command string, budget int64) string {
	switch command {
	case "ports":
		return fmt.Sprintf("no task finished: each one left needs more than %d connections (one per port to connect, for each of its addresses); raise -max-requests", budget)
	case "run", "dirs":
		return fmt.Sprintf("no task finished: each one left needs more than %d requests (a path sweep needs one per word); raise -max-requests", budget)
	}
	return fmt.Sprintf("no task finished: each one left needs more than %d requests; raise -max-requests", budget)
}

// webServiceCost is the requests mapping one web service takes at least: the
// number plan gives as about N per web service (its page, the favicon, the
// built-in path checks). A budget keeps that much for each service a port
// sweep finds open and names web, so that the sweep cannot spend it all.
func webServiceCost(skip map[string]bool, extraPaths []string, noFavicon bool, knownFiles string) int {
	if skip["azhaq-http"] {
		return 0
	}
	n := 1
	if !noFavicon {
		n++
	}
	switch {
	case skip["azhaq-paths"]:
	case knownFiles != "":
		n += len(pathscol.KnownFiles(knownFiles))
	default:
		n += len(pathscol.DefaultWordlist) + len(extraPaths) + len(pathscol.ProductWords()) + len(pathscol.ExposureWords())
	}
	return n
}

// runStart is when the run began, the zero time for one the workspace does not know.
func runStart(st *store.Store, id string) time.Time {
	runs, _ := st.Runs()
	for _, r := range runs {
		if r.ID == id {
			return r.Started
		}
	}
	return time.Time{}
}

// unvaried counts the names a run found past -depth that -permute did not
// vary: those a guessing technique resolved are varied whatever -depth says.
func unvaried(left []types.Seed) int {
	n := 0
	for _, s := range left {
		if s.Type == types.TypeHostname && s.Keys[types.LiveKey] == "" && s.Keys[types.ViaKey] != types.ViaPermute &&
			normalize.RegistrableDomain(s.Key()) != s.Key() {
			n++
		}
	}
	return n
}

const runIndexFile = ".azhaq-index"

// previousRun is the last database written in this directory for the same
// seeds. Diffing against a run of another target would be noise.
func previousRun(input string) string {
	idx := readRunIndex()
	path := idx[input]
	if path == "" {
		return ""
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

func readRunIndex() map[string]string {
	idx := map[string]string{}
	raw, err := os.ReadFile(runIndexPath())
	if err != nil {
		return idx
	}
	_ = json.Unmarshal(raw, &idx)
	return idx
}

func recordRun(input, path string) error {
	idx := readRunIndex()
	idx[input] = path
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return writeHomeFile(runIndexPath(), append(raw, '\n'))
}

func normalizeSeeds(seeds []types.Seed) []types.Seed {
	out := make([]types.Seed, 0, len(seeds))
	for _, s := range seeds {
		out = append(out, normalize.Seed(s))
	}
	return out
}

// heldBy is how many stored rows an emitted row stands for: the members of a
// template, the dead names folded into one row, or itself.
func heldBy(r engine.MapEntry) int {
	switch {
	case r.Count > 0:
		return r.Count
	case r.Folded > 0:
		return r.Folded
	}
	return 1
}

func printMap(w io.Writer, rows []engine.MapEntry, rep *report, group func([]engine.MapEntry) []engine.MapEntry) {
	for _, row := range group(rows) {
		rep.emitted().add(countKey(row), heldBy(row))
		cliOutput.wrote(fmt.Fprintf(w, "  %s\n", row.Line()))
		for _, d := range row.Details() {
			cliOutput.wrote(fmt.Fprintf(w, "      %s\n", d))
		}
		if wt := engine.Watch(row); len(wt) > 0 {
			cliOutput.wrote(fmt.Fprintf(w, "      watch: %s\n", strings.Join(wt, ", ")))
		}
	}
}

// cmdIngest adds what other tools found to a database: their JSON
// output, Azhaq's own export, connector facts or plain lists.
func cmdIngest(args []string) error {
	fs := newFlags("ingest")
	in := fs.String("in", "", "a file of results (- for stdin): subfinder, dnsx, httpx, katana, naabu, nuclei, gau, gowitness or asnmap JSON lines, an ffuf JSON report or -json lines, an arjun JSON file, an nmap XML file (nmap -oX), azhaq export, connector facts, naabu's host:port lines, or lines of URLs, hostnames and addresses; files may also be given as arguments, several at once")
	dbPath := fs.String("db", "", "the database to add to (default: a new file)")
	asJSON := fs.Bool("json", false, "the summary as JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	files := fs.Args()
	if *in != "" {
		files = append([]string{*in}, files...)
	}
	if len(files) == 0 {
		return usagef("give a FILE to ingest (azhaq ingest FILE…; - for stdin)")
	}
	var facts []connector.Fact
	formats := map[string]int{}
	var skipped []string
	for _, f := range files {
		var raw []byte
		var err error
		if f == "-" {
			raw, err = io.ReadAll(os.Stdin)
		} else {
			raw, err = os.ReadFile(f)
		}
		if err != nil {
			return err
		}
		got, fm, sk, err := connector.ReadLines(raw)
		if err != nil {
			return usagef("%s: %v", f, err)
		}
		facts = append(facts, got...)
		for k, n := range fm {
			formats[k] += n
		}
		for _, x := range sk {
			if len(files) > 1 {
				x = f + " " + x
			}
			if len(skipped) < 5 {
				skipped = append(skipped, x)
			}
		}
	}
	path, remember := resolveDB(*dbPath)
	if remember {
		if err := writeHomeFile(lastDBPath(), []byte(path+"\n")); err != nil {
			return err
		}
	}
	st, err := store.Open(path)
	if err != nil {
		return err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	// Into the newest run of a workspace, so query, show and export see
	// it with what that run found; a new database gets a run of its own.
	runs, err := st.Runs()
	if err != nil {
		return err
	}
	fresh := len(runs) == 0
	if fresh {
		if err := st.BeginRun(newRunID(), 0, 0); err != nil {
			return err
		}
		_ = st.SetRunArgs(append([]string{"ingest"}, files...))
	} else {
		st.UseRun(runs[len(runs)-1].ID)
	}
	eng := &engine.Engine{Store: st}
	ctx, stop := stopContext()
	defer stop()
	hints, err := eng.Ingest(ctx, facts)
	if err != nil {
		return err
	}
	if fresh {
		_ = st.SaveSeeds(hints)
	}
	rep := newReport("ingest")
	rep.what = "facts"
	rep.Results, rep.Counts, rep.DB = len(facts), formats, path
	if n := formats["skipped"]; n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s not read and skipped: %s", plural(n, "line"), strings.Join(skipped, "; ")))
	}
	rep.Next = []string{"azhaq query -db " + path, "azhaq export -db " + path + " -format names | azhaq dns -db " + path + "   (resolve the names taken in without addresses)"}
	return rep.finish(*asJSON, false)
}

func cmdBench(args []string) error {
	fs := newFlags("bench")
	if err := parse(fs, args); err != nil {
		return err
	}
	fetch.Reset()
	srv := demoServer()
	defer srv.Close()

	dir, err := os.MkdirTemp("", "azhaq-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir) //nolint:errcheck // Best-effort cleanup of temporary data.
	st, err := store.Open(filepath.Join(dir, "bench.db"))
	if err != nil {
		return err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.

	cat := catalog.New()
	collectors.RegisterAll(cat, srv.Client())
	eng := &engine.Engine{Cat: cat, Store: st}
	seeds := []types.Seed{{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t0 := time.Now()
	if err := eng.RunLocal(context.Background(), seeds, engine.DefaultBudgets()); err != nil {
		return err
	}
	wall := time.Since(t0)
	runtime.GC()
	runtime.ReadMemStats(&ms)

	sum, err := st.Summary()
	if err != nil {
		return err
	}
	const maxWall = 5 * time.Second
	const maxHeap = 256 << 20
	fmt.Printf("bench ok\n")
	fmt.Printf("  wall  %s\n", wall.Round(time.Millisecond))
	fmt.Printf("  heap  %.1fMB\n", float64(ms.HeapAlloc)/(1<<20))
	fmt.Printf("  %s\n", sum)
	if wall > maxWall {
		return fmt.Errorf("bench: wall %s over %s", wall.Round(time.Millisecond), maxWall)
	}
	if ms.HeapAlloc > maxHeap {
		return fmt.Errorf("bench: heap %dMB over %dMB", ms.HeapAlloc>>20, maxHeap>>20)
	}
	return nil
}

func cmdDiff(args []string) error {
	fs := newFlags("diff")
	a := fs.String("a", "", "old sqlite")
	b := fs.String("b", "", "new sqlite (default: last run)")
	ws := fs.String("db", "", "workspace: compare the last two runs recorded in this database")
	runF := fs.String("run", "", "with -db: the run to compare with the run before it, by the run_id of its summary (default: the last)")
	asJSON := fs.Bool("json", false, "JSON lines instead of a text report, the summary last")
	jsonl := fs.Bool("jsonl", false, "same as -json")
	quiet := fs.Bool("quiet", false, "entities and counts only (skip observation lines)")
	if err := parse(fs, args); err != nil {
		return err
	}
	*jsonl = *jsonl || *asJSON
	if *ws != "" {
		st, err := store.OpenExisting(*ws)
		if err != nil {
			return err
		}
		runs, _ := st.Runs()
		st.Close() //nolint:errcheck // Release the database handle after the operation.
		if *runF != "" {
			run, err := pickRun(runs, *runF)
			if err != nil {
				return err
			}
			for i, r := range runs {
				if r.ID == run.ID {
					runs = runs[:i+1] // the run named is the one compared, with the run before it
				}
			}
		}
		if len(runs) < 2 && *runF != "" {
			return fmt.Errorf("run %s is the first of %s: no run before it to compare", *runF, *ws)
		}
		if len(runs) < 2 {
			// Nothing to compare yet: said, not silent.
			if *jsonl {
				return json.NewEncoder(os.Stdout).Encode(map[string]any{"kind": "summary", "runs": len(runs), "added": 0, "removed": 0, "not_seen_again": 0, "observations": 0, "changed": 0, "note": "one run so far: a diff needs two"})
			}
			fmt.Printf("%s holds %d run so far: a diff needs two (run the same target into it again)\n", *ws, len(runs))
			return nil
		}
		return printRunDiff(*ws, runs[len(runs)-1].ID, diffOpts{JSONL: *jsonl, Quiet: *quiet})
	}
	if *runF != "" {
		return usagef("-run reads a run of a workspace: give -db")
	}
	if *a == "" {
		return usagef("need -a OLD.db, or -db WORKSPACE.db")
	}
	newPath := *b
	if newPath == "" {
		newPath = readLastDB()
		if newPath == "" {
			return fmt.Errorf("need -b: %s", noLastText())
		}
	}
	return printDiff(*a, newPath, diffOpts{JSONL: *jsonl, Quiet: *quiet})
}

// readLastDB is the last run's workspace: the run home's record of it,
// else the one a run before the run home left in the current directory.
func readLastDB() string {
	raw, err := os.ReadFile(lastDBPath())
	if err != nil {
		if raw, err = os.ReadFile(lastDBFile); err != nil {
			return ""
		}
	}
	return strings.TrimSpace(string(raw))
}

type diffOpts struct {
	JSONL bool
	Quiet bool
}

func printDiff(oldPath, newPath string, opts diffOpts) error {
	old, err := store.OpenExisting(oldPath)
	if err != nil {
		return err
	}
	defer old.Close() //nolint:errcheck // Release the database handle after the operation.
	neu, err := store.OpenExisting(newPath)
	if err != nil {
		return err
	}
	defer neu.Close() //nolint:errcheck // Release the database handle after the operation.
	return printDiffStores(old, neu, oldPath, opts)
}

// printRunDiff compares a run of a workspace (the last, when last is empty)
// with the run before it. It prints nothing when there is no run before it.
func printRunDiff(path, last string, opts diffOpts) error {
	old, err := store.OpenExisting(path)
	if err != nil {
		return err
	}
	defer old.Close() //nolint:errcheck // Release the database handle after the operation.
	runs, err := old.Runs()
	if err != nil {
		return err
	}
	if last != "" {
		for i, r := range runs {
			if r.ID == last {
				runs = runs[:i+1]
			}
		}
	}
	if len(runs) < 2 {
		return nil
	}
	neu, err := store.OpenExisting(path)
	if err != nil {
		return err
	}
	defer neu.Close() //nolint:errcheck // Release the database handle after the operation.
	prev, newest := runs[len(runs)-2], runs[len(runs)-1]
	old.UseRun(prev.ID)
	neu.UseRun(newest.ID)
	return printDiffStores(old, neu, fmt.Sprintf("the run of %s in %s", prev.Started.Format("2006-01-02 15:04"), path), opts)
}

func printDiffStores(old, neu *store.Store, oldLabel string, opts diffOpts) error {
	d, err := store.Compare(old, neu)
	if err != nil {
		return err
	}
	oldIn, newIn := old.Input(), neu.Input()
	differ := oldIn != "" && newIn != "" && oldIn != newIn
	// A name or URL the old run only heard of (from a source, an archive,
	// a link) and never checked is not "removed" when the new run does not
	// hear of it again: sources answer differently from one day to the
	// next, and fail. Removed is what answered before.
	removed, unseen := splitRemoved(old, d.Removed)
	failed := failedSources(neu)
	// What was there in both runs and differs: the same rows watch lists.
	ch, err := changesBetween(old, neu, d, changes{})
	if err != nil {
		return err
	}
	changed := changedRows(ch)
	if opts.JSONL {
		enc := json.NewEncoder(os.Stdout)
		for _, e := range d.Added {
			if err := enc.Encode(map[string]any{"kind": "added", "type": e.Type, "key": e.Key}); err != nil {
				return err
			}
		}
		for _, e := range removed {
			if err := enc.Encode(map[string]any{"kind": "removed", "type": e.Type, "key": e.Key}); err != nil {
				return err
			}
		}
		for _, e := range unseen {
			if err := enc.Encode(map[string]any{"kind": "not_seen_again", "type": e.Type, "key": e.Key}); err != nil {
				return err
			}
		}
		for _, c := range changed {
			if err := enc.Encode(c.json()); err != nil {
				return err
			}
		}
		if !opts.Quiet {
			for _, o := range d.NewObs {
				if err := enc.Encode(map[string]any{"kind": "observation", "collector": o.Collector, "obs_kind": o.Kind, "payload": o.Payload}); err != nil {
					return err
				}
			}
		}
		sum := map[string]any{
			"kind":           "summary",
			"added":          len(d.Added),
			"removed":        len(removed),
			"not_seen_again": len(unseen),
			"observations":   len(d.NewObs),
			"changed":        len(changed),
		}
		if d.Paired > 0 {
			sum["paired_urls"] = d.Paired
		}
		if len(failed) > 0 {
			sum["failed_sources"] = failed
		}
		if differ {
			sum["seeds_differ"] = true
		}
		return enc.Encode(sum)
	}
	fmt.Printf("diff vs %s\n", oldLabel)
	if differ {
		fmt.Printf("  ! the runs had different seeds; this compares two targets, not two scans of one\n")
		fmt.Printf("    old: %s\n    new: %s\n", strings.ReplaceAll(oldIn, "\n", ", "), strings.ReplaceAll(newIn, "\n", ", "))
	}
	paired := ""
	if d.Paired > 0 {
		paired = fmt.Sprintf("  = %d URLs are in both runs with another number in their query (a conversation id, a counter): counted as the same URL\n", d.Paired)
	}
	if len(d.Added) == 0 && len(d.Removed) == 0 && len(d.NewObs) == 0 && len(changed) == 0 {
		fmt.Println("  (no new entities or observations)")
		fmt.Print(paired)
		fmt.Println("added=0 removed=0 observations=0 changed=0")
		return nil
	}
	for _, e := range d.Added {
		fmt.Printf("  + %s %s\n", e.Type, e.Key)
	}
	for _, e := range removed {
		fmt.Printf("  - %s %s\n", e.Type, e.Key)
	}
	for _, c := range changed {
		fmt.Println(c.line())
	}
	if !opts.Quiet {
		for _, o := range d.NewObs {
			fmt.Printf("  + %s %s %s\n", o.Collector, o.Kind, compact(o.Payload))
		}
	}
	fmt.Print(paired)
	if len(unseen) > 0 {
		line := fmt.Sprintf("  ? %d names and URLs the last run heard of and never checked were not heard of again", len(unseen))
		if len(failed) > 0 {
			line += " (sources that failed this run: " + strings.Join(failed, ", ") + ")"
		}
		fmt.Println(line + "; -json lists them")
	}
	fmt.Printf("added=%d removed=%d not_seen_again=%d observations=%d changed=%d\n", len(d.Added), len(removed), len(unseen), len(d.NewObs), len(changed))
	return nil
}

// splitRemoved sorts the entities of the old run that the new one lacks into
// those that answered there (removed) and the names and URLs it only heard of.
func splitRemoved(old *store.Store, gone []types.Entity) (removed, unseen []types.Entity) {
	oldFacts := factsByEntity(old)
	for _, e := range gone {
		if f := oldFacts[e.ID]; len(f.ips) > 0 || f.status != 0 || f.portScanned || e.Type != types.TypeHostname && e.Type != types.TypeURL {
			removed = append(removed, e)
		} else {
			unseen = append(unseen, e)
		}
	}
	return removed, unseen
}

// failedSources names the third-party sources that failed in a run.
func failedSources(st *store.Store) []string {
	ents, _ := st.Entities()
	obs, _ := st.Observations()
	seen := map[string]bool{}
	var out []string
	for _, f := range engine.Failures(ents, obs) {
		if f.Source != "" && !seen[f.Source] {
			seen[f.Source] = true
			out = append(out, f.Source)
		}
	}
	sort.Strings(out)
	return out
}

func newRunID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("local-%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cmdExport(args []string) error {
	fs := newFlags("export")
	dbPath := fs.String("db", "", "sqlite path (default: last run)")
	format := fs.String("format", "jsonl", "jsonl (everything), urls, hosts (names that resolve), names (every name), targets (web services, for nuclei -l), openapi, graphql (introspection JSON), sdl (GraphQL schema), burp (the run's scope), html, graphml, secrets, findings (one record per qualifying stored row in three tiers, JSON Lines; an empty workspace writes an explicit empty record set), findings-md (the same records in Markdown)")
	origin := fs.String("origin", "", "openapi: the origin to describe (default: the one with most API routes); graphql, sdl: the endpoints of an origin, or one endpoint's URL")
	safe := fs.Bool("safe", false, "openapi: leave out the routes the run did not request, such as those run's -deny-path kept out (otherwise they carry x-azhaq-skipped: true)")
	cov := fs.String("coverage", "", "urls, names: only these coverages, comma-separated: visited, catchall, error, gone, hint, skipped, capped; all lists every one, the URLs only archives name included (urls lists those with a live answer by default)")
	asJSON := fs.Bool("json", false, "urls, names: one {url|name, coverage, status, source} object per line")
	runID := fs.String("run", "", "the run to write, by the run_id of its summary (default: the newest run of the workspace; jsonl: every run)")
	var rolesFiles stringsFlag
	fs.Var(&rolesFiles, "roles", "findings, findings-md: the JSONL `azhaq roles -json` printed, so that a proved verdict is a record, as hunt -roles counts it")
	if err := parse(fs, args); err != nil {
		return err
	}
	if len(rolesFiles) > 0 && *format != "findings" && *format != "findings-md" {
		return usagef("-roles is for -format findings or findings-md")
	}
	roleRows, err := readRolesFiles(rolesFiles)
	if err != nil {
		return err
	}
	if *format == "jsonl" && (*cov != "" || *asJSON) {
		return usagef("-coverage and -json are for -format urls or names")
	}
	if *format != "jsonl" {
		path := *dbPath
		if path == "" {
			path = readLastDB()
		}
		if path == "" {
			return fmt.Errorf("need -db: %s", noLastText())
		}
		cw := &countWriter{w: os.Stdout}
		if err := exportToList(path, *format, *origin, *safe, listOpts{coverage: *cov, json: *asJSON, run: *runID, roles: roleRows}, cw); err != nil {
			return err
		}
		if cw.n == 0 {
			why := emptyExport(*format)
			if *cov != "" {
				why = "no entry has coverage " + *cov
			}
			fmt.Fprintf(os.Stderr, "azhaq export: nothing to write: %s\n", why)
		}
		return nil
	}
	path := *dbPath
	if path == "" {
		path = readLastDB()
		if path == "" {
			return fmt.Errorf("need -db: %s", noLastText())
		}
	}
	st, err := store.OpenExisting(path)
	if err != nil {
		return err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	if *runID != "" {
		runs, err := st.Runs()
		if err != nil {
			return err
		}
		r, err := pickRun(runs, *runID)
		if err != nil {
			return err
		}
		st.UseRun(r.ID)
	}
	enc := json.NewEncoder(os.Stdout)
	ents, err := st.Entities()
	if err != nil {
		return err
	}
	seeds, _ := st.LoadSeeds()
	obs, err := st.Observations()
	if err != nil {
		return err
	}
	edges, err := st.Edges()
	if err != nil {
		return err
	}
	leftover, _ := st.LoadLeftover()
	scope := engine.ScopeSeeds(seeds, ents, edges)
	stats, _ := st.Stats()
	for _, row := range engine.BuildMap(ents, scope, obs, leftover, stats.Capped) {
		out := map[string]any{"kind": "entity", "entity": row.Entity, "scope": row.Scope}
		if row.Coverage != "" {
			out["coverage"] = row.Coverage
		}
		if row.Role != "" {
			out["role"] = row.Role
		}
		if row.Proof != "" {
			out["proof"] = row.Proof
		}
		if row.Evidence != "" {
			out["evidence"], out["evidence_from"] = row.Evidence, row.EvidenceFrom
		}
		if row.Template != "" {
			out["template"] = row.Template
		}
		if len(row.Methods) > 0 {
			out["methods"] = row.Methods
		}
		if len(row.Params) > 0 {
			out["params"] = row.Params
		}
		if len(row.Forms) > 0 {
			out["forms"] = row.Forms
		}
		// The body's start stays in the observation (as base64): a page can
		// name hosts outside the scope, which no row of an export does.
		addResponse(out, row, false)
		delete(out, "body_excerpt")
		if err := enc.Encode(out); err != nil {
			return err
		}
	}
	for _, o := range obs {
		if err := enc.Encode(map[string]any{"kind": "observation", "observation": o}); err != nil {
			return err
		}
	}
	for _, e := range edges {
		if err := enc.Encode(map[string]any{"kind": "edge", "edge": e}); err != nil {
			return err
		}
	}
	return nil
}

// extraCollectors lets a test add a collector to a run's catalog.
var extraCollectors func(*catalog.Catalog)

func demoServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><title>Azhaq fixture</title>
<a href="/login">login</a>
<a href="https://evil.example/out">out</a>
<script src="/app.js"></script>
`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><title>Login</title><form action="/auth"></form>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`fetch("/api/status"); const x = "https://evil.example/js";`))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><title>Auth</title>`))
	})
	return httptest.NewServer(mux)
}

func loadSeeds(urls []string, org, path string) ([]types.Seed, error) {
	var seeds []types.Seed
	for _, url := range urls {
		u, err := parseCLIURL(url)
		if err != nil {
			return nil, err
		}
		seeds = append(seeds, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": u, types.GivenKey: "1"}})
	}
	if org != "" {
		seeds = append(seeds, types.Seed{Type: types.TypeOrganization, Keys: map[string]string{"name": org}})
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			s, err := parseSeedLine([]byte(line))
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
			}
			seeds = append(seeds, s)
		}
	}
	return seeds, nil
}

// loadList reads targets the way httpx does: a URL is fetched as given, a
// bare host is probed over HTTPS then HTTP, and host:port or an IP address
// becomes a URL that falls back to plain HTTP.
// loadList reads a -list file, or stdin for "-"; a list azhaq resume
// can no longer read (stdin, a temporary file gone) it takes from the
// workspace, which keeps it as "@run".
func loadList(path string) ([]types.Seed, []string, error) {
	var lines []string
	var err error
	switch {
	case path == "-":
		lines, err = readLines(os.Stdin)
	case strings.HasPrefix(path, "@"):
		lines = storedList
	default:
		lines, err = loadLines(path)
	}
	if err != nil {
		return nil, nil, err
	}
	var seeds []types.Seed
	for i, line := range lines {
		s, err := listSeed(line)
		if err != nil {
			return nil, nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		seeds = append(seeds, s)
	}
	return seeds, lines, nil
}

// storedList is the target list azhaq resume took from the workspace.
var storedList []string

// probeSeeding says the list is probe's: a host:port is asked over plain
// HTTP first where httpx does.
var probeSeeding bool

// useResolvers gives egress the run's resolvers: HTTP connects to the
// addresses azhaq-dns found, one answer per name. Named resolvers answer
// every name, so a failure is not retried on the system's.
func useResolvers(resolvers []string, perSecond float64) *dnsr.Pool {
	// 3 s an attempt, as dnsx waits: a slow zone answers in time for both.
	pool := dnsr.New(dnsr.Options{Resolvers: resolvers, PerSecond: perSecond, Timeout: 3 * time.Second})
	egress.SetResolver(func(ctx context.Context, host string) []string { return pool.ResolveBoth(ctx, host).IPs() })
	egress.SetResolverOnly(len(resolvers) > 0)
	return pool
}

// probePool is the run's resolver pool, for the resolvers a probe row names.
var probePool *dnsr.Pool

// guessBudget is the run's cap on the names its guessing asks (-max-names given); nil: none.
var guessBudget *brutecol.Budget

func listSeed(line string) (types.Seed, error) {
	if !strings.Contains(line, "://") {
		if pf, err := netip.ParsePrefix(line); err == nil {
			return types.Seed{Type: types.TypePrefix, Keys: map[string]string{"prefix": pf.Masked().String()}}, nil
		}
		if n, ok := asncol.NormalizeASN(line); ok && strings.HasPrefix(strings.ToUpper(line), "AS") {
			return types.Seed{Type: types.TypeASN, Keys: map[string]string{"asn": n}}, nil
		}
	}
	if strings.Contains(line, "://") {
		u, err := parseCLIURL(line)
		if err != nil {
			return types.Seed{}, err
		}
		return types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": u, types.GivenKey: "1"}}, nil
	}
	if strings.ContainsAny(line, " /?#@") {
		return types.Seed{}, fmt.Errorf("want a URL, host, host:port or IP, got %q", line)
	}
	host, port, err := net.SplitHostPort(line)
	if err != nil {
		host, port = strings.Trim(line, "[]"), ""
	}
	if ip := net.ParseIP(host); ip == nil && port == "" {
		keys := map[string]string{"fqdn": normalize.Hostname(host)}
		if !probeSeeding {
			keys[types.BareKey] = "1"
		}
		return types.Seed{Type: types.TypeHostname, Keys: keys}, nil
	}
	hp := host
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		hp = "[" + host + "]"
	}
	if port == "80" {
		if probeSeeding {
			return types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": "http://" + hp + "/", httpcol.FallbackKey: "https"}}, nil
		}
		return types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": "http://" + hp + "/"}}, nil
	}
	if port != "" {
		hp = net.JoinHostPort(host, port)
	}
	if n, err := strconv.Atoi(port); probeSeeding && err == nil && port != "443" && httpcol.HTTPFirst(n) {
		// As httpx: plain HTTP first on 8080 and the ports above 1024.
		return types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": "http://" + hp + "/", httpcol.FallbackKey: "https"}}, nil
	}
	keys := map[string]string{"url": "https://" + hp + "/", httpcol.FallbackKey: "http"}
	if port == "" && !probeSeeding {
		keys[types.BareKey] = "1" // a bare address: 443 then 80 is a guess
	}
	return types.Seed{Type: types.TypeURL, Keys: keys}, nil
}

// bareAddressPorts gives a bare address of the list (no port) one seed per
// -web-ports port, as if each were written host:port, so the ports asked are
// the ones given, not 443 and 80.
func bareAddressPorts(seeds []types.Seed, ports []int) []types.Seed {
	if len(ports) == 0 {
		return seeds
	}
	var out []types.Seed
	for _, s := range seeds {
		if s.Type != types.TypeURL || s.Keys[types.BareKey] == "" {
			out = append(out, s)
			continue
		}
		u, err := url.Parse(s.Keys["url"])
		if err != nil {
			out = append(out, s)
			continue
		}
		for _, p := range ports {
			if n, err := listSeed(net.JoinHostPort(u.Hostname(), strconv.Itoa(p))); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

func parsePorts(raw string) ([]int, error) {
	var out []int
	for _, p := range splitList(raw) {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("-web-ports: bad port %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}

type stringsFlag []string

// onceFlag is a flag that takes one value: given again with another, it is
// a usage error, not the last one silently kept.
type onceFlag struct {
	val string
	set bool
}

func (o *onceFlag) String() string {
	if o == nil {
		return ""
	}
	return o.val
}

func (o *onceFlag) Set(v string) error {
	if o.set && v != o.val {
		return fmt.Errorf("given twice (%q, then %q) and takes one value: combine them in one", o.val, v)
	}
	o.val, o.set = v, true
	return nil
}

// onceString registers a flag like fs.String that refuses a second value.
func onceString(fs *flag.FlagSet, name, usage string) *string {
	o := &onceFlag{}
	fs.Var(o, name, usage)
	return &o.val
}

func (s *stringsFlag) String() string { return strings.Join(*s, ", ") }

func (s *stringsFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func resolveDB(flag string) (path string, remember bool) {
	if flag != "" {
		return flag, false
	}
	if v := os.Getenv("AZHAQ_DB"); v != "" {
		return v, false
	}
	if p := runFolderDB(); p != "" {
		return p, true
	}
	return uniqueDB(), true
}

func uniqueDB() string {
	stamp := time.Now().Format("20060102-150405")
	pid := os.Getpid()
	for i := 0; i < 64; i++ {
		path := fmt.Sprintf("azhaq-%s-%d.db", stamp, pid)
		if i > 0 {
			path = fmt.Sprintf("azhaq-%s-%d-%d.db", stamp, pid, i)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			if err := f.Close(); err != nil {
				cliOutput.check(err)
			}
			return path
		}
		if !os.IsExist(err) {
			break
		}
	}
	return fmt.Sprintf("azhaq-%s-%d-%d.db", stamp, pid, time.Now().UnixNano())
}

func parseCLIURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }); i >= 0 {
		return "", fmt.Errorf("URL contains whitespace or a control character: %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("need an http(s) URL, got %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	return raw, nil
}

func parseSeedLine(raw []byte) (types.Seed, error) {
	var probe struct {
		Collector string          `json:"collector"`
		ID        string          `json:"id"`
		Type      types.SeedType  `json:"type"`
		Seed      json.RawMessage `json:"seed"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return types.Seed{}, err
	}
	if probe.Collector != "" && probe.ID != "" {
		return types.Seed{}, fmt.Errorf("plan work item, not a seed (pass the original seeds to -in)")
	}
	var s types.Seed
	if err := json.Unmarshal(raw, &s); err != nil {
		return types.Seed{}, err
	}
	if s.Type == "" || s.Key() == "" {
		return types.Seed{}, fmt.Errorf("not a seed")
	}
	if !types.Known(s.Type) {
		return types.Seed{}, fmt.Errorf("unknown seed type %q", s.Type)
	}
	if s.Type == types.TypeURL {
		u, err := parseCLIURL(s.Keys["url"])
		if err != nil {
			return types.Seed{}, err
		}
		s.Keys["url"] = u
	}
	return s, nil
}

// loadLines reads one entry per line, skipping blanks and # comments.
func loadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	return readLines(f)
}

// loadWordlist is loadLines for a wordlist, read as ffuf reads it: an empty
// line stays (the empty word asks for the base URL itself) and a line that
// starts with # is a word like any other, unless ignoreComments (-ic) drops
// it and the " # note" after a word.
func loadWordlist(path string, ignoreComments bool) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		line = strings.TrimRight(line, "\r")
		if ignoreComments {
			var ok bool
			if line, ok = fuzz.StripComment(line); !ok {
				continue
			}
		}
		if t := strings.TrimSpace(line); line == "" || t != "" {
			out = append(out, t)
		}
	}
	return out, nil
}

// readLines returns non-empty lines that are not # comments.
func readLines(r io.Reader) ([]string, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, nil
}

// skipAliases are the names of commands that are not their collector's:
// -skip subs reads as the subdomain collector.
var skipAliases = map[string]string{"subs": "azhaq-subdomains", "subdomains": "azhaq-subdomains", "brute": "azhaq-dns-brute"}

// resolveSkip turns the names of -skip into collector names: a collector's
// own, or without its azhaq- prefix (ports, urls, dirs), or a command's
// alias (subs). A name that is none of them is an error: a skip that skips
// nothing would pass for one that did.
func resolveSkip(names []string) ([]string, error) {
	have := allCollectors()
	var out []string
	for _, n := range names {
		switch {
		case slices.Contains(have, n):
			out = append(out, n)
		case slices.Contains(have, "azhaq-"+n):
			out = append(out, "azhaq-"+n)
		case skipAliases[n] != "" && slices.Contains(have, skipAliases[n]):
			out = append(out, skipAliases[n])
		default:
			return nil, fmt.Errorf("no collector is named %q (they are %s; the azhaq- prefix may be left off, and subs is the subdomain collector)", n, strings.Join(have, ", "))
		}
	}
	return out, nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func loadPathList(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.TrimPrefix(line, "/"))
	}
	return out, nil
}

// hasHost says whether a URL seed is on the host of raw.
func hasHost(seeds []types.Seed, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	for _, sd := range seeds {
		if su, err := url.Parse(sd.Keys["url"]); err == nil && sd.Type == types.TypeURL && su.Host == u.Host {
			return true
		}
	}
	return false
}

// signIn signs in on loginURL with Chrome (b, or a browser of its own) and
// adds the session to every request; it returns the page the login ended
// on. What Chrome was refused on the way is listed in rep.
func signIn(b *browser.Browser, loginURL, user, pass string, rep *report, base http.Header) (landing, error) {
	if pass == "" {
		pass = os.Getenv("AZHAQ_LOGIN_PASS")
	}
	if user == "" || pass == "" {
		return landing{}, fmt.Errorf("-login needs -login-user and -login-pass (or AZHAQ_LOGIN_PASS)")
	}
	if b == nil {
		b = &browser.Browser{UserAgent: browserAgent()}
		defer b.Close()
		defer chromeRefused(rep, b)
	}
	ctx, stop := stopContext()
	defer stop()
	ctx = ledger.WithCollector(ctx, signInStage)
	s, err := b.Login(ctx, loginURL, user, pass)
	for _, u := range s.Blocked {
		rep.Skipped = append(rep.Skipped, engine.Skip{Target: u, Reason: browser.Reason()})
	}
	if err != nil {
		return landing{}, chromeStartErr(fmt.Errorf("-login %s: %w", loginURL, err))
	}
	if len(s.Cookies) == 0 && s.Bearer == "" {
		return landing{}, fmt.Errorf("-login %s: signed in, but the site set no cookie and stored no token", loginURL)
	}
	// Built apart and set whole: requests in flight read fetch.Extra, and keep
	// the old session until the new one is ready. base is the headers the new
	// session is added to; nil: the ones now sent.
	if base == nil {
		base = fetch.CurrentExtra()
	}
	extra := base.Clone()
	if extra == nil {
		extra = make(http.Header)
	}
	defer func() { fetch.SetExtra(extra) }()
	if len(s.Cookies) > 0 {
		c := strings.Join(s.Cookies, "; ")
		if old := extra.Get("Cookie"); old != "" {
			c = old + "; " + c
		}
		extra.Set("Cookie", c)
	}
	what := fmt.Sprintf("%d cookies", len(s.Cookies))
	if s.Bearer != "" && extra.Get("Authorization") == "" {
		extra.Set("Authorization", "Bearer "+s.Bearer)
		if b.Header == nil {
			b.Header = map[string]any{}
		}
		b.Header["Authorization"] = "Bearer " + s.Bearer // the browser keeps the cookies itself
		what += ", a token from " + s.From
	}
	fmt.Fprintf(os.Stderr, "azhaq: signed in as %s (%s); now on %s\n", user, what, s.URL)
	at := s.Sent
	if at == 0 {
		at = egress.Departed()
	}
	return landing{URL: s.URL, Status: s.Status, At: at}, nil
}

// chromeStartErr is err, as a usage error when Chrome did not start because
// the system gave it no sandbox: the command line is what to change
// (-chrome-no-sandbox), and nothing was sent yet.
func chromeStartErr(err error) error {
	if errors.Is(err, browser.ErrNoSandbox) {
		return usageErr{err}
	}
	return err
}

// chromeRefused lists in rep what Chrome was refused that no page claimed
// (a service worker's requests, WebSockets, a beacon as a tab closed, a
// download the sign-in began), and how many requests there were when
// more URLs were refused than are listed.
func chromeRefused(rep *report, b *browser.Browser) {
	for _, u := range b.Leftover() {
		rep.Skipped = append(rep.Skipped, engine.Skip{Target: u, Reason: browser.Reason()})
	}
	for _, u := range b.LeftoverDownloads() {
		rep.Skipped = append(rep.Skipped, engine.Skip{Target: u, Reason: browser.DownloadReason})
	}
	for _, w := range b.LeftoverWrites() {
		if s := (engine.Skip{Target: w, Reason: browser.WriteReason}); !slices.Contains(rep.Skipped, s) {
			rep.Skipped = append(rep.Skipped, s)
		}
	}
	if why := b.Unsandboxed(); why != "" {
		rep.Notes = append(rep.Notes, "Chrome ran without its sandbox ("+why+"), as -chrome-no-sandbox or AZHAQ_CHROME_NO_SANDBOX=1 allowed: the pages it loaded are the targets' and untrusted")
	} else if b.Sandboxed() {
		rep.Notes = append(rep.Notes, "Chrome ran with its sandbox")
	}
	if n, hosts := b.GuardDenied(); n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("Chrome's own services reached for %d connections outside the scope (%s); all were refused, none was sent", n, listOfHosts(hosts, 3)))
	}
	if n, listed, more := b.Refused(); more {
		rep.Notes = append(rep.Notes, fmt.Sprintf("Chrome was refused %d requests %s; the first %d URLs are listed", n, strings.TrimSuffix(browser.Reason(), " (Chrome)"), listed))
	}
}

// listOfHosts is up to n hosts, then how many more.
func listOfHosts(hosts []string, n int) string {
	if len(hosts) <= n {
		return strings.Join(hosts, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(hosts[:n], ", "), len(hosts)-n)
}

// browserAgent is the User-Agent Chrome sends: the run's, not Chrome's
// headless one, which bot managers refuse.
func browserAgent() string {
	if ua := fetch.CurrentExtra().Get("User-Agent"); ua != "" {
		return ua
	}
	return fetch.UserAgent
}

// hostHeadersInScope refuses a -header that names a host the scope leaves
// out: it would reach that host through an address the scope allows. With no
// -allow, -deny or -scope the host a header names joins the targets instead
// (see headerHosts): what the user typed is what they authorized.
func hostHeadersInScope(h http.Header, rules scope.Rules) error {
	return hostHeadersFrom("-header", h, rules)
}

// headerHosts are the hosts the host-naming headers of h name, without
// duplicates.
func headerHosts(h http.Header) []string {
	var out []string
	for k, vs := range h {
		if !scope.NamesHost(k) {
			continue
		}
		for _, v := range vs {
			for _, host := range scope.HeaderHosts(v) {
				if !slices.Contains(out, host) {
					out = append(out, host)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// flagHeaderHosts are the hosts the -header flags among run flags name.
func flagHeaderHosts(runFlags []string) []string {
	h := http.Header{}
	for _, raw := range append(runFlagValues(runFlags, "header"), runFlagValues(runFlags, "H")...) {
		if k, v, ok := strings.Cut(raw, ":"); ok {
			h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	return headerHosts(h)
}

// hostHeadersFrom is hostHeadersInScope for headers that came from what
// (a role, a request file): the same refusal, before anything is sent.
func hostHeadersFrom(what string, h http.Header, rules scope.Rules) error {
	if rules.Empty() {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			if h := rules.HeaderOutside(k, v); h != "" {
				if rules.Allows(h) {
					return usagef("%s %s: %s names a port the scope leaves out for %s: -allow lists it with another port only (HOST:PORT allows that port; HOST alone, every port); leave the port out or allow it", what, k, v, h)
				}
				return usagef("%s %s: %s names a host outside the scope: a front end that routes by it serves that host; leave the header out, or name the host in the scope (-allow)", what, k, v)
			}
		}
	}
	return nil
}

// paramsTargetsInScope holds the headers of the pages a -params-targets file
// (params -i writes it) names to the scope: a request that is imported
// carries its own X-Forwarded-Host and the like.
func paramsTargetsInScope(path string, rules scope.Rules) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil // the run reads it again and says
	}
	var targets map[string]paramcol.Target
	if json.Unmarshal(raw, &targets) != nil {
		return nil
	}
	urls := make([]string, 0, len(targets))
	for u := range targets {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	for _, u := range urls {
		h := http.Header{}
		for _, l := range targets[u].Header {
			if k, v, ok := strings.Cut(l, ":"); ok {
				h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		if err := hostHeadersFrom("-i "+u+" header", h, rules); err != nil {
			return err
		}
	}
	return nil
}

// probeSpecInScope holds what a probe sends besides -header to the scope: the
// headers of the request file (-rr) and the virtual hosts of -vi lines.
func probeSpecInScope(spec *httpcol.Spec, rules scope.Rules) error {
	if spec == nil {
		return nil
	}
	if spec.Raw != nil {
		if err := hostHeadersFrom("-rr header", spec.Raw.Header, rules); err != nil {
			return err
		}
	}
	hosts := make([]string, 0, len(spec.PerHost))
	for h := range spec.PerHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		for _, vh := range spec.PerHost[h].VHosts {
			if err := hostHeadersFrom("-vi", http.Header{"Host": {vh}}, rules); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyExtra(cookies, headers []string) error {
	if len(cookies) == 0 && len(headers) == 0 {
		return nil
	}
	h := make(http.Header)
	var cookieParts []string
	for _, c := range cookies {
		c = strings.TrimSpace(c)
		if c == "" || !strings.Contains(c, "=") {
			return fmt.Errorf("cookie must be name=value")
		}
		cookieParts = append(cookieParts, c)
	}
	if len(cookieParts) > 0 {
		h.Set("Cookie", strings.Join(cookieParts, "; "))
	}
	for _, raw := range headers {
		k, v, ok := strings.Cut(raw, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return fmt.Errorf("header must be K: V")
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	fetch.Extra = h
	return nil
}

func splitCmd(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty -exec")
	}
	var parts []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed quote in -exec")
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty -exec")
	}
	return parts, nil
}

func compact(raw json.RawMessage) string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return string(raw)
	}
	if _, ok := m["advisory_id"]; ok && m["version_seen"] != nil {
		// A service's advisory lead: one short line, not a URL.
		var lead advisory.Lead
		if json.Unmarshal(raw, &lead) == nil {
			return lead.Brief()
		}
	}
	parts := make([]string, 0, 4)
	for _, k := range []string{"status", "catchall", "title", "url", "via", "methods", "path", "fqdn", "ips", "params", "role", "count", "not_after", "error", "skipped", "registrar", "registrant", "name", "id", "method", "action", "fields", "auth", "final_url", "extracted", "warning", "note"} {
		if v, ok := m[k]; ok && v != nil && fmt.Sprint(v) != "" {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return strings.Join(parts, " ")
}

// targetPortsOf is what a run with no rule holds each URL target's host to
// (scope.TargetPorts). A URL counts when the user wrote it with a scheme or a
// port: a bare name or address, which gets its ports by guess, keeps them all.
func targetPortsOf(seeds []types.Seed) map[string]map[string]bool {
	var urls, bare []string
	for _, s := range seeds {
		s = normalize.Seed(s)
		switch s.Type {
		case types.TypeURL:
			u, err := url.Parse(s.Key())
			if err != nil {
				continue
			}
			if s.Keys[types.BareKey] == "" && (s.Keys[types.GivenKey] != "" || u.Port() != "") {
				urls = append(urls, s.Key())
			} else {
				bare = append(bare, u.Hostname())
			}
		case types.TypeHostname, types.TypeDomain, types.TypeIPAddress, types.TypePrefix:
			bare = append(bare, s.Key())
		}
	}
	return scope.TargetPorts(urls, bare)
}

// seedScope is the scope the targets themselves name. An ASN or an
// organisation names none.
func seedScope(seeds []types.Seed) []string {
	var out []string
	for _, s := range seeds {
		s = normalize.Seed(s)
		switch s.Type {
		case types.TypeURL:
			out = append(out, normalize.HostFromURL(s.Key()))
		case types.TypeHostname, types.TypeDomain, types.TypeIPAddress, types.TypePrefix:
			out = append(out, s.Key())
		}
	}
	return out
}

// browserOnly counts the URLs only Chrome's rendering saw, and the pages
// it rendered.
func browserOnly(obs []types.StoredObservation) (only, pages int) {
	byChrome, byOthers, rendered := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, o := range obs {
		if o.Kind != "url" {
			continue
		}
		var p struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(o.Payload, &p) != nil || p.URL == "" {
			continue
		}
		if o.Collector == rendercol.Name {
			byChrome[p.URL] = true
			rendered[o.Source] = true
		} else {
			byOthers[p.URL] = true
		}
	}
	for u := range byChrome {
		if !byOthers[u] {
			only++
		}
	}
	return only, len(rendered)
}

// markDescribed tells fetch which origins the workspace's run already read
// an API description from, so a resumed run does not guess its locations
// again (the mark lives in the process that found it).
func markDescribed(st *store.Store) {
	obs, err := st.Observations()
	if err != nil {
		return
	}
	for _, o := range obs {
		if o.Collector != apicol.Name || (o.Kind != "api" && o.Kind != "api-ui") {
			continue
		}
		if u, err := url.Parse(o.Source); err == nil && u.Host != "" {
			fetch.MarkDescribed(u.Scheme + "://" + u.Host)
		}
	}
}

// dirsMatchers are the matcher and filter flags of a path sweep, as ffuf
// names them (run's carry the prefix -dirs-): the Set kind each is, and
// whether it filters.
var dirsMatchers = []struct {
	flag, kind, help string
	filter           bool
}{
	{"mc", "status", "report only these statuses (comma-separated, ranges, or all; default 200-299,301,302,307,308,401,403,405,500, ffuf's and 308)", false},
	{"ms", "size", "report only these response sizes (values and ranges, 100-200)", false},
	{"mw", "word", "report only these word counts", false},
	{"ml", "line", "report only these line counts", false},
	{"mr", "regexp", "report only answers whose headers or body match this regular expression", false},
	{"fc", "status", "hide these statuses", true},
	{"fs", "size", "hide these response sizes", true},
	{"fw", "word", "hide these word counts", true},
	{"fl", "line", "hide these line counts", true},
	{"fr", "regexp", "hide answers whose headers or body match this regular expression", true},
}

// dirsSet is the matchers and filters the flags given (by name, without
// the dash) make, as ffuf does: the default -mc applies when no matcher
// is given. prefix says what to put before a flag's name in an error.
func dirsSet(given map[string]string, prefix string) (*fuzz.Set, error) {
	matcher := false
	for _, m := range dirsMatchers {
		if !m.filter && given[m.flag] != "" {
			matcher = true
		}
	}
	set := fuzz.NewSet(nil)
	if !matcher {
		given = maps.Clone(given)
		given["mc"] = dirscol.DefaultStatus
	}
	for _, m := range dirsMatchers {
		v := given[m.flag]
		if v == "" {
			continue
		}
		add := set.AddMatcher
		if m.filter {
			add = set.AddFilter
		}
		if err := add(m.kind, v); err != nil {
			return nil, usagef("%s", strings.Replace(err.Error(), "-"+m.flag, prefix+m.flag, 1))
		}
	}
	return set, nil
}

// shotOptions are the flags that shape Chrome's pictures.
type shotOptions struct {
	size, format, js, codes, chrome, proxy, profile string
	full, ports                                     bool
	wait, timeout                                   time.Duration
	waitGiven                                       bool // -shot-wait was given: a fixed wait, not until the page has drawn
	quality                                         int
}

// shotBrowser is a Browser set from the screenshot flags; a bad value is
// a usage error, before anything is sent.
func shotBrowser(o shotOptions) (*browser.Browser, error) {
	b := &browser.Browser{FullPage: o.full, Quality: o.quality, ChromePath: o.chrome, Proxy: o.proxy, ProfileDir: o.profile, AllowPorts: o.ports}
	w, h, ok := strings.Cut(strings.ToLower(o.size), "x")
	wi, e1 := strconv.Atoi(w)
	hi, e2 := strconv.Atoi(h)
	if !ok || e1 != nil || e2 != nil || wi < 100 || hi < 100 || wi > 8192 || hi > 8192 {
		return nil, usagef("-shot-size wants WIDTHxHEIGHT between 100x100 and 8192x8192, such as 1440x900, got %q", o.size)
	}
	b.Width, b.Height = wi, hi
	switch strings.ToLower(o.format) {
	case "png", "":
		b.Format = "png"
	case "jpeg", "jpg":
		b.Format = "jpeg"
	default:
		return nil, usagef("-shot-format is png or jpeg, got %q", o.format)
	}
	if o.quality < 1 || o.quality > 100 {
		return nil, usagef("-shot-quality is 1 to 100, got %d", o.quality)
	}
	if o.timeout <= 0 {
		return nil, usagef("-shot-timeout must be more than 0")
	}
	b.Timeout = o.timeout
	switch {
	case !o.waitGiven:
		b.Wait = 0 // until the page has drawn, at most the default wait
	case o.wait <= 0:
		b.Wait = -1
	default:
		b.Wait = o.wait
	}
	if o.js != "" {
		raw, err := os.ReadFile(o.js)
		if err != nil {
			return nil, usagef("-shot-js: %v", err)
		}
		b.Script = string(raw)
	}
	for _, c := range splitList(o.codes) {
		n, err := strconv.Atoi(c)
		if err != nil || n < 100 || n > 599 {
			return nil, usagef("-shot-codes wants HTTP statuses such as 200,301, got %q", c)
		}
		b.Codes = append(b.Codes, n)
	}
	return b, nil
}

// parseProxy reads -proxy.
func parseProxy(s string) (*url.URL, error) {
	pu, err := url.Parse(s)
	if err != nil || pu.Host == "" || !slices.Contains([]string{"http", "https", "socks5", "socks5h"}, pu.Scheme) {
		return nil, usagef("-proxy wants http://host:port, https://host:port or socks5://host:port, got %q", s)
	}
	return pu, nil
}

// extraWaitOf is -extra-wait as the sources take it: 0 is no bound (negative).
func extraWaitOf(d time.Duration) time.Duration {
	if d == 0 {
		return -1
	}
	return d
}

// knownFilesFlag is -known-files: one value, which the flag parser checks, so
// a comma list (katana's -kf takes one value too) is refused at the flag.
type knownFilesFlag string

func (k *knownFilesFlag) String() string { return string(*k) }

func (k *knownFilesFlag) fresh() flag.Value { return new(knownFilesFlag) }

func (k *knownFilesFlag) Set(v string) error {
	if !slices.Contains([]string{"", "all", "robotstxt", "robots", "sitemapxml", "sitemap"}, strings.ToLower(v)) {
		return errors.New("takes one value: all, robotstxt or sitemapxml")
	}
	*k = knownFilesFlag(v)
	return nil
}

// domainInScope says whether a domain among the seeds is inside the scope:
// the names guessed under it are.
func domainInScope(seeds []types.Seed, rules scope.Rules) bool {
	for _, s := range seeds {
		if s.Type == types.TypeDomain && rules.AllowsSeed(s) {
			return true
		}
	}
	return false
}

// passiveAsks are the flags that make a run ask its targets something, with
// what each needs; -passive sends nothing, so one of them given with it is
// a usage error.
var passiveAsks = map[string]string{
	"screenshots": "Chrome loads each page", "browser": "Chrome loads each page", "probe": "it fetches each target",
	"fill-forms": "the crawl", "submit-forms": "the crawl", "path-climb": "the crawl",
	"known-files": "the path checks", "paths": "the path checks",
	"dirs": "the path wordlist sweep", "params": "the parameter sweep", "ports": "the port scan", "ports-on": "the port scan",
	"ports-udp": "the UDP scan", "login": "the sign-in", "graphql": "the GraphQL reads", "verify": "the verification reads",
	"verify-logins": "the login checks", "advisories-confirm": "the confirming reads",
}

// askedUnderPassive is the first flag given on fs that asks the targets
// something, with what it needs. A value of none (-ports none) asks nothing.
func askedUnderPassive(fs *flag.FlagSet) (name, what string) {
	fs.Visit(func(f *flag.Flag) {
		w, ok := passiveAsks[f.Name]
		v := f.Value.String()
		if !ok || name != "" || v == "" || v == "false" || v == "none" && (f.Name == "ports" || f.Name == "ports-udp") {
			return
		}
		name, what = f.Name, w
	})
	return name, what
}
