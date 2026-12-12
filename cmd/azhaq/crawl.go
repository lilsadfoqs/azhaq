package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

// cmdCrawl is katana: the URLs of an application, visited or found in its
// pages, scripts and API descriptions.
func cmdCrawl(args []string) error {
	fs := newFlags("crawl")
	var c common
	c.register(fs)
	var urls urlsFlag
	fs.Var(&urls, "u", "start URL (repeatable, or comma-separated)")
	list := onceString(fs, "l", "file of start URLs (- for stdin)")
	given := inherit(fs, append([]string{"depth", "max-items", "parallel", "host-parallel", "delay", "paths", "browser", "browser-writes", "chrome-no-sandbox",
		"login", "login-user", "login-pass", "send-state-changing", "per-template", "proxy", "retry", "backoff", "cookie-jar", "host-rate", "max-host-requests", "request-timeout", "max-response-size", "submit-forms", "sweep", "host-guesses", "path-climb", "no-map-guess", "max-scripts", "fail-on-capped", "interact", "interact-clicks", "resolvers", "no-follow",
		"kf=known-files", "fs=crawl-scope", "ns=crawl-any-host", "c=host-parallel", "p=parallel", "rl=rate", "ct=timeout", "dr=no-follow", "r=resolvers"},
		targetFlags...)...)
	var inScope, outScope stringsFlag
	fs.Var(&inScope, "cs", "follow only URLs that match this regex (repeatable)")
	fs.Var(&outScope, "cos", "never follow URLs that match this regex (repeatable)")
	rlm := fs.Int("rlm", 0, "requests per minute over all hosts (katana's -rlm)")
	hrl := fs.Int("hrl", 0, "requests per second to each host (katana's -hrl)")
	hrlm := fs.Int("hrlm", 0, "requests per minute to each host (katana's -hrlm)")
	mdp := fs.Int("mdp", 0, "requests one host may be sent, then its work is left for resume (katana's -mdp)")
	mrs := fs.Int("mrs", 0, "bytes read of a page (katana's -mrs; default 2 MiB, scripts and JSON 16 MiB)")
	rd := fs.Int("rd", 0, "seconds to wait before each request (katana's -rd)")
	iqp := fs.Bool("iqp", false, "ask one URL of each path whatever its query values (katana's -iqp; the others are listed)")
	pc := fs.Bool("pc", false, "same as -path-climb (katana's -pc)")
	fs.String("s", "", "accepted for katana's command lines; azhaq orders its work by worth within a host, not by -s depth-first or breadth-first")
	storeResp := fs.Bool("sr", false, "also write each answer kept in the workspace to the -srd directory, DIR/HOST/SHA1.txt, with an index.txt (katana's -sr)")
	storeRespDir := fs.String("srd", "katana_response", "directory for -sr")
	omitBody := fs.Bool("ob", false, "with -sr: write the status line and headers only")
	listFields := fs.Bool("lof", false, "list the fields -f, -sf and -ot take, and the fields of -jsonl lines, and exit")
	excludeFields := fs.String("eof", "", "leave these fields out of -json and -jsonl lines, comma-separated (request.tag, response.forms, tech, …)")
	noFill := fs.Bool("no-form-fill", false, "do not ask the action of GET forms with neutral values (by default each is asked, except one held back as a state change, which -send-state-changing sends; -deny-path keeps its action out)")
	d := fs.Int("d", -1, "katana's -d: link levels below the start URL to visit (3 by default); -depth N is -d N-1")
	assets := fs.Bool("assets", false, "also list the images, fonts and media pages load (listed as linked: the crawl does not request them), and the source maps and build manifests azhaq reads (scripts and stylesheets are listed by default, as katana lists them)")
	noShell := fs.Bool("no-catchall", false, "leave out URLs that answer with the page every unknown path gets (client-side routes of a single-page app)")
	allRows := fs.Bool("all-rows", false, "list every row, as katana does: by default the rows that answer as the control request for a path that cannot exist does, the 404s and the assets no request asked for are counted in the summary in one line of their class each (-json lists every row with its fold class)")
	builtin := fs.Bool("builtin-paths", false, "also ask each web service for the 51 built-in paths (robots.txt, sitemaps, API descriptions, .git/HEAD, admin, …) and for the source map next to each script, as run does. The sweep also sends the product checks: about 1,270 product checks on each web service, the paths published detection templates ask to name the product (azhaq plan counts them), and the 662 exposure checks of run (configuration, secret, backup, version-control and development files, debug and status pages, logs and stack traces, API descriptions, directory listings); without the flag crawl asks only what a crawler does")
	showOut := fs.Bool("do", false, "also list the URLs found and left out of the crawl's scope (never requested)")
	hints := fs.Bool("hints", false, "also list the hints (routes with a parameter, views and sockets, routes scripts or descriptions give a method other than GET) and the named URLs (named by scripts or descriptions, or only in scripts); by default the URLs the crawl requested and the URLs pages link to or load are listed")
	showRejected := fs.Bool("rejected", false, "also list the strings read from scripts and pages and kept out of the URLs, each with its reason (text: string, a tab, the reason; -json: one object each)")
	jsonl := fs.Bool("jsonl", false, "katana's JSON lines: {timestamp, request{method, endpoint, tag, attribute, source}, response{status_code, technologies, forms, content_length}, error}")
	fs.BoolVar(jsonl, "j", false, "same as -jsonl")
	fieldList := fs.String("f", "", "print these fields of each URL instead of the URL, comma-separated: "+strings.Join(crawlFieldNames, ",")+" (katana's -f)")
	storeFields := fs.String("sf", "", "also write these fields, one file each, to the -sfd directory: katana_field/SCHEME_HOST_FIELD.txt")
	storeDir := fs.String("sfd", "katana_field", "directory for -sf")
	tmpl := fs.String("ot", "", "print each URL through this template, {{url}} or any field name in braces ({{rdn}} {{path}} …)")
	extMatch := fs.String("em", "", "list only URLs with these extensions, comma-separated (none: URLs without one)")
	extFilter := fs.String("ef", "", "leave out URLs with these extensions, comma-separated, besides the default list (images, fonts, archives, media, .pdf, .txt, .map, …)")
	noDefExt := fs.Bool("ndef", false, "do not leave out the default extensions")
	matchRe := fs.String("mr", "", "list only URLs that match this regex (regex of the printed URL; the crawl itself is not limited)")
	filterRe := fs.String("fr", "", "leave out URLs that match this regex (printed URLs only)")
	for _, name := range []string{"jc", "jsl", "fx", "td", "nc", "duc", "kb"} {
		fs.Bool(name, false, "accepted for katana's command lines; azhaq always reads scripts, forms and technologies")
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); name == "fill-forms" && strings.HasPrefix(a, "-") {
			return usagef("crawl has no -fill-forms: it asks GET forms by default; -no-form-fill turns that off")
		}
	}
	if err := parse(fs, args); err != nil {
		return err
	}
	if *listFields {
		fmt.Println(strings.Join(crawlFieldNames, "\n"))
		fmt.Println("-jsonl: timestamp request.method request.endpoint request.tag request.attribute request.source response.status_code response.technologies response.forms response.content_length error")
		return nil
	}
	outOpts, err := crawlOutOpts(*jsonl, *fieldList, *storeFields, *storeDir, *tmpl, *extMatch, *extFilter, *noDefExt, *matchRe, *filterRe, *showRejected)
	if err != nil {
		return err
	}
	if *jsonl {
		c.json = true
	}
	if *d >= 0 {
		given = withDepth(fs, given, *d+1)
	}
	more := []string(urls)
	sweeping := fs.Lookup("sweep").Value.String() == "true"
	var targets []string
	if !(sweeping && len(more) == 0 && *list == "") { //nolint:staticcheck // Keep the negated group together as a single exclusion. -sweep alone does not wait for stdin
		if targets, err = inputs(more, *list); err != nil {
			return err
		}
	}
	if sweeping && len(flagStrings(fs, "allow")) == 0 && fs.Lookup("scope").Value.String() == "" {
		return usagef("-sweep covers the IPv4 ranges and addresses -allow and -scope hold, and they hold none: give -allow 192.0.2.0/24 (the built-in paths are -builtin-paths)")
	}
	if len(targets) == 0 && !sweeping {
		return usagef("give -u URL, -l FILE or URLs on stdin")
	}
	for i, t := range targets {
		targets[i] = crawlTarget(t)
	}
	path, rm, err := tempList(targets)
	if err != nil {
		return err
	}
	defer rm()
	rep := newReport("crawl")
	rep.what = "URLs"
	if sweeping && !*builtin {
		// -sweep asked for the built-in paths before it meant run's.
		rep.Notes = append(rep.Notes, "-sweep covers the scope's ranges, as on run; the built-in paths are -builtin-paths")
	}
	// The application only: no subdomain, archive or certificate fan-out.
	run := []string{"-skip", "azhaq-subdomains,azhaq-urls,azhaq-rdap,azhaq-tls", "-no-favicon", "-backoff", "-cookie-jar"}
	if len(targets) > 0 {
		run = append(run, "-list", path) // -sweep alone: the scope's ranges are the targets
	}
	if !*noFill {
		run = append(run, "-fill-forms")
	}
	if *pc {
		run = append(run, "-path-climb")
	}
	if *rlm > 0 {
		run = append(run, fmt.Sprintf("-rate=%g", float64(*rlm)/60))
	}
	if *hrl > 0 {
		run = append(run, fmt.Sprintf("-host-rate=%d", *hrl))
	} else if *hrlm > 0 {
		run = append(run, fmt.Sprintf("-host-rate=%g", float64(*hrlm)/60))
	}
	if *mdp > 0 {
		run = append(run, fmt.Sprintf("-max-host-requests=%d", *mdp))
	}
	if *mrs > 0 {
		run = append(run, fmt.Sprintf("-max-response-size=%d", *mrs))
	}
	if *rd > 0 {
		run = append(run, fmt.Sprintf("-delay=%ds", *rd))
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !explicit["fs"] {
		run = append(run, "-crawl-scope=rdn-origin")
	}
	if !*builtin {
		run = append(run, "-no-map-guess")
	}
	if !*builtin && !explicit["kf"] && !explicit["paths"] {
		run = append(run, "-no-paths")
	}
	// A crawler asks every page it finds: no template fold unless -per-template
	// says so (and no item cap, as run has none).
	if *iqp {
		run = append(run, "-per-template=1")
	} else if !explicit["per-template"] {
		run = append(run, "-per-template=1000000")
	}
	// ... and every script-named path too: crawl lists catch-all answers
	// (-no-catchall leaves them out) instead of holding them back.
	run = append(run, "-catchall-after=0")
	run = append(run, crawlRegexArgs(inScope, "-crawl-in")...)
	run = append(run, crawlRegexArgs(outScope, "-crawl-out")...)
	var answers *answerStore
	if *storeResp {
		if answers, err = newAnswerStore(*storeRespDir, *omitBody, false); err != nil {
			return err
		}
	}
	if answers != nil {
		answerTap = answers.tap
		answerDir, _ = filepath.Abs(*storeRespDir)
		defer func() { answerTap, answerDir = nil, "" }()
	}
	if !*builtin {
		// A crawler asks what a crawler asks: the baseline of the root and of
		// each top-level directory, not one more for every directory below.
		fetch.SetProbeDepth(1)
		defer fetch.SetProbeDepth(0)
	}
	st, done, err := runPreset(&c, append(run, given()...), rep, nil)
	if err != nil {
		return err
	}
	defer done()
	ents, _ := st.Entities()
	obs, _ := st.Observations()
	edges, _ := st.Edges()
	seeds, _ := st.LoadSeeds()
	leftover, _ := st.LoadLeftover()
	rows := engine.BuildMap(ents, engine.ScopeSeeds(seeds, ents, edges), obs, leftover, false)
	outOpts.exclude = splitList(*excludeFields)
	outOpts.assets = *assets
	out, err := newCrawlOutput(&c, outOpts)
	if err != nil {
		return err
	}
	facts, rejected, offsite := crawlFacts(obs)
	userURLs := map[string]bool{} // the URLs the user passed
	for _, sd := range seeds {
		if sd = normalize.Seed(sd); sd.Type == types.TypeURL {
			userURLs[sd.Key()] = true
		}
	}
	kinds := crawlKinds{prov: map[string]int{}}
	// A text list leaves out the rows the crawl's own requests show to say
	// nothing of a route, and the summary counts each class apart; -json
	// lists every row and marks it. What the user asked to list stays.
	folder := engine.NewFolder(obs)
	foldView := !*allRows && !c.json && !outOpts.jsonl
	if foldView {
		// The routes and the rows behind a finding come first; nothing is left out.
		folder.Behind(findingURLs(rows, obs))
		rows = folder.RoutesFirst(rows)
	}
	var listedAssets []engine.MapEntry        // scripts and assets that answered, listed after the routes
	var foldedRows, classed []engine.MapEntry // the rows left out of the list; every listed or left out row with a class
	counts := map[string]int{}
	var otherMethod, scriptsOnly, linkedListed, extLeft, filterLeft int
	// Every URL row has one fate: listed, or left out for one reason, so the
	// rows listed and the rows left out add up to the rows counted by class.
	var listedRows, hintsHeld, namedHeld, notURLs, extraLines int
	otherAsked := map[int]int{} // what the GET of those routes answered
	for _, r := range rows {
		if r.Entity.Type != types.TypeURL || (*noShell && r.Coverage == "catchall") || r.Scope != "target" {
			continue
		}
		kinds.add(r)
		fact := facts[r.Entity.Key]
		fact.prov, fact.provFrom = crawlProvenance(r, userURLs, fact)
		kinds.prov[fact.prov]++
		if outOpts.hidden(r) {
			extLeft++ // the extension list: counted in the summary, listed with -assets
			continue
		}
		if !*hints && !outOpts.listed(r) {
			if crawlClass(r) == classNamed {
				namedHeld++
			} else {
				hintsHeld++
			}
			continue
		}
		if !c.json && !outOpts.jsonl && strings.Contains(r.Entity.Key, "{") {
			notURLs++
			continue // a route with a parameter (/api/Cards/{id}) is no URL to request; -json lists it
		}
		if !c.json && !outOpts.jsonl && (r.Role == "client-route" || r.Role == "websocket") {
			notURLs++
			continue // a view the app draws, a socket: no page a GET gets; -json lists them
		}
		fc := folder.Class(r)
		// A hint or a named URL is listed only because -hints asks for it.
		if fc != "" && foldView && listedClass(r) && !(fc == engine.FoldBeyondDepth && (outOpts.showAssets || outOpts.assets)) && out.keep(r.Entity.Key) { //nolint:staticcheck // Keep the negated group together as a single exclusion.
			foldedRows = append(foldedRows, r)
			classed = append(classed, r)
			continue
		}
		if !out.keep(r.Entity.Key) {
			if out.byDefaultList(r.Entity.Key) {
				extLeft++
			} else {
				filterLeft++
			}
			continue
		}
		counts[r.Coverage]++
		listedRows++
		if foldView && folder.AnsweredAsset(r) {
			listedAssets = append(listedAssets, r)
		}
		if crawlClass(r) == classLinked {
			linkedListed++
		}
		switch {
		case len(r.Methods) > 0 && !slices.Contains(r.Methods, "GET"):
			otherMethod++
			if r.Status > 0 {
				otherAsked[r.Status]++
			}
		case r.Coverage == "hint" && len(r.Methods) == 0 && strings.HasSuffix(r.Proof, engine.ProofScriptsOnly):
			scriptsOnly++
		}
		if fact.fold = fc; fc != "" {
			classed = append(classed, r)
		}
		out.write(r, fact)
	}
	if *showOut {
		for _, o := range offsite {
			if out.keep(o.url) {
				out.writeOut(o)
				extraLines++
			}
		}
	}
	if *showRejected {
		for _, x := range rejected {
			out.writeRejected(x)
			extraLines++
		}
	}
	if answers != nil {
		if err := answers.close(); err != nil {
			return err
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d answers written to %s", answers.n, *storeRespDir))
	}
	if err := out.close(); err != nil {
		return err
	}
	rep.Results, rep.Counts = out.w.count(), counts
	kinds.put(counts, len(rejected))
	if notURLs > 0 {
		counts["left out as not URLs"] = notURLs
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s left out of the list: a route with a parameter, a view the app draws or a socket is no URL to request (-json lists them)", plural(notURLs, "row")+rowWere(notURLs)))
	}
	if extLeft > 0 {
		counts["left out by the extension list"] = extLeft
	}
	rep.Folds = folder.Groups(classed)
	for _, g := range folder.Groups(foldedRows) {
		counts["folded "+g.Class] += g.Count
	}
	if len(foldedRows) > 0 {
		for _, g := range folder.Groups(foldedRows) {
			note := fmt.Sprintf("%s (-all-rows lists them; -json marks each row's fold)", g.Line())
			rep.Notes = append(rep.Notes, note)
			if c.silent && !c.json {
				fmt.Fprintln(os.Stderr, "azhaq crawl: "+note)
			}
		}
	}
	if g, ok := folder.AnsweredAssets(listedAssets); ok {
		// Said once, so the order is no silent change: every row is still listed.
		note := "listed after the routes: " + g.AnsweredLine()
		rep.Notes = append(rep.Notes, note)
		if c.silent && !c.json {
			fmt.Fprintln(os.Stderr, "azhaq crawl: "+note)
		}
	}
	if filterLeft > 0 {
		counts["left out by -em, -ef, -mr, -fr"] = filterLeft
	}
	if extLeft > 0 {
		note := fmt.Sprintf("%s left out of the list by the default extension list: images, fonts, media, archives, .pdf, .txt, source maps and build manifests (-assets lists the images, fonts, media, source maps and manifests; -ndef lists all of them)", plural(extLeft, "row")+rowWere(extLeft))
		rep.Notes = append(rep.Notes, note)
		if c.silent && !c.json {
			fmt.Fprintln(os.Stderr, "azhaq crawl: "+note)
		}
	}
	if filterLeft > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s left out of the list by -em, -ef, -mr or -fr", plural(filterLeft, "row")+rowWere(filterLeft)))
	}
	if !*hints && hintsHeld+namedHeld > 0 {
		note := fmt.Sprintf("%d hints and %d named URLs were left out of the list (-hints lists them; a larger -depth requests more of the named URLs; -json marks each row's class)", hintsHeld, namedHeld)
		rep.Notes = append(rep.Notes, note)
		if c.silent && !c.json {
			// -silent prints the list and no summary: what it left out is said all the same.
			fmt.Fprintln(os.Stderr, "azhaq crawl: "+note)
		}
	}
	if linkedListed > 0 {
		// Listed as katana lists them, and said so: no request asked them.
		note := fmt.Sprintf("%d listed URLs are links or loads a page holds that the crawl did not request (past -depth, a limit or a -deny-path rule, or an image or font it does not fetch), so a GET may answer 404 (-json marks each row's class: linked)", linkedListed)
		rep.Notes = append(rep.Notes, note)
		if c.silent && !c.json {
			fmt.Fprintln(os.Stderr, "azhaq crawl: "+note)
		}
	}
	if otherMethod > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d listed URLs are routes scripts call with a method other than GET, so a GET may answer 404 or 405%s (-json has methods; -ot '{{method}} {{url}}' prints them)", otherMethod, askedNote(otherAsked)))
	}
	if scriptsOnly > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d listed URLs are named only in scripts, with no call to say how they are used, and a GET answers 404 (-json has proof)", scriptsOnly))
	}
	if n := len(rejected); n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d strings read from scripts and pages were kept out of the URLs, with the reason each (not requested; -rejected lists them)", n))
	}
	if n := len(offsite); n > 0 && !*showOut {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d links found outside the crawl's scope were not followed (-do lists them)", n))
	}
	if ca := engine.CatchAllShell(rows, obs); ca.Origin != "" && !hasFlag(args, "interact") {
		rep.hint(catchAllHint("azhaq crawl -u "+ca.Origin+"/ -browser -interact", ca))
	}
	// What the summary counts is what the rows say: every URL row of the crawl's
	// scope is listed or left out for one reason, and the kinds are one split of
	// the same rows.
	byClass := kinds.observed + kinds.linked + kinds.hints + kinds.named
	rep.holds("the URL rows counted by class, against the rows listed, the rows folded and the rows left out", byClass,
		listedRows+extLeft+filterLeft+hintsHeld+namedHeld+notURLs+len(foldedRows))
	rep.Stored = byClass
	provSum := 0
	for _, n := range kinds.prov {
		provSum += n
	}
	rep.holds("the rows counted by provenance, against the URL rows counted by class", provSum, byClass)
	rep.holds("requested + not requested + templates, against the URL rows counted by class", kinds.requested+kinds.notRequested+kinds.templates, byClass)
	if !outOpts.jsonl && outOpts.tmpl == "" && len(outOpts.fields) == 0 {
		rep.holds("results, against the rows listed and the other lines printed", rep.Results, listedRows+extraLines)
	}
	return rep.finish(c.json, c.silent)
}

// findingURLs are the URLs the findings of the crawl's rows are about.
func findingURLs(rows []engine.MapEntry, obs []types.StoredObservation) []string {
	var urls []string
	for _, rec := range buildFindings(&graphView{obs: obs, rows: rows, args: []string{}}).Findings {
		if rec.URL != "" {
			urls = append(urls, rec.URL)
		}
	}
	return urls
}

// crawlKinds sorts every URL row of the crawl's scope into what it is, so a
// reader compares like with like (katana's records are the requested ones):
// requested + not requested + templates is every row, and assets are a
// count of their own.
type crawlKinds struct {
	requested, answered, notRequested, templates, assets int
	observed, linked, hints, named                       int            // by class: see crawlClass
	prov                                                 map[string]int // by provenance word, "" for a row with none
}

// What a crawl row is, by how well the crawl knows it: observed, the crawl
// requested it (an answer or an error came back, or Chrome sent the request);
// linked, a page links it and the crawl did not request it (past -depth, a
// limit, a -deny-path rule); a hint, a script, a description or the app's
// router says a route exists (a route with a parameter, a view, a socket, a
// method other than GET) that no GET observed; named, a URL a script or a
// description names and the crawl did not request, or only named in scripts
// with no call.
const (
	classObserved = "observed"
	classLinked   = "linked"
	classHint     = "hint"
	classNamed    = "named"
)

func crawlClass(r engine.MapEntry) string {
	switch {
	case strings.Contains(r.Entity.Key, "{"), r.Role == "client-route", r.Role == "websocket":
		return classHint
	case strings.HasSuffix(r.Proof, engine.ProofScriptsOnly):
		return classNamed
	case len(r.Methods) > 0 && !slices.Contains(r.Methods, "GET"):
		return classHint
	case r.Status > 0 || r.Coverage == "visited" || r.Coverage == "gone" || r.Coverage == "catchall" || r.Coverage == "error":
		return classObserved
	case r.Evidence == engine.EvBrowser:
		return classObserved // Chrome sent the request
	case slices.Contains(r.EvidenceFrom, "azhaq-crawl") || slices.Contains(r.EvidenceFrom, "azhaq-render"):
		return classLinked // a page links it and nothing asked for it
	}
	return classNamed
}

// Where a row's URL comes from, one word from a fixed list. When several
// hold, the first wins: given, answered, linked, named-by-script, archived.
const (
	provGiven    = "given"           // the URL the user passed
	provAnswered = "answered"        // a request of this crawl got an answer that is not a 404, a 410 or the catch-all page
	provLinked   = "linked"          // a page, a form or a stylesheet holds it
	provScript   = "named-by-script" // a script, or an API description, names it
	provArchived = "archived"        // an archive holds it
)

// The summary's count of each word, "" for a row with none. The prefix keeps
// them apart from `answered` and `linked routes`, which count other things.
var provenanceCounts = map[string]string{
	provGiven: "from_given", provAnswered: "from_answered", provLinked: "from_linked",
	provScript: "from_script", provArchived: "from_archive", "": "from_none",
}

// crawlProvenance is the word of a row and, for named-by-script and
// archived, the scripts or the archives behind it. A row no collector of
// the list placed (a built-in path that did not answer) has no word.
func crawlProvenance(r engine.MapEntry, given map[string]bool, f crawlFact) (string, []string) {
	from := func(c string) bool { return slices.Contains(r.EvidenceFrom, c) }
	switch {
	case given[r.Entity.Key]:
		return provGiven, nil
	case r.Evidence == engine.EvAnswered:
		return provAnswered, nil
	case from("azhaq-crawl"), from("azhaq-render"):
		return provLinked, nil
	case from("azhaq-js"), from("azhaq-openapi"):
		var scripts []string
		for _, s := range r.Found {
			if s.Script != "" && !slices.Contains(scripts, s.Script) {
				scripts = append(scripts, s.Script)
			}
		}
		for _, d := range f.described {
			if !slices.Contains(scripts, d) {
				scripts = append(scripts, d)
			}
		}
		return provScript, scripts
	case from("azhaq-urls"), len(f.archives) > 0:
		return provArchived, f.archives
	}
	return "", nil
}

func (k *crawlKinds) add(r engine.MapEntry) {
	switch crawlClass(r) {
	case classObserved:
		k.observed++
	case classLinked:
		k.linked++
	case classHint:
		k.hints++
	default:
		k.named++
	}
	switch r.Role {
	case "asset", "sourcemap", "manifest":
		k.assets++
	}
	answered := r.Status > 0 || r.Coverage == "visited" || r.Coverage == "gone" || r.Coverage == "catchall"
	switch {
	case strings.Contains(r.Entity.Key, "{"):
		k.templates++ // a route with a placeholder is never requested as written
	case answered || r.Coverage == "error":
		k.requested++
		if answered {
			k.answered++
		}
	default:
		k.notRequested++
	}
}

// put adds the kinds to the summary's counts, and the strings kept out of
// the URLs.
func (k *crawlKinds) put(c map[string]int, rejected int) {
	for w, name := range provenanceCounts {
		if n := k.prov[w]; n > 0 {
			c[name] = n
		}
	}
	for name, n := range map[string]int{"requested": k.requested, "answered": k.answered, "not requested": k.notRequested,
		"templates": k.templates, "assets": k.assets, "rejected strings": rejected,
		"observed routes": k.observed, "linked routes": k.linked, "hint routes": k.hints, "named strings": k.named} {
		if n > 0 {
			c[name] = n
		}
	}
}

// crawlFact is what the run's observations say about a URL beyond its map
// row: how a link was found and the page that held it, and the page's
// own technologies and size.
type crawlFact struct {
	tag, attr, source string
	tech              []string
	length            int
	fold              string   // -json: the row's fold class
	archives          []string // the archives that hold the URL, sorted
	described         []string // the API descriptions that name the URL, sorted
	prov              string   // -json: where the URL comes from, see crawlProvenance
	provFrom          []string // -json: the scripts or archives behind it
}

type outLink struct{ url, source, tag, attr string }

type rejectedStr struct{ str, reason, url, source, via string }

func crawlFacts(obs []types.StoredObservation) (map[string]crawlFact, []rejectedStr, []outLink) {
	facts := map[string]crawlFact{}
	var rej []rejectedStr
	var off []outLink
	rejSeen, offSeen := map[string]bool{}, map[string]bool{}
	for _, o := range obs {
		var p struct {
			URL       string   `json:"url"`
			Via       string   `json:"via"`
			Tag       string   `json:"tag"`
			Attribute string   `json:"attribute"`
			Tech      []string `json:"tech"`
			Length    int      `json:"length"`
			String    string   `json:"string"`
			Reason    string   `json:"reason"`
			Source    string   `json:"source"`
		}
		if json.Unmarshal(o.Payload, &p) != nil {
			continue
		}
		switch o.Kind {
		case "rejected":
			if k := p.String + "\x00" + p.Reason + "\x00" + p.URL; !rejSeen[k] {
				rejSeen[k] = true
				rej = append(rej, rejectedStr{p.String, p.Reason, p.URL, o.Source, p.Via})
			}
		case "offsite":
			if u, err := normalize.URL(p.URL); err == nil && !offSeen[u] {
				offSeen[u] = true
				off = append(off, outLink{u, o.Source, p.Tag, p.Attribute})
			}
		case "url", "application":
			u, err := normalize.URL(p.URL)
			if err != nil {
				continue
			}
			f := facts[u]
			if o.Collector == "azhaq-urls" && p.Source != "" && !slices.Contains(f.archives, p.Source) {
				f.archives = append(f.archives, p.Source)
				sort.Strings(f.archives)
			}
			if o.Collector == "azhaq-openapi" && o.Kind == "url" && o.Source != "" && !slices.Contains(f.described, o.Source) {
				f.described = append(f.described, o.Source)
				sort.Strings(f.described)
			}
			if o.Kind == "application" {
				if len(f.tech) == 0 {
					f.tech = p.Tech
				}
				if f.length == 0 {
					f.length = p.Length
				}
			} else if f.source == "" {
				f.source, f.tag, f.attr = o.Source, p.Tag, p.Attribute
				if f.tag == "" {
					f.tag = strings.TrimPrefix(p.Via, "js-")
				}
			}
			facts[u] = f
		}
	}
	sort.Slice(rej, func(i, j int) bool { return rej[i].str < rej[j].str })
	sort.Slice(off, func(i, j int) bool { return off[i].url < off[j].url })
	return facts, rej, off
}

func crawlRegexArgs(vals []string, flagName string) []string {
	var out []string
	for _, v := range vals {
		out = append(out, flagName+"="+v)
	}
	return out
}

// withDepth replaces -depth in the flags passed to run.
func withDepth(fs *flag.FlagSet, given func() []string, depth int) func() []string {
	return func() []string {
		var out []string
		for _, a := range given() {
			if strings.HasPrefix(a, "-depth=") {
				continue
			}
			out = append(out, a)
		}
		return append(out, "-depth="+strconv.Itoa(depth))
	}
}

// crawlTarget is a start URL as given: a bare host or host:port is asked
// over http for :80 and :8080, over https otherwise, as katana does.
func crawlTarget(t string) string {
	if strings.Contains(t, "://") {
		return t
	}
	host := t
	if h, _, ok := strings.Cut(t, "/"); ok {
		host = h
	}
	scheme := "https"
	if strings.HasSuffix(host, ":80") || strings.HasSuffix(host, ":8080") {
		scheme = "http"
	}
	if !strings.Contains(t, "/") {
		t += "/"
	}
	return scheme + "://" + t
}

// crawlFieldNames are katana's output fields (pkg/output/fields.go, MIT),
// all read off the URL, and azhaq's own method: the methods the row is
// called with, one line each (GET for a page no script calls another way).
var crawlFieldNames = []string{"url", "path", "fqdn", "rdn", "rurl", "qurl", "qpath", "file", "ufile", "key", "value", "kv", "dir", "udir", "method"}

// defaultDenyExt are the extensions katana leaves out by default.
var defaultDenyExt = strings.Fields(".3g2 .3gp .7z .apk .arj .avi .axd .bmp .csv .deb .dll .doc .drv .eot .exe .flv .gif .gifv .gz .h264 .ico .iso .jar .jpeg .jpg .lock .m4a .m4v .map .mkv .mov .mp3 .mp4 .mpeg .mpg .msi .ogg .ogm .ogv .otf .pdf .pkg .png .ppt .psd .rar .rm .rpm .svg .swf .sys .tar.gz .tar .tif .tiff .ttf .txt .vob .wav .webm .webp .wmv .woff .woff2 .xcf .xls .xlsx .zip")

type crawlOpts struct {
	jsonl, rejected, showAssets, assets bool
	fields, store                       []string
	dir, tmpl                           string
	match, deny, defDeny                map[string]bool
	hasMatch, method                    bool
	mr, fr                              *regexp.Regexp
	exclude                             []string
}

// hidden: a row the crawl does not list unless -assets, -em or -ndef asks. Scripts and
// stylesheets are listed, requested as katana does; what is left out is what
// the default extension list leaves out (images, fonts, media) and the source maps and
// build manifests azhaq guesses at, which no page names.
func (o crawlOpts) hidden(r engine.MapEntry) bool {
	if o.showAssets || o.assets {
		return false
	}
	switch r.Role {
	case "sourcemap", "manifest":
		return true
	case "asset":
		return o.defDeny[urlExt(r.Entity.Key)]
	}
	return false
}

// listed says whether the plain and JSON list holds a row without -hints: the
// crawl requested it, or a page links or loads it (a link past -depth, a
// limit or a -deny-path rule; the stylesheets, scripts, images and fonts a
// page names), as katana lists them. The hints and the named URLs, which
// no page holds, wait for -hints.
func (o crawlOpts) listed(r engine.MapEntry) bool {
	switch crawlClass(r) {
	case classObserved, classLinked:
		return true
	}
	return false
}

func urlExt(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(path.Ext(u.Path))
}

// assetExt: an extension -assets brings back to the list, an image, font or media file
// (a source map is not one: no page loads it).
func assetExt(ext string) bool {
	return ext != ".map" && webextract.ClassifyURL("http://h/x"+ext) == "asset"
}

func crawlOutOpts(jsonl bool, fields, store, dir, tmpl, em, ef string, ndef bool, mr, fr string, rejected bool) (crawlOpts, error) {
	o := crawlOpts{jsonl: jsonl, rejected: rejected, dir: dir, tmpl: tmpl, match: map[string]bool{}, deny: map[string]bool{}, defDeny: map[string]bool{}}
	for _, kind := range []struct {
		name string
		list string
		dst  *[]string
	}{{"-f", fields, &o.fields}, {"-sf", store, &o.store}} {
		for _, f := range splitList(kind.list) {
			if !slices.Contains(crawlFieldNames, f) {
				return o, usagef("%s: no field %q (fields: %s)", kind.name, f, strings.Join(crawlFieldNames, ", "))
			}
			*kind.dst = append(*kind.dst, f)
		}
	}
	if tmpl != "" {
		for _, m := range crawlTagRe.FindAllStringSubmatch(tmpl, -1) {
			if !slices.Contains(crawlFieldNames, m[1]) {
				return o, usagef("-ot: no field %q (fields: %s)", m[1], strings.Join(crawlFieldNames, ", "))
			}
			o.method = o.method || m[1] == "method"
		}
	}
	o.method = o.method || slices.Contains(o.fields, "method") || slices.Contains(o.store, "method")
	ext := func(e string) string {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "none" {
			return ""
		}
		return "." + strings.TrimPrefix(e, ".")
	}
	for _, e := range splitList(em) {
		o.match[ext(e)], o.hasMatch, o.showAssets = true, true, true
	}
	if !ndef {
		for _, e := range defaultDenyExt {
			o.defDeny[e] = true
		}
	} else {
		o.showAssets = true
	}
	for _, e := range splitList(ef) {
		o.deny[ext(e)] = true
	}
	var err error
	if mr != "" {
		if o.mr, err = regexp.Compile(mr); err != nil {
			return o, usagef("-mr: %v", err)
		}
	}
	if fr != "" {
		if o.fr, err = regexp.Compile(fr); err != nil {
			return o, usagef("-fr: %v", err)
		}
	}
	return o, nil
}

var crawlTagRe = lazyre.New(`\{\{\s*([a-z]+)\s*\}\}`)

// crawlOutput prints a crawl's rows as the command's flags say.
type crawlOutput struct {
	o    crawlOpts
	w    *writer
	json bool
	// columns: the text list has the provenance word after each URL. Only on a
	// terminal with no -silent, -f, -ot or -o: a pipe gets one bare URL a line.
	columns bool
	files   map[string]*os.File
}

// crawlStdoutTerminal says whether stdout is a terminal; a test replaces it.
var crawlStdoutTerminal = stdoutTerminal

func newCrawlOutput(c *common, o crawlOpts) (*crawlOutput, error) {
	w, err := newWriter(c)
	if err != nil {
		return nil, err
	}
	columns := !c.json && !c.silent && c.out == "" && !o.jsonl && o.tmpl == "" && len(o.fields) == 0 && crawlStdoutTerminal()
	return &crawlOutput{o: o, w: w, json: c.json, columns: columns, files: map[string]*os.File{}}, nil
}

// keep applies -em, -ef, -mr and -fr to a URL as katana's output does:
// they limit what is printed, not the crawl.
func (c *crawlOutput) keep(raw string) bool {
	o := c.o
	if _, err := url.Parse(raw); err != nil {
		return true
	}
	ext := urlExt(raw)
	switch {
	case o.hasMatch:
		if !o.match[ext] {
			return false
		}
	case o.deny[ext], o.defDeny[ext] && !(c.json && !o.jsonl) && !(o.assets && assetExt(ext)): //nolint:staticcheck // Keep the negated group together as a single exclusion.
		// -json lists the map's rows as they are: the default list is for the lines a crawler prints.
		return false
	}
	if o.mr != nil && !o.mr.MatchString(raw) {
		return false
	}
	if o.fr != nil && o.fr.MatchString(raw) {
		return false
	}
	return true
}

func rowWere(n int) string {
	if n == 1 {
		return " was"
	}
	return " were"
}

// byDefaultList says whether keep dropped raw for the default extension list
// alone, and no -em, -ef, -mr or -fr the user gave.
func (c *crawlOutput) byDefaultList(raw string) bool {
	o := c.o
	ext := urlExt(raw)
	if o.hasMatch || o.deny[ext] || !o.defDeny[ext] {
		return false
	}
	return (o.mr == nil || o.mr.MatchString(raw)) && (o.fr == nil || !o.fr.MatchString(raw))
}

// urlFields are katana's fields of a URL (pkg/output/fields.go, MIT).
func urlFields(raw string) map[string][]string {
	out := map[string][]string{}
	u, err := url.Parse(raw)
	if err != nil {
		return out
	}
	set := func(k, v string) { out[k] = append(out[k], v) }
	host := u.Hostname()
	set("url", raw)
	if rdn := normalize.RegistrableDomain(host); rdn != "" {
		set("rdn", rdn)
	}
	if u.Path != "" {
		set("path", u.Path)
	}
	set("fqdn", host)
	set("rurl", u.Scheme+"://"+u.Host)
	q := u.Query()
	if len(q) > 0 {
		set("qpath", u.Path+"?"+q.Encode())
		set("qurl", raw)
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			set("key", k)
			for _, v := range q[k] {
				set("value", v)
				set("kv", k+"="+v)
			}
		}
	}
	if u.Path != "" && u.Path != "/" {
		if b := path.Base(u.Path); strings.Contains(b, ".") {
			set("file", b)
			set("ufile", u.String())
		}
		if strings.Contains(u.Path[1:], "/") {
			dir := u.Path[:strings.LastIndex(u.Path[1:], "/")+2]
			set("dir", dir)
			set("udir", u.Scheme+"://"+u.Host+dir)
		}
	}
	return out
}

// drop removes the fields -eof names from a line: "tech", or a path into
// an object ("request.tag").
func (c *crawlOutput) drop(row map[string]any) map[string]any {
	for _, name := range c.o.exclude {
		cur := row
		parts := strings.Split(name, ".")
		for i, p := range parts {
			if i == len(parts)-1 {
				delete(cur, p)
				break
			}
			next, ok := cur[p].(map[string]any)
			if !ok {
				break
			}
			cur = next
		}
	}
	return row
}

func (c *crawlOutput) write(r engine.MapEntry, f crawlFact) {
	key := r.Entity.Key
	if len(c.o.store) > 0 {
		c.store(key, rowMethods(r))
	}
	switch {
	case c.o.jsonl:
		c.jsonl(r, f)
	case c.json:
		row := mapRowJSON(r)
		row["url"] = key
		row["class"] = crawlClass(r)
		if f.prov != "" {
			row["provenance"] = f.prov
		}
		if len(f.provFrom) > 0 {
			row["provenance_from"] = f.provFrom
		}
		if f.fold != "" {
			row["fold"] = f.fold
		}
		delete(row, "key")
		delete(row, "type")
		if len(f.tech) > 0 {
			row["tech"] = f.tech
		}
		c.w.obj(c.drop(row))
	case c.o.tmpl != "" || len(c.o.fields) > 0:
		// A row with several methods is one set of lines for each, as -jsonl has a line each.
		methods := []string{""}
		if c.o.method {
			methods = rowMethods(r)
		}
		for _, m := range methods {
			fields := urlFields(key)
			fields["method"] = []string{m}
			if c.o.tmpl != "" {
				c.w.line(crawlTagRe.ReplaceAllStringFunc(c.o.tmpl, func(t string) string {
					return strings.Join(fields[crawlTagRe.FindStringSubmatch(t)[1]], "\n")
				}))
				continue
			}
			for _, name := range c.o.fields {
				for _, v := range fields[name] {
					c.w.line(v)
				}
			}
		}
	case c.columns && f.prov != "":
		// The normal view, for a person: the word, and where it came from.
		cols := []string{key, f.prov}
		if len(f.provFrom) > 0 {
			cols = append(cols, strings.Join(f.provFrom, ","))
		}
		c.w.line(strings.Join(cols, "\t"))
	default:
		c.w.line(key)
	}
}

// jsonl is one line in katana's shape. A URL that was found and not asked
// has no response.
func (c *crawlOutput) jsonl(r engine.MapEntry, f crawlFact) {
	req := map[string]any{"method": "GET", "endpoint": r.Entity.Key}
	if f.tag != "" {
		req["tag"] = f.tag
	}
	if f.attr != "" {
		req["attribute"] = f.attr
	}
	if f.source != "" {
		req["source"] = f.source
	}
	line := map[string]any{"request": req}
	if !r.Entity.FirstSeen.IsZero() {
		line["timestamp"] = r.Entity.FirstSeen.UTC().Format(time.RFC3339Nano)
	}
	resp := map[string]any{}
	if r.Status != 0 {
		resp["status_code"] = r.Status
	}
	if len(f.tech) > 0 {
		resp["technologies"] = f.tech
	}
	if f.length > 0 {
		resp["content_length"] = f.length
	}
	var forms []map[string]any
	for _, mf := range r.Forms {
		form := map[string]any{"method": mf.Method, "action": mf.Action}
		if mf.Enctype != "" {
			form["enctype"] = mf.Enctype
		}
		if len(mf.Fields) > 0 {
			form["parameters"] = mf.Fields
		}
		forms = append(forms, form)
	}
	if len(forms) > 0 {
		resp["forms"] = forms
	}
	if len(resp) > 0 {
		line["response"] = resp
	}
	if r.Coverage == "error" {
		line["error"] = "no answer"
	}
	c.w.obj(c.drop(line))
	for _, m := range r.Methods {
		if m == "GET" {
			continue
		}
		req2 := map[string]any{}
		for k, v := range req {
			req2[k] = v
		}
		req2["method"] = m
		c.w.obj(c.drop(map[string]any{"timestamp": line["timestamp"], "request": req2}))
	}
}

func (c *crawlOutput) writeOut(o outLink) {
	if c.o.jsonl || c.json {
		c.w.obj(map[string]any{"url": o.url, "coverage": "out-of-scope", "source": o.source, "tag": o.tag, "attribute": o.attr})
		return
	}
	c.w.line(o.url)
}

func (c *crawlOutput) writeRejected(x rejectedStr) {
	if c.o.jsonl || c.json {
		row := map[string]any{"rejected": x.str, "reason": x.reason, "source": x.source, "via": x.via}
		if x.url != "" {
			row["url"] = x.url
		}
		c.w.obj(row)
		return
	}
	c.w.line(x.str + "\t" + x.reason)
}

// rowMethods are the methods a row is listed with: those scripts and
// descriptions call it with, GET for a page nothing calls another way.
func rowMethods(r engine.MapEntry) []string {
	if len(r.Methods) == 0 {
		return []string{"GET"}
	}
	return r.Methods
}

// store appends the fields of a URL to the -sf files.
func (c *crawlOutput) store(raw string, methods []string) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	_ = os.MkdirAll(c.o.dir, 0o755)
	fields := urlFields(raw)
	fields["method"] = methods
	for _, name := range c.o.store {
		for _, v := range fields[name] {
			file := filepath.Join(c.o.dir, fmt.Sprintf("%s_%s_%s.txt", u.Scheme, u.Hostname(), name))
			f := c.files[file]
			if f == nil {
				if f, err = os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err != nil {
					return
				}
				c.files[file] = f
			}
			cliOutput.wrote(fmt.Fprintln(f, v))
		}
	}
}

func (c *crawlOutput) close() error {
	for _, f := range c.files {
		cliOutput.check(f.Close())
	}
	return c.w.close()
}

// answerTap is what a crawl -sr does with each answer; mapTarget hands it to fetch.
// answerDir is the directory it writes to, which the workspace records so that
// query can say where the answer of a row is stored.
var (
	answerTap func(string, fetch.Result)
	answerDir string
)

// answerFile is the file name an answer gets inside the directory of its
// host: the SHA1 of the URL, of the method and the URL for anything but a GET.
func answerFile(method, raw string) string {
	key := raw
	if method != "" && method != http.MethodGet {
		key = method + " " + raw
	}
	sum := sha1.Sum([]byte(key))
	return hex.EncodeToString(sum[:]) + ".txt"
}

// answerStore writes the answers a crawl gets to DIR/HOST/SHA1.txt with an
// index (katana's -sr layout), as they come.
type answerStore struct {
	mu       sync.Mutex
	dir      string
	omitBody bool
	idx      *os.File
	n        int
	err      error
}

// newAnswerStore opens dir for the answers; resumed adds to its index, which
// a new run starts again.
func newAnswerStore(dir string, omitBody, resumed bool) (*answerStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if resumed {
		flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	idx, err := os.OpenFile(filepath.Join(dir, "index.txt"), flags, 0o644)
	if err != nil {
		return nil, err
	}
	return &answerStore{dir: dir, omitBody: omitBody, idx: idx}, nil
}

func (a *answerStore) tap(raw string, res fetch.Result) {
	if res.Status == 0 {
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	name := answerFile(res.Method, raw)
	method := res.Method
	if method == "" {
		method = http.MethodGet
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s %s\n\n%s\n", raw, method, u.RequestURI(), res.StatusLine)
	keys := make([]string, 0, len(res.Header))
	for k := range res.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(res.Header[k], ", "))
	}
	if !a.omitBody {
		b.WriteString("\n")
		b.Write(res.Body)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	hostDir := filepath.Join(a.dir, u.Hostname())
	if err := os.MkdirAll(hostDir, 0o755); err == nil {
		err = os.WriteFile(filepath.Join(hostDir, name), []byte(b.String()), 0o644)
		if err == nil {
			cliOutput.wrote(fmt.Fprintf(a.idx, "%s/%s %s (%d)\n", u.Hostname(), name, raw, res.Status))
			a.n++
			return
		}
		a.err = err
	} else {
		a.err = err
	}
}

func (a *answerStore) close() error {
	cliOutput.check(a.idx.Close())
	return a.err
}

// responsesKey is the workspace record of where a run's -sr put its answers.
func responsesKey(run string) string { return "responses:" + run }

// markResponses sets the file each URL row's answer was stored in, for the
// rows whose file is there.
func markResponses(rows []engine.MapEntry, dir string) {
	for i, r := range rows {
		if r.Entity.Type != types.TypeURL {
			continue
		}
		u, err := url.Parse(r.Entity.Key)
		if err != nil {
			continue
		}
		file := filepath.Join(dir, u.Hostname(), answerFile("", r.Entity.Key))
		if _, err := os.Stat(file); err == nil {
			rows[i].ResponseFile = file
		}
	}
}

// askedNote says what the GETs of routes called with another method
// answered, so the requests they cost can be weighed: " (asked: 8 answered
// 404, 2 answered 405)".
func askedNote(by map[int]int) string {
	if len(by) == 0 {
		return ""
	}
	codes := make([]int, 0, len(by))
	for c := range by {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	parts := make([]string, len(codes))
	for i, c := range codes {
		parts[i] = fmt.Sprintf("%d answered %d", by[c], c)
	}
	return " (asked: " + strings.Join(parts, ", ") + ")"
}

// listedClass: the row is one the default list holds, a URL the crawl requested
// or a page links or loads.
func listedClass(r engine.MapEntry) bool {
	c := crawlClass(r)
	return c == classObserved || c == classLinked
}
