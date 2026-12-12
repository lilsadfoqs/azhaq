package main

import (
	"encoding/json"
	"errors"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/docs"
	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// The task pages (docs/TASK-*.md) are one short page for each workflow: the
// job, the safest command, the requests it sends, what to look at and how it
// fails. They live in docs/ because the claims checker and the doc tests read
// the pages there. Each is listed and printed by `azhaq docs`, holds 800
// words, and its commands parse; the ones that can run against 127.0.0.1 run,
// and every number and exit code a page states is held by a test below.

const taskMaxWords = 800

var taskPages = []struct{ topic, file string }{
	{"task-subdomains", "TASK-SUBDOMAINS.md"},
	{"task-urls", "TASK-URLS.md"},
	{"task-map", "TASK-MAP.md"},
	{"task-ports", "TASK-PORTS.md"},
	{"task-roles", "TASK-ROLES.md"},
	{"task-watch", "TASK-WATCH.md"},
}

// A host written on a page is example.com (or a name under it) or 127.0.0.1.
var taskHost = regexp.MustCompile(`\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|org|net|io|dev|app|center)\b`)

func taskPage(t *testing.T, file string) string {
	t.Helper()
	raw, err := docs.Files.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// taskCommands are the lines of the page's fenced blocks that start with azhaq.
func taskCommands(t *testing.T, file string) []string {
	t.Helper()
	var out []string
	fenced := false
	for _, l := range strings.Split(taskPage(t, file), "\n") {
		if strings.HasPrefix(l, "```") {
			fenced = !fenced
			continue
		}
		if fenced && strings.HasPrefix(l, "azhaq ") {
			out = append(out, l)
		}
	}
	return out
}

// taskArgs splits a command of a page into the arguments after azhaq, with
// the words of the page replaced by what stands in for them.
func taskArgs(cmd string, replace ...string) []string {
	args, _ := startLine(strings.NewReplacer(replace...).Replace(cmd))
	return args[1:]
}

func TestTaskPagesAreListedPrintedAndShort(t *testing.T) {
	overview, err := captureStdout(t, func() error { return cmdDocs(nil) })
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range taskPages {
		if !regexp.MustCompile(`(?m)^ {18}.*\b` + p.topic + `\b`).MatchString(overview) {
			t.Errorf("azhaq docs does not list %s", p.topic)
		}
		out, err := captureStdout(t, func() error { return cmdDocs([]string{p.topic}) })
		if err != nil {
			t.Fatalf("azhaq docs %s: %v", p.topic, err)
		}
		if out != taskPage(t, p.file) {
			t.Errorf("azhaq docs %s does not print docs/%s", p.topic, p.file)
		}
		if n := len(strings.Fields(out)); n > taskMaxWords {
			t.Errorf("%s is %d words, at most %d", p.file, n, taskMaxWords)
		}
		for _, h := range taskHost.FindAllString(out, -1) {
			if h != "example.com" && !strings.HasSuffix(h, ".example.com") {
				t.Errorf("%s names the host %q: examples use example.com or 127.0.0.1", p.file, h)
			}
		}
		var heads []string
		for _, h := range regexp.MustCompile(`(?m)^## (.+)$`).FindAllStringSubmatch(out, -1) {
			heads = append(heads, h[1])
		}
		want := []string{"The job", "The safest command", "The requests it sends", "What to look at", "When it fails"}
		if !slices.Equal(heads, want) {
			t.Errorf("%s has the sections %q, want %q", p.file, heads, want)
		}
		if _, err := os.Stat(filepath.Join("..", "..", "docs", "claims", strings.TrimSuffix(p.file, ".md")+".tsv")); err != nil {
			t.Errorf("%s has no claims file: %v", p.file, err)
		}
	}
	// A command's own page is still printed by its name.
	if out, err := captureStdout(t, func() error { return cmdDocs([]string{"ports"}) }); err != nil || !strings.HasPrefix(out, "# azhaq ports") {
		t.Errorf("azhaq docs ports: %v", err)
	}
}

// Every command a page shows is a command of azhaq whose flags exist: the
// flags before "--" are the command's and those after it are run's.
func TestTaskPageCommandsParse(t *testing.T) {
	flagsOf := func(name string) []string {
		var out []string
		for _, f := range commandFlags(name) {
			out = append(out, f.Name)
		}
		return out
	}
	n := 0
	for _, p := range taskPages {
		cmds := taskCommands(t, p.file)
		if len(cmds) == 0 {
			t.Errorf("%s shows no command", p.file)
		}
		for _, cmd := range cmds {
			n++
			args := taskArgs(cmd)
			name := args[0]
			if _, ok := lookup(name); !ok {
				t.Errorf("%s: %q is no command", p.file, cmd)
				continue
			}
			known := flagsOf(name)
			if name == "plan" && len(args) > 1 && args[1] == "roles" {
				name = "roles"
			}
			for _, a := range args[1:] {
				if a == "--" {
					known = flagsOf("run")
					continue
				}
				if !strings.HasPrefix(a, "-") || len(a) < 2 {
					continue
				}
				f, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
				if !slices.Contains(known, f) && f != "h" {
					t.Errorf("%s: %q has the flag -%s, which %s does not take", p.file, cmd, f, name)
				}
			}
		}
	}
	if n != 10 {
		t.Errorf("%d commands checked, the pages show 10", n)
	}
}

// taskLedgerLines counts the lines of a ledger that record something sent.
func taskLedgerLines(t *testing.T, path string) (lines int, classes map[string]int) {
	t.Helper()
	classes = map[string]int{}
	if err := ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind != "seal" {
			lines++
			classes[e.Class]++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return lines, classes
}

// closedLoopbackURL is a URL on 127.0.0.1 that nothing listens on.
func closedLoopbackURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return "http://" + addr + "/"
}

// docs/TASK-MAP.md: the plan sends nothing and prints the numbers the page
// quotes; the run of the same command stays inside them, records each request
// and ends with the codes the page lists.
func TestTaskMapPageNumbersAndExitCodes(t *testing.T) {
	useBuiltinIndex(t)
	shop := newTaskStandIn(t)
	cmds := taskCommands(t, "TASK-MAP.md")
	if len(cmds) != 2 {
		t.Fatalf("the page shows %d commands, the test knows 2", len(cmds))
	}
	// The plan, as the page shows it (no stand-in: it sends nothing).
	out, errOut, code := cli(t, taskArgs(cmds[1])...)
	if code != exitOK {
		t.Fatalf("plan: exit %d\n%s", code, errOut)
	}
	for _, want := range []string{
		"source queries: none",
		"estimate: at least 1 request, 1 connect, 2 DNS queries, and what the answers lead to",
		"requests to the targets: at most 300 (-max-requests)",
		"pace: requests 5/s",
		"limits: depth 4, max-items none, max-requests 300, rate 5/s",
	} {
		if !strings.Contains(out+errOut, want) {
			t.Errorf("the plan does not say %q\n%s", want, out)
		}
	}
	// Without -no-paths and -sources none the estimate is much larger.
	wide := strings.NewReplacer(" -sources none", "", " -no-paths", "").Replace(cmds[1])
	out, errOut, code = cli(t, taskArgs(wide)...)
	m := regexp.MustCompile(`estimate: at least (\d+) requests`).FindStringSubmatch(out + errOut)
	n := 0
	if m != nil {
		n, _ = strconv.Atoi(m[1])
	}
	if code != exitOK || n < 1000 {
		t.Errorf("the plan without -no-paths and -sources none: exit %d, estimate at least %d requests", code, n)
	}
	runArgs := func(first ...string) []string {
		t.Chdir(t.TempDir())
		repl := append(first, "https://app.example.com", shop.URL, "app.example.com", "127.0.0.1", "-rate 5", "-rate 500")
		return taskArgs(cmds[0], repl...)
	}
	// The plan of the same command against the stand-in sends it nothing.
	if _, _, code := cli(t, taskArgs(cmds[1], "https://app.example.com", shop.URL, "app.example.com", "127.0.0.1")...); code != exitOK || len(shop.asked()) != 0 {
		t.Errorf("the plan against the stand-in: exit %d, it was asked %v", code, shop.asked())
	}
	// The run: exit 0, and each request it sent is a line of the ledger.
	out, errOut, code = cli(t, runArgs()...)
	if code != exitOK {
		t.Fatalf("run: exit %d\n%s", code, errOut)
	}
	sent := regexp.MustCompile(` · (\d+) requests`).FindStringSubmatch(errOut)
	lines, _ := taskLedgerLines(t, "app.db.ledger.jsonl")
	if sent == nil || sent[1] != strconv.Itoa(lines) || lines == 0 || lines > 300 {
		t.Errorf("the summary says %v requests, the ledger holds %d lines (at most 300)", sent, lines)
	}
	for _, want := range []string{"azhaq run: ", "map rows", "· db app.db", "cost: web: sent", "note: ledger: ", "next: azhaq hunt -db app.db"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the summary has no %q\n%s", want, errOut)
		}
	}
	if !regexp.MustCompile(`(?m)^  URL \S+/  target  visited  app  status=200`).MatchString(out) {
		t.Errorf("the rows are not kind, role, visited, what it is and the status:\n%s", out)
	}
	// Exit 2: a target outside -allow, and nothing is sent.
	_, errOut, code = cli(t, runArgs("-allow app.example.com", "-allow 127.0.0.2")...)
	if code != exitUsage || !strings.Contains(errOut, "every target is outside the scope") {
		t.Errorf("a target outside -allow: exit %d\n%s", code, errOut)
	}
	if _, err := os.Stat("app.db.ledger.jsonl"); err == nil {
		t.Errorf("a refused run recorded requests")
	}
	// Exit 3: nothing answered.
	_, errOut, code = cli(t, runArgs("https://app.example.com", strings.TrimSuffix(closedLoopbackURL(t), "/"))...)
	if code != exitPartial || !strings.Contains(errOut, "nothing the run was given answered") {
		t.Errorf("a closed port: exit %d\n%s", code, errOut)
	}
	// Exit 4: the budget is spent with work left, and resume continues it.
	_, errOut, code = cli(t, runArgs("-max-requests 300", "-max-requests 2")...)
	if code != exitLimit || !strings.Contains(errOut, "azhaq resume -db app.db continues") {
		t.Errorf("a budget of 2: exit %d\n%s", code, errOut)
	}
}

// taskEmptyList is a domain list with no domain in it: the command stops at
// its usage check, before it asks anything.
func taskEmptyList(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "none.txt")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

// taskRows are the JSON rows a command printed.
func taskRows(t *testing.T, out string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		row := map[string]any{}
		if err := json.Unmarshal([]byte(l), &row); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		rows = append(rows, row)
	}
	return rows
}

// docs/TASK-SUBDOMAINS.md: the command asks the sources and nothing else, its
// rows and summary say what the page says, and it ends with the codes listed.
func TestTaskSubdomainsPage(t *testing.T) {
	cmds := taskCommands(t, "TASK-SUBDOMAINS.md")
	if len(cmds) != 1 {
		t.Fatalf("the page shows %d commands, the test knows 1", len(cmds))
	}
	var asked atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }))
	defer srv.Close()
	defer standIns(t,
		subcol.TestSource{Name: "one", Default: true, Names: []string{"a.example.com", "b.example.com"}, URL: srv.URL},
		subcol.TestSource{Name: "guess", Default: true, Padding: true, Names: []string{"g.example.com"}},
	)()
	cmd := append(taskArgs(cmds[0]), "-no-history", "-ledger", "l.jsonl")

	// The names are what the sources gave, unlooked-up candidates; the sources
	// are asked at their own address and nothing is sent to the target.
	out, rep, code := runContract(t, cmd...)
	if code != exitOK || rep.Requests != 0 || asked.Load() != 1 {
		t.Fatalf("exit %d, %d requests to targets, the source was asked %d times", code, rep.Requests, asked.Load())
	}
	lines, classes := taskLedgerLines(t, "l.jsonl")
	if lines != 1 || classes["source"] != 1 {
		t.Errorf("the ledger holds %d lines %v, want the one request to the source", lines, classes)
	}
	byHost := map[string]map[string]any{}
	for _, r := range taskRows(t, out) {
		byHost[r["host"].(string)] = r
	}
	if len(byHost) != 3 {
		t.Fatalf("rows %v", byHost)
	}
	a, g := byHost["a.example.com"], byHost["g.example.com"]
	for _, f := range []string{"host", "input", "source", "sources", "tier"} {
		if a[f] == nil {
			t.Errorf("a row has no %q: %v", f, a)
		}
	}
	if a["tier"] != "candidate" || a["unverified"] != nil || g["tier"] != "candidate" || g["unverified"] != true {
		t.Errorf("tiers and unverified: %v %v", a, g)
	}

	// The summary's sources block says what each source was sent and how long
	// it took.
	_, jsonErr, _ := captureBoth(t, func() error { return run(append(slices.Clone(cmd), "-json")) })
	src, _ := sumMap(t, jsonErr)["sources"].(map[string]any)
	reqs, _ := src["requests"].(map[string]any)
	secs, _ := src["seconds"].(map[string]any)
	if reqs["one"] != float64(1) || secs["one"] == nil {
		t.Errorf("the sources block: %v", src)
	}

	// The text summary names the coverage and, at a terminal, offers -live as
	// a line that is not run.
	atTerminal(t)
	_, errOut, err := captureBoth(t, func() error { return run(cmd) })
	if err != nil {
		t.Fatal(err)
	}
	if next := nextLines(errOut); len(next) == 0 || !strings.HasPrefix(next[0], "azhaq subs -d example.com -no-history -ledger l.jsonl -live   (next pass, not run") || !strings.Contains(errOut, "coverage") {
		t.Errorf("the summary has no coverage note and no -live line first:\n%s", errOut)
	}

	// Exit 0 while a source answered; the text says how many failed and the
	// summary opens with DEGRADED; -strict-exit makes it 3.
	subcol.UseTestSources(
		subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.com"}},
		subcol.TestSource{Name: "bad", Default: true, Err: errors.New("boom")},
	)
	_, errOut, err = captureBoth(t, func() error { return run(cmd) })
	if err != nil || !strings.Contains(errOut, "1 of 2 sources answered, 1 failed") || !strings.Contains(errOut, "DEGRADED: 1 of 2 sources failed: bad") {
		t.Errorf("one source failed: exit %d\n%s", exitCode(err), errOut)
	}
	if _, _, code := runContract(t, append(slices.Clone(cmd), "-strict-exit")...); code != exitPartial {
		t.Errorf("-strict-exit with a failed source: exit %d, want 3", code)
	}

	// Exit 3: every source failed.
	subcol.UseTestSources(
		subcol.TestSource{Name: "bad", Default: true, Err: errors.New("boom")},
		subcol.TestSource{Name: "worse", Default: true, Err: errors.New("HTTP 504")},
	)
	if _, rep, code := runContract(t, cmd...); code != exitPartial || rep.Complete {
		t.Errorf("every source failed: exit %d, complete %v", code, rep.Complete)
	}

	// Exit 2: no domain, and nothing is asked.
	asked.Store(0)
	if _, _, code := cli(t, "subs", "-dL", taskEmptyList(t)); code != exitUsage || asked.Load() != 0 {
		t.Errorf("no domain: exit %d", code)
	}
}

// docs/TASK-SUBDOMAINS.md: -ls lists the sources, a * for one that needs a
// token and a ~ for one that gives more with it; the plan of a domain says
// what its sources are asked and sends nothing.
func TestTaskSubdomainsListAndPlan(t *testing.T) {
	out, _, code := cli(t, "subs", "-ls")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	var plain, needs, better int
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		switch {
		case strings.HasSuffix(l, " *"):
			needs++
		case strings.HasSuffix(l, " ~"):
			better++
		default:
			plain++
		}
	}
	if plain == 0 || needs == 0 || better == 0 {
		t.Errorf("-ls marks %d plain, %d with *, %d with ~:\n%s", plain, needs, better, out)
	}
	out, errOut, code := cli(t, "plan", "-domain", "example.com")
	if code != exitOK || !regexp.MustCompile(`(?m)^source queries: \d+ about the targets above`).MatchString(out+errOut) {
		t.Errorf("plan: exit %d\n%s", code, out+errOut)
	}
}

// docs/TASK-URLS.md: the command asks the archives and sends nothing to the
// domain, the plan names the five archives, and the codes are the listed.
func TestTaskURLsPage(t *testing.T) {
	cmds := taskCommands(t, "TASK-URLS.md")
	if len(cmds) != 1 {
		t.Fatalf("the page shows %d commands, the test knows 1", len(cmds))
	}
	archives := archivesOf(t, map[string][]string{"otx": {"http://example.com/old"}, "wayback": {"http://example.com/x"}})
	t.Chdir(t.TempDir())
	cmd := append(taskArgs(cmds[0]), "-urls-pause", "0", "-json", "-ledger", "l.jsonl")
	cmd = append(cmd, archives...)
	out, errOut, err := captureBoth(t, func() error { return run(append([]string{}, cmd...)) })
	if err != nil {
		t.Fatalf("exit %d\n%s", exitCode(err), errOut)
	}
	rep := lastReport(t, errOut)
	if rep.Requests != 0 {
		t.Errorf("the summary's requests is %d, the page says 0", rep.Requests)
	}
	lines, classes := taskLedgerLines(t, "l.jsonl")
	if lines == 0 || classes["source"] != lines {
		t.Errorf("the ledger holds %d lines %v: every one is a request to an archive", lines, classes)
	}
	for _, r := range taskRows(t, out) {
		if r["url"] == nil || r["source"] == nil {
			t.Errorf("a row has no url or source: %v", r)
		}
	}
	sum := sumMap(t, errOut)
	src, _ := sum["sources"].(map[string]any)
	if src == nil || src["requests"] == nil || src["failed_sources"] != nil {
		t.Errorf("the sources block: %v", src)
	}

	// The plan names five archives, and the stand-ins serve five.
	out, errOut, code := cli(t, "plan", "-domain", "example.com")
	if code != exitOK || !strings.Contains(out+errOut, "azhaq-urls 5") || len(archives)/2 != 5 {
		t.Errorf("plan: exit %d, %d archives\n%s", code, len(archives)/2, out+errOut)
	}

	// Exit 2: no domain, and nothing is asked.
	if _, _, code := cli(t, "urls", "-dL", taskEmptyList(t)); code != exitUsage {
		t.Errorf("no domain: exit %d", code)
	}
	// -strict-exit makes a failed archive exit 3.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusGatewayTimeout) }))
	defer bad.Close()
	strict := append(slices.Clone(cmd), "-archive", "wayback="+bad.URL)
	if _, _, err := captureBoth(t, func() error { return run(append(slices.Clone(strict), "-strict-exit")) }); exitCode(err) != exitPartial {
		t.Errorf("-strict-exit with a failed archive: exit %d, want 3", exitCode(err))
	}
	if _, _, err := captureBoth(t, func() error { return run(strict) }); exitCode(err) != exitOK {
		t.Errorf("a failed archive and another answering: exit %d, want 0", exitCode(err))
	}
}

// taskStandIn is a small app on 127.0.0.1: a front page with two links, and
// the API behind them for the accounts whose bearer tokens are ta and tb. It
// records the methods it was asked with and lets a test change the page.
type taskStandIn struct {
	*httptest.Server
	mu      sync.Mutex
	methods map[string]int
	extra   bool   // the front page links one more page
	title   string // the front page's title
}

func newTaskStandIn(t *testing.T) *taskStandIn {
	t.Helper()
	s := &taskStandIn{methods: map[string]int{}, title: "shop"}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.methods[r.Method]++
		extra, title := s.extra, s.title
		s.mu.Unlock()
		who := map[string]string{"Bearer ta": "alice", "Bearer tb": "bob"}[r.Header.Get("Authorization")]
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			page := `<title>` + title + `</title><a href="/api/me">me</a> <a href="/api/books/1">book</a>`
			if extra {
				page += ` <a href="/api/news">news</a>`
			}
			_, _ = w.Write([]byte(page))
		case who == "":
			http.Error(w, `{"error":"sign in"}`, http.StatusUnauthorized)
		case r.URL.Path == "/api/me":
			_, _ = w.Write([]byte(`{"user":"` + who + `"}`))
		case r.URL.Path == "/api/books/1", r.URL.Path == "/api/news":
			_, _ = w.Write([]byte(`{"id":1,"owner":"alice"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *taskStandIn) set(extra bool, title string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.extra, s.title = extra, title
}

func (s *taskStandIn) asked() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.methods)
}

// docs/TASK-ROLES.md: the plan sends nothing and prints the numbers the page
// quotes; the command reads with GET only, lists the pages that depend on the
// session, and ends with the codes the page lists.
func TestTaskRolesPageNumbersAndExitCodes(t *testing.T) {
	cmds := taskCommands(t, "TASK-ROLES.md")
	if len(cmds) != 2 {
		t.Fatalf("the page shows %d commands, the test knows 2", len(cmds))
	}
	tokens := []string{"$TA", "ta", "$TB", "tb"}
	// The plan, as the page shows it.
	out, errOut, code := cli(t, taskArgs(cmds[1], tokens...)...)
	plan := out + errOut
	if code != exitOK {
		t.Fatalf("plan: exit %d\n%s", code, plan)
	}
	for _, want := range []string{
		"roles (3): anon alice bob; 0 sign-ins with Chrome",
		"role maps    at least 3 requests, 3 connects, 6 DNS queries",
		"replay       at least nothing",
		"controls     at least nothing",
	} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan does not say %q\n%s", want, plan)
		}
	}
	// azhaq plan roles takes the same flags and prints the same.
	again := append([]string{"plan", "roles"}, taskArgs(cmds[1], tokens...)[2:]...)
	if out2, errOut2, code2 := cli(t, again...); code2 != exitOK || out2+errOut2 != plan {
		t.Errorf("azhaq plan roles: exit %d, not the same as roles -plan", code2)
	}

	app := newTaskStandIn(t)
	runArgs := func(first ...string) []string {
		t.Chdir(t.TempDir())
		repl := append(first, "https://app.example.com", app.URL, "app.example.com", "127.0.0.1", "-rate 5", "-rate 500")
		return taskArgs(cmds[0], append(repl, tokens...)...)
	}
	planArgs := taskArgs(cmds[1], append([]string{"https://app.example.com", app.URL, "app.example.com", "127.0.0.1"}, tokens...)...)
	if _, _, code := cli(t, planArgs...); code != exitOK || len(app.asked()) != 0 {
		t.Errorf("the plan against the stand-in: exit %d, it was asked %v", code, app.asked())
	}
	out, errOut, code = cli(t, runArgs()...)
	if code != exitOK {
		t.Fatalf("roles: exit %d\n%s", code, errOut)
	}
	if !regexp.MustCompile(`(?m)^  401 → 200:\d+ → 200:\d+  \S+/api/me  \[signed-in only\]$`).MatchString(out) {
		t.Errorf("the table has no status:size per role and a verdict in brackets:\n%s", out)
	}
	for _, want := range []string{"azhaq roles: 2 endpoints listed", "cost: role maps: sent ", "cost: replay: ", "cost: controls: ", "next: azhaq roles show -dir roles1 URL"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the summary has no %q\n%s", want, errOut)
		}
	}
	if m := app.asked(); len(m) != 1 || m["GET"] == 0 {
		t.Errorf("the stand-in was asked with %v, the page says GET and no write", m)
	}
	if show, _, code := cli(t, "roles", "show", "-dir", "roles1", app.URL+"/api/me"); code != exitOK || strings.Count(show, "curl -sS") != 3 {
		t.Errorf("roles show: exit %d\n%s", code, show)
	}
	rows, _, code := cli(t, runArgs(" -- ", " -json -- ")...)
	if code != exitOK {
		t.Fatalf("roles -json: exit %d", code)
	}
	for _, r := range taskRows(t, rows) {
		if r["verdict"] == nil || r["status"] == nil {
			t.Errorf("a row has no verdict or status: %v", r)
		}
	}

	// Exit 2: fewer than two roles, nothing sent.
	before := app.asked()["GET"]
	_, errOut, code = cli(t, runArgs(`-role "alice=Authorization: Bearer $TA" `, "", `-role "bob=Authorization: Bearer $TB" `, "")...)
	if code != exitUsage || !strings.Contains(errOut, "need at least two roles") || app.asked()["GET"] != before {
		t.Errorf("one role: exit %d\n%s", code, errOut)
	}
	// Exit 3: a token the app refuses.
	_, errOut, code = cli(t, runArgs("$TA", "dead")...)
	if code != exitPartial || !strings.Contains(errOut, "role alice was refused wherever a session matters") {
		t.Errorf("a dead token: exit %d\n%s", code, errOut)
	}
	// Exit 4: the budget of the whole command is spent.
	_, errOut, code = cli(t, runArgs("-max-requests 300", "-max-requests 3")...)
	if code != exitLimit || !strings.Contains(errOut, "the budget of the whole command") {
		t.Errorf("a budget of 3: exit %d\n%s", code, errOut)
	}
}

// docs/TASK-PORTS.md: the plan sends nothing and prints the numbers the page
// quotes; the scan sends as many connects as it says, names a port by its
// banner, and ends with the codes the page lists.
func TestTaskPortsPageNumbersAndExitCodes(t *testing.T) {
	cmds := taskCommands(t, "TASK-PORTS.md")
	if len(cmds) != 2 {
		t.Fatalf("the page shows %d commands, the test knows 2", len(cmds))
	}
	out, errOut, code := cli(t, taskArgs(cmds[1])...)
	plan := out + errOut
	if code != exitOK {
		t.Fatalf("plan: exit %d\n%s", code, plan)
	}
	for _, want := range []string{
		"estimate: at least 12 connects",
		"ports        at least 12 connects; at most 24",
		"sends: TCP connects (full handshakes) to 3 ports of each address (-ports)",
	} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan does not say %q\n%s", want, plan)
		}
	}
	// Without -port-detect banner an open port is asked more, and the most is higher.
	out, errOut, code = cli(t, taskArgs(strings.Replace(cmds[1], " -port-detect banner", "", 1))...)
	if m := regexp.MustCompile(`ports        at least 12 connects; at most (\d+)`).FindStringSubmatch(out + errOut); code != exitOK || m == nil || m[1] == "24" {
		t.Errorf("the plan of the default detection: exit %d, %v", code, m)
	}

	// A listener that says its name to whoever connects.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var accepted, received atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			n, _ := c.Read(make([]byte, 64))
			received.Add(int64(n))
			c.Close()
		}
	}()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	// The plan of the same scan connects to nothing.
	if _, _, code := cli(t, taskArgs(cmds[1], "22,80,443", port+",1,2")...); code != exitOK || accepted.Load() != 0 {
		t.Errorf("the plan: exit %d, %d connections accepted", code, accepted.Load())
	}
	scan := func(more ...string) []string {
		t.Chdir(t.TempDir())
		return append(taskArgs(cmds[0], "22,80,443", port+",1,2"), more...)
	}
	atTerminal(t)
	out, errOut, code = cli(t, scan("-ledger", "l.jsonl")...)
	if code != exitOK || strings.TrimSpace(out) != "127.0.0.1:"+port {
		t.Fatalf("scan: exit %d\n%s\n%s", code, out, errOut)
	}
	lines, classes := taskLedgerLines(t, "l.jsonl")
	if lines != 12 || classes["target"] != 12 {
		t.Errorf("the ledger holds %d lines %v, the plan said 12 connects", lines, classes)
	}
	if received.Load() != 0 {
		t.Errorf("the open port received %d bytes in banner mode, the page says none", received.Load())
	}
	for _, want := range []string{"azhaq ports: 1 open ports (4 addresses, ", "12 requests (12 connects)", "no port answered among the 3 asked on 3 of the 4 addresses", "next pass, not run"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the summary has no %q\n%s", want, errOut)
		}
	}
	out, _, code = cli(t, scan("-json")...)
	rows := taskRows(t, out)
	if code != exitOK || len(rows) != 1 {
		t.Fatalf("scan -json: exit %d\n%s", code, out)
	}
	for f, want := range map[string]any{"host": "127.0.0.1", "ip": "127.0.0.1", "service": "ssh", "product": "OpenSSH", "version": "9.6"} {
		if rows[0][f] != want {
			t.Errorf("the row's %s is %v, want %v: %v", f, rows[0][f], want, rows[0])
		}
	}
	if rows[0]["port"] == nil || rows[0]["banner"] == nil {
		t.Errorf("the row has no port or banner: %v", rows[0])
	}

	// Exit 2: every target outside -allow, nothing sent.
	_, errOut, code = cli(t, taskArgs(cmds[0], "-allow 127.0.0.0/30", "-allow 127.0.0.9")...)
	if code != exitUsage || !strings.Contains(errOut, "every target is outside the scope") {
		t.Errorf("outside -allow: exit %d\n%s", code, errOut)
	}
	// Exit 3: a proxy that cannot be reached is a failure.
	closed := strings.TrimSuffix(strings.TrimPrefix(closedLoopbackURL(t), "http://"), "/")
	_, errOut, code = cli(t, scan("-proxy", closed)...)
	if code != exitPartial || !strings.Contains(errOut, "-proxy "+closed+" failed") {
		t.Errorf("a proxy that cannot be reached: exit %d\n%s", code, errOut)
	}
	// Exit 4: a limit stops the scan with ports left, and resume asks them.
	_, errOut, code = cli(t, scan("-max-requests", "5")...)
	if code != exitLimit || !strings.Contains(errOut, "not asked; azhaq resume -db ") {
		t.Errorf("a budget of 5: exit %d\n%s", code, errOut)
	}
}

// docs/TASK-WATCH.md: each run sends what its plan says, the first run lists
// all it finds as new, the next says what appeared, changed and went away,
// and the codes are the run's.
func TestTaskWatchPageNumbersAndExitCodes(t *testing.T) {
	useBuiltinIndex(t)
	cmds := taskCommands(t, "TASK-WATCH.md")
	if len(cmds) != 2 {
		t.Fatalf("the page shows %d commands, the test knows 2", len(cmds))
	}
	out, errOut, code := cli(t, taskArgs(cmds[1])...)
	for _, want := range []string{
		"source queries: none",
		"estimate: at least 1 request, 1 connect, 2 DNS queries, and what the answers lead to",
		"requests to the targets: at most 300 (-max-requests)",
	} {
		if code != exitOK || !strings.Contains(out+errOut, want) {
			t.Errorf("the plan: exit %d, no %q\n%s", code, want, out+errOut)
		}
	}
	app := newTaskStandIn(t)
	stand := []string{"https://app.example.com", app.URL, "app.example.com", "127.0.0.1", "-rate 5", "-rate 500"}
	if _, _, code := cli(t, taskArgs(cmds[1], stand...)...); code != exitOK || len(app.asked()) != 0 {
		t.Errorf("the plan against the stand-in: exit %d, it was asked %v", code, app.asked())
	}
	t.Chdir(t.TempDir())
	watch := func(first ...string) (string, string, int) {
		return cli(t, taskArgs(cmds[0], append(first, stand...)...)...)
	}

	// The first run has nothing to compare with.
	out, errOut, code = watch()
	if code != exitOK || !strings.HasPrefix(out, "azhaq watch acme.db: first run ") || !strings.Contains(out, "+ 1 web services") || !strings.Contains(out, "+ 2 URLs") {
		t.Fatalf("first run: exit %d\n%s\n%s", code, out, errOut)
	}
	if !regexp.MustCompile(`request budget 300, spent by stage: http (\d+) requests`).MatchString(errOut) {
		t.Errorf("the first run's summary does not say what it sent:\n%s", errOut)
	}
	// The same app again: no change.
	out, _, code = watch()
	if code != exitOK || !regexp.MustCompile(`^azhaq watch acme.db: \S+ \S+ against \S+ \S+\nno change\n`).MatchString(out) {
		t.Errorf("a second run: exit %d\n%s", code, out)
	}
	// A new link and another title: a line for each kind of change.
	app.set(true, "shop two")
	out, _, code = watch()
	if code != exitOK || !strings.Contains(out, "+ 1 URLs") || !strings.Contains(out, "~ 1 pages that answer differently") {
		t.Errorf("a changed app: exit %d\n%s", code, out)
	}
	// The link goes: it is gone.
	app.set(false, "shop two")
	out, _, code = watch("-db acme.db", "-db acme.db -json")
	rows := taskRows(t, out)
	if code != exitOK || len(rows) != 1 || rows[0]["gone_urls"] == nil {
		t.Errorf("a removed link, -json: exit %d\n%s", code, out)
	}
	for f, v := range rows[0] {
		if list, ok := v.([]any); ok && len(list) == 0 {
			t.Errorf("the empty field %s is not left out", f)
		}
	}

	t.Chdir(t.TempDir())
	app.set(false, "shop")
	out, _, code = watch("-db acme.db", "-db acme.db -json")
	rows = taskRows(t, out)
	if code != exitOK || len(rows) != 1 || rows[0]["services"] == nil || rows[0]["urls"] == nil || rows[0]["gone_urls"] != nil {
		t.Errorf("the first run, -json: exit %d\n%s", code, out)
	}

	// Exit 2: no options after --. Exit 3 and 4 are the run's.
	if _, _, code := cli(t, "watch", "-db", "x.db"); code != exitUsage {
		t.Errorf("no run options: exit %d, want 2", code)
	}
	t.Chdir(t.TempDir())
	if _, errOut, code := cli(t, taskArgs(cmds[0], "https://app.example.com", closedLoopbackURL(t), "-rate 5", "-rate 500", "app.example.com", "127.0.0.1")...); code != exitPartial {
		t.Errorf("a closed port: exit %d, want 3\n%s", code, errOut)
	}
	t.Chdir(t.TempDir())
	if _, errOut, code := watch("-max-requests 300", "-max-requests 2"); code != exitLimit {
		t.Errorf("a budget of 2: exit %d, want 4\n%s", code, errOut)
	}
}

// The README links the six pages in one list.
func TestREADMELinksTheTaskPages(t *testing.T) {
	readme := readDoc(t, "../../README.md")
	for _, p := range taskPages {
		if !strings.Contains(readme, "](docs/"+p.file+")") {
			t.Errorf("the README does not link docs/%s", p.file)
		}
	}
	if n := strings.Count(readme, "](docs/TASK-"); n != len(taskPages) {
		t.Errorf("the README has %d links to task pages, want %d", n, len(taskPages))
	}
}
