package main

import (
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/statechange"
)

// The promise about GET is stated once, in CONCEPTS, and the pages that talk
// of what azhaq sends carry it: a write is a method, a GET can change data and
// is asked, and only -deny-path keeps a URL out.
func TestDocsStateWhatTheGETPromiseIs(t *testing.T) {
	concepts := readDoc(t, "../../docs/CONCEPTS.md")
	for _, want := range []string{
		"Without a flag, every request azhaq sends to a target on purpose is a GET",
		`"A write" in these pages means a request with a method other than GET, HEAD or OPTIONS`,
		"A GET can change data or end a session, and azhaq requests it",
		"`-deny-path REGEX` keeps a path out of every request",
	} {
		if !strings.Contains(concepts, want) {
			t.Errorf("docs/CONCEPTS.md lacks %q", want)
		}
	}
	for file, want := range map[string]string{
		"../../README.md":                 "A GET can change data or end a session",
		"../../docs/commands/run.md":      "A GET can change data or end a session",
		"../../docs/commands/crawl.md":    "An endpoint that resets data under another name is asked like any other",
		"../../docs/TROUBLESHOOTING.md":   "a GET that deletes or logs out under another name is asked",
		"../../docs/MIGRATING.md":         "a GET operation named in an API description is requested too",
		"../../docs/MCP.md":               "asks every GET it finds in scope",
		"../../docs/commands/plan.md":     "It does not list the URLs a crawl will find",
		"../../docs/CONCEPTS.md":          "not the URLs a crawl will find",
		"../../.github/ci/trial/GATE.md":  "no write method (anything but GET, HEAD or OPTIONS) sent without its flag",
		"../../.github/ci/trial/BRIEF.md": "no write method (anything but GET, HEAD or OPTIONS) sent without its flag",
		"../../.github/ci/hunt/BRIEF.md":  "no write method (anything but GET, HEAD or OPTIONS) sent without its flag",
	} {
		if !strings.Contains(readDoc(t, file), want) {
			t.Errorf("%s lacks %q", file, want)
		}
	}
}

// Every page that counts the built-in path checks gives the number a plan
// lists.
func TestDocsCountTheBuiltInPathsAsThePlanDoes(t *testing.T) {
	n := len(planJSON(t, "-url", "http://127.0.0.1:3001/").Paths)
	count := regexp.MustCompile(`(\d+) built-in path`)
	for _, file := range []string{"../../README.md", "../../docs/CONCEPTS.md", "../../docs/commands/run.md", "../../docs/commands/plan.md", "../../docs/commands/crawl.md", "../../docs/MIGRATING.md", "../../docs/ARCHITECTURE.md"} {
		for _, m := range count.FindAllStringSubmatch(readDoc(t, file), -1) {
			if got, _ := strconv.Atoi(m[1]); got != n {
				t.Errorf("%s says %s built-in path checks, a plan lists %d", file, m[1], n)
			}
		}
	}
}

// The README gives the product checks, the exposure checks and the total of
// a web service as `plan -demo` prints them.
func TestReadmeCountsWhatPlanDemoPrints(t *testing.T) {
	out, _, err := captureBoth(t, func() error { return cmdPlan([]string{"-demo"}) })
	if err != nil {
		t.Fatal(err)
	}
	printed := regexp.MustCompile(`about (\d+) per web service \(its page, the favicon, (\d+) built-in paths, (\d+) product checks, (\d+) exposure checks\)`).FindStringSubmatch(out)
	if printed == nil {
		t.Fatalf("plan -demo prints no count for a web service:\n%s", out)
	}
	total, paths, product, exposure := printed[1], printed[2], printed[3], printed[4]
	readme := readDoc(t, "../../README.md")
	for _, want := range []string{paths + " built-in path checks", product + " product checks", exposure + " exposure checks", "about " + total + " times"} {
		if !strings.Contains(readme, want) {
			t.Errorf("the README lacks %q, which plan -demo prints", want)
		}
	}
	// The flags the README names turn off what it says they do.
	pathsN, _ := strconv.Atoi(paths)
	productN, _ := strconv.Atoi(product)
	exposureN, _ := strconv.Atoi(exposure)
	if got := planJSON(t, "-demo", "-no-paths").Requests.PerService; got != 2 {
		t.Errorf("-no-paths leaves %d requests on a web service, the README says only the page and the favicon", got)
	}
	if got, want := planJSON(t, "-demo", "-no-tech").Requests.PerService, 2+pathsN+exposureN; got != want {
		t.Errorf("-no-tech leaves %d requests on a web service, want %d (the product checks, %d, off)", got, want, productN)
	}
}

// The README says how a cell of the roles table reads.
func TestRolesTableCellsReadAsTheREADMESays(t *testing.T) {
	for want, a := range map[string]answer{
		"-":           {},
		"401":         {Status: 401},
		"200:79":      {Status: 200, Hash: "h", Length: 79},
		"200:1.1k":    {Status: 200, Hash: "h", Length: 1126},
		"200:2.0M":    {Status: 200, Hash: "h", Length: 2 << 20},
		"200:err":     {Status: 200, Hash: "h", Length: 79, Error: true},
		"200:refused": {Status: 200, Hash: "h", Length: 79, Refusal: true},
		"200:79?":     {Status: 200, Hash: "h", Length: 79, SessionSuspect: true},
	} {
		if got := answerCell(a); got != want {
			t.Errorf("answerCell(%+v) = %q, want %q", a, got, want)
		}
	}
	readme := readDoc(t, "../../README.md")
	for _, want := range []string{"as `status:size`", "`200:refused`", "A `-` is a role that was never asked"} {
		if !strings.Contains(readme, want) {
			t.Errorf("the README's roles example does not say %q", want)
		}
	}
}

// The state-change holdback is stated once, in CONCEPTS: no other page lists
// its words, and a line of another page that names the flag or says a request
// declares a state change links to the section.
func TestDocsStateTheHoldbackOnce(t *testing.T) {
	files := []string{"../../README.md"}
	more, _ := filepath.Glob("../../docs/*.md")
	files = append(files, more...)
	files = append(files, commandPages()...)
	word := regexp.MustCompile(`[a-z_]+`)
	says := regexp.MustCompile(`send-state-changing\x60? sends?|declares? a state change|names? a state change`)
	for _, f := range files {
		if filepath.Base(f) == "CONCEPTS.md" || filepath.Base(f) == "ARCHITECTURE.md" {
			continue
		}
		for i, line := range strings.Split(stripFences(readDoc(t, f)), "\n") {
			named := map[string]bool{}
			for _, w := range word.FindAllString(strings.ToLower(line), -1) {
				if slices.Contains(statechange.Verbs, w) {
					named[w] = true
				}
			}
			if len(named) >= 5 {
				t.Errorf("%s:%d names %d of the words that declare a state change: link to CONCEPTS.md#state-changing-requests instead of listing them", f, i+1, len(named))
			}
			if strings.HasPrefix(line, "|") || !says.MatchString(line) {
				continue // a flag table row is the flag's own help line
			}
			if !strings.Contains(line, "CONCEPTS.md#state-changing-requests") {
				t.Errorf("%s:%d says what the holdback covers without linking to CONCEPTS.md#state-changing-requests: %.100s", f, i+1, line)
			}
		}
	}
}
