package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

// rootTree writes a tree of the exposure directories with one template of each
// case the root pack tells apart.
func rootTree(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	get := func(path, rest string) string {
		return "http:\n  - method: GET\n    path:\n      - \"" + path + "\"\n" + rest
	}
	word := "    matchers-condition: and\n    matchers:\n      - type: word\n        words:\n          - \"Needle Page\"\n      - type: status\n        status:\n          - 200\n"
	onlyExtract := "    extractors:\n      - type: regex\n        regex:\n          - \"(?i)(?:acme)[=:] ?([a-z0-9]{12})\"\n"
	writeTemplate(t, src, "exposures/tokens/acme", "acme-token", "Acme Token", "info", get("{{BaseURL}}", onlyExtract))
	writeTemplate(t, src, "exposures/files", "needle-page", "Needle Page", "high", get("{{BaseURL}}/", word))
	writeTemplate(t, src, "misconfiguration", "root-url", "Root Url", "low", get("{{RootURL}}", word))
	// Not root-only: another path, a query, a header, a body, a method, another request.
	writeTemplate(t, src, "exposures/files", "other-path", "Other Path", "high", get("{{BaseURL}}/admin", word))
	writeTemplate(t, src, "exposures/files", "with-query", "With Query", "high", get("{{BaseURL}}/?debug=1", word))
	writeTemplate(t, src, "exposures/files", "with-header", "With Header", "high", get("{{BaseURL}}", "    headers:\n      Accept: text/html\n"+word))
	writeTemplate(t, src, "exposures/files", "with-body", "With Body", "high", "http:\n  - method: POST\n    path:\n      - \"{{BaseURL}}\"\n    body: a=b\n"+word)
	writeTemplate(t, src, "exposures/files", "two-paths", "Two Paths", "high", "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n      - \"{{BaseURL}}/x\"\n"+word)
	// Root-only, and left out, each for its reason.
	writeTemplate(t, src, "misconfiguration", "headers-only", "Headers Only", "info",
		get("{{BaseURL}}", "    matchers:\n      - type: word\n        part: header\n        words:\n          - \"X-Debug\"\n"))
	writeTemplate(t, src, "misconfiguration", "xpath", "Xpath", "info",
		get("{{BaseURL}}", "    matchers:\n      - type: xpath\n        xpath:\n          - \"//a\"\n"))
	writeTemplate(t, src, "misconfiguration", "status-only", "Status Only", "info",
		get("{{BaseURL}}", "    matchers:\n      - type: status\n        status:\n          - 200\n"))
	writeTemplate(t, src, "misconfiguration", "chained", "Chained", "info",
		get("{{BaseURL}}", "    extractors:\n      - type: regex\n        internal: true\n        name: t\n        regex:\n          - \"t=([a-z]+)\"\n"))
	writeTemplate(t, src, "misconfiguration", "kval-only", "Kval Only", "info",
		get("{{BaseURL}}", "    extractors:\n      - type: kval\n        kval:\n          - server\n"))
	// Literals either side of a class that the prefilter must not glue: "-" and the suffix stay apart.
	writeTemplate(t, src, "exposures/tokens/gap", "gap-token", "Gap Token", "info",
		get("{{BaseURL}}", "    extractors:\n      - type: regex\n        regex:\n          - \"([0-9]+-[a-z0-9_]{12})\\\\.apps\\\\.example\\\\.com\"\n"))
	// Not HTTP at all.
	writeTemplate(t, src, "misconfiguration", "dns-only", "Dns Only", "info", "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n")
	return src
}

func TestCompileRootChoosesTemplatesByRule(t *testing.T) {
	res, err := compileRoot(rootTree(t))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range res.compiled {
		got = append(got, e.id+":"+e.kind)
	}
	// Order: severity (high, low, info), then kind.
	if want := "needle-page:other root-url:other acme-token:token gap-token:token"; strings.Join(got, " ") != want {
		t.Errorf("compiled %q, want %q", strings.Join(got, " "), want)
	}
	left := map[string]string{}
	for _, l := range res.left {
		left[l.id] = l.why
	}
	for id, why := range map[string]string{
		"headers-only": "reads only the response headers",
		"xpath":        "matcher type xpath",
		"status-only":  "a status or negative matcher alone",
		"chained":      "internal extractor",
		"kval-only":    "extractor type kval",
	} {
		if !strings.Contains(left[id], why) {
			t.Errorf("%s left out for %q, want %q", id, left[id], why)
		}
	}
	for _, id := range []string{"other-path", "with-query", "with-header", "with-body", "two-paths", "dns-only"} {
		if _, ok := left[id]; ok {
			t.Errorf("%s is not root-only but is listed as left out", id)
		}
		for _, e := range res.compiled {
			if e.id == id {
				t.Errorf("%s compiled", id)
			}
		}
	}
	if res.candidates != len(res.compiled)+len(res.left) || res.candidates != 9 {
		t.Errorf("%d root-only templates, %d compiled, %d left out", res.candidates, len(res.compiled), len(res.left))
	}
}

// What a template extracts is what it matches: the unit is a regex matcher
// with the extractor kept for the quoted text, and every unit is read at "/".
func TestCompileRootReadsAnExtractorAsAMatcher(t *testing.T) {
	res, err := compileRoot(rootTree(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range res.data.Units {
		if len(u.Paths) != 1 || u.Paths[0] != "/" || u.Product == "" || u.Severity == "" || u.Kind == "" {
			t.Errorf("unit %+v", u)
		}
		if u.ID != "acme-token" {
			continue
		}
		if len(u.Matchers) != 1 || u.Matchers[0].Type != "regex" || len(u.Matchers[0].Lits) == 0 || len(u.Extractors) != 1 {
			t.Errorf("acme-token compiled to %+v", u)
		}
	}
}

// The prefilter search finds a prefilter that rejects a text its pattern
// matches, and none in the ones the compiler derives.
func TestUnsoundPrefilterIsFound(t *testing.T) {
	broken := detect.Unit{ID: "broken", Matchers: []detect.Matcher{{Type: "regex", Vals: []string{`ab[cd]ef`}, Lits: [][]string{{"abcef"}}}}}
	if unsoundPrefilter(&broken) == "" {
		t.Error("a prefilter that asks for one text of a class was not found out")
	}
	res, err := compileRoot(rootTree(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range res.data.Units {
		if c := unsoundPrefilter(&u); c != "" {
			t.Errorf("%s: prefilter rejects %q", u.ID, c)
		}
	}
}

func TestRootPackFilesAreRepeatable(t *testing.T) {
	src := rootTree(t)
	dir := t.TempDir()
	if err := runRoot(src, dir, "v1.2.3", "abc"); err != nil {
		t.Fatal(err)
	}
	for _, name := range rootOutputs {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := runRootCheck(src, dir, "", ""); err != nil {
		t.Fatalf("a fresh run does not pass its own check: %v", err)
	}
	doc, _ := os.ReadFile(filepath.Join(dir, "SOURCE.md"))
	for _, want := range []string{"- Release tag: v1.2.3", "- Commit: abc", "- Root-only templates: 9", "- Compiled: 4 requests from 4 templates", "- Left out: 5 templates"} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("SOURCE.md lacks %q:\n%s", want, doc)
		}
	}
	// A changed file, or a template added to the release, fails the check.
	left := filepath.Join(dir, "left-out.tsv")
	raw, _ := os.ReadFile(left)
	if err := os.WriteFile(left, append(raw, "extra\twhy\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runRootCheck(src, dir, "", ""); err == nil {
		t.Error("a changed left-out.tsv passes the check")
	}
	if err := os.WriteFile(left, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	writeTemplate(t, src, "exposures/files", "new-one", "New One", "high", "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n    matchers:\n      - type: word\n        words:\n          - \"Brand New\"\n")
	if err := runRootCheck(src, dir, "", ""); err == nil {
		t.Error("a template added to the release passes the check")
	}
}

// The committed root pack is what the generator compiles from the release its
// SOURCE.md names. The release is a checkout of nuclei-templates at that commit,
// named by AZHAQ_NUCLEI_SRC (CI fetches it); without one this test says so.
func TestCommittedRootPackIsWhatTheReleaseCompiles(t *testing.T) {
	src := os.Getenv("AZHAQ_NUCLEI_SRC")
	if src == "" {
		t.Skip("AZHAQ_NUCLEI_SRC names no nuclei-templates checkout")
	}
	if err := runRootCheck(src, "../../internal/detect/exposures/root", "", ""); err != nil {
		t.Fatal(err)
	}
}

// A matcher of many patterns with no literal to prefilter them would read the
// whole page for each, on every answer: it is left out.
func TestCompileRootLeavesOutMatchersThatCannotBeIndexed(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	var pats strings.Builder
	for i := 0; i < 20; i++ {
		pats.WriteString("          - \"[0-9]{1}[a-z]{" + string(rune(0x32+i%5)) + "}\"\n")
	}
	writeTemplate(t, src, "exposures/tokens", "wide", "Wide", "info",
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n    matchers:\n      - type: regex\n        regex:\n"+pats.String())
	res, err := compileRoot(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.compiled) != 0 || len(res.left) != 1 || !strings.Contains(res.left[0].why, "20 patterns with no literal") {
		t.Errorf("compiled %v, left out %v", res.compiled, res.left)
	}
}

// A pattern that nothing prefilters and that starts with no literal reads the
// whole page on every answer: left out. One that starts with a literal is not.
func TestCompileRootLeavesOutAPatternThatReadsTheWholePage(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	re := func(p string) string {
		return "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n    matchers:\n      - type: regex\n        regex:\n          - \"" + p + "\"\n"
	}
	writeTemplate(t, src, "exposures/tokens", "bare", "Bare", "info", re("[A-Z]{2}[0-9]{2}-[A-Z]{2}[0-9]{2}"))
	writeTemplate(t, src, "exposures/tokens", "prefixed", "Prefixed", "info", re("R_[0-9a-f]{32}"))
	res, err := compileRoot(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.compiled) != 1 || res.compiled[0].id != "prefixed" || len(res.left) != 1 || res.left[0].id != "bare" || !strings.Contains(res.left[0].why, "whole page") {
		t.Errorf("compiled %v, left out %v", res.compiled, res.left)
	}
}
