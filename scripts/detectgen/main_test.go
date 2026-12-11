package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

const fixtures = "../../internal/detect/testdata"

func TestCompileFixtures(t *testing.T) {
	res, err := compileTree(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	units := map[string]detect.Unit{}
	for _, u := range res.data.Units {
		units[u.ID] = u
	}
	if len(units) != 4 {
		t.Fatalf("compiled %d units, want 4: %v", len(units), keys(units))
	}

	panel := units["acme-panel"]
	if panel.Product != "Acme Control" || !panel.And || strings.Join(panel.Paths, " ") != "/acme/login /acme/" {
		t.Errorf("acme-panel = %+v", panel)
	}
	if len(panel.Matchers) != 2 || panel.Matchers[0].Type != "word" || len(panel.Matchers[0].Lits) != 1 ||
		panel.Matchers[1].Type != "status" || panel.Matchers[1].Status[0] != 200 {
		t.Errorf("acme-panel matchers = %+v", panel.Matchers)
	}
	if len(panel.Extractors) != 1 || panel.Extractors[0].Group != 1 {
		t.Errorf("acme-panel extractors = %+v", panel.Extractors)
	}

	widget := units["widget-detect"]
	if widget.Product != "Widget" || strings.Join(widget.Paths, " ") != "/" || widget.Matchers[0].Type != "dsl" || !widget.Matchers[0].And {
		t.Errorf("widget-detect = %+v", widget)
	}
	if got := widget.Matchers[0].Lits; len(got) != 1 || strings.Join(got[0], "|") != "</title>|<title>|widget" && strings.Join(got[0], "|") != "<title>|widget|</title>" {
		t.Errorf("widget-detect prefilter = %v", got)
	}

	fav := units["acme-favicon"]
	if fav.Paths[0] != "/favicon.ico" || !strings.Contains(fav.Matchers[0].Vals[0], "mmh3(base64_py(body))") {
		t.Errorf("acme-favicon = %+v", fav)
	}

	shared := units["shared-detect"]
	if !shared.Multi || len(shared.Matchers) != 5 || shared.Matchers[3].Part != "headers" || !shared.Matchers[4].CI {
		t.Errorf("shared-detect = %+v", shared)
	}

	want := map[string]int{"dsl function compare_versions": 1, "raw request method POST": 1}
	for r, n := range want {
		if res.data.Skipped[r] != n {
			t.Errorf("skipped[%q] = %d, want %d (all: %v)", r, res.data.Skipped[r], n, res.data.Skipped)
		}
	}
	if total(res.data.Skipped) != 2 || res.templates != 4 {
		t.Errorf("skipped %v, templates %d", res.data.Skipped, res.templates)
	}
}

func keys(m map[string]detect.Unit) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRunIsDeterministic(t *testing.T) {
	read := func(dir string) map[string][]byte {
		out := map[string][]byte{}
		for _, name := range []string{"templates.json.gz", "SOURCE.md", "LICENSE.md"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			out[name] = b
		}
		return out
	}
	a, b := t.TempDir(), t.TempDir()
	for _, dir := range []string{a, b} {
		if err := run(fixtures, dir, "v0.0.1", "abc123"); err != nil {
			t.Fatal(err)
		}
	}
	ra, rb := read(a), read(b)
	for name := range ra {
		if !bytes.Equal(ra[name], rb[name]) {
			t.Errorf("%s differs between runs", name)
		}
	}
	src := string(ra["SOURCE.md"])
	for _, want := range []string{"v0.0.1", "abc123", "Compiled: 4 requests", "Skipped: 2", "raw request method POST: 1", "dsl function compare_versions: 1", "go run ./scripts/detectgen"} {
		if !strings.Contains(src, want) {
			t.Errorf("SOURCE.md lacks %q:\n%s", want, src)
		}
	}
	if !bytes.Contains(ra["LICENSE.md"], []byte("MIT")) {
		t.Error("LICENSE.md is not the source license")
	}
	zr, err := gzip.NewReader(bytes.NewReader(ra["templates.json.gz"]))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	var d detect.Data
	if err := json.Unmarshal(raw, &d); err != nil || len(d.Units) != 4 || d.Version != 1 {
		t.Errorf("data does not round-trip: %v, %d units", err, len(d.Units))
	}
}

func TestSkipReasons(t *testing.T) {
	// Each case overrides keys of a request that would otherwise compile.
	cases := []struct{ name, yaml, reason string }{
		{"payloads", "payloads: {x: [a]}\nattack: batteringram", "payloads"},
		{"raw", "raw: [\"GET / HTTP/1.1\"]", "raw request"},
		{"body", "body: a=b", "request body"},
		{"headers", "headers: {X-A: b}", "custom request headers"},
		{"post", "method: POST", "method POST"},
		{"redirects off", "redirects: false", "redirects disabled"},
		{"unknown key", "unsafe: true", "unsupported request key unsafe"},
		{"path variable", "path: [\"{{BaseURL}}/{{id}}\"]", "path uses variables"},
		{"absolute path", "path: [\"http://example.com/\"]", "path is not relative to the base URL"},
		{"internal extractor", "extractors: [{type: regex, internal: true, name: t, regex: [a]}]", "internal extractor"},
		{"status 3xx", "matchers: [{type: status, status: [302]}]", "status 3xx needs an unfollowed redirect"},
		{"xpath", "matchers: [{type: xpath, xpath: [\"//a\"]}]", "matcher type xpath"},
		{"binary", "matchers: [{type: binary, binary: [\"4d5a\"]}]", "matcher type binary"},
		{"unknown part", "matchers: [{type: word, part: body_1, words: [abcdef]}]", "part body_1"},
		{"bad regex", "matchers: [{type: regex, regex: [\"(unclosed\"]}]", "regex does not compile"},
		{"matcher variable", "matchers: [{type: word, words: [\"{{token}}\"]}]", "matcher uses variables"},
		{"unknown function", "matchers: [{type: dsl, dsl: [\"json_minify(body) == 'x'\"]}]", "dsl function json_minify"},
		{"unknown identifier", "matchers: [{type: dsl, dsl: [\"contains(raw_version, 'x')\"]}]", "dsl identifier raw_version"},
		{"internal matcher", "matchers: [{type: word, internal: true, words: [abcdef]}]", "internal matcher"},
		{"matcher key", "matchers: [{type: word, encoding: hex, words: [abcdef]}]", "unsupported matcher key encoding"},
		{"no matchers", "matchers: []", "no matchers"},
		{"bad condition", "matchers-condition: xor", "matchers-condition xor"},
	}
	for _, c := range cases {
		block := map[string]any{
			"path":     []any{"{{BaseURL}}"},
			"matchers": []any{map[string]any{"type": "word", "words": []any{"abcdef"}}},
		}
		var over map[string]any
		if err := yaml.Unmarshal([]byte(c.yaml), &over); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for k, v := range over {
			block[k] = v
		}
		if _, _, reason := compileBlock(&template{ID: "t"}, block); reason != c.reason {
			t.Errorf("%s: reason %q, want %q", c.name, reason, c.reason)
		}
	}
	// The unmodified request compiles, so every reason above is the override's.
	ok := map[string]any{"path": []any{"{{BaseURL}}"}, "matchers": []any{map[string]any{"type": "word", "words": []any{"abcdef"}}}}
	if u, _, reason := compileBlock(&template{ID: "t"}, ok); u == nil || reason != "" {
		t.Errorf("base request skipped: %q", reason)
	}
}

func TestTemplateLevelSkips(t *testing.T) {
	for name, doc := range map[string]string{
		"flow":           "id: t\nflow: http(1)\nhttp:\n  - path: [\"{{BaseURL}}\"]\n    matchers:\n      - type: word\n        words: [abcdef]\n",
		"self-contained": "id: t\nself-contained: true\nhttp:\n  - path: [\"{{BaseURL}}\"]\n    matchers:\n      - type: word\n        words: [abcdef]\n",
	} {
		var tpl template
		if err := yaml.Unmarshal([]byte(doc), &tpl); err != nil {
			t.Fatal(err)
		}
		if _, _, reason := compileBlock(&tpl, tpl.HTTP[0]); reason != name {
			t.Errorf("%s: reason %q", name, reason)
		}
	}
}

func TestPathsAndDroppedExtractors(t *testing.T) {
	doc := `id: t
info:
  name: Foo Panel
http:
  - path:
      - "{{BaseURL}}"
      - "{{BaseURL}}/"
      - "{{RootURL}}/admin/"
      - "{{BaseURL}}?x=1"
    host-redirects: true
    max-redirects: 2
    stop-at-first-match: true
    matchers:
      - type: word
        part: server
        words: ["nginx"]
    extractors:
      - type: json
        json: [".a"]
      - type: kval
        kval: [server]
      - type: regex
        regex: ["(unclosed"]
`
	var tpl template
	if err := yaml.Unmarshal([]byte(doc), &tpl); err != nil {
		t.Fatal(err)
	}
	u, dropped, reason := compileBlock(&tpl, tpl.HTTP[0])
	if reason != "" {
		t.Fatal(reason)
	}
	if got := strings.Join(u.Paths, " "); got != "/ /admin/ /?x=1" {
		t.Errorf("paths = %q", got)
	}
	if dropped != 2 || len(u.Extractors) != 1 || u.Extractors[0].Type != "kval" {
		t.Errorf("dropped %d, extractors %+v", dropped, u.Extractors)
	}
	if u.Product != "Foo" || u.Matchers[0].Part != "header:Server" {
		t.Errorf("unit = %+v", u)
	}
}

// One payload variable that only the paths use is a longer path list; any
// other use of payloads stays skipped.
func TestPayloadsInPathsAreExpanded(t *testing.T) {
	block := func(extra string) map[string]any {
		var b map[string]any
		doc := "path: [\"{{BaseURL}}\", \"{{BaseURL}}/{{p}}/\"]\npayloads: {p: [db, sql]}\n" + extra +
			"matchers: [{type: word, words: [abcdefabcdefabcdef]}]\n" // 16 bytes or more: not a weak check
		if err := yaml.Unmarshal([]byte(doc), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	u, _, reason := compileBlock(&template{ID: "t"}, block("attack: pitchfork\nthreads: 3\n"))
	if reason != "" || strings.Join(u.Paths, " ") != "/ /db/ /sql/" {
		t.Fatalf("reason %q, paths %v", reason, u)
	}
	for name, b := range map[string]map[string]any{
		"in a matcher":  block("extractors: [{type: regex, regex: [\"{{p}}-([0-9]+)\"]}]\n"),
		"file":          {"path": []any{"{{BaseURL}}/{{p}}"}, "payloads": map[string]any{"p": "words.txt"}, "matchers": []any{map[string]any{"type": "word", "words": []any{"abcdef"}}}},
		"two variables": {"path": []any{"{{BaseURL}}/{{p}}"}, "payloads": map[string]any{"p": []any{"a"}, "q": []any{"b"}}, "matchers": []any{map[string]any{"type": "word", "words": []any{"abcdef"}}}},
		"not in a path": {"path": []any{"{{BaseURL}}"}, "payloads": map[string]any{"p": []any{"a"}}, "matchers": []any{map[string]any{"type": "word", "words": []any{"abcdef"}}}},
	} {
		if _, _, reason := compileBlock(&template{ID: "t"}, b); reason != "payloads" {
			t.Errorf("%s: reason %q, want payloads", name, reason)
		}
	}
}

// A check that rests on one short literal naming no product, on a path
// naming none, is left out with its reason recorded; the same literal on a
// path that names the product stays.
func TestWeakChecksAreLeftOut(t *testing.T) {
	src := t.TempDir()
	dir := filepath.Join(src, "http", "technologies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "http", "exposed-panels"), 0o755); err != nil {
		t.Fatal(err)
	}
	tpl := func(id, name, path string) string {
		return "id: " + id + "\ninfo:\n  name: " + name + "\nhttp:\n  - path: [\"{{BaseURL}}" + path + "\"]\n    matchers-condition: and\n" +
			"    matchers:\n      - type: dsl\n        condition: and\n        dsl:\n          - 'status_code == 200'\n          - 'contains(body, \"{\\\"version\\\":\")'\n"
	}
	for id, doc := range map[string]string{
		"generic-detect": tpl("generic-detect", "Acme Widget - Detect", "/api/info.json"),
		"named-detect":   tpl("named-detect", "Acme Widget - Detect", "/acme/version.json"),
	} {
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "LICENSE.md"), []byte("MIT"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := run(src, out, "v1", "abc"); err != nil {
		t.Fatal(err)
	}
	res, err := compileTree(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.data.Units) != 1 || res.data.Units[0].ID != "named-detect" || res.data.Skipped[detect.WeakReason] != 1 {
		t.Fatalf("units %v, skipped %v", res.data.Units, res.data.Skipped)
	}
	doc, _ := os.ReadFile(filepath.Join(out, "SOURCE.md"))
	for _, want := range []string{detect.WeakReason + ": 1", "Left out as too weak", "- generic-detect"} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("SOURCE.md lacks %q:\n%s", want, doc)
		}
	}
}

func compileRaw(t *testing.T, raw string) (*result, string) {
	t.Helper()
	doc := "id: t\ninfo:\n  name: T\nhttp:\n  - raw:\n" + raw + "    matchers:\n      - type: word\n        words: [acme-control-panel-login]\n      - type: status\n        status: [200]\n    matchers-condition: and\n"
	res := &result{data: detect.Data{Version: 1, Skipped: map[string]int{}}}
	compileFile(res, []byte(doc), rawGet, nil)
	var reason string
	for r := range res.data.Skipped {
		reason = r
	}
	return res, reason
}

func TestRawGetCompiles(t *testing.T) {
	for _, c := range []struct{ name, raw, paths string }{
		{"host only", "      - |\n        GET /health HTTP/1.1\n        Host: {{Hostname}}\n\n", "/health"},
		{"http 1.0 and no host", "      - |\n        GET /a HTTP/1.0\n", "/a"},
		{"two requests", "      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n      - |\n        GET /api/status HTTP/1.1\n        Host: {{Hostname}}\n\n", "/ /api/status"},
		{"base url path", "      - |\n        GET {{BaseURL}}/x HTTP/1.1\n        Host: {{Hostname}}\n", "/x"},
		{"root url path", "      - |\n        GET {{RootURL}}/y HTTP/1.1\n        Host: {{Hostname}}\n", "/y"},
		{"harmless headers", "      - |\n        GET /z HTTP/1.1\n        Host: {{Hostname}}\n        User-Agent: x\n        Accept: */*\n        Accept-Language: en\n        Connection: close\n", "/z"},
		{"double space", "      - |\n        GET /w  HTTP/1.1\n        Host: {{Hostname}}\n", "/w"},
	} {
		res, reason := compileRaw(t, c.raw)
		if reason != "" || len(res.data.Units) != 1 || strings.Join(res.data.Units[0].Paths, " ") != c.paths {
			t.Errorf("%s: units %+v, skipped %v", c.name, res.data.Units, res.data.Skipped)
		}
	}
}

func TestRawGetStaysSkipped(t *testing.T) {
	for _, c := range []struct{ name, raw, reason string }{
		{"post", "      - |\n        POST / HTTP/1.1\n        Host: {{Hostname}}\n\n", "raw request method POST"},
		{"post with body", "      - |\n        POST / HTTP/1.1\n        Host: {{Hostname}}\n\n        a=b\n", "raw request method POST"},
		{"get with body", "      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n\n        TESTME\n", "raw request with a body"},
		{"custom header", "      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        X-Aggregate-Auth: 1\n", "raw request custom headers"},
		{"referer", "      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        Referer: {{BaseURL}}\n", "raw request custom headers"},
		{"header variable", "      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        User-Agent: {{rand}}\n", "raw request custom headers"},
		{"other host", "      - |\n        GET / HTTP/1.1\n        Host: {{randstr}}.com\n", "raw request host is not the target"},
		{"path variable", "      - |\n        GET {{path}} HTTP/1.1\n        Host: {{Hostname}}\n", "raw request path uses variables"},
		{"variable after a plain request", "      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n      - |\n        GET /{{x}} HTTP/1.1\n        Host: {{Hostname}}\n", "raw request path uses variables"},
		{"absolute path", "      - |\n        GET http://example.com/ HTTP/1.1\n        Host: {{Hostname}}\n", "raw request path is not relative to the base URL"},
		{"not a request line", "      - |\n        GET /\n", "raw request is not a plain request line"},
	} {
		res, reason := compileRaw(t, c.raw)
		if reason != c.reason || len(res.data.Units) != 0 || res.data.Skipped[c.reason] != 1 {
			t.Errorf("%s: skipped %v, units %d, want %q", c.name, res.data.Skipped, len(res.data.Units), c.reason)
		}
	}
}

func TestRawGetLeavesTemplateReasons(t *testing.T) {
	// A flow template keeps its own reason, not the raw request's.
	doc := "id: t\nflow: http(1)\nhttp:\n  - raw:\n      - |\n        POST / HTTP/1.1\n    matchers:\n      - type: word\n        words: [abcdefgh]\n"
	res := &result{data: detect.Data{Version: 1, Skipped: map[string]int{}}}
	compileFile(res, []byte(doc), rawGet, nil)
	if res.data.Skipped["flow"] != 1 || total(res.data.Skipped) != 1 {
		t.Errorf("skipped %v", res.data.Skipped)
	}
}

// A unit carries the vendor:product its template states: the cpe of its
// classification (an application's), else the vendor and product of its
// metadata; the hand table settles one with none or a wrong one; a template
// that names its products by matcher states none of its own.
func TestUnitsCarryTheProductTheirTemplateStates(t *testing.T) {
	compile := func(id, info string) detect.Unit {
		t.Helper()
		doc := "id: " + id + "\ninfo:\n  name: Thing Panel\n" + info + "http:\n  - method: GET\n    path:\n      - '{{BaseURL}}/x'\n    matchers:\n      - type: word\n        words: [thing-control-panel-login]\n"
		res := &result{data: detect.Data{Version: 1, Skipped: map[string]int{}}}
		compileFile(res, []byte(doc), rawGet, nil)
		if len(res.data.Units) != 1 {
			t.Fatalf("%s: %d units, skipped %v", id, len(res.data.Units), res.data.Skipped)
		}
		return res.data.Units[0]
	}
	for _, c := range []struct{ name, id, info, want string }{
		{"cpe", "t1", "  classification:\n    cpe: cpe:2.3:a:Acme:Thing:*:*:*:*:*:*:*:*\n", "acme:thing"},
		{"metadata", "t2", "  metadata:\n    vendor: Acme\n    product: thing\n", "acme:thing"},
		{"cpe before metadata", "t3", "  classification:\n    cpe: cpe:2.3:a:acme:thing:*:*:*:*:*:*:*:*\n  metadata:\n    vendor: other\n    product: other\n", "acme:thing"},
		{"an operating system's cpe", "t4", "  classification:\n    cpe: cpe:2.3:o:acme:thing_os:*:*:*:*:*:*:*:*\n", ""},
		{"a vendor and no product", "t5", "  metadata:\n    vendor: acme\n", ""},
		{"nothing", "t6", "", ""},
		{"hand table: stated for it", "default-nginx-page", "", "nginx:nginx"},
		{"hand table: none for it", "nginx-ui-dashboard", "  metadata:\n    vendor: f5\n    product: nginx\n", ""},
	} {
		if got := compile(c.id, c.info).NVD; got != c.want {
			t.Errorf("%s: NVD %q, want %q", c.name, got, c.want)
		}
	}
}

// Every row of the hand table has what it is for, and names a template the
// compiled data holds.
func TestNVDHandTableRowsAreRecorded(t *testing.T) {
	if len(nvdHand()) == 0 {
		t.Fatal("the hand table is empty")
	}
	for _, l := range strings.Split(nvdHandTSV, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 3 || f[0] == "" || f[1] == "" || len(f[2]) < 20 {
			t.Errorf("row %q: want an id, a vendor:product or -, and why", l)
		}
	}
}

// Compiling a tree again and again gives the same bytes, however the maps
// of the compiler happen to iterate.
func TestEveryRunGivesTheSameBytes(t *testing.T) {
	first, _, err := generate(fixtures, "v0.0.1", "abc123")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		again, _, err := generate(fixtures, "v0.0.1", "abc123")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range outputs {
			if !bytes.Equal(first[name], again[name]) {
				t.Fatalf("run %d: %s differs from the first run", i+2, name)
			}
		}
	}
}

// writeOutputs compiles the fixture tree into a new directory, as a committed
// copy of the data, and returns it.
func writeOutputs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := run(fixtures, dir, "v0.0.1", "abc123"); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCheckPassesOnWhatRunWrote(t *testing.T) {
	dir := writeOutputs(t)
	if err := runCheck(fixtures, dir, "", ""); err != nil {
		t.Fatalf("a fresh run does not pass its own check: %v", err)
	}
}

// A committed name that the compiler would not make today is named in the
// check's output, with the template it is on.
func TestCheckNamesTheTemplateThatDiffers(t *testing.T) {
	dir := writeOutputs(t)
	gz, err := os.ReadFile(filepath.Join(dir, "templates.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	var d detect.Data
	if err := unpack(gz, &d); err != nil {
		t.Fatal(err)
	}
	for i := range d.Units {
		if d.Units[i].ID == "widget-detect" {
			d.Units[i].Product = "Widget Detected"
		}
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "templates.json.gz"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runCheck(fixtures, dir, "", ""); err == nil {
		t.Fatal("a changed name passes the check")
	}
	want, _, _ := generate(fixtures, "v0.0.1", "abc123")
	got := diffData(&d, mustUnpack(t, want["templates.json.gz"]))
	if len(got) != 1 || got[0] != `widget-detect: product "Widget Detected", compiled "Widget"` {
		t.Errorf("diff = %q", got)
	}
}

func TestCheckFailsOnAnotherRelease(t *testing.T) {
	dir := writeOutputs(t)
	src, err := os.ReadFile(filepath.Join(dir, "SOURCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(string(src), "- Commit: abc123", "- Commit: def456", 1)
	if err := os.WriteFile(filepath.Join(dir, "SOURCE.md"), []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	// The check compiles with the commit the file names, so only an edit of
	// something the compile does not state is a difference.
	if err := runCheck(fixtures, dir, "", ""); err != nil {
		t.Fatalf("a SOURCE.md that names its own commit fails: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SOURCE.md"), []byte(strings.Replace(other, "Skipped: 2", "Skipped: 3", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runCheck(fixtures, dir, "", ""); err == nil {
		t.Error("a SOURCE.md with another count passes the check")
	}
}

func mustUnpack(t *testing.T, gz []byte) *detect.Data {
	t.Helper()
	var d detect.Data
	if err := unpack(gz, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

// The same data compressed another way (as another Go release does) passes:
// the check is of the data, not of the bytes around it.
func TestCheckPassesWhenOnlyTheCompressionDiffers(t *testing.T) {
	dir := writeOutputs(t)
	p := filepath.Join(dir, "templates.json.gz")
	gz, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	zw.Write(raw)
	zw.Close()
	if bytes.Equal(buf.Bytes(), gz) {
		t.Fatal("the fixture compresses the same at both levels: the test shows nothing")
	}
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runCheck(fixtures, dir, "", ""); err != nil {
		t.Fatalf("the same data, compressed another way, fails the check: %v", err)
	}
}
