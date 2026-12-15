// Command detectgen compiles nuclei's detection templates into the embedded
// data that internal/detect matches against responses.
//
//	go run ./scripts/detectgen -src DIR -out internal/detect -tag v10.5.2 -commit SHA
//
// DIR is an unpacked nuclei-templates release. Only http/technologies and
// http/exposed-panels are read, and only the requests the engine can honour
// are kept; the rest is counted by reason in SOURCE.md.
//
//	go run ./scripts/detectgen -src DIR -pack internal/detect/exposures -tag v10.5.2 -commit SHA
//
// -pack compiles the exposure pack instead: the templates of DIR/http/exposures
// and DIR/http/misconfiguration that PACK/ids.tsv lists, in the order of their
// severity, then their kind, then their id, into PACK/templates.json.gz.
// -check-pack PACK compiles it again and compares it with the files in PACK,
// the way -check does; nothing is written.
//
//	go run ./scripts/detectgen -src DIR -check-pack internal/detect/exposures
//
//	go run ./scripts/detectgen -src DIR -rootpack internal/detect/exposures/root -tag TAG -commit SHA
//
// -rootpack compiles the root-page patterns: the templates of the same two
// directories whose only request is a plain GET of the base URL, chosen by rule
// from the tree (nothing is listed by hand), into the files of that directory.
// -check-rootpack DIR compiles them again and fails on any difference.
//
// -check DIR compiles the release again and compares it with the files in DIR
// (internal/detect), as CI does: the tag and commit come from DIR/SOURCE.md,
// every difference is listed by template, and the exit status is 1 if there is one.
//
//	go run ./scripts/detectgen -src DIR -check internal/detect
package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

var sourceDirs = []string{"http/technologies", "http/exposed-panels"}

func main() {
	src := flag.String("src", "", "unpacked nuclei-templates release")
	out := flag.String("out", "internal/detect", "output directory")
	tag := flag.String("tag", "", "release tag")
	commit := flag.String("commit", "", "release commit")
	check := flag.String("check", "", "compile the release again and compare it with the files in this directory (its SOURCE.md names the tag and commit); nothing is written")
	pack := flag.String("pack", "", "compile the exposure pack in this directory (its ids.tsv) instead of the detection templates")
	checkPack := flag.String("check-pack", "", "compile the exposure pack again and compare it with the files in this directory (its SOURCE.md names the tag and commit); nothing is written")
	rootPack := flag.String("rootpack", "", "compile the root-page patterns (the templates whose only request is a plain GET of the base URL) into this directory")
	checkRoot := flag.String("check-rootpack", "", "compile the root-page patterns again and compare them with the files in this directory; nothing is written")
	flag.Parse()
	if *src == "" {
		fmt.Fprintln(os.Stderr, "detectgen: -src is required")
		os.Exit(2)
	}
	do := run
	if *check != "" {
		do, *out = runCheck, *check
	}
	if *pack != "" {
		do, *out = runPack, *pack
	}
	if *checkPack != "" {
		do, *out = runPackCheck, *checkPack
	}
	if *rootPack != "" {
		do, *out = runRoot, *rootPack
	}
	if *checkRoot != "" {
		do, *out = runRootCheck, *checkRoot
	}
	if err := do(*src, *out, *tag, *commit); err != nil {
		fmt.Fprintln(os.Stderr, "detectgen:", err)
		os.Exit(1)
	}
}

func run(src, out, tag, commit string) error {
	files, res, err := generate(src, tag, commit)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for _, name := range outputs {
		if err := os.WriteFile(filepath.Join(out, name), files[name], 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("compiled %d units from %d templates, skipped %d, %d bytes\n",
		len(res.data.Units), res.templates, total(res.data.Skipped), len(files["templates.json.gz"]))
	return nil
}

// outputs are the files a run writes, and a check compares.
var outputs = []string{"templates.json.gz", "SOURCE.md", "LICENSE.md"}

// generate compiles the release in src into the bytes of every output file.
func generate(src, tag, commit string) (map[string][]byte, *result, error) {
	res, err := compileTree(src)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res.data); err != nil {
		return nil, nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	lic, err := os.ReadFile(filepath.Join(src, "LICENSE.md"))
	if err != nil {
		return nil, nil, err
	}
	return map[string][]byte{
		"templates.json.gz": buf.Bytes(),
		"SOURCE.md":         []byte(sourceDoc(res, tag, commit)),
		"LICENSE.md":        lic,
	}, res, nil
}

type result struct {
	data             detect.Data
	templates        int      // templates with at least one compiled unit
	weak             []string // templates left out as too weak to name a product
	extractorsDroped int
}

func total(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

type template struct {
	ID   string `yaml:"id"`
	Info struct {
		Name           string `yaml:"name"`
		Severity       string `yaml:"severity"`
		Classification struct {
			CPE any `yaml:"cpe"`
		} `yaml:"classification"`
		Metadata map[string]any `yaml:"metadata"`
	} `yaml:"info"`
	HTTP     []map[string]any `yaml:"http"`
	Requests []map[string]any `yaml:"requests"`
	Flow     any              `yaml:"flow"`
	Self     bool             `yaml:"self-contained"`
	Vars     any              `yaml:"variables"`
}

func compileTree(src string) (*result, error) {
	var files []string
	for _, d := range sourceDirs {
		root := filepath.Join(src, d)
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !e.IsDir() && strings.HasSuffix(p, ".yaml") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)

	res := &result{data: detect.Data{Version: 1, Skipped: map[string]int{}}}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		compileFile(res, raw, rawGet, nil)
	}
	sort.SliceStable(res.data.Units, func(i, j int) bool { return res.data.Units[i].ID < res.data.Units[j].ID })
	return res, nil
}

// compileFile adds the units of one template file to res. prep, when set,
// may rewrite a request block before it is compiled, or refuse it with a reason;
// keep, when set, may refuse a compiled unit (it returns the reason) or fill its pack fields.
func compileFile(res *result, raw []byte, prep func(t *template, b map[string]any) string, keep func(t *template, u *detect.Unit) string) {
	var t template
	if err := yaml.Unmarshal(raw, &t); err != nil {
		res.data.Skipped["yaml does not parse"]++
		return
	}
	blocks := append(t.HTTP, t.Requests...)
	if len(blocks) == 0 {
		res.data.Skipped["no http request"]++
		return
	}
	kept := 0
	for _, b := range blocks {
		if prep != nil {
			if reason := prep(&t, b); reason != "" {
				res.data.Skipped[reason]++
				continue
			}
		}
		u, dropped, reason := compileBlock(&t, b)
		res.extractorsDroped += dropped
		switch {
		case reason != "":
		case keep != nil:
			reason = keep(&t, u)
		default: // a product check: one short literal that names nothing of it names nothing
			if _, weak := detect.Weak(u); weak {
				reason = detect.WeakReason
				res.weak = append(res.weak, t.ID)
			}
		}
		if reason != "" {
			res.data.Skipped[reason]++
			continue
		}
		res.data.Units = append(res.data.Units, *u)
		kept++
	}
	if kept > 0 {
		res.templates++
	}
}

var blockKeys = map[string]bool{
	"method": true, "path": true, "matchers": true, "matchers-condition": true,
	"extractors": true, "stop-at-first-match": true, "redirects": true,
	"host-redirects": true, "max-redirects": true,
}

// blockReasons name the keys that change what is requested or how.
var blockReasons = map[string]string{
	"raw": "raw request", "payloads": "payloads", "attack": "payloads", "threads": "payloads",
	"body": "request body", "headers": "custom request headers",
}

func compileBlock(t *template, b map[string]any) (u *detect.Unit, dropped int, reason string) {
	if t.Flow != nil {
		return nil, 0, "flow"
	}
	if t.Self {
		return nil, 0, "self-contained"
	}
	if t.Vars != nil {
		return nil, 0, "template variables"
	}
	pathList, pay, reason := expandPayloads(b)
	if reason != "" {
		return nil, 0, reason
	}
	keys := make([]string, 0, len(b))
	for k := range b {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if blockKeys[k] || pay && payloadKeys[k] {
			continue
		}
		if r, ok := blockReasons[k]; ok {
			return nil, 0, r
		}
	}
	for _, k := range keys {
		if !blockKeys[k] && (!pay || !payloadKeys[k]) {
			return nil, 0, "unsupported request key " + k
		}
	}
	if m, ok := b["method"]; ok && !strings.EqualFold(str(m), "GET") {
		return nil, 0, "method " + strings.ToUpper(str(m))
	}
	if v, ok := b["redirects"]; ok && v == false {
		return nil, 0, "redirects disabled"
	}

	unit := &detect.Unit{ID: t.ID}
	paths, reason := compilePaths(pathList)
	if reason != "" {
		return nil, 0, reason
	}
	unit.Paths = paths

	switch c := strings.ToLower(str(b["matchers-condition"])); c {
	case "", "or":
	case "and":
		unit.And = true
	default:
		return nil, 0, "matchers-condition " + c
	}
	ms, _ := b["matchers"].([]any)
	if len(ms) == 0 {
		return nil, 0, "no matchers"
	}
	names := map[string]bool{}
	for _, raw := range ms {
		m, reason := compileMatcher(raw)
		if reason != "" {
			return nil, 0, reason
		}
		if m.Name != "" {
			names[m.Name] = true
		}
		unit.Matchers = append(unit.Matchers, *m)
	}
	xs, _ := b["extractors"].([]any)
	for _, raw := range xs {
		x, internal, ok := compileExtractor(raw)
		if internal {
			return nil, 0, "internal extractor"
		}
		if !ok {
			dropped++
			continue
		}
		unit.Extractors = append(unit.Extractors, *x)
	}

	title := t.Info.Name
	if title == "" {
		title = t.ID
	}
	unit.Product = detect.Product(title)
	unit.Multi = !unit.And && len(names) >= detect.MatcherNamed
	if !unit.Multi { // a shared detector's products are its matcher names, not the template's
		unit.NVD = nvdOf(t)
	}
	return unit, dropped, ""
}

// payloadKeys are the keys that go with a payload list that expandPayloads
// takes: with one variable the attack mode changes nothing.
var payloadKeys = map[string]bool{"payloads": true, "attack": true, "threads": true}

// expandPayloads returns the block's paths, with each payload value put in
// for its variable. It takes the one case that is only a longer path list: one
// variable with its values written in the template, used in the paths and
// nowhere else. Other payloads (a wordlist file, several variables, a
// variable in a matcher) are reported in nuclei's own words, as skipped.
func expandPayloads(b map[string]any) (paths any, used bool, reason string) {
	pl, has := b["payloads"]
	if !has {
		if _, ok := b["attack"]; ok {
			return b["path"], false, "payloads"
		}
		if _, ok := b["threads"]; ok {
			return b["path"], false, "payloads"
		}
		return b["path"], false, ""
	}
	vars, _ := pl.(map[string]any)
	if len(vars) != 1 {
		return nil, false, "payloads"
	}
	var name string
	var values []any
	for k, v := range vars {
		l, ok := v.([]any)
		if !ok || len(l) == 0 {
			return nil, false, "payloads" // a wordlist file
		}
		name, values = k, l
	}
	ref := "{{" + name + "}}"
	for k, v := range b {
		if k == "path" || payloadKeys[k] {
			continue
		}
		if strings.Contains(fmt.Sprint(v), ref) {
			return nil, false, "payloads" // the variable is not only in the path
		}
	}
	var out []any
	hit := false
	for _, raw := range list(b["path"]) {
		p := str(raw)
		if !strings.Contains(p, ref) {
			out = append(out, p)
			continue
		}
		hit = true
		for _, v := range values {
			out = append(out, strings.ReplaceAll(p, ref, str(v)))
		}
	}
	if !hit {
		return nil, false, "payloads"
	}
	return out, true, ""
}

func compilePaths(v any) ([]string, string) {
	list, _ := v.([]any)
	if len(list) == 0 {
		return nil, "no path"
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range list {
		p := str(raw)
		var rest string
		switch {
		case strings.HasPrefix(p, "{{BaseURL}}"):
			rest = strings.TrimPrefix(p, "{{BaseURL}}")
		case strings.HasPrefix(p, "{{RootURL}}"):
			rest = strings.TrimPrefix(p, "{{RootURL}}")
		default:
			return nil, "path is not relative to the base URL"
		}
		if strings.Contains(rest, "{{") {
			return nil, "path uses variables"
		}
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		if !seen[rest] {
			seen[rest] = true
			out = append(out, rest)
		}
	}
	return out, ""
}

var matcherKeys = map[string]bool{
	"type": true, "name": true, "part": true, "words": true, "regex": true, "status": true,
	"dsl": true, "condition": true, "negative": true, "case-insensitive": true,
}

func compileMatcher(raw any) (*detect.Matcher, string) {
	mm, _ := raw.(map[string]any)
	if mm == nil {
		return nil, "malformed matcher"
	}
	if mm["internal"] == true {
		return nil, "internal matcher"
	}
	typ := str(mm["type"])
	if typ != "word" && typ != "regex" && typ != "status" && typ != "dsl" {
		return nil, "matcher type " + typ
	}
	keys := make([]string, 0, len(mm))
	for k := range mm {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !matcherKeys[k] {
			return nil, "unsupported matcher key " + k
		}
	}
	m := &detect.Matcher{Type: typ, Name: str(mm["name"])}
	switch c := strings.ToLower(str(mm["condition"])); c {
	case "", "or":
	case "and":
		m.And = true
	default:
		return nil, "matcher condition " + c
	}
	m.Neg = mm["negative"] == true
	m.CI = mm["case-insensitive"] == true
	if typ == "status" {
		for _, s := range list(mm["status"]) {
			n := 0
			if _, err := fmt.Sscanf(str(s), "%d", &n); err != nil {
				return nil, "malformed status matcher"
			}
			if n >= 300 && n < 400 {
				return nil, "status 3xx needs an unfollowed redirect"
			}
			m.Status = append(m.Status, n)
		}
	} else {
		field := map[string]string{"word": "words", "regex": "regex", "dsl": "dsl"}[typ]
		for _, v := range list(mm[field]) {
			s := str(v)
			if strings.Contains(s, "{{") {
				return nil, "matcher uses variables"
			}
			m.Vals = append(m.Vals, s)
		}
	}
	if typ != "status" && typ != "dsl" {
		part, ok := detect.NormalizePart(str(mm["part"]))
		if !ok {
			return nil, "part " + str(mm["part"])
		}
		m.Part = part
	}
	if err := detect.Prepare(m); err != nil {
		reason := err.Error()
		if typ == "dsl" && !strings.HasPrefix(reason, "empty") {
			reason = "dsl " + reason
		}
		return nil, reason
	}
	return m, ""
}

// compileExtractor reports internal extractors, which feed other requests,
// and ok=false for ones the engine cannot run; those are dropped and only
// cost the version.
func compileExtractor(raw any) (x *detect.Extractor, internal, ok bool) {
	mm, _ := raw.(map[string]any)
	if mm == nil {
		return nil, false, false
	}
	if mm["internal"] == true {
		return nil, true, false
	}
	typ := str(mm["type"])
	x = &detect.Extractor{Type: typ}
	switch typ {
	case "regex":
		for _, v := range list(mm["regex"]) {
			x.Vals = append(x.Vals, str(v))
		}
		fmt.Sscanf(str(mm["group"]), "%d", &x.Group) //nolint:errcheck // An unparseable value leaves the default in place.
	case "kval":
		for _, v := range list(mm["kval"]) {
			x.Vals = append(x.Vals, str(v))
		}
	default:
		return nil, false, false
	}
	part, pok := detect.NormalizePart(str(mm["part"]))
	if !pok {
		return nil, false, false
	}
	x.Part = part
	if detect.PrepareExtractor(x) != nil {
		return nil, false, false
	}
	return x, false, true
}

func list(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case nil:
		return nil
	}
	return []any{v}
}

// nvdOf is the NVD vendor:product a template states for what it detects: its
// classification cpe (an application's), else the vendor and product of its
// metadata. The hand table (nvd_hand.tsv) settles a template with none, or
// a wrong one; "-" there says the template names no product of NVD's.
func nvdOf(t *template) string {
	if v, ok := nvdHand()[t.ID]; ok {
		if v == "-" {
			return ""
		}
		return v
	}
	if c, ok := t.Info.Classification.CPE.(string); ok {
		// cpe:2.3:a:vendor:product:version:...
		if f := strings.Split(strings.TrimSpace(c), ":"); len(f) > 4 && f[0] == "cpe" && f[2] == "a" && f[3] != "" && f[3] != "*" && f[4] != "" && f[4] != "*" &&
			!strings.Contains(c, `\`) {
			return strings.ToLower(f[3] + ":" + f[4])
		}
	}
	v, p := strings.ToLower(strings.TrimSpace(str(t.Info.Metadata["vendor"]))), strings.ToLower(strings.TrimSpace(str(t.Info.Metadata["product"])))
	if v != "" && p != "" && v != "<nil>" && p != "<nil>" && !strings.ContainsAny(v+p, " :") {
		return v + ":" + p
	}
	return ""
}

//go:embed nvd_hand.tsv
var nvdHandTSV string

var (
	nvdHandOnce sync.Once
	nvdHandMap  map[string]string
)

// nvdHand is template id → vendor:product, from nvd_hand.tsv: id, value, and
// the recorded reason (what the template matches), tab-separated.
func nvdHand() map[string]string {
	nvdHandOnce.Do(func() {
		nvdHandMap = map[string]string{}
		for _, l := range strings.Split(nvdHandTSV, "\n") {
			if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if f := strings.Split(l, "\t"); len(f) >= 3 {
				nvdHandMap[f[0]] = f[1]
			}
		}
	})
	return nvdHandMap
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func sourceDoc(res *result, tag, commit string) string {
	var b strings.Builder
	b.WriteString("# Detection templates\n\n")
	b.WriteString("`templates.json.gz` is compiled from the MIT-licensed nuclei-templates\n")
	b.WriteString("(`http/technologies` and `http/exposed-panels`); see `LICENSE.md`.\n\n")
	fmt.Fprintf(&b, "- Release tag: %s\n- Commit: %s\n", orNone(tag), orNone(commit))
	fmt.Fprintf(&b, "- Compiled: %d requests from %d templates\n", len(res.data.Units), res.templates)
	fmt.Fprintf(&b, "- Skipped: %d\n", total(res.data.Skipped))
	fmt.Fprintf(&b, "- Extractors dropped (unsupported type or part, only the version is lost): %d\n", res.extractorsDroped)
	nvd := 0
	for _, u := range res.data.Units {
		if u.NVD != "" {
			nvd++
		}
	}
	fmt.Fprintf(&b, "- Requests that state their product's NVD vendor:product (the template's cpe or metadata, or `scripts/detectgen/nvd_hand.tsv`): %d\n\n", nvd)
	b.WriteString("## Skipped by reason\n\n")
	type kv struct {
		k string
		n int
	}
	var rs []kv
	for k, n := range res.data.Skipped {
		rs = append(rs, kv{k, n})
	}
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].n != rs[j].n {
			return rs[i].n > rs[j].n
		}
		return rs[i].k < rs[j].k
	})
	for _, r := range rs {
		fmt.Fprintf(&b, "- %s: %d\n", r.k, r.n)
	}
	if len(res.weak) > 0 {
		b.WriteString("\n## Left out as too weak to name a product\n\n")
		b.WriteString("Each rests on one short body literal that names no product, on a path that names none,\n")
		b.WriteString("and its source has no other condition. A host that answers every path with one page would match it.\n\n")
		for _, id := range res.weak {
			fmt.Fprintf(&b, "- %s\n", id)
		}
	}
	b.WriteString("\n## Semantics kept and relaxed\n\n")
	b.WriteString("- The caller supplies the response, so `redirects`, `host-redirects` and `max-redirects` are ignored;\n")
	b.WriteString("  templates that need an unfollowed redirect (`redirects: false`, a 3xx status matcher) are skipped.\n")
	b.WriteString("- `stop-at-first-match` only limits which paths a scanner requests, so every path is matched on its own.\n")
	b.WriteString("- Extractors of other types than regex and kval, or on an unknown part, are dropped; the match stays.\n")
	b.WriteString("- A template with one payload variable, its values written in the template and used only in the paths,\n")
	b.WriteString("  is its own list of paths. Payloads from a file, several variables, or a variable in a matcher are skipped.\n")
	b.WriteString("- A raw block of plain GET requests (a path under the base URL, no body, only Host and User-Agent, Accept,\n")
	b.WriteString("  Accept-Language or Connection headers) is its own list of paths. Another method, a body, any other header,\n")
	b.WriteString("  another host or a variable in the path is skipped.\n")
	b.WriteString("- An extractor gives every match, as nuclei does; the version is the first value shaped like one (`6.1.1`, not `2005-2024`).\n\n")
	b.WriteString("## Regenerate\n\n")
	b.WriteString("Unpack a nuclei-templates release, then run from the repository root:\n\n")
	b.WriteString("```\ngo run ./scripts/detectgen -src DIR -out internal/detect -tag TAG -commit SHA\n```\n\n")
	b.WriteString("The output is deterministic: the same release gives the same data, byte for byte (the compressed\n")
	b.WriteString("bytes around it differ between Go releases). CI compiles the release this file names again and\n")
	b.WriteString("fails on any difference in the data, listing the templates that differ:\n\n")
	b.WriteString("```\ngo run ./scripts/detectgen -src DIR -check internal/detect\n```\n")
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "(not given)"
	}
	return s
}

// yamlID reads a template's id and info alone.
func yamlID(raw []byte, t *template) {
	var head struct {
		ID string `yaml:"id"`
	}
	if yaml.Unmarshal(raw, &head) == nil {
		t.ID = head.ID
	}
}
