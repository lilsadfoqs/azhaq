package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

var packDirs = []string{"http/exposures", "http/misconfiguration"}

// Orders of the pack: what is asked first when a run is capped.
var (
	severityOrder = []string{"critical", "high", "medium", "low", "info"}
	kindOrder     = []string{"credentials", "vcs", "config", "backup", "dev", "debug", "logs", "api", "listing"}
)

func rank(order []string, v string) int {
	for i, o := range order {
		if o == v {
			return i
		}
	}
	return len(order)
}

type packID struct{ id, kind string }

// readIDs reads ids.tsv: one "id<TAB>kind" per line.
func readIDs(path string) ([]packID, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []packID
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		id, kind, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || id == "" || rank(kindOrder, kind) == len(kindOrder) {
			return nil, fmt.Errorf("%s: bad line %q", path, line)
		}
		if seen[id] {
			return nil, fmt.Errorf("%s: %s is listed twice", path, id)
		}
		seen[id] = true
		out = append(out, packID{id, kind})
	}
	return out, nil
}

// readLeftOut reads left-out.tsv: one "id<TAB>reason" per line, a template
// the pack's rule would take that a plain GET read does not describe.
func readLeftOut(path string, ids []packID) ([][2]string, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, p := range ids {
		listed[p.id] = true
	}
	var out [][2]string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		id, why, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || id == "" || why == "" || listed[id] {
			return nil, fmt.Errorf("%s: bad line %q (or %s is listed in ids.tsv too)", path, line, id)
		}
		out = append(out, [2]string{id, why})
	}
	return out, nil
}

// packResult is the compiled pack with what became of each listed template.
type packResult struct {
	result
	skipped map[string][]string // template id → why it is not in the pack
}

// statusOnly says a unit could match on the status, or on the lack of a
// word, with nothing of the file in the answer: a hit of the pack needs
// the template's own word or pattern.
func statusOnly(u *detect.Unit) string {
	positive := false
	for _, m := range u.Matchers {
		switch {
		case m.Type == "status" || m.Neg || m.Type == "dsl" && !dslReadsAnswer(m):
			if !u.And {
				return "a status or negative matcher alone could match"
			}
		default:
			positive = true
		}
	}
	if !positive {
		return "no word or pattern of the file in the matchers"
	}
	return ""
}

// dslReadsAnswer says an expression cannot hold with nothing of the body or
// the headers in it: with "and" one of its terms looks into them, with "or"
// every term does.
func dslReadsAnswer(m detect.Matcher) bool {
	reads := func(v string) bool {
		return strings.Contains(v, "body") || strings.Contains(v, "header") || strings.Contains(v, "content_type")
	}
	n := 0
	for _, v := range m.Vals {
		if reads(v) {
			n++
		}
	}
	if m.And {
		return n > 0
	}
	return n == len(m.Vals) && n > 0
}

// plainRaw rewrites a raw block that only says "GET /path" with a Host line
// into the path block it stands for. Any other raw request is left as it is
// (and is not compiled).
func plainRaw(_ *template, b map[string]any) string {
	reqs, _ := b["raw"].([]any)
	if len(reqs) == 0 {
		return ""
	}
	var paths []any
	for _, r := range reqs {
		lines := strings.Split(strings.TrimSpace(fmt.Sprint(r)), "\n")
		if len(lines) != 2 || !strings.HasPrefix(strings.TrimSpace(lines[1]), "Host:") {
			return ""
		}
		f := strings.Fields(lines[0])
		if len(f) != 3 || f[0] != "GET" || f[2] != "HTTP/1.1" || !strings.HasPrefix(f[1], "/") {
			return ""
		}
		paths = append(paths, "{{BaseURL}}"+f[1])
	}
	delete(b, "raw")
	b["path"] = paths
	return ""
}

func compilePack(src string, ids []packID) (*packResult, error) {
	want := map[string]packID{}
	for _, p := range ids {
		want[p.id] = p
	}
	files := map[string][]byte{}
	for _, d := range packDirs {
		err := filepath.WalkDir(filepath.Join(src, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".yaml") {
				return err
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var t template
			if yamlID(raw, &t); t.ID != "" {
				if _, ok := want[t.ID]; ok {
					files[t.ID] = raw
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	res := &packResult{skipped: map[string][]string{}}
	res.data = detect.Data{Version: 1, Skipped: map[string]int{}}
	for _, p := range ids {
		raw, ok := files[p.id]
		if !ok {
			return nil, fmt.Errorf("template %s is not in %s", p.id, strings.Join(packDirs, " or "))
		}
		var one result
		one.data.Skipped = map[string]int{}
		compileFile(&one, raw, plainRaw, func(t *template, u *detect.Unit) string {
			if r := statusOnly(u); r != "" {
				return r
			}
			u.Product, u.Severity, u.Kind = t.Info.Name, strings.ToLower(t.Info.Severity), p.kind
			if u.Product == "" {
				u.Product = t.ID
			}
			return ""
		})
		res.data.Units = append(res.data.Units, one.data.Units...)
		res.templates += one.templates
		res.extractorsDroped += one.extractorsDroped
		for r, n := range one.data.Skipped {
			res.data.Skipped[r] += n
			if len(one.data.Units) == 0 {
				res.skipped[p.id] = append(res.skipped[p.id], r)
			}
		}
	}
	sort.SliceStable(res.data.Units, func(i, j int) bool {
		a, b := res.data.Units[i], res.data.Units[j]
		if x, y := rank(severityOrder, a.Severity), rank(severityOrder, b.Severity); x != y {
			return x < y
		}
		if x, y := rank(kindOrder, a.Kind), rank(kindOrder, b.Kind); x != y {
			return x < y
		}
		return a.ID < b.ID
	})
	for id := range res.skipped {
		sort.Strings(res.skipped[id])
	}
	return res, nil
}

// packOutputs are the files runPack writes and a check compares; ids.tsv and
// left-out.tsv are its inputs.
var packOutputs = []string{"templates.json.gz", "SOURCE.md"}

// packFiles compiles the exposure pack in dir (its ids.tsv) from src into the
// bytes of its output files.
func packFiles(src, dir, tag, commit string) (files map[string][]byte, res *packResult, listed int, err error) {
	ids, err := readIDs(filepath.Join(dir, "ids.tsv"))
	if err != nil {
		return nil, nil, 0, err
	}
	res, err = compilePack(src, ids)
	if err != nil {
		return nil, nil, 0, err
	}
	left, err := readLeftOut(filepath.Join(dir, "left-out.tsv"), ids)
	if err != nil {
		return nil, nil, 0, err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res.data); err != nil {
		return nil, nil, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, nil, 0, err
	}
	return map[string][]byte{
		"templates.json.gz": buf.Bytes(),
		"SOURCE.md":         []byte(packDoc(res, len(ids), left, tag, commit)),
	}, res, len(ids), nil
}

func runPack(src, out, tag, commit string) error {
	files, res, listed, err := packFiles(src, out, tag, commit)
	if err != nil {
		return err
	}
	for _, name := range packOutputs {
		if err := os.WriteFile(filepath.Join(out, name), files[name], 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("compiled %d units from %d of %d templates, %d bytes\n", len(res.data.Units), res.templates, listed, len(files["templates.json.gz"]))
	return nil
}

// runPackCheck compiles the exposure pack again and compares it with the files
// in dir, writing nothing. Its tag and commit are the ones dir/SOURCE.md names.
func runPackCheck(src, dir, tag, commit string) error {
	have := map[string][]byte{}
	for _, name := range packOutputs {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		have[name] = b
	}
	if tag == "" {
		tag = sourceField(have["SOURCE.md"], "Release tag")
	}
	if commit == "" {
		commit = sourceField(have["SOURCE.md"], "Commit")
	}
	want, _, _, err := packFiles(src, dir, tag, commit)
	if err != nil {
		return err
	}
	var bad []string
	for _, name := range packOutputs {
		if bytes.Equal(have[name], want[name]) {
			continue
		}
		// The data inside is what a run has to reproduce, not the bytes
		// the Go release that compressed it wrote.
		if a, b, ok := inflated(have[name], want[name]); ok && bytes.Equal(a, b) {
			continue
		}
		bad = append(bad, name)
	}
	if len(bad) == 0 {
		fmt.Printf("%s is what detectgen compiles from %s (%s)\n", dir, commit, tag)
		return nil
	}
	fmt.Printf("%s differs from what detectgen compiles from %s (%s): %s\n", dir, commit, tag, strings.Join(bad, ", "))
	if slicesHas(bad, "templates.json.gz") {
		var a, b detect.Data
		if err := unpack(have["templates.json.gz"], &a); err != nil {
			return fmt.Errorf("committed templates.json.gz: %w", err)
		}
		if err := unpack(want["templates.json.gz"], &b); err != nil {
			return err
		}
		lines := diffData(&a, &b)
		for i, l := range lines {
			if i == maxLines {
				fmt.Printf("  and %d more\n", len(lines)-i)
				break
			}
			fmt.Println(" ", l)
		}
		if len(lines) == 0 {
			fmt.Println("  the units are the same; the JSON bytes differ (field order or spacing)")
		}
	}
	if slicesHas(bad, "SOURCE.md") {
		fmt.Println("  SOURCE.md differs:")
		for _, l := range lineDiff(string(have["SOURCE.md"]), string(want["SOURCE.md"])) {
			fmt.Println("   ", l)
		}
	}
	return fmt.Errorf("%d file(s) differ from the compiled release: regenerate with `go run ./scripts/detectgen -src DIR -pack %s -tag %s -commit %s`",
		len(bad), dir, tag, commit)
}

func packDoc(res *packResult, listed int, left [][2]string, tag, commit string) string {
	var b strings.Builder
	b.WriteString("# Exposure pack\n\n")
	b.WriteString("`templates.json.gz` is compiled from the MIT-licensed nuclei-templates (`http/exposures` and\n")
	b.WriteString("`http/misconfiguration`, see `../LICENSE.md`): the templates `ids.tsv` lists, each a plain GET read of a\n")
	b.WriteString("configuration, secret, backup, version-control or development file, a debug or status page, a log or\n")
	b.WriteString("stack trace, an API description or a directory listing.\n\n")
	fmt.Fprintf(&b, "- Release tag: %s\n- Commit: %s\n", orNone(tag), orNone(commit))
	fmt.Fprintf(&b, "- Listed: %d templates\n- Compiled: %d requests from %d templates\n", listed, len(res.data.Units), res.templates)
	fmt.Fprintf(&b, "- Not compiled: %d templates\n\n", len(res.skipped))
	b.WriteString("## Selection\n\n")
	b.WriteString("The templates of the nuclei-templates tree under `http/exposures` and `http/misconfiguration` that are plain\n")
	b.WriteString("GET reads and are about one of: configuration and secret files, backups, version control and development\n")
	b.WriteString("files (kinds credentials, vcs, config, backup, dev); debug and status pages (debug); logs, histories and\n")
	b.WriteString("stack traces (logs); API specifications, documentation and unauthenticated API reads (api); directory\n")
	b.WriteString("listings (listing); whose paths no earlier azhaq list asked. A template of these groups with a body, a\n")
	b.WriteString("method other than GET, a header of its own, or a path whose name declares a state change or is spelled to\n")
	b.WriteString("get past a filter is not listed (see Left out), or is listed and named under Not compiled.\n\n")
	b.WriteString("## Order\n\n")
	b.WriteString("Units are in the order a capped run asks them: the template's severity (critical, high, medium, low, info),\n")
	b.WriteString("then its kind (credentials, vcs, config, backup, dev, debug, logs, api, listing), then its id.\n\n")
	b.WriteString("## Not compiled\n\n")
	if len(res.skipped) == 0 {
		b.WriteString("None.\n\n")
	}
	ids := make([]string, 0, len(res.skipped))
	for id := range res.skipped {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "- %s: %s\n", id, strings.Join(res.skipped[id], "; "))
	}
	if len(left) > 0 {
		b.WriteString("\n## Left out\n\n")
		b.WriteString("Templates of the same groups that the pack does not list, each with its reason.\n\n")
		for _, l := range left {
			fmt.Fprintf(&b, "- %s: %s\n", l[0], l[1])
		}
	}
	b.WriteString("\n## Semantics\n\n")
	b.WriteString("- The caller supplies the response, so `redirects` are ignored; a hit is the path's own answer, not a redirect's target.\n")
	b.WriteString("- A unit needs a word, a pattern or an expression on the body or the headers; one that a status, or the lack of a\n")
	b.WriteString("  word, could match alone is not compiled.\n")
	b.WriteString("- Only GET requests with no body and no custom headers are compiled: a template with payloads, a POST, a raw\n")
	b.WriteString("  request or a chained request is listed under Not compiled.\n\n")
	b.WriteString("## Regenerate\n\n```\ngo run ./scripts/detectgen -src DIR -pack internal/detect/exposures -tag TAG -commit SHA\n")
	b.WriteString("go run ./scripts/detectgen -src DIR -check-pack internal/detect/exposures\n```\n")
	return b.String()
}
