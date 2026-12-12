package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

// The root pack is the templates of the exposure directories whose only request
// is a plain GET of the base URL: they name a pattern in the page the run
// already holds, and ask nothing of their own. Which templates it holds is
// decided by the rules below from the source tree alone, so a release gives
// the same pack and no list is kept by hand.

// rootOutputs are the files a run writes into the pack's directory.
var rootOutputs = []string{"templates.json.gz", "SOURCE.md", "ids.tsv", "left-out.tsv"}

// otherProtocols are the template keys of requests that are not HTTP.
var otherProtocols = []string{"headless", "javascript", "dns", "tcp", "ssl", "file", "code", "websocket", "whois", "workflow", "network"}

// rootKinds are the kinds of the pack in the order a capped read lists them.
var rootKinds = []string{"token", "credentials", "config", "debug", "logs", "api", "listing", "other"}

// rootKind says what a template of the pack is about, from where the source
// keeps it and the words of its own name and tags.
func rootKind(rel, id, name, tags string) string {
	s := strings.ToLower(id + " " + name + " " + tags)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(s, w) {
				return true
			}
		}
		return false
	}
	switch {
	case strings.Contains(rel, "/tokens/"):
		return "token"
	case has("directory listing", "directory-listing", "listing"):
		return "listing"
	case has("swagger", "openapi", "graphql", "api-doc", "wsdl"):
		return "api"
	case has("phpinfo", "debug", "trace", "status", "diagnostic", "profiler", "dashboard", "metrics", "console"):
		return "debug"
	case has("log", "history", "error", "stack"):
		return "logs"
	case has("secret", "credential", "password", "private"):
		return "credentials"
	case has("config", "env", "setting", "backup", "dump"):
		return "config"
	}
	return "other"
}

type rootEntry struct{ id, kind string }

type rootLeft struct{ id, why string }

// rootResult is what a read of the tree made of the root pack.
type rootResult struct {
	data       detect.Data
	candidates int         // templates whose only request is a plain GET of the base URL
	compiled   []rootEntry // the templates in data, in its order
	left       []rootLeft  // the others, with their reason
}

// rootBlock says whether a request block is a plain GET of the base URL and
// nothing more: no body, no header, no payload, no path but the root.
func rootBlock(b map[string]any) bool {
	for k, v := range b {
		switch k {
		case "method":
			if !strings.EqualFold(str(v), "GET") {
				return false
			}
		case "path":
			ps := list(v)
			if len(ps) == 0 {
				return false
			}
			for _, p := range ps {
				switch strings.TrimSpace(str(p)) {
				case "{{BaseURL}}", "{{BaseURL}}/", "{{RootURL}}", "{{RootURL}}/":
				default:
					return false
				}
			}
		case "body", "headers", "payloads", "attack", "fuzzing", "threads", "raw", "unsafe", "race", "pipeline", "req-condition", "cookie-reuse", "digest-username":
			return false
		}
	}
	_, hasPath := b["path"]
	return hasPath
}

// rootPrep makes an extractor-only block, which nuclei reports when an
// extractor finds something, a block of regex matchers over the same
// patterns: the match is the same, and the literal index can read it.
func rootPrep(_ *template, b map[string]any) string {
	if len(list(b["matchers"])) > 0 {
		return ""
	}
	var ms []any
	for _, raw := range list(b["extractors"]) {
		x, _ := raw.(map[string]any)
		if x == nil {
			continue
		}
		if x["internal"] == true {
			return "internal extractor"
		}
		if str(x["type"]) != "regex" {
			return "extractor type " + str(x["type"])
		}
		if _, ok := detect.NormalizePart(str(x["part"])); !ok {
			return "part " + str(x["part"])
		}
		m := map[string]any{"type": "regex", "regex": x["regex"]}
		if p, ok := x["part"]; ok {
			m["part"] = p
		}
		ms = append(ms, m)
	}
	if len(ms) == 0 {
		return "no matchers"
	}
	b["matchers"] = ms
	delete(b, "matchers-condition")
	return ""
}

// maxUnindexed is the most patterns one regex matcher may hold when none of
// its literals is known: it is read whole, every pattern, on every answer.
const maxUnindexed = 16

// readWhole says a regex matcher of the unit would read the whole page on
// every answer: no literal prefilters it, the regular expression starts with no
// literal the engine can skip to, and nothing else in an "and" unit holds back
// its turn. The reason, or "".
func readWhole(u *detect.Unit) string {
	held := false // an indexed matcher of an "and" unit runs before it
	for _, m := range u.Matchers {
		if u.And && m.Type != "status" && len(m.Lits) > 0 {
			held = true
		}
	}
	if held {
		return ""
	}
	for _, m := range u.Matchers {
		if m.Type != "regex" || m.Neg || len(m.Lits) > 0 {
			continue
		}
		for _, v := range m.Vals {
			if re, err := regexp.Compile(regexSource(v, m.CI)); err == nil {
				if p, _ := re.LiteralPrefix(); p == "" {
					return "a pattern with no literal to prefilter it or to start from: it would read the whole page on every answer"
				}
			}
		}
	}
	return ""
}

func regexSource(v string, ci bool) string {
	if ci {
		return "(?i)" + v
	}
	return v
}

// readsBody says one matcher of the unit reads the body or the whole response.
func readsBody(u *detect.Unit) bool {
	for _, m := range u.Matchers {
		switch {
		case m.Type == "status":
		case m.Type == "dsl":
			for _, v := range m.Vals {
				if strings.Contains(v, "body") || strings.Contains(v, "response") {
					return true
				}
			}
		case m.Part == "" || m.Part == "response":
			return true
		}
	}
	return false
}

// compileRoot reads the tree under src and makes the root pack of it.
func compileRoot(src string) (*rootResult, error) {
	var files []string
	for _, d := range packDirs {
		err := filepath.WalkDir(filepath.Join(src, d), func(p string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() && strings.HasSuffix(p, ".yaml") {
				files = append(files, p)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	res := &rootResult{data: detect.Data{Version: 1}}
	type unit struct {
		u    detect.Unit
		kind string
	}
	var units []unit
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var t template
		var head map[string]any
		if yaml.Unmarshal(raw, &t) != nil || yaml.Unmarshal(raw, &head) != nil || t.ID == "" {
			continue
		}
		blocks := append(t.HTTP, t.Requests...)
		ok := len(blocks) > 0
		for _, k := range otherProtocols {
			if _, has := head[k]; has {
				ok = false
			}
		}
		for _, b := range blocks {
			ok = ok && rootBlock(b)
		}
		if !ok || t.Flow != nil || t.Self || t.Vars != nil {
			continue
		}
		res.candidates++
		rel, _ := filepath.Rel(src, f)
		var tags string
		if m, _ := head["info"].(map[string]any); m != nil {
			tags = str(m["tags"])
		}
		kind := rootKind(filepath.ToSlash(rel), t.ID, t.Info.Name, tags)
		var one result
		one.data.Skipped = map[string]int{}
		compileFile(&one, raw, rootPrep, func(t *template, u *detect.Unit) string {
			if r := statusOnly(u); r != "" {
				return r
			}
			if !readsBody(u) {
				return "reads only the response headers: a check of the host's posture, not a pattern in the page"
			}
			for _, m := range u.Matchers {
				if m.Type == "regex" && !m.Neg && len(m.Lits) == 0 && len(m.Vals) > maxUnindexed {
					return fmt.Sprintf("%d patterns with no literal to prefilter them: each would read the whole page on every answer", len(m.Vals))
				}
			}
			if why := readWhole(u); why != "" {
				return why
			}
			if c := unsoundPrefilter(u); c != "" {
				return "its literal prefilter rejects a string its own pattern matches"
			}
			u.Product, u.Severity, u.Kind = t.Info.Name, strings.ToLower(t.Info.Severity), kind
			if u.Product == "" {
				u.Product = t.ID
			}
			u.Paths = []string{"/"}
			return ""
		})
		if len(one.data.Units) != len(blocks) {
			why := "no unit compiled"
			var rs []string
			for r := range one.data.Skipped {
				rs = append(rs, r)
			}
			sort.Strings(rs)
			if len(rs) > 0 {
				why = strings.Join(rs, "; ")
			}
			res.left = append(res.left, rootLeft{t.ID, why})
			continue
		}
		for _, u := range one.data.Units {
			units = append(units, unit{u, kind})
		}
	}
	sort.SliceStable(units, func(i, j int) bool {
		a, b := units[i].u, units[j].u
		if x, y := rank(severityOrder, a.Severity), rank(severityOrder, b.Severity); x != y {
			return x < y
		}
		if x, y := rank(rootKinds, a.Kind), rank(rootKinds, b.Kind); x != y {
			return x < y
		}
		return a.ID < b.ID
	})
	seen := map[string]bool{}
	for _, u := range units {
		res.data.Units = append(res.data.Units, u.u)
		if !seen[u.u.ID] {
			seen[u.u.ID] = true
			res.compiled = append(res.compiled, rootEntry{u.u.ID, u.kind})
		}
	}
	sort.SliceStable(res.left, func(i, j int) bool { return res.left[i].id < res.left[j].id })
	return res, nil
}

// rootFiles is every output of a run, by name.
func rootFiles(res *rootResult, tag, commit string) (map[string][]byte, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res.data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	var ids, left strings.Builder
	for _, e := range res.compiled {
		fmt.Fprintf(&ids, "%s\t%s\n", e.id, e.kind)
	}
	for _, l := range res.left {
		fmt.Fprintf(&left, "%s\t%s\n", l.id, l.why)
	}
	return map[string][]byte{
		"templates.json.gz": buf.Bytes(),
		"SOURCE.md":         []byte(rootDoc(res, tag, commit)),
		"ids.tsv":           []byte(ids.String()),
		"left-out.tsv":      []byte(left.String()),
	}, nil
}

func runRoot(src, out, tag, commit string) error {
	res, err := compileRoot(src)
	if err != nil {
		return err
	}
	files, err := rootFiles(res, tag, commit)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for _, name := range rootOutputs {
		if err := os.WriteFile(filepath.Join(out, name), files[name], 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("%d root-only templates: %d compiled (%d requests), %d left out\n", res.candidates, len(res.compiled), len(res.data.Units), len(res.left))
	return nil
}

// runRootCheck compiles src again and compares it with the files in dir; its
// tag and commit are the ones dir/SOURCE.md names. The data is compared inside
// its compression, which follows the Go release that wrote it.
func runRootCheck(src, dir, tag, commit string) error {
	have := map[string][]byte{}
	for _, name := range rootOutputs {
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
	res, err := compileRoot(src)
	if err != nil {
		return err
	}
	want, err := rootFiles(res, tag, commit)
	if err != nil {
		return err
	}
	var bad []string
	for _, name := range rootOutputs {
		if bytes.Equal(have[name], want[name]) {
			continue
		}
		if a, b, ok := inflated(have[name], want[name]); ok && bytes.Equal(a, b) {
			continue
		}
		bad = append(bad, name)
	}
	if len(bad) == 0 {
		fmt.Printf("%s is what detectgen compiles from %s (%s)\n", dir, commit, tag)
		return nil
	}
	if slicesHas(bad, "templates.json.gz") {
		var a, b detect.Data
		if err := unpack(have["templates.json.gz"], &a); err != nil {
			return fmt.Errorf("committed templates.json.gz: %w", err)
		}
		if err := unpack(want["templates.json.gz"], &b); err != nil {
			return err
		}
		for i, l := range diffData(&a, &b) {
			if i == maxLines {
				fmt.Println("  and more")
				break
			}
			fmt.Println(" ", l)
		}
	}
	for _, name := range []string{"SOURCE.md", "ids.tsv", "left-out.tsv"} {
		if slicesHas(bad, name) {
			fmt.Printf("  %s differs:\n", name)
			for _, l := range lineDiff(string(have[name]), string(want[name])) {
				fmt.Println("   ", l)
			}
		}
	}
	return fmt.Errorf("%d file(s) differ from the compiled release: regenerate with `go run ./scripts/detectgen -src DIR -rootpack %s -tag %s -commit %s`",
		len(bad), dir, tag, commit)
}

func rootDoc(res *rootResult, tag, commit string) string {
	var b strings.Builder
	b.WriteString("# Root-page patterns\n\n")
	b.WriteString("`templates.json.gz` is compiled from the MIT-licensed nuclei-templates (`http/exposures` and\n")
	b.WriteString("`http/misconfiguration`, see `../../LICENSE.md`): the templates whose only request is a plain GET of\n")
	b.WriteString("the base URL. They ask nothing of their own: each names a pattern (a token's format, a debug page's\n")
	b.WriteString("words, a listing's title) in the page the run already holds for `/`.\n\n")
	fmt.Fprintf(&b, "- Release tag: %s\n- Commit: %s\n", orNone(tag), orNone(commit))
	fmt.Fprintf(&b, "- Root-only templates: %d\n- Compiled: %d requests from %d templates\n", res.candidates, len(res.data.Units), len(res.compiled))
	fmt.Fprintf(&b, "- Left out: %d templates (left-out.tsv)\n\n", len(res.left))
	kinds := map[string]int{}
	for _, e := range res.compiled {
		kinds[e.kind]++
	}
	b.WriteString("## Kinds\n\n")
	for _, k := range rootKinds {
		if kinds[k] > 0 {
			fmt.Fprintf(&b, "- %s: %d\n", k, kinds[k])
		}
	}
	b.WriteString("\n## Selection\n\n")
	b.WriteString("A template of `http/exposures` or `http/misconfiguration` is root-only when every request it has is a\n")
	b.WriteString("GET with no body and no header of its own, whose only path is the base URL (`{{BaseURL}}` or\n")
	b.WriteString("`{{BaseURL}}/`), with no flow, no variable, no payload and no request of another protocol. It is\n")
	b.WriteString("compiled when every matcher and extractor it has is one the matcher supports (word, regex, status and\n")
	b.WriteString("the expressions the compiler reads), a word or a pattern of the page is needed for a hit, and at\n")
	b.WriteString("least one matcher reads the body (a check of the response headers alone is a check of the host's\n")
	b.WriteString("posture, not a pattern in the page). A template that has extractors and no matcher is compiled as a\n")
	b.WriteString("regex matcher over the same patterns: what it extracts is what it matches. A matcher of more than 16\n")
	b.WriteString("patterns and no literal to prefilter them is left out (one template had 689: 623 ms for a 20 KiB page),\n")
	b.WriteString("and so is a regex that nothing prefilters and that starts with no literal to skip to, when nothing in\n")
	b.WriteString("its template holds back its turn: it would read the whole page on every answer (about 1 ms for each\n")
	b.WriteString("20 KiB). A pattern whose literal\n")
	b.WriteString("prefilter rejects a string its own regular expression matches is left out: the generator draws 30 such\n")
	b.WriteString("strings from each pattern, seeded by the template's id, and looks for one (a search for a\n")
	b.WriteString("counter-example, not a proof). The others are in left-out.tsv, each with its reason.\n\n")
	b.WriteString("## Order\n\n")
	b.WriteString("Units are in the template's severity (critical, high, medium, low, info), then its kind, then its id.\n\n")
	b.WriteString("## Regenerate\n\n```\ngo run ./scripts/detectgen -src DIR -rootpack internal/detect/exposures/root -tag TAG -commit SHA\n")
	b.WriteString("go run ./scripts/detectgen -src DIR -check-rootpack internal/detect/exposures/root\n```\n")
	return b.String()
}
