package hunt

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

// sourceValues are the values a package's source writes where a row's kind,
// label or confidence is set (an assignment, a field of a literal, a
// comparison) and the constants named like a kind or a label, read from the
// source so that a value added there is walked here without an edit.
type sourceValues struct{ kinds, labels, confidences map[string]bool }

func readSource(t *testing.T) sourceValues {
	t.Helper()
	consts := map[string]map[string]string{"verify": {}, "advisory": {}}
	type file struct {
		pkg string
		f   *ast.File
	}
	var files []file
	fset := token.NewFileSet()
	for _, pkg := range []string{"verify", "advisory"} {
		ents, err := os.ReadDir(filepath.Join("..", pkg))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join("..", pkg, e.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file{pkg, f})
		}
	}
	resolve := func(pkg string, x ast.Expr) string {
		switch x := x.(type) {
		case *ast.BasicLit:
			v, _ := strconv.Unquote(x.Value)
			return v
		case *ast.Ident:
			return consts[pkg][x.Name]
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				return consts[id.Name][x.Sel.Name]
			}
		}
		return ""
	}
	// Constants first, advisory's before verify's (which names them).
	for _, pkg := range []string{"advisory", "verify"} {
		for _, fl := range files {
			if fl.pkg != pkg {
				continue
			}
			for _, d := range fl.f.Decls {
				if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.CONST {
					for _, sp := range gd.Specs {
						vs := sp.(*ast.ValueSpec)
						for i, n := range vs.Names {
							if i < len(vs.Values) {
								consts[pkg][n.Name] = resolve(pkg, vs.Values[i])
							}
						}
					}
				}
			}
		}
	}
	out := sourceValues{kinds: map[string]bool{}, labels: map[string]bool{}, confidences: map[string]bool{}}
	put := func(field string, v string) {
		if v == "" {
			return
		}
		switch field {
		case "Kind":
			out.kinds[v] = true
		case "Label":
			out.labels[v] = true
		}
	}
	for _, fl := range files {
		for name, v := range consts[fl.pkg] {
			switch {
			case fl.pkg == "verify" && strings.HasPrefix(name, "Kind"):
				put("Kind", v)
			case fl.pkg == "advisory" && (strings.HasPrefix(name, "Label") || strings.HasPrefix(name, "Word")):
				put("Label", v)
			}
		}
		ast.Inspect(fl.f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && i < len(n.Rhs) && fl.pkg == "verify" {
						put(sel.Sel.Name, resolve(fl.pkg, n.Rhs[i]))
					}
				}
			case *ast.KeyValueExpr:
				if id, ok := n.Key.(*ast.Ident); ok && fl.pkg == "verify" {
					put(id.Name, resolve(fl.pkg, n.Value))
				}
			case *ast.BinaryExpr:
				for _, side := range [][2]ast.Expr{{n.X, n.Y}, {n.Y, n.X}} {
					name := ""
					switch x := side[0].(type) {
					case *ast.Ident:
						name = x.Name
					case *ast.SelectorExpr:
						name = x.Sel.Name
					}
					if strings.EqualFold(name, "confidence") {
						if v := resolve(fl.pkg, side[1]); v != "" {
							out.confidences[v] = true
						}
					}
				}
			}
			return true
		})
	}
	// The command writes proved, where it holds a control; verify names it.
	put("Label", consts["verify"]["Proved"])
	if !out.kinds[verify.KindUnauthenticatedRead] || !out.labels[verify.Observed] || !out.confidences[advisory.Observed] {
		t.Fatalf("the source read found kinds %v, labels %v, confidences %v: the reader is broken", out.kinds, out.labels, out.confidences)
	}
	return out
}

func sorted(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Every kind and label the verify package writes, and every label an advisory
// record has, is read from the source; each has a ceiling, a kind has a row of
// its own (so a new kind is rated on purpose, not by the label's fallback), and
// no severity the code ranks one with, an advisory match or a login is above it.
func TestEveryVerifyKindAndLabelHasACeiling(t *testing.T) {
	src := readSource(t)
	kinds, labels := sorted(src.kinds), sorted(src.labels)
	for _, k := range kinds {
		if _, ok := ceilings["proved"][k]; !ok {
			t.Errorf("kind %q has no row of its own in the table: list it in internal/hunt/severity.go", k)
		}
	}
	for _, l := range labels {
		if l == advisory.LabelNotAffected || l == advisory.LabelAffected {
			continue // stored names: Word gives the label a user reads; not affected is no row
		}
		if _, ok := ceilings[l]; !ok {
			t.Errorf("label %q has no row in the table", l)
		}
		for _, k := range kinds {
			if _, ok := Ceiling(l, k); !ok {
				t.Errorf("no ceiling for label %q, kind %q", l, k)
			}
			if sev := verify.SeverityOf(verify.Result{Kind: k, Label: l}); Above(l, k, sev) {
				t.Errorf("verify ranks %s %s at %s, above its ceiling", l, k, sev)
			}
		}
	}
	for _, l := range Labels() {
		if _, ok := Ceiling(l, "a kind no row names"); !ok {
			t.Errorf("label %q has no ceiling for an unlisted kind", l)
		}
	}
	for _, lg := range verify.TCPLogins() {
		if lg.Severity != "" && Above(verify.Proved, verify.KindDefaultLogin, lg.Severity) {
			t.Errorf("login %s ranks %s, above its ceiling", lg.ID, lg.Severity)
		}
	}
	// An advisory lead of every stored label and confidence the code tells apart.
	for _, l := range labels {
		for _, c := range append(sorted(src.confidences), "") {
			for _, req := range []string{"", "GET /version"} {
				lead := advisory.Lead{Label: l, Confidence: c, Advisories: make([]advisory.Ref, 2)}
				r, ok := verify.AdvisoryResult(lead, req)
				if !ok {
					if l != advisory.LabelNotAffected {
						t.Errorf("advisory label %q, confidence %q gives no row", l, c)
					}
					continue
				}
				if _, known := Ceiling(r.Label, r.Kind); !known || Above(r.Label, r.Kind, r.Severity) {
					t.Errorf("advisory label %q, confidence %q prints %s %s at %s: no ceiling, or above it", l, c, r.Label, r.Kind, r.Severity)
				}
			}
		}
	}
}

// The ceilings the issue states, and that a result's own severity never
// exceeds its ceiling.
func TestCeilingsHoldTheStatedRules(t *testing.T) {
	src := readSource(t)
	kinds := append(sorted(src.kinds), "software-version", "no such kind")
	for _, kind := range kinds {
		for _, l := range []string{verify.VersionOnly, verify.Conditional} {
			if c, _ := Ceiling(l, kind); severityOrder[c] > severityOrder["medium"] {
				t.Errorf("%s %s may carry %s, above medium", l, kind, c)
			}
		}
		for _, l := range []string{"observed-dangling", "observed-certificate"} {
			if c, _ := Ceiling(l, kind); severityOrder[c] > severityOrder["low"] {
				t.Errorf("%s %s may carry %s, above low", l, kind, c)
			}
		}
		// One answer ranks what it shows as a compared one does; a kind
		// proved has no row for is never above low.
		c, _ := Ceiling("observed", kind)
		if p, ok := ceilings["proved"][kind]; ok && c != p {
			t.Errorf("observed %s may carry %s, proved %s", kind, c, p)
		} else if !ok && severityOrder[c] > severityOrder["low"] {
			t.Errorf("observed %s may carry %s, above low", kind, c)
		}
	}
}

func TestCapLowersAboveTheCeilingOnly(t *testing.T) {
	for _, c := range []struct{ label, kind, in, want string }{
		{"proved", "unauthenticated-read", "high", "medium"},
		{"proved", "unauthenticated-read", "info", "info"},
		{"proved", "default-login", "critical", "critical"},
		{"version-only", "software-version", "critical", "medium"},
		{"conditional", "advisory-precondition", "high", "medium"},
		{"observed", "software-version", "medium", "low"},
		{"handshake", "unauthenticated-handshake", "low", "info"},
		{"unknown-label", "x", "critical", "critical"},
		{"proved", "unauthenticated-read", "unranked", "unranked"},
	} {
		if got := Cap(c.label, c.kind, c.in); got != c.want {
			t.Errorf("Cap(%s, %s, %s) = %s, want %s", c.label, c.kind, c.in, got, c.want)
		}
	}
}

// A row of one read says what the read left untested; a row compared with a
// control (proved) says nothing of the kind.
func TestOneReadSaysWhatWasNotTested(t *testing.T) {
	for _, c := range []struct{ label, kind string }{
		{"observed", "unauthenticated-read"}, {"observed", "advisory-precondition"}, {"handshake", "unauthenticated-handshake"},
		{"version-read", "advisory-precondition"}, {"version-only", "software-version"}, {"conditional", "advisory-precondition"}, {"observed", "x"},
	} {
		if NotTested(c.label, c.kind) == "" {
			t.Errorf("%s %s: a row of one read says nothing of what it did not test", c.label, c.kind)
		}
	}
	for _, c := range []struct{ label, kind string }{{"proved", "default-login"}, {"proved", "unauthenticated-read"}, {"proved", "cross-role-access"}, {"lead", "hint"},
		{"proved", "sql-error"}, {"proved", "debug-page"}, {"proved", "directory-listing"}, {"proved", "graphql-schema"}, {"proved", "error-disclosure"}, {"proved", "exposed-file"}, {"proved", "secret"}} {
		if n := NotTested(c.label, c.kind); n != "" {
			t.Errorf("%s %s: %q", c.label, c.kind, n)
		}
	}
}

// A secret row takes its severity through the table: a key of a known format
// is a proved finding capped at high, a guess from a name is a lead at info.
func TestSecretRowsTakeTheirSeverityThroughTheCeiling(t *testing.T) {
	rows := Build(Input{DB: "w.db", Now: now, Since: 7 * 24 * time.Hour, Secrets: []Secret{
		{Kind: "aws-key", Severity: "critical", Where: "https://a.test/a.js", Known: true},
		{Kind: "generic-secret", Severity: "medium", Where: "https://a.test/b.js", Name: "token", Entropy: 3.5},
	}})
	got := map[string]string{}
	for _, r := range rows {
		got[r.Key] = r.Reasons[0].Detail
	}
	if d := got["https://a.test/a.js"]; !strings.Contains(d, "aws-key (high)") {
		t.Errorf("known key: %q, want high", d)
	}
	if d := got["https://a.test/b.js"]; !strings.Contains(d, "generic-secret (info)") {
		t.Errorf("guess from a name: %q, want info", d)
	}
}
