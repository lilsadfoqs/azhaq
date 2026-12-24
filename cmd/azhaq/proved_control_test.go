package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

// provedProducers is every function that writes the label proved, each with a
// real row of it on a 127.0.0.1 stand-in, which must hold its control. A new
// producer fails the first test until it is listed here with such a row.
var provedProducers = map[string]func(*testing.T) []findingRecord{
	// The gate the findings records take their label from.
	"cmd/azhaq/findings.go:provedIf":                 nil,
	"cmd/azhaq/findings_exposure.go:exposureRecords": provedExposureRows,
	"cmd/azhaq/findings_proof.go:pathRecord":         provedPathRows,
	"cmd/azhaq/findings_roles.go:roleRecord":         provedRoleRows,
	"cmd/azhaq/verifylogins.go:loginsStage":          provedLoginRows,
}

func TestEveryProducerOfProvedIsListed(t *testing.T) {
	found := provedWrites(t)
	for _, f := range found {
		if _, ok := provedProducers[f]; !ok {
			t.Errorf("%s gives a row the label proved and is not in provedProducers: compare the row with a control and list it with a real row, or label it observed", f)
		}
	}
	for f := range provedProducers {
		if !slices.Contains(found, f) {
			t.Errorf("provedProducers lists %s, which no longer writes the label proved: drop it", f)
		}
	}
}

func TestEveryProducerOfProvedStoresItsControl(t *testing.T) {
	for name, rows := range provedProducers {
		if rows == nil {
			continue
		}
		t.Run(name, func(t *testing.T) {
			proved := 0
			for _, r := range rows(t) {
				if r.Label != verify.Proved {
					continue
				}
				proved++
				if r.Proof == nil || !r.Proof.Control.Complete() {
					t.Errorf("a proved row with no stored control (request, answer and difference): %+v proof %+v", r, r.Proof)
				}
			}
			if proved == 0 {
				t.Error("the stand-in gave no proved row, so nothing was checked")
			}
		})
	}
}

// The gate gives proved only for a control that names all three parts.
func TestProvedIfAsksForAWholeControl(t *testing.T) {
	for _, p := range []*proof.Proof{nil, {}, {Control: &proof.Control{Request: "GET /x", Answer: "404"}}} {
		if l := provedIf(p); l != verify.Observed {
			t.Errorf("%+v is labelled %s", p, l)
		}
	}
	if l := provedIf(&proof.Proof{Control: &proof.Control{Request: "r", Answer: "a", Difference: "d"}}); l != verify.Proved {
		t.Errorf("a whole control is labelled %s", l)
	}
}

// provedWrites are the functions, as file:name, that hold the label proved
// anywhere but where a label is only read (a comparison, a case, a list, a
// table, a ceiling lookup) or a call of provedIf.
func provedWrites(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..")
	found := map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "engine", "store"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			for _, decl := range f.Decls {
				name := "(package)"
				if fd, ok := decl.(*ast.FuncDecl); ok {
					name = fd.Name.Name
				}
				if writesProved(f.Name.Name, decl) {
					found[filepath.ToSlash(rel)+":"+name] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	for f := range found {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// otherProved are constants that hold the same word on another scale: how
// sure an owner is (confidence) and what a verification step found
// (write_verification). Neither may be given to a label.
var otherProved = map[string]bool{"confProved": true, "verifyProved": true}

func writesProved(pkg string, decl ast.Decl) bool {
	if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.CONST {
		return false
	}
	writes := false
	var stack []ast.Node
	ast.Inspect(decl, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		var parent ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "provedIf" {
				writes = true
			}
		case *ast.KeyValueExpr:
			if k, ok := x.Key.(*ast.Ident); ok && k.Name == "Label" && namesOtherProved(x.Value) {
				writes = true
			}
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "Label" && i < len(x.Rhs) && namesOtherProved(x.Rhs[i]) {
					writes = true
				}
			}
		}
		if e, ok := n.(ast.Expr); ok && isProved(pkg, e) {
			if !onlyRead(parent, e) {
				writes = true
			}
			return false // the constant's own name is not a second use
		}
		stack = append(stack, n)
		return true
	})
	return writes
}

func namesOtherProved(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && otherProved[id.Name]
}

// isProved says e is the word as a literal, or the label's constant.
func isProved(pkg string, e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		v, err := strconv.Unquote(x.Value)
		return err == nil && v == "proved"
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		return ok && id.Name == "verify" && x.Sel.Name == "Proved"
	case *ast.Ident:
		return pkg == "verify" && x.Name == "Proved"
	}
	return false
}

func onlyRead(parent ast.Node, e ast.Expr) bool {
	switch p := parent.(type) {
	case *ast.BinaryExpr:
		return p.Op == token.EQL || p.Op == token.NEQ
	case *ast.CaseClause, *ast.CompositeLit:
		return true
	case *ast.IndexExpr:
		return p.Index == e
	case *ast.KeyValueExpr:
		k, ok := p.Key.(*ast.Ident)
		return p.Key == e || ok && strings.EqualFold(k.Name, "confidence")
	case *ast.CallExpr:
		s, ok := p.Fun.(*ast.SelectorExpr)
		return ok && (s.Sel.Name == "Cap" || s.Sel.Name == "Ceiling")
	}
	return false
}

func findingsOf(t *testing.T, db string) []findingRecord {
	t.Helper()
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	return buildFindings(g).Findings
}

// A sign-in compared with a request with no credential and one with a random
// wrong pair.
func provedLoginRows(t *testing.T) []findingRecord {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := brokerFixture(t, "admin", "admin", true)
	db := filepath.Join(t.TempDir(), "w.db")
	runLogins(t, fx, db, "-verify-logins")
	f := loginFindingOf(t, db, "default-login")
	if c := f.Proof.Control; c == nil || !strings.Contains(c.Answer, "no credential: 401; wrong pair: 401") || !strings.Contains(c.Difference, "200") {
		t.Errorf("control %+v", c)
	}
	return []findingRecord{f}
}

// The path checks' findings, against the path that cannot exist that the run
// asked beside each.
func provedPathRows(t *testing.T) []findingRecord {
	egress.Reset()
	t.Cleanup(egress.Reset)
	db, srv := runPathFixture(t)
	rows := findingsOf(t, db)
	for _, r := range rows {
		if r.URL == srv.URL+"/.env" {
			if c := r.Proof.Control; c == nil || !strings.Contains(c.Request, "a path that cannot exist") || !strings.HasPrefix(c.Answer, "200, ") {
				t.Errorf("/.env control %+v", c)
			}
		}
	}
	return rows
}

// A file of the exposure pack, against the path that cannot exist.
func provedExposureRows(t *testing.T) []findingRecord {
	egress.Reset()
	t.Cleanup(egress.Reset)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>Acme</title><body>welcome</body></html>"))
		case "/.my.cnf":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("[client]\nuser=root\npassword=Sup3rS3cretPw\nhost=localhost\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	db := filepath.Join(t.TempDir(), "w.db")
	_, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-allow", "127.0.0.1", "-db", db, "-json", "-depth", "0", "-no-tech", "-no-favicon", "-sources", "none"})
	})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	var out []findingRecord
	for _, r := range findingsOf(t, db) {
		if strings.Contains(r.Evidence, "mysql-config-exposure") {
			if c := r.Proof.Control; c == nil || !strings.HasPrefix(c.Answer, "404, ") {
				t.Errorf("control %+v", c)
			}
			out = append(out, r)
		}
	}
	return out
}

// A cross-role read against a made-up identifier, one against the owner's
// answer, and a write against the object read before it. A verdict the run
// kept nothing to compare with is observed.
func provedRoleRows(t *testing.T) []findingRecord {
	u := "https://shop.example.com:8443/rest/basket/4711"
	body := `{"id":4711,"owner":"carol"}`
	row := roleRow{URL: u, Owner: "alice", Readers: []string{"bob"}, Verdict: verdictCross, Confidence: confProved}
	dir := evidenceDir(t, evRow(t, row,
		ans("alice", "answer", u, 200, body, "curl -sS -i '"+u+"'"),
		ans("bob", "answer", u, 200, body, "curl -sS -i '"+u+"'"),
		ans("bob", "control", "https://shop.example.com:8443/rest/basket/0", 404, `{"error":"not found"}`, "curl -sS -i 'https://shop.example.com:8443/rest/basket/0'")))
	asRoleRow := func(row roleRow) hunt.RoleRow {
		raw, _ := json.Marshal(row)
		var hr hunt.RoleRow
		if err := json.Unmarshal(raw, &hr); err != nil {
			t.Fatal(err)
		}
		return hr
	}
	made := asRoleRow(row)
	made.Dir = dir
	out := roleFindings([]hunt.RoleRow{made}, "azhaq roles")
	if len(out) != 1 || out[0].Proof.Control == nil || !strings.Contains(out[0].Proof.Control.Request, "basket/0") {
		t.Errorf("against the made-up identifier: %+v", out)
	}

	// No evidence directory: the reader's answer beside the owner's.
	row.Answers = map[string]answer{"alice": {Status: 200, Length: 27, Hash: "h"}, "bob": {Status: 200, Length: 27, Hash: "h"}}
	row.ComparedWith = readComparison(row)
	read := roleFindings([]hunt.RoleRow{asRoleRow(row)}, "azhaq roles")
	if len(read) != 1 || read[0].Proof.Control == nil || !strings.Contains(read[0].Proof.Control.Request, "as alice, the owner") {
		t.Errorf("against the owner's answer: %+v", read)
	}

	// One role answered and nothing before a write: nothing to compare with.
	alone := row
	alone.Answers = map[string]answer{"bob": {Status: 200, Length: 27, Hash: "h"}}
	alone.ComparedWith = readComparison(alone)
	if got := roleFindings([]hunt.RoleRow{asRoleRow(alone)}, "azhaq roles"); len(got) != 1 || got[0].Label != verify.Observed {
		t.Errorf("one answer: %+v", got)
	}

	out = append(out, read...)
	return append(out, roleFindings([]hunt.RoleRow{asRoleRow(writeRow(t))}, "azhaq roles")...)
}

// writeRow is a replayed cross write the owner's object read back.
func writeRow(t *testing.T) roleRow {
	note := "hi"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("A") == "" {
			w.WriteHeader(401)
			return
		}
		if r.Method != http.MethodGet {
			var m map[string]any
			b, _ := io.ReadAll(r.Body)
			if json.Unmarshal(b, &m) == nil {
				if s, ok := m["note"].(string); ok {
					note = s
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":3,"owner":"alice","note":"` + note + `"}`))
	}))
	t.Cleanup(srv.Close)
	h := func(v string) http.Header { x := http.Header{}; x.Set("A", v); return x }
	roles := []role{{name: "anon"}, {name: "alice", headers: []string{"A: 1"}, session: h("1")}, {name: "bob", headers: []string{"A: 2"}, session: h("2")}}
	u := srv.URL + "/api/items/3"
	before, _ := readAnswer(200, []byte(`{"id":3,"owner":"alice","note":"hi"}`), "application/json")
	put := writeReq{owner: "alice", method: "PUT", url: u, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"note":"pwned"}`), status: 200, from: "alice.har"}
	rows, _, err := replayWrites(roles, []writeReq{put}, map[string]map[string]answer{"alice": {u: before}}, map[string]bool{"127.0.0.1": true}, 0, 100, false)
	if err != nil || len(rows) != 1 || rows[0].Verdict != verdictWriteCross {
		t.Fatalf("rows %+v err %v", rows, err)
	}
	if c := rows[0].ComparedWith; !c.Complete() || !strings.Contains(c.Request, "before bob's PUT") {
		t.Errorf("compared_with %+v", c)
	}
	rows[0].Confidence = confProved
	return rows[0]
}
