package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// closedPortList is a -ports list of n ports from `from` up that nothing
// listens on at 127.0.0.1 now: each was dialed and refused. A test that asks
// many ports for their count or their pace asks these, not a named range of
// this machine's own ports.
func closedPortList(t *testing.T, from, n int) string {
	t.Helper()
	var closed []int
	for p := from; p <= 65535 && len(closed) < n; p++ {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), time.Second)
		if err != nil {
			closed = append(closed, p)
			continue
		}
		c.Close()
	}
	if len(closed) < n {
		t.Skipf("%d closed ports from %d on 127.0.0.1 wanted, %d found", n, from, len(closed))
	}
	return portscan.Compact(closed)
}

// TestNoTestScansANamedPortListOfThisMachine keeps a test from asking the
// ports of the machine it runs on. A named list (top-100, a range) of 127.0.0.1
// reaches whatever listens there: a print service that accepts and does not
// answer fails a run that CI, with nothing on those ports, never sees. A test
// gives the ports listeners it starts and ports it has seen closed (closedPort,
// closedPortList).
//
// The rule, read from the package's _test.go sources, one function at a time.
// A function is flagged when it has all three:
//   - a command that really connects: a string "run", "ports", "probe", "hunt",
//     "resume", "quickstart", "watch", "worker", "dirs" or "azhaq_ports" in an
//     argument list, or a call of the matching cmdX function. A list that
//     holds "plan", and a call of a plan helper (planCost, planOf), send
//     nothing and do not count;
//   - a named port list as the value of -p, -ports, -port, -pu or -ports-udp
//     (or "ports": in a tool call), outside such a plan list: top, top-N, full,
//     default, all, or a range A-B (also "%d-%d" of a Sprintf), alone or in a
//     comma list ("top-100,"+port);
//   - a loopback target: a literal with 127., localhost or ::1, or a test
//     server's .URL or .Listener.
//
// A flagged function must be in namedPortsAllowed as "file:Func", with the
// reason it sends nothing to this machine's ports or cannot ask a list of its
// own. What the rule does not see: a spec built by other means than a literal, a
// Sprintf or a variable assigned one, a default list (no -ports at all) and a
// command run through a helper that holds the word.
var namedPortsAllowed = map[string]string{
	// Sends nothing: the command is a script that records its arguments.
	"regress_cmd_test.go:TestRegressSAF09MCPPortsHonourTheBudget": "a stand-in binary runs, not azhaq",
	// The claim is the named list itself; no seam replaces the dialer, so these ask
	// this machine's ports. None asserts on what answers there (the notes and
	// counts follow from the list), and none starts the web stage.
	"ports_leftout_test.go:TestNarrowPortSetNamesTheServicePortsLeftOut":             "asserts the note a named set (top-1000) leaves out",
	"ports_nextpass_test.go:TestTopListScanNamesTheCatalogPortsItLeftOut":            "asserts the next pass a named set (top-1000) leaves out",
	"port_pace_test.go:TestADefaultScanAsksANamedAddressOfTheRangeOnce":              "asserts the passes of the default list; counts allow answers of the machine",
	"run_default_ports_test.go:TestPortsDefaultGoesOnToEveryPortOfAHostThatAnswered": "asserts the default list on 127.55.9.x, minus what answers there (-ep)",
}

var (
	connectingCmd = map[string]bool{"run": true, "ports": true, "probe": true, "hunt": true, "resume": true,
		"quickstart": true, "watch": true, "worker": true, "dirs": true, "azhaq_ports": true}
	connectingCall = map[string]bool{"cmdRun": true, "cmdPorts": true, "cmdProbe": true, "cmdHunt": true,
		"cmdResume": true, "cmdQuickstart": true, "cmdWatch": true, "cmdWorker": true, "cmdDirs": true}
	portsFlag   = map[string]bool{"-p": true, "-ports": true, "-port": true, "-pu": true, "-ports-udp": true}
	namedToken  = regexp.MustCompile(`^(top(-\d+)?|full|default|all|(\d+|%d)-(\d+|%d))$`)
	loopbackLit = regexp.MustCompile(`127\.|localhost|::1`)
)

// leadLit is the string literal at the start of an expression such as
// "top-100,"+port, or "" when it does not start with one.
func leadLit(e ast.Expr) string {
	for {
		b, ok := e.(*ast.BinaryExpr)
		if !ok {
			break
		}
		e = b.X
	}
	if l, ok := e.(*ast.BasicLit); ok && l.Kind == token.STRING {
		s, _ := strconv.Unquote(l.Value)
		return s
	}
	return ""
}

// valueLits are the string literals a port value is made of: its own, those
// joined with +, a Sprintf format, and those of a variable of the function
// that was assigned it.
func valueLits(e ast.Expr, vars map[string][]ast.Expr) (out []string) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, _ := strconv.Unquote(x.Value)
			out = append(out, s)
		}
	case *ast.BinaryExpr:
		out = append(valueLits(x.X, vars), valueLits(x.Y, vars)...)
	case *ast.ParenExpr:
		out = valueLits(x.X, vars)
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" {
			for _, a := range x.Args {
				out = append(out, valueLits(a, vars)...)
			}
		}
	case *ast.Ident:
		for _, v := range vars[x.Name] {
			out = append(out, valueLits(v, nil)...)
		}
	}
	return out
}

func namedList(specs ...string) bool {
	for _, spec := range specs {
		for _, tok := range strings.Split(spec, ",") {
			if namedToken.MatchString(strings.TrimSpace(tok)) {
				return true
			}
		}
	}
	return false
}

// holdsPlan says whether an argument list names the plan command.
func holdsPlan(xs []ast.Expr) bool {
	for _, x := range xs {
		if leadLit(x) == "plan" {
			return true
		}
	}
	return false
}

// namedPortUses says what a test function does: whether it connects, which
// named lists it gives, and whether it aims at a loopback address.
func namedPortUses(fn *ast.FuncDecl) (connects bool, lists []string, loopback bool) {
	vars := map[string][]ast.Expr{}
	ast.Inspect(fn, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
			for i, l := range a.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					vars[id.Name] = append(vars[id.Name], a.Rhs[i])
				}
			}
		}
		return true
	})
	// list reads one argument list: the command it names and the named ports it gives.
	list := func(xs []ast.Expr) {
		if holdsPlan(xs) {
			return
		}
		for i, x := range xs {
			if connectingCmd[leadLit(x)] {
				connects = true
			}
			if i+1 < len(xs) && portsFlag[leadLit(x)] {
				if v := valueLits(xs[i+1], vars); namedList(v...) {
					lists = append(lists, strings.Join(v, ""))
				}
			}
			if kv, ok := x.(*ast.KeyValueExpr); ok && leadLit(kv.Key) == "ports" && namedList(leadLit(kv.Value)) {
				lists = append(lists, leadLit(kv.Value))
			}
		}
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s, _ := strconv.Unquote(x.Value)
				if loopbackLit.MatchString(s) {
					loopback = true
				}
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "URL" || x.Sel.Name == "Listener" {
				loopback = true
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok {
				if connectingCall[id.Name] {
					connects = true
				}
				if strings.HasPrefix(id.Name, "plan") {
					return false
				}
			}
			list(x.Args)
		case *ast.CompositeLit:
			list(x.Elts)
		}
		return true
	})
	return
}

func TestNoTestScansANamedPortListOfThisMachine(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	flagged := map[string]bool{}
	var found []string
	for _, f := range files {
		if f == "tests_own_ports_test.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			connects, lists, loop := namedPortUses(fn)
			if !connects || len(lists) == 0 || !loop {
				continue
			}
			key := f + ":" + fn.Name.Name
			flagged[key] = true
			if _, ok := namedPortsAllowed[key]; !ok {
				found = append(found, key+" gives "+strings.Join(lists, ", "))
			}
		}
	}
	sort.Strings(found)
	for _, f := range found {
		t.Errorf("%s: give the ports a list the test controls (the listeners it starts and ports it has seen closed), or allow it with a reason", f)
	}
	for k := range namedPortsAllowed {
		if !flagged[k] {
			t.Errorf("%s is allowed but the check no longer flags it: drop it from the list", k)
		}
	}
}
