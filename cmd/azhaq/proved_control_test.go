package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// provedProducers lists every source file that writes the label proved on a
// row, with each kind of row it writes. "stored" says the row keeps the
// control it was compared with in proof.control; "open" says it does not
// yet, and why: a row of such a
// producer is a single answer, and the rule says a single answer is never
// proved. The list is the contract: a new producer must be added here, with
// its control, or the test fails.
var provedProducers = map[string][]string{
	"cmd/azhaq/verifylogins.go": {
		"stored: a web sign-in against a request with no credential and one with a random wrong pair (internal/verify/logins.go)",
		"open: the TCP sign-ins (MySQL empty user, FTP anonymous) are one answer each",
	},
	"cmd/azhaq/findings_roles.go": {"stored: the object read by a role other than its owner, against a made-up identifier on the same route " +
		"(when the roles run kept that control)"},

	"internal/verify/reads_tcp.go":   {"open: a protocol's own info or hello answer, one request, no comparison"},
	"internal/verify/reads_wire.go":  {"open: a protocol's own info or hello answer, one request, no comparison"},
	"internal/verify/verify.go":      {"open: one read, or two on one connection, no comparison; an advisory's own read"},
	"cmd/azhaq/verify.go":            {"open: the advisory read, one request"},
	"cmd/azhaq/findings_web.go":      {"open: SQL error text, a debug page, a listing, an API route in one answer"},
	"cmd/azhaq/findings_proof.go":    {"open: a path check's answer, a key of a known format, a name the service's own page claims"},
	"cmd/azhaq/findings_trace.go":    {"open: a stack trace in one answer"},
	"cmd/azhaq/findings_exposure.go": {"open: a file the exposure pack's matcher held on"},
}

var provedWrite = regexp.MustCompile(`Label:\s*(verify\.)?Proved\b|Label\s*=\s*(verify\.)?Proved\b|Label,[^=\n]*=\s*Proved\b|Label[^\n=]*=[^\n=]*"proved"|Label:\s*"proved"`)

// Every file that writes the label proved is listed in provedProducers, and
// every listed file still does: a producer cannot be added or dropped without
// saying whether its rows keep a control.
func TestEveryProducerOfProvedIsListed(t *testing.T) {
	found := map[string]bool{}
	for _, dir := range []string{"cmd/azhaq", "internal"} {
		_ = filepath.Walk(filepath.Join("..", "..", dir), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, _ := os.ReadFile(path)
			if provedWrite.Match(raw) {
				found[filepath.ToSlash(strings.TrimPrefix(path, "../../"))] = true
			}
			return nil
		})
	}
	var names []string
	for f := range found {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		if _, ok := provedProducers[f]; !ok {
			t.Errorf("%s writes the label proved and is not in provedProducers: say whether its rows keep a control", f)
		}
	}
	for f, hows := range provedProducers {
		if !found[f] {
			t.Errorf("provedProducers lists %s, which no longer writes the label proved: drop it", f)
		}
		for _, how := range hows {
			if !strings.HasPrefix(how, "stored:") && !strings.HasPrefix(how, "open:") {
				t.Errorf("%s: %q starts with neither stored: nor open:", f, how)
			}
		}
	}
}

func completeControl(t *testing.T, what string, p *proof.Proof) {
	t.Helper()
	if p == nil || !p.Control.Complete() {
		t.Errorf("%s: a proved row with no stored control (request, answer and difference): %+v", what, p)
	}
}

// A sign-in proved against two controls stores them, in the stored result and
// in the findings record.
func TestProvedDefaultLoginStoresItsControls(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := brokerFixture(t, "admin", "admin", true)
	db := filepath.Join(t.TempDir(), "w.db")
	runLogins(t, fx, db, "-verify-logins")
	f := loginFindingOf(t, db, "default-login")
	if f.Label != "proved" {
		t.Fatalf("label %q", f.Label)
	}
	completeControl(t, "default-login", f.Proof)
	if c := f.Proof.Control; !strings.Contains(c.Answer, "no credential: 401; wrong pair: 401") || !strings.Contains(c.Difference, "200") {
		t.Errorf("control %+v", c)
	}
}

// A cross-role verdict proved against the made-up identifier a roles run
// asked on the same route stores it.
func TestProvedCrossRoleRowStoresItsControl(t *testing.T) {
	u := "https://shop.example.test:8443/rest/basket/4711"
	body := `{"id":4711,"owner":"carol"}`
	row := roleRow{URL: u, Owner: "alice", Readers: []string{"bob"}, Verdict: verdictCross, Confidence: confProved}
	dir := evidenceDir(t, evRow(t, row,
		ans("alice", "answer", u, 200, body, "curl -sS -i '"+u+"'"),
		ans("bob", "answer", u, 200, body, "curl -sS -i '"+u+"'"),
		ans("bob", "control", "https://shop.example.test:8443/rest/basket/0", 404, `{"error":"not found"}`, "curl -sS -i 'https://shop.example.test:8443/rest/basket/0'")))
	raw, _ := json.Marshal(row)
	var hr hunt.RoleRow
	if err := json.Unmarshal(raw, &hr); err != nil {
		t.Fatal(err)
	}
	hr.Dir = dir
	var proved int
	for _, r := range roleFindings([]hunt.RoleRow{hr}, "azhaq roles") {
		if r.Label == "proved" {
			proved++
			completeControl(t, "cross-role-access", r.Proof)
			if c := r.Proof.Control; !strings.Contains(c.Request, "basket/0") || !strings.Contains(c.Difference, "answered 404") {
				t.Errorf("control %+v", c)
			}
		}
	}
	if proved != 1 {
		t.Errorf("%d proved rows, want 1", proved)
	}
}
