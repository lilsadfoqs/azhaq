package detect

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

func wWord(v string) Matcher   { return Matcher{Type: "word", Vals: []string{v}} }
func wStatus(n ...int) Matcher { return Matcher{Type: "status", Status: n} }

func TestWeakClassifier(t *testing.T) {
	mitel := Unit{ID: "mitel-version-detect", Product: "Mitel MiCollab Unified Communications Server (UCS)", Paths: []string{"/ucs/micollab/version.json"}, And: true,
		Matchers: []Matcher{{Type: "dsl", And: true, Vals: []string{"status_code == 200", `contains(body, "{\"version\":")`}}}}
	cases := []struct {
		name string
		u    Unit
		weak bool
	}{
		{"generic literal on a generic path", Unit{Product: "Acme", Paths: []string{"/status"}, Matchers: []Matcher{wWord(`"status":"ok"`)}}, true},
		{"the same with a 200 beside it", Unit{Product: "Acme", Paths: []string{"/status"}, And: true, Matchers: []Matcher{wWord(`"status":"ok"`), wStatus(200)}}, true},
		{"mitel: the path names the product", mitel, false},
		{"the literal names the product", Unit{Product: "Acme Control", Paths: []string{"/status"}, Matchers: []Matcher{wWord("Acme")}}, false},
		{"long literal", Unit{Product: "Acme", Paths: []string{"/status"}, Matchers: []Matcher{wWord(`"state":"all systems up"`)}}, false},
		{"an error status is a second condition", Unit{Product: "Acme", Paths: []string{"/error"}, And: true, Matchers: []Matcher{wWord("System Error"), wStatus(500)}}, false},
		{"a header is a second condition", Unit{Product: "Acme", Paths: []string{"/status"}, And: true, Matchers: []Matcher{wWord("ok"), {Type: "word", Part: "header:Server", Vals: []string{"x"}}}}, false},
		{"a second word", Unit{Product: "Acme", Paths: []string{"/status"}, Matchers: []Matcher{{Type: "word", And: true, Vals: []string{"alpha", "bravo"}}}}, false},
		{"a negation", Unit{Product: "Acme", Paths: []string{"/status"}, And: true, Matchers: []Matcher{wWord("ok"), {Type: "word", Neg: true, Vals: []string{"x"}}}}, false},
		{"the root is the page itself", Unit{Product: "Acme", Paths: []string{"/"}, Matchers: []Matcher{wWord("ok")}}, false},
		{"a regex with no literal", Unit{Product: "Acme", Paths: []string{"/status"}, Matchers: []Matcher{{Type: "regex", Vals: []string{`[0-9]+`}}}}, true},
		{"a favicon hash", Unit{Product: "Acme", Paths: []string{"/favicon.ico"}, Matchers: []Matcher{{Type: "dsl", And: true, Vals: []string{"status_code==200", "('829321644' == mmh3(base64_py(body)))"}}}}, false},
		{"two alternatives are two conditions", Unit{Product: "Acme", Paths: []string{"/status"}, Matchers: []Matcher{wWord("ok"), wWord("up")}}, false},
	}
	for _, c := range cases {
		if _, weak := Weak(&c.u); weak != c.weak {
			t.Errorf("%s: weak %v, want %v", c.name, weak, c.weak)
		}
	}
	// Mitel's literal alone is the issue's example of a fragment a catch-all
	// host also holds: it is a lone short literal, kept only for its path.
	if lit, ok := LoneBody(&mitel, MinBodyEvidence); !ok || lit != `{"version":` {
		t.Errorf("mitel lone body = %q, %v", lit, ok)
	}
}

// Every compiled check that rests on one short body literal is listed with
// what names its product; none may lack both the literal's and the path's
// name (such a check is left out when the templates are compiled, with the
// reason recorded in SOURCE.md).
func TestWeakChecksAreListed(t *testing.T) {
	var d Data
	decode(&d)
	if len(d.Units) == 0 {
		t.Fatal("no templates")
	}
	var lone, byLiteral, byPath, weak []string
	for i := range d.Units {
		u := &d.Units[i]
		lit, ok := LoneBody(u, MinBodyEvidence)
		if !ok {
			continue
		}
		line := fmt.Sprintf("%s %q %v", u.ID, lit, u.Paths)
		lone = append(lone, line)
		switch _, w := Weak(u); {
		case w:
			weak = append(weak, line)
		case namesProduct(u.Product, lit):
			byLiteral = append(byLiteral, line)
		default:
			byPath = append(byPath, line)
		}
	}
	sort.Strings(byPath)
	t.Logf("%d of %d compiled checks rest on one body literal under %d bytes: %d name the product in the literal, %d by their path (or only on the root page), %d left out",
		len(lone), len(d.Units), MinBodyEvidence, len(byLiteral), len(byPath), len(weak))
	t.Logf("kept for their path:\n  %s", strings.Join(byPath, "\n  "))
	t.Logf("left out:\n  %s", strings.Join(weak, "\n  "))
	if len(weak) > 0 {
		t.Errorf("%d compiled checks name no product on one short literal; detectgen leaves them out:\n  %s", len(weak), strings.Join(weak, "\n  "))
	}
}
