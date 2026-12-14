package hunt

import (
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

// Every label and kind the verify package writes, and every label an advisory
// record has, has a ceiling.
func TestEveryVerifyKindAndLabelHasACeiling(t *testing.T) {
	labels := []string{verify.Proved, verify.Handshake, verify.VersionRead, verify.VersionOnly, verify.Conditional,
		advisory.WordVersionRead, advisory.WordVersionOnly, "observed", "observed-dangling", "observed-certificate", "lead", "candidate"}
	kinds := []string{verify.KindUnauthenticatedRead, verify.KindUnauthenticatedHandshake, verify.KindAdvisoryPrecond,
		verify.KindDefaultLogin, verify.KindUnauthenticatedBypass, "software-version"}
	for _, l := range labels {
		for _, k := range kinds {
			if _, ok := Ceiling(l, k); !ok {
				t.Errorf("no ceiling for label %q, kind %q", l, k)
			}
		}
	}
	for _, l := range Labels() {
		if _, ok := Ceiling(l, "a kind no row names"); !ok {
			t.Errorf("label %q has no ceiling for an unlisted kind", l)
		}
	}
}

// The ceilings the issue states, and that a result's own severity never
// exceeds its ceiling.
func TestCeilingsHoldTheStatedRules(t *testing.T) {
	for _, kind := range []string{"software-version", verify.KindAdvisoryPrecond, verify.KindUnauthenticatedRead, "no such kind"} {
		for _, l := range []string{verify.VersionOnly, verify.Conditional} {
			if c, _ := Ceiling(l, kind); severityOrder[c] > severityOrder["medium"] {
				t.Errorf("%s %s may carry %s, above medium", l, kind, c)
			}
		}
		if c, _ := Ceiling("observed", kind); severityOrder[c] > severityOrder["low"] {
			t.Errorf("observed %s may carry %s, above low", kind, c)
		}
	}
	for _, kind := range []string{verify.KindUnauthenticatedRead, verify.KindAdvisoryPrecond, verify.KindUnauthenticatedHandshake,
		verify.KindDefaultLogin, verify.KindUnauthenticatedBypass} {
		for _, l := range []string{verify.Proved, verify.Handshake, verify.VersionRead, verify.VersionOnly, verify.Conditional} {
			r := verify.Result{Kind: kind, Label: l}
			if sev := verify.SeverityOf(r); Above(l, kind, sev) {
				t.Errorf("verify ranks %s %s %s, above its ceiling", l, kind, sev)
			}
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

// A row one read proved says what the read left untested; a row a comparison
// proved says nothing of the kind.
func TestOneReadSaysWhatWasNotTested(t *testing.T) {
	for _, c := range []struct{ label, kind string }{
		{"proved", "unauthenticated-read"}, {"proved", "advisory-precondition"}, {"handshake", "unauthenticated-handshake"},
		{"version-read", "advisory-precondition"}, {"version-only", "software-version"}, {"conditional", "advisory-precondition"}, {"observed", "x"},
	} {
		if NotTested(c.label, c.kind) == "" {
			t.Errorf("%s %s: a row of one read says nothing of what it did not test", c.label, c.kind)
		}
	}
	for _, c := range []struct{ label, kind string }{{"proved", "default-login"}, {"proved", "cross-role-access"}, {"lead", "hint"},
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
