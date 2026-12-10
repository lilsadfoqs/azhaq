package wappalyzer

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// widenedRules lists the embedded rules whose version capture was widened,
// as "App field[key]: pattern".
func widenedRules(t *testing.T) []string {
	t.Helper()
	var data Fingerprints
	if err := json.Unmarshal([]byte(fingerprints), &data); err != nil {
		t.Fatal(err)
	}
	var out []string
	check := func(app, field, pattern string) {
		p, err := ParsePattern(pattern)
		if err == nil && p.WidensVersion {
			out = append(out, fmt.Sprintf("%s %s: %s", app, field, pattern))
		}
	}
	for app, f := range data.Apps {
		for k, v := range f.Headers {
			check(app, "headers["+k+"]", v)
		}
		for k, v := range f.Cookies {
			check(app, "cookies["+k+"]", v)
		}
		for _, v := range f.HTML {
			check(app, "html", v)
		}
		for _, v := range f.Script {
			check(app, "scripts", v)
		}
		for _, v := range f.ScriptSrc {
			check(app, "scriptSrc", v)
		}
		for k, vs := range f.Meta {
			for _, v := range vs {
				check(app, "meta["+k+"]", v)
			}
		}
	}
	sort.Strings(out)
	return out
}

// The count changes when a data update adds or drops a rule whose capture
// reads digits and dots at the end of its pattern; the list says which.
const widenedRuleCount = 546

func TestWidenedVersionRulesAreListed(t *testing.T) {
	got := widenedRules(t)
	if len(got) != widenedRuleCount {
		for _, l := range got {
			t.Log(l)
		}
		t.Errorf("%d rules widen their version capture, the list says %d: review the diff and update widenedRuleCount", len(got), widenedRuleCount)
	}
	for _, want := range []string{
		`PHP headers[x-powered-by]: ^php/?([\d.]+)?\;version:\1`,
		`PHP headers[server]: php/?([\d.]+)?\;version:\1`,
		`Drupal meta[generator]: ^drupal(?:\s([\d.]+))?\;version:\1`,
		`CouchDB headers[server]: couchdb/([\d.]+)\;version:\1`,
	} {
		if !slices.Contains(got, want) {
			t.Errorf("not widened: %s", want)
		}
	}
	// A capture the pattern goes on after is left alone: the tail could
	// change what the rule matches.
	for _, l := range got {
		if strings.HasPrefix(l, "AngularJS scriptSrc") {
			t.Errorf("widened a capture that is followed by more pattern: %s", l)
		}
	}
}

func techOf(t *testing.T, headers map[string][]string, body string) map[string]struct{} {
	t.Helper()
	w, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return w.Fingerprint(headers, []byte(body))
}

func TestPHPHeaderKeepsPreReleaseSuffix(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{"PHP/8.1.0-dev", "PHP:8.1.0-dev"},
		{"PHP/8.1.0-rc1", "PHP:8.1.0-rc1"},
		{"PHP/8.1.0-RC1", "PHP:8.1.0-rc1"},
		{"PHP/8.1.0RC1", "PHP:8.1.0rc1"},
		{"PHP/8.1.0-beta2", "PHP:8.1.0-beta2"},
		{"PHP/8.1.0-alpha", "PHP:8.1.0-alpha"},
		{"PHP/8.1.0-snapshot", "PHP:8.1.0-snapshot"},
		{"PHP/8.2.0-rc.3", "PHP:8.2.0-rc.3"},
	} {
		t.Run(tc.header, func(t *testing.T) {
			got := techOf(t, map[string][]string{"X-Powered-By": {tc.header}}, "")
			if _, ok := got[tc.want]; !ok {
				t.Errorf("X-Powered-By: %s gave %v, want %s", tc.header, got, tc.want)
			}
		})
	}
}

func TestPHPHeaderWithoutSuffixIsUnchanged(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{"PHP/8.1.0", "PHP:8.1.0"},
		{"PHP/7.4.3", "PHP:7.4.3"},
		{"PHP", "PHP"},
	} {
		got := techOf(t, map[string][]string{"X-Powered-By": {tc.header}}, "")
		if _, ok := got[tc.want]; !ok || len(got) != 1 {
			t.Errorf("X-Powered-By: %s gave %v, want only %s", tc.header, got, tc.want)
		}
	}
}

// A distribution's build tag is not a pre-release, and a word that only
// begins like one is not either.
func TestOtherTailsAreNotTaken(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{"PHP/8.1.0-ubuntu4", "PHP:8.1.0"},
		{"PHP/8.1.0-1ubuntu1", "PHP:8.1.0"},
		{"PHP/8.1.0-developer", "PHP:8.1.0"},
		{"PHP/8.1.0-rcx", "PHP:8.1.0"},
		{"PHP/8.1.0+deb11u1", "PHP:8.1.0"},
	} {
		got := techOf(t, map[string][]string{"X-Powered-By": {tc.header}}, "")
		// Other rules may name the distribution; PHP's version is the point.
		var php []string
		for k := range got {
			if strings.HasPrefix(k, "PHP") {
				php = append(php, k)
			}
		}
		if len(php) != 1 || php[0] != tc.want {
			t.Errorf("X-Powered-By: %s gave %v, want PHP only as %s", tc.header, got, tc.want)
		}
	}
}

func TestServerHeaderKeepsPreReleaseSuffix(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{"CouchDB/3.4.0-rc1", "CouchDB:3.4.0-rc1"},
		{"CouchDB/3.4.0", "CouchDB:3.4.0"},
		{"CouchDB/3.4.0-ubuntu2", "CouchDB:3.4.0"},
	} {
		got := techOf(t, map[string][]string{"Server": {tc.header}}, "")
		if _, ok := got[tc.want]; !ok {
			t.Errorf("Server: %s gave %v, want %s", tc.header, got, tc.want)
		}
	}
}

func TestBodyVersionKeepsPreReleaseSuffix(t *testing.T) {
	got := techOf(t, nil, `<html><head><meta name="generator" content="Drupal 11.0.0-beta1"></head></html>`)
	if _, ok := got["Drupal:11.0.0-beta1"]; !ok {
		t.Errorf("generator Drupal 11.0.0-beta1 gave %v", got)
	}
	got = techOf(t, nil, `<html><head><meta name="generator" content="Drupal 10.2.3"></head></html>`)
	if _, ok := got["Drupal:10.2.3"]; !ok {
		t.Errorf("generator Drupal 10.2.3 gave %v", got)
	}
}

func TestWidenOnlyTheGroupTheVersionNames(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		widened bool
	}{
		{`/axios(@|/)([\d.]+)\;version:\2`, true},
		{`/axios(@|/)([\d.]+)\;version:\1`, false},
		{`\(([\d.]+)\;version:\1`, true},
		{`x([\d.]+)\.js\;version:\1`, false},
		{`x([\d.]+)|y\;version:\1`, false},
		{`x([\d.]+)\;confidence:50`, false},
		{`x(?P<v>[\d.]+)`, false},
	} {
		p, err := ParsePattern(tc.pattern)
		if err != nil {
			t.Fatal(tc.pattern, err)
		}
		if p.WidensVersion != tc.widened {
			t.Errorf("%s: widened %v, want %v (%s)", tc.pattern, p.WidensVersion, tc.widened, p.expr)
		}
	}
}
