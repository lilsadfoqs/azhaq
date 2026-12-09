package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func planLookupsOf(t *testing.T, args ...string) map[string]planLookup {
	t.Helper()
	out, errOut, code := cli(t, append([]string{"plan", "-json"}, args...)...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var p struct {
		Lookups []planLookup `json:"lookups"`
	}
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	byKind := map[string]planLookup{}
	for _, l := range p.Lookups {
		byKind[l.Kind] = l
	}
	return byKind
}

// plan lists each kind of lookup the run would send and says whether the
// scope holds it: resolver questions, the PTR of ranges, CNAME-target checks
// and redirects followed.
func TestPlanListsEachKindOfLookupAndWhatTheScopeHolds(t *testing.T) {
	t.Chdir(t.TempDir())
	got := planLookupsOf(t, "-domain", "example.com", "-cidr", "127.0.0.1/32", "-allow", "example.com", "-allow", "127.0.0.1/32", "-sources", "none")
	for kind, field := range map[string]string{"resolver questions": "lookups_held.names", "wildcard probes": "lookups_held.wildcard_zones", "PTR of ranges": "lookups_held.reverse_names",
		"CNAME-target checks": "lookups_held.cname_targets", "redirects followed": "lookups_held.redirects"} {
		l, ok := got[kind]
		if !ok {
			t.Errorf("no %q line: %v", kind, got)
			continue
		}
		if !strings.HasPrefix(l.Held, "yes: ") || !strings.Contains(l.Held, field) || l.Asks == "" {
			t.Errorf("%s: asks %q, held %q: want what is asked and that the scope holds it (%s)", kind, l.Asks, l.Held, field)
		}
	}

	// With no scope nothing is held, and the plan says so; the flags that turn a
	// kind off take its line away, and -passive follows no redirect.
	got = planLookupsOf(t, "-domain", "example.com", "-no-takeover", "-no-follow", "-sources", "none")
	if len(got) != 2 || !strings.HasPrefix(got["resolver questions"].Held, "none: no -allow or -scope") {
		t.Errorf("no scope, -no-takeover -no-follow: %v", got)
	}
	if _, ok := planLookupsOf(t, "-domain", "example.com", "-allow", "example.com", "-passive")["redirects followed"]; ok {
		t.Errorf("-passive lists redirects followed")
	}

	// A redirect is followed by every collector that requests a web service,
	// not by azhaq-http alone: the line stays while one runs and goes with the last.
	if _, ok := planLookupsOf(t, "-domain", "example.com", "-allow", "example.com", "-skip", "azhaq-http")["redirects followed"]; !ok {
		t.Errorf("-skip azhaq-http with the crawl on drops redirects followed")
	}
	if got := planLookupsOf(t, "-domain", "example.com", "-allow", "example.com", "-skip", strings.Join(redirectFollowers, ",")); got["redirects followed"].Kind != "" {
		t.Errorf("no collector that follows a redirect runs and the plan lists redirects followed: %v", got)
	}

	// The text plan says it too, one line to a kind.
	out, _, _ := cli(t, "plan", "-domain", "example.com", "-allow", "example.com", "-sources", "none")
	if n := strings.Count(out, "\nlookups: "); n != 4 {
		t.Errorf("the text plan has %d lookups lines, want 4 (resolver questions, wildcard probes, CNAME-target checks, redirects followed):\n%s", n, out)
	}
}
