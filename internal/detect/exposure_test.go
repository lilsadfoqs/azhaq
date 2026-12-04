package detect

import (
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func packIDs(t *testing.T) (ids []string, kinds map[string]string) {
	t.Helper()
	raw, err := os.ReadFile("exposures/ids.tsv")
	if err != nil {
		t.Fatal(err)
	}
	kinds = map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		id, kind, ok := strings.Cut(line, "\t")
		if !ok || kinds[id] != "" {
			t.Fatalf("bad or repeated line %q", line)
		}
		ids, kinds[id] = append(ids, id), kind
	}
	return ids, kinds
}

// notCompiled are the ids SOURCE.md lists under "Not compiled".
func notCompiled(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("exposures/SOURCE.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "## Not compiled\n")
	rest, _, _ = strings.Cut(rest, "\n## ")
	var out []string
	for _, l := range strings.Split(rest, "\n") {
		if id, _, ok := strings.Cut(strings.TrimPrefix(l, "- "), ": "); ok && strings.HasPrefix(l, "- ") {
			out = append(out, id)
		}
	}
	return out
}

// The pack is the 373 templates ids.tsv lists: each is compiled, or named in
// SOURCE.md with the reason it is not.
func TestExposurePackIsTheListedTemplates(t *testing.T) {
	ids, kinds := packIDs(t)
	if len(ids) != 373 {
		t.Fatalf("%d ids listed, want 373", len(ids))
	}
	loadExposure()
	compiled := map[string]bool{}
	for _, u := range exposureUnits {
		compiled[u.ID] = true
		if kinds[u.ID] == "" || u.Kind != kinds[u.ID] {
			t.Errorf("%s: kind %q, listed as %q", u.ID, u.Kind, kinds[u.ID])
		}
	}
	skipped := notCompiled(t)
	for _, id := range ids {
		if compiled[id] == slices.Contains(skipped, id) {
			t.Errorf("%s is in the pack and SOURCE.md's list, or in neither: compiled %v", id, compiled[id])
		}
	}
	if len(compiled) != 363 || len(skipped) != 10 {
		t.Errorf("%d templates compiled and %d not, docs/commands/run.md says 363 and 10", len(compiled), len(skipped))
	}
	if len(compiled)+len(skipped) != len(ids) {
		t.Errorf("%d compiled and %d not compiled of %d listed", len(compiled), len(skipped), len(ids))
	}
}

// No unit can hit on a status, or on the lack of a word, alone; its paths are relative.
func TestExposureUnitsNeedTheirOwnWords(t *testing.T) {
	var d Data
	decodeData(exposureEmbedded, &d)
	if len(d.Units) < 200 {
		t.Fatalf("%d units", len(d.Units))
	}
	for _, u := range d.Units {
		positive := false
		for _, m := range u.Matchers {
			if m.Type == "status" || m.Neg {
				if !u.And {
					t.Errorf("%s: an or-unit with a status or negative matcher", u.ID)
				}
				continue
			}
			positive = true
		}
		if !positive {
			t.Errorf("%s: nothing but a status or a negative matcher", u.ID)
		}
		for _, p := range u.Paths {
			if !strings.HasPrefix(p, "/") || strings.Contains(p, "{{") {
				t.Errorf("%s: path %q", u.ID, p)
			}
		}
		if u.Severity == "" || u.Kind == "" || u.Product == "" {
			t.Errorf("%s: no severity, kind or name: %+v", u.ID, u)
		}
	}
}

// A capped run asks the highest severity first, and within a severity credentials, then version control, then configuration, backups, development files, debug pages, logs, API reads and listings.
func TestExposureOrder(t *testing.T) {
	var d Data
	decodeData(exposureEmbedded, &d)
	sev := []string{"critical", "high", "medium", "low", "info", "unknown"}
	kind := []string{"credentials", "vcs", "config", "backup", "dev", "debug", "logs", "api", "listing"}
	last := [2]int{}
	for _, u := range d.Units {
		cur := [2]int{slices.Index(sev, u.Severity), slices.Index(kind, u.Kind)}
		if cur[0] < 0 || cur[1] < 0 || cur[0] < last[0] || cur[0] == last[0] && cur[1] < last[1] {
			t.Fatalf("%s (%s, %s) is out of order after %v", u.ID, u.Severity, u.Kind, last)
		}
		last = cur
	}
	first := ExposurePaths()
	if len(first) < 300 || first[0] != "/cgi-bin/ExportSettings.sh" {
		t.Errorf("%d paths, the first %q", len(first), first[0])
	}
}

func TestMatchExposureStatusIsAnExtraCondition(t *testing.T) {
	hdr := http.Header{"Content-Type": {"text/html"}}
	body := []byte("<html>403 Forbidden You do not have permission to access /.git/</html>")
	has := func(hits []Hit, id string) bool {
		for _, h := range hits {
			if h.Template == id {
				return true
			}
		}
		return false
	}
	// git-exposure reads the 403 of a protected .git directory: its own status.
	if hits := MatchExposure(Response{Path: "/.git/", Status: 403, Header: hdr, Body: body}); !has(hits, "git-exposure") {
		t.Errorf("git-exposure did not match its own 403: %v", hits)
	}
	if hits := MatchExposure(Response{Path: "/.git/", Status: 200, Header: hdr, Body: body}); len(hits) != 0 {
		t.Errorf("the same words with a 200 hit: %v", hits)
	}
	// A 403 never carries a template whose status is 200.
	cred := []byte(`{"installed":{"client_id":"1","client_secret":"2"}}`)
	json := http.Header{"Content-Type": {"application/json"}}
	if hits := MatchExposure(Response{Path: "/credentials.json", Status: 200, Header: json, Body: cred}); !has(hits, "credentials-json") {
		t.Fatalf("credentials-json did not match: %v", hits)
	}
	for _, st := range []int{301, 403, 404, 500} {
		if hits := MatchExposure(Response{Path: "/credentials.json", Status: st, Header: json, Body: cred}); len(hits) != 0 {
			t.Errorf("status %d: %v", st, hits)
		}
	}
	// The words on another path are no hit: a template reads its own paths.
	if hits := MatchExposure(Response{Path: "/other.json", Status: 200, Header: json, Body: cred}); len(hits) != 0 {
		t.Errorf("another path: %v", hits)
	}
	// A 200 with other text.
	if hits := MatchExposure(Response{Path: "/credentials.json", Status: 200, Header: json, Body: []byte(`{"hello":"world"}`)}); len(hits) != 0 {
		t.Errorf("other text: %v", hits)
	}
}
