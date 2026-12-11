package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
)

// versionOnlyFixture: three records whose range holds nginx 1.18.0 and states
// no precondition, and one that waits on a module.
func versionOnlyFixture() string {
	var recs []string
	for i := 1; i <= 3; i++ {
		recs = append(recs, fmt.Sprintf(`{"id":"CVE-TEST-%04d","affected":[{"package":{"name":"nginx","ecosystem":"test"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.20.0"}]}]}]}`, i))
	}
	recs = append(recs, `{"id":"CVE-TEST-0004","azhaq_precondition":"only when the example module is enabled",
	  "affected":[{"package":{"name":"nginx","ecosystem":"test"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.20.0"}]}]}]}`)
	return "[" + strings.Join(recs, ",") + "]"
}

// claimsAffected finds the word "affected" as a claim: not "not affected" or
// "not-affected", which name a row the version is outside of.
func claimsAffected(s string) bool {
	s = strings.NewReplacer("not affected", "", "not-affected", "").Replace(s)
	return regexp.MustCompile(`(?i)\baffected\b`).MatchString(s)
}

// A product whose version is in range and nothing was read is "version-only"
// in the run note, the run's lead line, hunt and report -findings, with the
// same counts; no user-facing line calls it "affected".
func TestVersionOnlyIsTheWordEverywhere(t *testing.T) {
	egress.Reset()
	cs := newCountingServer(t, true) // 127.0.0.1, Server: nginx/1.18.0
	db := filepath.Join(t.TempDir(), "w.db")
	out, errOut, code := cli(t, "run", "-url", cs.URL+"/", "-db", db, "-json", "-depth", "0", "-no-paths", "-no-tech", "-no-favicon",
		"-advisory-source", writeAdvFixture(t, versionOnlyFixture()))
	if code != exitOK {
		t.Fatalf("run: exit %d\n%s", code, errOut)
	}
	rep := lastReport(t, errOut)
	var note string
	for _, n := range rep.Notes {
		if strings.HasPrefix(n, "advisories:") {
			note = n
		}
	}
	if !strings.Contains(note, "holding 4 distinct advisories (3 version-only, 1 conditional, 0 not affected;") {
		t.Errorf("run note %q", note)
	}
	// The JSON a script reads keeps the stored label.
	if len(rep.Advisories) != 1 || rep.Advisories[0].Label != "affected" || rep.Advisories[0].Counts["affected"] != 3 {
		t.Errorf("summary advisories %+v: the stored label and counts keys stay", rep.Advisories)
	}

	text, _, _ := cli(t, "run", "-url", cs.URL+"/", "-db", filepath.Join(t.TempDir(), "t.db"), "-depth", "0", "-no-paths", "-no-tech", "-no-favicon",
		"-advisory-source", writeAdvFixture(t, versionOnlyFixture()))
	if !strings.Contains(text, "3 version-only, 1 conditional") {
		t.Errorf("the lead line lacks the counts by row label:\n%s", text)
	}

	hunt, _, _ := cli(t, "hunt", "-db", db)
	if !strings.Contains(hunt, "4 advisories match this version") || !strings.Contains(hunt, "version-only") {
		t.Errorf("hunt:\n%s", hunt)
	}

	findings, _, _ := cli(t, "report", "-findings", "-db", db, "-format", "jsonl")
	_, idents, _ := parseTiers(t, []byte(findings))
	by := map[string]int{}
	for _, r := range idents {
		by[fmt.Sprint(r["label"])]++
	}
	if by["version-only"] != 3 || by["conditional"] != 1 || len(by) != 2 {
		t.Errorf("report -findings labels %v, want 3 version-only and 1 conditional", by)
	}

	for name, s := range map[string]string{"run note": note, "run text": text, "hunt": hunt} {
		if claimsAffected(s) {
			t.Errorf("%s calls an unchecked match affected:\n%s", name, s)
		}
	}
	md, _, _ := cli(t, "report", "-findings", "-db", db, "-format", "md")
	if claimsAffected(md) {
		t.Errorf("report -findings calls an unchecked match affected:\n%s", md)
	}
	_ = out
	_ = json.Valid
}
