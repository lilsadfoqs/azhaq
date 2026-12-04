package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/types"
)

const (
	gitCredentials = "https://octocat:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com\n"
	phpBackup      = "<?php\ndefine('DB_NAME', 'acme');\ndefine('DB_PASSWORD', 'hunter2hunter2');\n?>\n"
)

func exposureSite(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>Acme</title><body>welcome</body></html>"))
		case "/.git-credentials":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(gitCredentials))
		case "/config.php.bak":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(phpBackup))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// An exposed file of the pack is a row of hunt: the URL, the template's id and
// name, the label (a finding: its own matcher held), the masked excerpt and a
// plain curl to show it again, ranked by the template's severity.
func TestHuntListsAnExposureHitWithItsTemplateAndMaskedExcerpt(t *testing.T) {
	egress.Reset()
	srv := exposureSite(t)
	db := filepath.Join(t.TempDir(), "w.db")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-allow", "127.0.0.1", "-db", db, "-json", "-depth", "0", "-no-tech", "-no-favicon", "-sources", "none"})
	}); err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	rows, findings := huntFindings(t, db)
	key := srv.URL + "/.git-credentials|exposed-file"
	row := rows[key]
	if row == nil {
		t.Fatalf("no hunt row %s among %d findings", key, len(rows))
	}
	reason := row["reasons"].([]any)[0].(map[string]any)["detail"].(string)
	for _, want := range []string{"git-credentials-disclosure", "https://octocat:[kept out]@github.com"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the reason %q lacks %q", reason, want)
		}
	}
	if strings.Contains(fmt.Sprint(row), "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Errorf("the row holds the token: %v", row)
	}
	if !strings.HasPrefix(row["next"].(string), "curl ") || !strings.Contains(row["next"].(string), srv.URL+"/.git-credentials") {
		t.Errorf("next %q", row["next"])
	}
	if row["tier"] != "finding" || row["score"] != float64(50) { // medium: what the template says
		t.Errorf("tier %v score %v", row["tier"], row["score"])
	}
	if findings != len(rows) {
		t.Errorf("hunt counts %d findings and lists %d", findings, len(rows))
	}
}

// A URL that an older path verdict (a .bak file asked by -dirs) and the pack
// both read is one row, the exposure's, and one record of report -findings.
func TestAnExposureHitAndAPathVerdictOfTheSameURLAreOneRow(t *testing.T) {
	egress.Reset()
	srv := exposureSite(t)
	wl := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(wl, []byte("config.php.bak\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "w.db")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-allow", "127.0.0.1", "-db", db, "-json", "-depth", "1", "-no-tech", "-no-favicon", "-sources", "none", "-dirs", wl, "-dirs-ac=false"})
	}); err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	url := srv.URL + "/config.php.bak"
	hout, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	var hrows []map[string]any
	for _, r := range jsonLines(t, hout) {
		if r["key"] == url {
			hrows = append(hrows, r)
		}
	}
	if len(hrows) != 1 || hrows[0]["tier"] != "finding" || !strings.Contains(fmt.Sprint(hrows[0]["reasons"]), "generic-php-files") {
		t.Fatalf("hunt rows for %s: %v", url, hrows)
	}
	outFile := filepath.Join(t.TempDir(), "f.jsonl")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdReport([]string{"-findings", "-db", db, "-format", "jsonl", "-o", outFile})
	}); err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	raw, _ := os.ReadFile(outFile)
	var recs []map[string]any
	for _, r := range jsonLines(t, string(raw)) {
		if r["url"] == url {
			recs = append(recs, r)
		}
	}
	if len(recs) != 1 || recs[0]["template"] != "generic-php-files" {
		t.Errorf("report records for %s: %v", url, recs)
	}
	if strings.Contains(hout+string(raw), "hunter2hunter2") {
		t.Error("the password is in the output")
	}
}

// Hunt's own rule, without a run: a route row the exposure pack read is not
// ranked beside its measured finding.
func TestHuntDoesNotRankARouteTheExposurePackRead(t *testing.T) {
	const u = "http://t.test/admin"
	row := engine.MapEntry{Entity: types.Entity{Type: types.TypeURL, Key: u}, Coverage: "visited", Status: 200, Role: "page"}
	in := hunt.Input{Rows: []engine.MapEntry{row}}
	if got := hunt.Build(in); len(got) != 1 {
		t.Fatalf("without the exposure row: %d rows", len(got))
	}
	in.Measured = []hunt.Measured{{Kind: "exposed-file", Type: "URL", Host: u, Severity: "high", Evidence: "x"}}
	got := hunt.Build(in)
	if len(got) != 1 || got[0].Tier != "finding" || got[0].Reasons[0].Signal != "exposed-file" {
		t.Errorf("rows %+v", got)
	}
}
