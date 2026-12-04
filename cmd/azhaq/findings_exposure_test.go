package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/store"
)

// A file of the exposure pack that a web service serves is a finding of
// report -findings, named by its template, and the secret in it is not in
// the report or in a stored row.
func TestRunReportsAnExposedFileByItsTemplateAndKeepsTheSecretOut(t *testing.T) {
	egress.Reset()
	const secret = "Sup3rS3cretPw"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>Acme</title><body>welcome</body></html>"))
		case "/.my.cnf":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("[client]\nuser=root\npassword=" + secret + "\nhost=localhost\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	db := filepath.Join(dir, "w.db")
	_, runErr, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-allow", "127.0.0.1", "-db", db, "-json", "-depth", "0", "-no-tech", "-no-favicon", "-sources", "none"})
	})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, runErr)
	}
	// The run's own count of findings holds the hit.
	if tiers := lastReport(t, runErr).Tiers; tiers == nil || tiers.Findings != 1 {
		t.Errorf("the summary's tiers: %+v, want 1 finding", tiers)
	}
	outFile := filepath.Join(dir, "findings.jsonl")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdReport([]string{"-findings", "-db", db, "-format", "jsonl", "-o", outFile})
	}); err != nil {
		t.Fatalf("report -findings: %v\n%s", err, errOut)
	}
	body, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	proven, _, _ := parseTiers(t, body)
	var got map[string]any
	for _, f := range proven {
		if f["template"] == "mysql-config-exposure" {
			got = f
		}
	}
	if got == nil {
		t.Fatalf("no finding of template mysql-config-exposure:\n%s", body)
	}
	if got["kind"] != "exposed-file" || got["label"] != "proved" || got["severity"] != "high" || got["how"] != "azhaq-paths" ||
		got["url"] != srv.URL+"/.my.cnf" || got["status"] != float64(200) || got["reproduce"] == "" || got["excerpt"] == "" {
		t.Errorf("record %v", got)
	}
	if !strings.Contains(got["excerpt"].(string), "[client]") || !strings.Contains(got["evidence"].(string), "mysql-config-exposure") {
		t.Errorf("excerpt %q, evidence %q", got["excerpt"], got["evidence"])
	}
	st, err := store.OpenExisting(db)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := st.Observations()
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, o := range obs {
		if strings.Contains(string(o.Payload), secret) {
			t.Errorf("the %s row of %s holds the secret: %s", o.Kind, o.Collector, o.Payload)
		}
		if o.Kind == "exposure" {
			rows++
		}
	}
	if rows != 1 {
		t.Errorf("%d exposure rows, want 1", rows)
	}
	if strings.Contains(string(body), secret) {
		t.Error("the report holds the secret")
	}
}
