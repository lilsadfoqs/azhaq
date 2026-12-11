package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// A script that assigns placeholders to names that sound secret lists no
// lead, and hunt says in one line how many it left out and why.
func TestHuntCountsTheGenericSecretsItLeftOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var c={apiToken:"YOUR_TOKEN",secret:"undefined",password:"changeme123",authToken:"ab1"};`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>x</title><script src="/app.js"></script></html>`)
		}
	}))
	defer srv.Close()
	work := t.TempDir()
	t.Chdir(work)
	db := filepath.Join(work, "w.db")
	if _, _, err := captureBoth(t, func() error { return cmdRun([]string{"-url", srv.URL + "/", "-db", db, "-json"}) }); err != nil && exitCode(err) != exitPartial {
		t.Fatal(err)
	}
	rows, sum := huntJSON(t, db, "-limit", "1000")
	for _, r := range rows {
		if strings.Contains(fmt.Sprint(r), "generic-secret") {
			t.Errorf("a placeholder is a lead: %v", r)
		}
	}
	notes := fmt.Sprint(sum["notes"])
	if !strings.Contains(notes, "4 generic-secret candidates left out (placeholder or parser word 3, too short 1)") {
		t.Errorf("notes %q lack the count line", notes)
	}
}
