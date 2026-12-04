package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// A development build says so in its headers: the row keeps the technology
// with the suffix and the raw header value, and show prints both.
func TestShowKeepsPreReleaseSuffixAndRawHeader(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.1.0-dev")
		w.Header().Set("Server", "Apache/2.4.57-rc1")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>home</title></html>`)
	}))
	defer site.Close()
	db := filepath.Join(t.TempDir(), "w.db")
	cli(t, "run", "-url", site.URL+"/", "-allow", "127.0.0.1", "-db", db, "-quiet", "-no-paths")

	out, _, code := cli(t, "show", "-db", db, site.URL+"/")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, want := range []string{"X-Powered-By: PHP/8.1.0-dev", "Server: Apache/2.4.57-rc1"} {
		if !strings.Contains(out, want) {
			t.Errorf("show does not print %q:\n%s", want, out)
		}
	}

	js, _, _ := cli(t, "show", "-db", db, "-json", site.URL+"/")
	var shown struct {
		Observations []struct {
			Payload struct {
				Tech    []string          `json:"tech"`
				Headers map[string]string `json:"headers"`
			} `json:"payload"`
		} `json:"observations"`
	}
	if err := json.Unmarshal([]byte(js), &shown); err != nil {
		t.Fatalf("%v: %s", err, js)
	}
	var tech []string
	var raw string
	for _, o := range shown.Observations {
		tech = append(tech, o.Payload.Tech...)
		if v := o.Payload.Headers["x-powered-by"]; v != "" {
			raw = v
		}
	}
	if raw != "PHP/8.1.0-dev" {
		t.Errorf("the row's raw X-Powered-By is %q", raw)
	}
	if !strings.Contains(strings.Join(tech, " "), "PHP:8.1.0-dev") {
		t.Errorf("the row's technologies: %v", tech)
	}
}
