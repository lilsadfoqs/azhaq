package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// -passive sends nothing to the targets, so a flag that asks them (a
// screenshot, Chrome's pass, the crawl's and the path checks' options, a
// sweep, a scan, a sign-in, a verification) is a usage error that names both
// flags, not a run that ends complete with the work undone or sent. Nothing
// is sent, no folder is made and no note says Chrome ran.
func TestPassiveWithAFlagThatAsksTheTargetsIsAUsageError(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<title>t</title>"))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Chdir(dir)
	words := writeList(t, "aa", "bb")
	for _, c := range [][]string{
		{"-screenshots", "shots"}, {"-browser"}, {"-probe"}, {"-fill-forms"}, {"-submit-forms"}, {"-path-climb"},
		{"-known-files", "all"}, {"-paths", words},
		{"-dirs", words}, {"-params", words}, {"-ports", "80"}, {"-ports", "default"}, {"-ports-on", "127.0.0.1=80"}, {"-ports-udp", "53"},
		{"-login", srv.URL + "/login", "-login-user", "u", "-login-pass", "p"},
		{"-graphql"}, {"-verify"}, {"-verify-logins"}, {"-advisories", "-advisories-confirm"},
	} {
		for _, cmd := range []string{"run", "plan"} {
			args := append([]string{cmd, "-url", srv.URL + "/", "-passive", "-depth", "0", "-allow", "127.0.0.1", "-chrome-no-sandbox", "-db", "p.db", "-json"}, c...)
			_, errOut, code := cli(t, args...)
			if code != exitUsage || !strings.Contains(errOut, "-passive sends nothing") || !strings.Contains(errOut, c[0]) || strings.Contains(errOut, "Chrome ran") {
				t.Errorf("%s %s: exit %d, want %d naming both flags:\n%s", cmd, c[0], code, exitUsage, errOut)
			}
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "shots")); err == nil {
		t.Error("-screenshots made its folder")
	}
}

// A value that asks nothing (-ports none) is not a flag that asks the
// targets, and plan -passive lists nothing sent to them.
func TestPassiveAskingNothingStaysPassive(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Chdir(t.TempDir())
	_, _, code := cli(t, "run", "-url", srv.URL+"/", "-passive", "-ports", "none", "-ports-udp", "none", "-depth", "0", "-allow", "127.0.0.1", "-sources", "none", "-no-takeover", "-db", "d.db", "-json")
	if code != exitOK || hits.Load() != 0 {
		t.Errorf("exit %d, %d requests", code, hits.Load())
	}
	out, errOut, code := cli(t, "plan", "-url", srv.URL+"/", "-passive", "-allow", "127.0.0.1", "-sources", "none", "-json")
	var plan struct {
		Requests struct {
			Passive bool `json:"passive"`
		} `json:"requests"`
		Sends []string `json:"sends"`
	}
	if code != exitOK || json.Unmarshal([]byte(strings.TrimSpace(out)), &plan) != nil || !plan.Requests.Passive || !strings.Contains(strings.Join(plan.Sends, "\n"), "nothing to the targets (-passive)") {
		t.Errorf("plan -passive: exit %d, %+v\n%s\n%s", code, plan, out, errOut)
	}
}
