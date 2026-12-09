package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
)

// The cases of the table in docs/OUTPUT.md ("Exit codes") for complete,
// degraded and sources_complete: what a subs run says when its sources answer,
// when one fails, when all fail, and when a source runs only because of
// -all-sources.
func TestExitTableCompleteDegradedAndSourcesComplete(t *testing.T) {
	good := subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.org"}}
	bad := subcol.TestSource{Name: "bad", Default: true, URL: loopbackDown(t, 403), Err: errors.New("HTTP 403")}
	worse := subcol.TestSource{Name: "worse", Default: true, Err: errors.New("HTTP 504")}
	extra := subcol.TestSource{Name: "extra", Default: false, Err: errors.New("boom")}
	for _, c := range []struct {
		name     string
		sources  []subcol.TestSource
		args     []string
		exit     int
		degraded bool
		srcDone  string
		failures int
	}{
		{"every source answered", []subcol.TestSource{good, {Name: "two", Default: true, Names: []string{"b.example.org"}}}, nil, exitOK, false, "true", 0},
		{"one failed, one answered", []subcol.TestSource{good, bad}, nil, exitOK, true, "false", 1},
		{"one failed, -strict-exit", []subcol.TestSource{good, bad}, []string{"-strict-exit"}, exitPartial, true, "false", 1},
		{"every source failed", []subcol.TestSource{bad, worse}, nil, exitPartial, true, "false", 2},
		{"only a source -all-sources asked failed", []subcol.TestSource{good, extra}, []string{"-all-sources"}, exitOK, false, "false", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer standIns(t, c.sources...)()
			_, rep, code := runContract(t, append([]string{"subs", "-d", "example.org", "-no-history"}, c.args...)...)
			if code != c.exit || rep.Complete != (c.exit == exitOK) {
				t.Errorf("exit %d, complete %v, want exit %d", code, rep.Complete, c.exit)
			}
			if rep.Degraded != c.degraded {
				t.Errorf("degraded %v, want %v", rep.Degraded, c.degraded)
			}
			if got := srcComplete(rep); got != c.srcDone {
				t.Errorf("sources_complete %s, want %s", got, c.srcDone)
			}
			if rep.Failures != c.failures {
				t.Errorf("failures %d, want %d", rep.Failures, c.failures)
			}
			if c.degraded && len(rep.DegradedBy) == 0 {
				t.Errorf("degraded with no degraded_by")
			}
			if c.srcDone == "false" && (rep.Sources == nil || len(rep.Sources.FailedSources) == 0 || len(rep.Failed) == 0) {
				t.Errorf("sources_complete false and the summary does not say which source failed: %+v, failed %+v", rep.Sources, rep.Failed)
			}
		})
	}
}

// A run that asked no source has no sources_complete.
func TestExitTableSourcesCompleteIsAbsentWhenNoSourceWasAsked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<title>ok</title>")
	}))
	t.Cleanup(srv.Close)
	_, rep, code := runContract(t, "run", "-url", srv.URL+"/", "-sources", "none", "-no-paths", "-no-favicon", "-depth", "0", "-db", filepath.Join(t.TempDir(), "w.db"), "-ledger", "off")
	if code != exitOK || srcComplete(rep) != "absent" {
		t.Errorf("exit %d, sources_complete %s", code, srcComplete(rep))
	}
}

// exitTable is the rows of the first table under "## Exit codes" of
// docs/OUTPUT.md, by their first cell.
func exitTable(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/OUTPUT.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(raw), "\n## Exit codes\n")
	if !ok {
		t.Fatal("docs/OUTPUT.md has no Exit codes section")
	}
	rows := map[string][]string{}
	in := false
	for _, l := range strings.Split(after, "\n") {
		if strings.HasPrefix(l, "## ") {
			break
		}
		if !strings.HasPrefix(l, "|") {
			if in {
				break
			}
			continue
		}
		in = true
		cells := strings.Split(strings.Trim(l, "| "), " | ")
		if len(cells) == 3 && !strings.HasPrefix(cells[0], "---") && cells[0] != "Code or field" {
			rows[cells[0]] = cells
		}
	}
	return rows
}

// The table is pinned to the code: a row for each exit code the code has,
// named as the code names it, and none for a code it lacks; a row for each of
// the summary fields it explains, which the summary has.
func TestDocsExitTableHoldsTheCodesOfTheCode(t *testing.T) {
	rows := exitTable(t)
	row := regexp.MustCompile(`^exit (\d+) \((.+)\)$`)
	docs := map[int]string{}
	for first := range rows {
		if m := row.FindStringSubmatch(first); m != nil {
			n, _ := strconv.Atoi(m[1])
			docs[n] = m[2]
		}
	}
	for _, e := range exitCodes {
		if got, ok := docs[e.Code]; !ok || got != e.Meaning {
			t.Errorf("docs/OUTPUT.md exit table: exit %d is %q, the code names it %q", e.Code, got, e.Meaning)
		}
		delete(docs, e.Code)
	}
	for n := range docs {
		t.Errorf("docs/OUTPUT.md exit table has a row for exit %d, which the code does not have", n)
	}
	if want := []int{exitOK, exitError, exitUsage, exitPartial, exitLimit}; len(exitCodes) != len(want) {
		t.Errorf("the code has %d exit codes, the constants are %v", len(exitCodes), want)
	}
	tags := map[string]bool{}
	rt := reflect.TypeOf(report{})
	for i := 0; i < rt.NumField(); i++ {
		tags[strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	for _, f := range []string{"complete", "degraded", "sources_complete"} {
		if _, ok := rows["`"+f+"`"]; !ok {
			t.Errorf("docs/OUTPUT.md exit table has no row for %s", f)
		}
		if !tags[f] {
			t.Errorf("the summary has no field %s", f)
		}
	}
}
