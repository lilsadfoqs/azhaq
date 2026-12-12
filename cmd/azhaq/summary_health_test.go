package main

import (
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/engine"
)

func TestSummaryHeadlineNamesPartialResults(t *testing.T) {
	incomplete := false
	for _, tc := range []struct {
		r    report
		want string
	}{
		{report{Command: "run", Complete: true, Failed: []engine.Failure{{Count: 2, Error: "closed after 8 of 20 bytes (HTTP 200)"}}, Failures: 2}, "2 answers cut short"},
		{report{Command: "subs", Complete: true, Sources: &sourceHealth{Asked: 14, Failed: 2, OffByDefaultFailed: 1}, SourcesComplete: &incomplete}, "3 of 14 sources failed"},
		{report{Sources: &sourceHealth{Asked: 2, Running: 1}, SourcesComplete: &incomplete}, "1 source still running at stop"},
		{report{Failures: 1, Unreachable: []string{"example.invalid"}}, "1 failure"},
	} {
		var out strings.Builder
		tc.r.print(&out)
		first, _, _ := strings.Cut(out.String(), "\n")
		if !strings.Contains(first, tc.want) {
			t.Errorf("first line %q lacks %q", first, tc.want)
		}
	}
}
func TestStrictExitBesideExitCodes(t *testing.T) {
	for _, name := range []string{"run", "subs"} {
		out, _, err := captureBoth(t, func() error { return run([]string{name, "-h"}) })
		if exitCode(err) != exitOK || !hasLine(strings.Split(out, "\n"), "exit: 0", "-strict-exit", "exit 3") {
			t.Errorf("%s -h: missing strict exit status", name)
		}
	}
}
