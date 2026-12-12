package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func twoRunWorkspace(t *testing.T) (a, b, db, runA, runB string) {
	a, b, db, runA, runB, _ = twoRuns(t)
	return
}

// twoRuns maps two local servers, one run each, into one workspace, and
// returns the second run's summary.
func twoRuns(t *testing.T) (a, b, db, runA, runB string, second report) {
	t.Helper()
	sa, sb := everyKindSite(), everyKindSite()
	t.Cleanup(sa.Close)
	t.Cleanup(sb.Close)
	t.Chdir(t.TempDir())
	db = filepath.Join(t.TempDir(), "w.db")
	ids := make([]string, 2)
	for i, s := range []string{sa.URL, sb.URL} {
		_, rep, code := runContract(t, "run", "-url", s+"/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off")
		if code != exitOK && code != exitPartial {
			t.Fatalf("run %d: exit %d", i, code)
		}
		ids[i] = rep.RunID
		second = rep
	}
	if ids[0] == "" || ids[0] == ids[1] {
		t.Fatalf("run ids %q", ids)
	}
	return sa.URL, sb.URL, db, ids[0], ids[1], second
}

func urlsOfKind(recs map[string][]map[string]any, kind string) map[string]string {
	out := map[string]string{}
	for _, r := range recs[kind] {
		out[fmt.Sprint(r["url"])] = fmt.Sprint(r["run"])
	}
	return out
}

// A follow-up run into one workspace adds to the findings: report -findings
// lists both servers' rows, each naming its run, and -run limits it to one.
func TestReportFindingsReadsEveryRunOfTheWorkspace(t *testing.T) {
	a, b, db, runA, runB := twoRunWorkspace(t)
	recs, errOut := reportRecords(t, db)
	got := urlsOfKind(recs, sqlErrorKind)
	if got[a+"/orders"] != runA || got[b+"/orders"] != runB || len(got) != 2 {
		t.Errorf("sql-error rows by url and run: %v, want %s in %s and %s in %s", got, a, runA, b, runB)
	}
	if !strings.Contains(errOut, "2 runs") {
		t.Errorf("the output does not say it read 2 runs: %q", errOut)
	}
	for run, want := range map[string]string{runA: a, runB: b} {
		recs, _ := reportRecords(t, db, "-run", run)
		got := urlsOfKind(recs, sqlErrorKind)
		if len(got) != 1 || got[want+"/orders"] != run {
			t.Errorf("-run %s: %v, want only %s", run, got, want)
		}
	}
	if _, _, err := captureBoth(t, func() error { return cmdReport([]string{"-findings", "-db", db, "-run", "nonesuch"}) }); err == nil {
		t.Error("-run of a run the workspace does not hold is not refused")
	}
}

// A run read twice is one row: the same finding in two runs of one target is
// listed once, under the first run that found it.
func TestReportFindingsListsARepeatedFindingOnce(t *testing.T) {
	a, _, db, runA, _ := twoRunWorkspace(t)
	if _, _, code := runContract(t, "run", "-url", a+"/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off"); code != exitOK && code != exitPartial {
		t.Fatalf("exit %d", code)
	}
	recs, _ := reportRecords(t, db)
	rows := 0
	for _, r := range recs[sqlErrorKind] {
		if r["url"] == a+"/orders" {
			rows++
			if r["run"] != runA {
				t.Errorf("run %v, want the first run %s", r["run"], runA)
			}
		}
	}
	if rows != 1 {
		t.Errorf("%d rows of the repeated finding, want 1", rows)
	}
}

// hunt reads every run by default, each row naming its run, and -run limits it.
func TestHuntReadsEveryRunOfTheWorkspace(t *testing.T) {
	a, b, db, runA, runB := twoRunWorkspace(t)
	rows, _ := huntFindings(t, db)
	runs := map[string]string{}
	for _, r := range rows {
		if k := fmt.Sprint(r["key"]); strings.HasPrefix(k, a+"/orders") || strings.HasPrefix(k, b+"/orders") {
			runs[strings.SplitN(k, "/orders", 2)[0]] = fmt.Sprint(r["run"])
		}
	}
	if runs[a] != runA || runs[b] != runB {
		t.Errorf("hunt finding rows by server and run: %v, want %s in %s and %s in %s", runs, a, runA, b, runB)
	}
	for k, r := range rows {
		if r["run"] != runA && r["run"] != runB {
			t.Errorf("hunt row %s names run %v, want %s or %s", k, r["run"], runA, runB)
		}
	}
	only, _ := huntFindings(t, db, "-run", runA)
	for k := range only {
		if strings.Contains(k, b) {
			t.Errorf("-run %s lists a row of the other server: %s", runA, k)
		}
	}
	if len(only) == 0 || len(only) >= len(rows) {
		t.Errorf("-run lists %d rows, every run %d", len(only), len(rows))
	}
}

// The first next line of a follow-up run counts what hunt then lists, which is
// every run of the workspace; the summary's own tiers stay this run's.
func TestRunNextLineCountsWhatHuntCountsOnEveryRun(t *testing.T) {
	_, _, db, _, _, rep := twoRuns(t)
	_, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	all := lastReport(t, errOut).Tiers
	if all == nil || len(rep.Next) == 0 || !strings.Contains(rep.Next[0], "("+all.String()+")") {
		t.Errorf("next %v, want its counts to be hunt's %v", rep.Next, all)
	}
	if rep.Tiers == nil || rep.Tiers.Findings >= all.Findings {
		t.Errorf("the run's own tiers %+v should stay below the workspace's %+v", rep.Tiers, all)
	}
}

// On a workspace of two runs, report -findings, export -format findings and
// findings-md, hunt and the second run's next line count the same findings,
// and -run limits the export to one run as it does report.
func TestFindingsFormatsAgreeOnAWorkspaceOfTwoRuns(t *testing.T) {
	_, _, db, runA, _, rep := twoRuns(t)
	count := func(out string) (n int) {
		for _, r := range jsonLines(t, out) {
			if r["type"] == "finding" {
				n++
			}
		}
		return
	}
	rout, _, err := captureBoth(t, func() error { return cmdReport([]string{"-findings", "-db", db, "-format", "jsonl"}) })
	if err != nil {
		t.Fatal(err)
	}
	eout, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "findings"}) })
	if err != nil {
		t.Fatal(err)
	}
	_, herr, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	hn := lastReport(t, herr).Tiers.Findings
	if r, e := count(rout), count(eout); r != e || r != hn || r < 6 {
		t.Errorf("findings: report %d, export %d, hunt %d", r, e, hn)
	}
	if !strings.Contains(rep.Next[0], fmt.Sprintf("(%d findings", hn)) {
		t.Errorf("next line %q, want %d findings", rep.Next[0], hn)
	}
	md, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "findings-md"}) })
	if err != nil || !strings.Contains(md, fmt.Sprintf("%d findings", hn)) {
		t.Errorf("findings-md (%v) does not say %d findings", err, hn)
	}
	one, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "findings", "-run", runA}) })
	if err != nil || count(one) == 0 || count(one) >= hn {
		t.Errorf("-run %s: %d findings of %d (%v)", runA, count(one), hn, err)
	}
}
