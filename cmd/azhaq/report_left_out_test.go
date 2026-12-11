package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/store"
)

func unwrittenRow(t *testing.T, path, method, verdict string) store.EvidenceRow {
	t.Helper()
	return evRow(t, roleRow{URL: "https://shop.example.test" + path, Method: method, Owner: "alice", Verdict: verdict, Answers: map[string]answer{}})
}

// leftOutLine is the one JSON line of stderr that holds the counts, parsed into
// a generic object so the test sees every name it has; the text before it is
// returned too.
func leftOutLine(t *testing.T, errOut string) (obj map[string]any, rest string) {
	t.Helper()
	var others []string
	for _, l := range strings.Split(strings.TrimSuffix(errOut, "\n"), "\n") {
		if strings.HasPrefix(l, "{") {
			if obj != nil {
				t.Fatalf("two JSON lines in stderr: %q", errOut)
			}
			if err := json.Unmarshal([]byte(l), &obj); err != nil {
				t.Fatalf("stderr line %q: %v", l, err)
			}
			continue
		}
		others = append(others, l)
	}
	return obj, strings.Join(others, "\n")
}

func wantCounts(t *testing.T, obj map[string]any, want map[string]float64) {
	t.Helper()
	if len(obj) != len(want)+2 || obj["type"] != "left-out" || obj["command"] != "report" {
		t.Errorf("the line is not type left-out, command report and the %d counts: %v", len(want), obj)
	}
	for k, v := range want {
		if obj[k] != v {
			t.Errorf("%s is %v, want %v (%v)", k, obj[k], v, obj)
		}
	}
}

// filesIn lists the names under dir, to see that report writes nothing but the reports.
func filesIn(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			names = append(names, rel)
		}
		return nil
	})
	return names
}

// A roles report leaves rows out: stderr says how many and why. With -format
// json it is one JSON line in place of the text line; with the default format
// the text line and no JSON line. No file but the reports is written.
func TestReportCountsTheRowsItLeavesOut(t *testing.T) {
	dir := evidenceDir(t, basketRow(t),
		unwrittenRow(t, "/api/me", "POST", verdictWriteUnverifiable))
	mine := filepath.Join(dir, "reports", "left-out.json")
	if err := os.MkdirAll(filepath.Dir(mine), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mine, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := captureBoth(t, func() error { return cmdReport([]string{"-dir", dir, "-format", "json"}) })
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(mine); string(b) != "mine\n" {
		t.Errorf("a file of the user's named left-out.json beside the report is now %q", b)
	}
	t.Logf("stderr under -format json, one row left out:\n%s", errOut)
	want := `{"type":"left-out","command":"report","rows_read":2,"rows_left_out":1,"unverifiable":1,"sender":0,"no_change":0,"no_write_accepted":0}` + "\n"
	if errOut != want {
		t.Errorf("stderr %q, want %q", errOut, want)
	}
	obj, rest := leftOutLine(t, errOut)
	wantCounts(t, obj, map[string]float64{"rows_read": 2, "rows_left_out": 1, "unverifiable": 1, "sender": 0, "no_change": 0, "no_write_accepted": 0})
	if rest != "" || strings.Contains(errOut, "rows left out of the reports") {
		t.Errorf("a text line beside the JSON line: %q", errOut)
	}
	if !strings.Contains(out, "1 report in ") || strings.Contains(out, "left-out") || strings.Contains(out, "rows left out") {
		t.Errorf("stdout %q", out)
	}
	// The reports are untouched: one document, no counts inside it, and nothing else in the folder.
	docs, _ := filepath.Glob(filepath.Join(dir, "reports", "0*.json"))
	if len(docs) != 1 {
		t.Fatalf("reports %v", docs)
	}
	b, _ := os.ReadFile(docs[0])
	if strings.Contains(string(b), "rows_left_out") {
		t.Errorf("a report document holds the counts: %s", b)
	}
	if names := filesIn(t, filepath.Join(dir, "reports")); len(names) != 2 {
		t.Errorf("files in the output folder: %v, want the one report and the user's own file", names)
	}
	// Any other format: the text line and no JSON line.
	md := evidenceDir(t, basketRow(t), unwrittenRow(t, "/api/me", "POST", verdictWriteUnverifiable))
	_, errOut, err = captureBoth(t, func() error { return cmdReport([]string{"-dir", md}) })
	text := "azhaq report: 1 of 2 rows left out of the reports: 1 unverifiable (a create was accepted, the created object could not be located)\n"
	if err != nil || errOut != text {
		t.Errorf("md: stderr %q (%v)", errOut, err)
	}
	if obj, _ := leftOutLine(t, errOut); obj != nil {
		t.Errorf("md: a JSON line %v", obj)
	}
	if names := filesIn(t, filepath.Join(md, "reports")); len(names) != 1 {
		t.Errorf("md: files in the output folder: %v", names)
	}
}

// Only left-out rows: the note stays, the counts follow it, every group is
// named and the rest are one number; the counts add up to the rows left out. No
// file is written, and one the user already has in the folder is not touched.
func TestReportCountsWhenEveryRowIsLeftOut(t *testing.T) {
	dir := evidenceDir(t,
		unwrittenRow(t, "/api/me", "POST", verdictWriteUnverifiable),
		unwrittenRow(t, "/api/me", "PUT", verdictWriteSender),
		unwrittenRow(t, "/api/me", "PATCH", verdictWriteNoChange),
		unwrittenRow(t, "/api/me", "DELETE", verdictWriteRefused),
		unwrittenRow(t, "/api/me", "", verdictSignedIn))
	mine := filepath.Join(dir, "reports", "left-out.json")
	if err := os.MkdirAll(filepath.Dir(mine), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mine, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, errOut, err := captureBoth(t, func() error { return cmdReport([]string{"-dir", dir, "-format", "json"}) })
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stderr under -format json, no row qualifies:\n%s", errOut)
	note := "azhaq report: no row in " + filepath.Join(dir, evidenceFile) + " is a role reading"
	obj, rest := leftOutLine(t, errOut)
	if !strings.HasPrefix(rest, note) || strings.Contains(rest, "rows left out of the reports") || !strings.HasSuffix(errOut, "}\n") ||
		strings.Count(errOut, "\n") != 2 {
		t.Errorf("stderr %q: want the note, then the JSON line, and no text line", errOut)
	}
	wantCounts(t, obj, map[string]float64{"rows_read": 5, "rows_left_out": 5, "unverifiable": 1, "sender": 1, "no_change": 1, "no_write_accepted": 2})
	if b, _ := os.ReadFile(mine); string(b) != "mine\n" {
		t.Errorf("a file of the user's named left-out.json is now %q", b)
	}
	if names := filesIn(t, filepath.Join(dir, "reports")); len(names) != 1 || names[0] != "left-out.json" {
		t.Errorf("files in the output folder: %v, want only the user's own", names)
	}
	// The default format: the note and the text line, as before.
	counts := "azhaq report: 5 of 5 rows left out of the reports: " +
		"1 unverifiable (a create was accepted, the created object could not be located), " +
		"1 sender (the replayed write changed the sender's own object), " +
		"1 no change (answered 2xx, changed nothing of the owner's), " +
		"2 where no write was accepted\n"
	_, errOut, err = captureBoth(t, func() error { return cmdReport([]string{"-dir", dir}) })
	if err != nil || !strings.HasPrefix(errOut, note) || !strings.HasSuffix(errOut, "\n"+counts) {
		t.Errorf("md: stderr %q (%v)", errOut, err)
	}
	if obj, _ := leftOutLine(t, errOut); obj != nil {
		t.Errorf("md: a JSON line %v", obj)
	}
	// A -url that does not qualify is still the error it was.
	_, _, err = captureBoth(t, func() error {
		return cmdReport([]string{"-dir", dir, "-url", "https://shop.example.test/api/me", "-method", "POST"})
	})
	if exitCode(err) != exitError || !strings.Contains(err.Error(), "report writes up a role reading") {
		t.Errorf("-url: %v", err)
	}
}

// Only qualifying rows: neither the text line nor the JSON line, in any format.
func TestReportPrintsNoCountsWhenNothingIsLeftOut(t *testing.T) {
	dir := evidenceDir(t, basketRow(t))
	for _, f := range []string{"md", "json"} {
		_, errOut, err := captureBoth(t, func() error { return cmdReport([]string{"-dir", dir, "-format", f}) })
		t.Logf("stderr under -format %s, nothing left out: %q", f, errOut)
		if err != nil || errOut != "" {
			t.Errorf("%s: stderr %q (%v)", f, errOut, err)
		}
	}
	for _, name := range filesIn(t, filepath.Join(dir, "reports")) {
		if strings.Contains(name, "left-out") {
			t.Errorf("%s written", name)
		}
	}
}

// -o FILE for one report: the file is the report and the folder gets nothing
// else, a report named left-out.json included.
func TestReportWritesNoFileButTheReports(t *testing.T) {
	dir := evidenceDir(t, basketRow(t), unwrittenRow(t, "/api/me", "PUT", verdictWriteSender))
	for _, name := range []string{"one.json", "left-out.json"} {
		to := t.TempDir()
		_, errOut, err := captureBoth(t, func() error {
			return cmdReport([]string{"-dir", dir, "-format", "json", "-o", filepath.Join(to, name)})
		})
		if err != nil {
			t.Fatal(err)
		}
		if names := filesIn(t, to); len(names) != 1 || names[0] != name {
			t.Errorf("-o %s: files %v, want only it", name, names)
		}
		b, _ := os.ReadFile(filepath.Join(to, name))
		var doc map[string]any
		if json.Unmarshal(b, &doc) != nil || doc["title"] == nil || doc["rows_left_out"] != nil {
			t.Errorf("-o %s is not the report: %s", name, b)
		}
		obj, _ := leftOutLine(t, errOut)
		wantCounts(t, obj, map[string]float64{"rows_read": 2, "rows_left_out": 1, "unverifiable": 0, "sender": 1, "no_change": 0, "no_write_accepted": 0})
	}
}
