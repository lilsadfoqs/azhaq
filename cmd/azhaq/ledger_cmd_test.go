package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/scope"
)

func TestLedgerCommandVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"http://a.test/1", "http://a.test/2", "http://a.test/3"} {
		l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: target, Host: "a.test"})
	}
	l.Close()
	if err := cmdLedger([]string{"-verify", path}); err != nil {
		t.Fatalf("intact ledger: %v", err)
	}
	raw, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(raw), "\n")
	os.WriteFile(path, []byte(strings.Join(lines[:3], "")), 0o644)
	if err := cmdLedger([]string{"-verify", path}); exitCode(err) != exitPartial || !strings.Contains(err.Error(), "cut from the end") {
		t.Fatalf("ledger without its seal: exit %d, %v", exitCode(err), err)
	}
	os.WriteFile(path, []byte(strings.Replace(string(raw), "a.test/2", "a.test/9", 1)), 0o644)
	err = cmdLedger([]string{"-verify", path})
	if exitCode(err) != exitPartial || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("edited ledger: exit %d, %v", exitCode(err), err)
	}
	if exitCode(cmdLedger(nil)) != exitUsage {
		t.Error("no file given is a usage error")
	}
}

// -verify alone cannot tell a ledger whose middle was cut and the rest
// re-chained from an intact one; -verify -seal, given the seal taken when
// the run ended, catches it.
func TestLedgerCommandVerifySealCatchesARechainedForgery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: fmt.Sprintf("http://a.test/%d", i), Host: "a.test"})
	}
	l.Close()
	trueSeal := l.Last()

	if err := cmdLedger([]string{"-verify", path, "-seal", trueSeal}); err != nil {
		t.Fatalf("the true seal should verify: %v", err)
	}

	// A forger able only to edit the file drops lines 4-15 and re-chains
	// (Seq, Prev, Hash) what remains, exactly as -record would: the result
	// is internally consistent, as a run that only ever sent 8 requests
	// would be.
	var kept []ledger.Entry
	i := 0
	if err := ledger.Read(path, func(e ledger.Entry) error {
		i++
		if i <= 3 || i > 15 {
			kept = append(kept, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(t.TempDir(), "l.jsonl")
	fl, err := ledger.Open(forged)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range kept {
		fl.Record(ledger.Entry{Kind: e.Kind, Method: e.Method, Target: e.Target, Host: e.Host})
	}
	fl.Close()

	// Plain -verify is fooled: the re-chained file is internally consistent.
	if err := cmdLedger([]string{"-verify", forged}); err != nil {
		t.Fatalf("a re-chained forgery should still look intact to plain -verify: %v", err)
	}
	err = cmdLedger([]string{"-verify", forged, "-seal", trueSeal})
	if exitCode(err) != exitPartial || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("-verify -seal should catch the forgery: exit %d, %v", exitCode(err), err)
	}

	// -seal also takes a file of seals, such as -seal-to writes.
	sealFile := filepath.Join(t.TempDir(), "seals.jsonl")
	os.WriteFile(sealFile, []byte(`{"time":"2026-01-01T00:00:00Z","ledger":"x","seal":"`+trueSeal+`","entries":20}`+"\n"), 0o644)
	err = cmdLedger([]string{"-verify", forged, "-seal", sealFile})
	if exitCode(err) != exitPartial {
		t.Fatalf("a seal file naming the removed seal should still catch the forgery: %v", err)
	}
}

// -seal-to writes the seal where the run's own files are not, to a file or
// to a URL, so -verify -seal has something to check against that a forger
// who can only edit the ledger's own files cannot also change.
func TestSealToWritesAFileAndPostsToAURL(t *testing.T) {
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "run.ledger.jsonl")
	sealFile := filepath.Join(dir, "seals.jsonl")

	led, err := startLedger(ledgerPath, "", dir, false, scope.Rules{}, sealFile)
	if err != nil {
		t.Fatal(err)
	}
	led.l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/", Host: "a.test"})
	rep := newReport("run")
	led.close(rep)

	raw, err := os.ReadFile(sealFile)
	if err != nil {
		t.Fatalf("-seal-to did not write %s: %v", sealFile, err)
	}
	var rec struct {
		Ledger  string `json:"ledger"`
		Seal    string `json:"seal"`
		Entries int    `json:"entries"`
	}
	if err := json.Unmarshal(raw[:len(raw)-1], &rec); err != nil {
		t.Fatalf("not one JSON line: %q: %v", raw, err)
	}
	if rec.Ledger != ledgerPath || rec.Entries != 1 || rec.Seal == "" {
		t.Errorf("seal record %+v", rec)
	}
	found := false
	for _, n := range rep.Notes {
		if strings.Contains(n, "-seal "+rec.Seal) {
			found = true
		}
	}
	if !found {
		t.Errorf("the summary note does not print the exact verify command: %v", rep.Notes)
	}
	if err := cmdLedger([]string{"-verify", ledgerPath, "-seal", sealFile}); err != nil {
		t.Errorf("the seal -seal-to wrote does not verify: %v", err)
	}

	var posted []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ledgerPath2 := filepath.Join(dir, "run2.ledger.jsonl")
	led2, err := startLedger(ledgerPath2, "", dir, false, scope.Rules{}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	led2.l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/", Host: "a.test"})
	led2.close(newReport("run"))
	if len(posted) == 0 || !strings.Contains(string(posted), `"seal"`) {
		t.Errorf("the URL did not receive the seal: %q", posted)
	}
}

func TestLedgerSummaryCountsByClass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/", Host: "a.test"})
	l.Record(ledger.Entry{Kind: "http", Class: ledger.ClassSource, Method: "GET", Target: "https://web.archive.org/x", Host: "web.archive.org"})
	l.Record(ledger.Entry{Kind: "dns", Class: ledger.ClassDNS, Method: "A", Target: "127.0.0.1:53", Host: "a.test"})
	l.Close()
	out, err := captureStdout(t, func() error { return ledgerSummary(path, true) })
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Classes map[string]int `json:"classes"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got.Classes["target"] != 1 || got.Classes["source"] != 1 || got.Classes["dns"] != 1 {
		t.Fatalf("classes %v", got.Classes)
	}
}

// A seal that is not in the chain exits 3 and says so, as the page does.
func TestLedgerVerifyWithAWrongSealSaysNoneOfItsSeals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/1", Host: "a.test"})
	l.Close()
	var verr error
	out, err := captureStdout(t, func() error {
		verr = cmdLedger([]string{"-verify", path, "-seal", strings.Repeat("0", 64)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if exitCode(verr) != exitPartial || !strings.Contains(out, "the chain is intact, but none of its seals is the one given") {
		t.Errorf("exit %d, output %q", exitCode(verr), out)
	}
}

// A -ledger file that cannot be appended to stops the command with exit 3
// before it sends a request, and the message names the file.
func TestLedgerThatCannotBeAppendedStopsBeforeTheFirstRequest(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	os.WriteFile(file, nil, 0o644)
	led := filepath.Join(file, "l.jsonl") // its parent is a file
	for _, args := range [][]string{
		{"run", "-url", srv.URL + "/", "-db", filepath.Join(dir, "r.db"), "-ledger", led},
		{"fuzz", "-u", srv.URL + "/FUZZ", "-w", file, "-db", filepath.Join(dir, "f.db"), "-ledger", led},
	} {
		_, errOut, code := cli(t, args...)
		if code != exitPartial || !strings.Contains(errOut, led) {
			t.Errorf("%s: exit %d, want 3 naming %s: %s", args[0], code, led, errOut)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached the server", hits.Load())
	}
}

// A ledger that fails in the middle of a run (here a peer's line cut at the
// end of the file) stops the run as the kill file does: the stand-in is not
// asked past the one request that may already have been in flight, the
// summary names the file and the error, and the exit is 3.
func TestLedgerThatFailsMidRunStopsTheRun(t *testing.T) {
	dir := t.TempDir()
	led := filepath.Join(dir, "l.jsonl")
	var hits atomic.Int64
	const tearAt = 5
	// One answer at a time: a request counted after the 5th is answered
	// after the file was cut, however long the cut takes on a busy machine.
	// Counted and cut apart, a slow cut let the whole list through.
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if hits.Add(1) == tearAt {
			f, _ := os.OpenFile(led, os.O_APPEND|os.O_WRONLY, 0o644)
			f.WriteString(`{"seq":99,"time":"2026-`) // cut: no newline
			f.Close()
		}
	}))
	defer srv.Close()
	var words strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&words, "w%d\n", i)
	}
	wl := filepath.Join(dir, "words.txt")
	os.WriteFile(wl, []byte(words.String()), 0o644)
	_, errOut, code := cli(t, "fuzz", "-u", srv.URL+"/FUZZ", "-w", wl, "-t", "4", "-db", filepath.Join(dir, "f.db"), "-ledger", led, "-json")
	if code != exitPartial {
		t.Errorf("exit %d, want 3: %s", code, errOut)
	}
	if !strings.Contains(errOut, led) || !strings.Contains(errOut, "cannot append") {
		t.Errorf("the summary does not name the file and the error: %s", errOut)
	}
	// A request the 3 other senders had let go before the file failed can be
	// unrecorded; none is sent after it.
	if n := hits.Load(); n < tearAt || n > tearAt+3 {
		t.Errorf("%d requests reached the server; the file failed at %d", n, tearAt)
	}
}

// A ledger that fails only at its seal, after the run stopped on its budget,
// keeps the stop (exit 4) and lists the failure; one that failed while the
// run was sending replaces the stop with it (exit 3) and keeps its words.
func TestLedgerCloseKeepsABudgetStopUnlessItHalted(t *testing.T) {
	for _, midRun := range []bool{false, true} {
		dir := t.TempDir()
		led := filepath.Join(dir, "l.jsonl")
		r, err := startLedger(led, "", dir, false, scope.Rules{}, "")
		if err != nil {
			t.Fatal(err)
		}
		r.l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/", Host: "a.test"})
		f, _ := os.OpenFile(led, os.O_APPEND|os.O_WRONLY, 0o644)
		f.WriteString(`{"seq":2,"time":"2026-`)
		f.Close()
		if midRun {
			r.l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/2", Host: "a.test"}) // fails: halts
			if egress.Killed() == nil {
				t.Fatal("a ledger that failed did not halt the run")
			}
		}
		rep := newReport("run")
		rep.Stopped = "the request budget of 3 is spent, 7 tasks known and not done"
		r.close(rep)
		if egress.Killed() != nil {
			t.Errorf("midRun=%v: the halt outlived the run", midRun)
		}
		failed := len(rep.Failed) == 1 && rep.Failed[0].Collector == "azhaq-ledger" && rep.warned
		notes := strings.Join(rep.Notes, "\n")
		if !failed {
			t.Errorf("midRun=%v: the failure is not listed: %+v", midRun, rep.Failed)
		}
		if midRun {
			if rep.Stopped != "" || !strings.Contains(notes, "7 tasks known and not done") {
				t.Errorf("midRun: stopped %q, notes %q", rep.Stopped, notes)
			}
		} else if rep.Stopped == "" {
			t.Errorf("the budget stop was lost: notes %q", notes)
		}
		rep.settle()
		if want := map[bool]int{false: exitLimit, true: exitPartial}[midRun]; rep.Exit != want {
			t.Errorf("midRun=%v: exit %d, want %d", midRun, rep.Exit, want)
		}
	}
}

// A kill file seen before the ledger failed does not hide the failure: the
// run that was sending when the file broke exits 3, whatever else stopped it.
// A halt with no kill file set is lifted when the run's ledger is closed.
func TestLedgerCloseSeesAHaltAfterTheKillFileAndClearsIt(t *testing.T) {
	for _, withKillFile := range []bool{true, false} {
		dir := t.TempDir()
		led := filepath.Join(dir, "l.jsonl")
		kill := ""
		if withKillFile {
			kill = filepath.Join(dir, "run.stop")
			os.WriteFile(kill, nil, 0o644)
		}
		r, err := startLedger(led, kill, dir, !withKillFile, scope.Rules{}, "")
		if err != nil {
			t.Fatal(err)
		}
		if withKillFile && egress.Killed() == nil {
			t.Fatal("the kill file is not seen")
		}
		f, _ := os.OpenFile(led, os.O_APPEND|os.O_WRONLY, 0o644)
		f.WriteString(`{"seq":1,"time":"2026-`)
		f.Close()
		r.l.Record(ledger.Entry{Kind: "http", Method: "GET", Target: "http://a.test/", Host: "a.test"}) // fails: halts
		if egress.Halted() == nil {
			t.Fatalf("withKillFile=%v: no halt", withKillFile)
		}
		rep := newReport("run")
		rep.Stopped = "the kill switch: kill file " + kill + " exists, 7 tasks known and not done"
		if !withKillFile {
			rep.Stopped = ""
		}
		r.close(rep)
		if egress.Halted() != nil || egress.Killed() != nil {
			t.Errorf("withKillFile=%v: the halt outlived the run: %v", withKillFile, egress.Killed())
		}
		rep.settle()
		if rep.Exit != exitPartial || rep.Stopped != "" {
			t.Errorf("withKillFile=%v: exit %d, stopped %q, want 3 and none", withKillFile, rep.Exit, rep.Stopped)
		}
	}
}
