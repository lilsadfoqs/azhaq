package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// silentLabEnv makes the test binary act as a lab that binds the address it
// is given and answers nothing (see TestMain).
const silentLabEnv = "AZHAQ_BENCH_SILENT_LAB"

func silentLab() {
	c, err := net.ListenPacket("udp", os.Getenv(silentLabEnv))
	if err != nil {
		fmt.Fprintln(os.Stderr, "stand-in lab:", err)
		os.Exit(3)
	}
	defer c.Close()
	fmt.Fprintln(os.Stderr, "stand-in lab: bound, no zone loaded")
	buf := make([]byte, 512)
	for {
		if _, _, err := c.ReadFrom(buf); err != nil {
			return
		}
	}
}

// useSilentLab swaps the lab start for the stand-in and returns the number
// of times it was started. Nothing answers on labShared or at the lab.
func useSilentLab(t *testing.T) *int {
	t.Helper()
	oldRec, oldWork, oldProf := rec, work, prof
	oldShared, oldWait, oldAns, oldBuild, oldCmd := labShared, labWait, labAnswers, labBuild, labCommand
	oldAt, oldWhy, oldNoted, oldProc := labAt, labWhy, labNoted, labProc
	t.Cleanup(func() {
		rec, work, prof = oldRec, oldWork, oldProf
		labShared, labWait, labAnswers, labBuild, labCommand = oldShared, oldWait, oldAns, oldBuild, oldCmd
		labOnce, labAt, labWhy, labNoted, labProc = sync.Once{}, oldAt, oldWhy, oldNoted, oldProc
	})
	rec, work, prof = record{}, t.TempDir(), ""
	labOnce, labAt, labWhy, labNoted, labProc = sync.Once{}, "", "", false, nil
	labShared, labWait = "127.0.0.1:1", 300*time.Millisecond
	labAnswers = func(addr string) bool { return false }
	labBuild = func(string) ([]byte, error) { return nil, nil }
	starts := new(int)
	labCommand = func(_, addr string) *exec.Cmd {
		*starts++
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), silentLabEnv+"="+addr)
		return cmd
	}
	return starts
}

// A lab that never answers is started twice, then reported once as a failed
// check; what needed it is listed as not run, not as azhaq's failures.
func TestLabThatNeverAnswersIsOneFailureAndTheRestNotRun(t *testing.T) {
	starts := useSilentLab(t)
	row := benchLab()
	if *starts != 2 {
		t.Errorf("the lab was started %d times, want 2 (one restart)", *starts)
	}
	if labProc != nil {
		t.Errorf("a lab that never answered is kept as the lab")
	}
	if row.Resolver != "" || !strings.HasPrefix(row.NotRun, labNotRun) {
		t.Errorf("row: %+v", row)
	}
	failed, skipped := 0, map[string]bool{}
	for _, c := range rec.Checks {
		switch {
		case c.Skipped:
			if c.Pass || !strings.HasPrefix(c.Detail, labNotRun) {
				t.Errorf("skipped check %q: %+v", c.Name, c)
			}
			skipped[c.Name] = true
		case !c.Pass:
			failed++
			if c.Name != labAnswersCheck {
				t.Errorf("failed check %q is not the lab's", c.Name)
			}
			for _, want := range []string{"start 1", "start 2", "no answer for www.azqlab.lan", "stand-in lab: bound, no zone loaded"} {
				if !strings.Contains(c.Detail, want) {
					t.Errorf("the reason lacks %q: %s", want, c.Detail)
				}
			}
		default:
			t.Errorf("check %q passed with no lab", c.Name)
		}
	}
	if failed != 1 {
		t.Errorf("%d failed checks, want 1", failed)
	}
	if len(skipped) != len(labChecks) {
		t.Errorf("%d checks not run, want %d: %v", len(skipped), len(labChecks), skipped)
	}
	for _, n := range labChecks {
		if !skipped[n] {
			t.Errorf("%q is not listed as not run", n)
		}
	}
}

// The brute-force comparison lists its two checks as not run, under its
// profile, and adds no second failure when the lab unit already named one.
func TestBruteForceWithoutLabIsNotRun(t *testing.T) {
	useSilentLab(t)
	prof = profPolite
	// The names are the ones barOne records, so a reader sees the same rows.
	rec = record{}
	barOne("dns brute force", 1, 1, 1, 1, bruteEvidence, "azhaq x vs dnsx y", "")
	var want []string
	for _, c := range rec.Checks {
		want = append(want, c.Name)
	}
	rec = record{}
	labAddr()
	noteLabDown()
	skipBar("dns brute force", bruteEvidence)
	noteLabDown() // the lab unit finds the same lab down: no second failure
	var got []string
	failed := 0
	for _, c := range rec.Checks {
		if c.Skipped {
			got = append(got, c.Name)
		} else if !c.Pass {
			failed++
		}
	}
	if len(want) != 2 || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("not-run names %q, barOne's %q", got, want)
	}
	if failed != 1 || len(rec.Checks) != 3 {
		t.Errorf("%d failed of %d checks, want 1 of 3", failed, len(rec.Checks))
	}
}

// A lab that answers on the second start is used, after one restart.
func TestLabRestartedOnceWhenTheFirstStaysSilent(t *testing.T) {
	starts := useSilentLab(t)
	answering := ""
	labAnswers = func(addr string) bool { return addr == answering }
	labCommand = func(_, addr string) *exec.Cmd {
		*starts++
		if *starts == 2 {
			answering = addr // the second one is the good one
		}
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), silentLabEnv+"="+addr)
		return cmd
	}
	at, _ := labAddr()
	t.Cleanup(stopLab)
	if *starts != 2 || at == "" || at != answering || labWhy != "" {
		t.Errorf("starts %d, lab %q, answering %q, why %q", *starts, at, answering, labWhy)
	}
}

// A lab that exits at once is reported with what it printed, without
// waiting out the whole wait.
func TestLabThatExitsNamesItsStderr(t *testing.T) {
	useSilentLab(t)
	labWait = time.Minute
	labCommand = func(_, addr string) *exec.Cmd {
		return exec.Command("sh", "-c", "echo 'listen udp: address in use' >&2; exit 1")
	}
	t0 := time.Now()
	at, _ := labAddr()
	if at != "" || !strings.Contains(labWhy, "listen udp: address in use") || !strings.Contains(labWhy, "it exited") {
		t.Errorf("lab %q, why %q", at, labWhy)
	}
	if time.Since(t0) > 20*time.Second {
		t.Errorf("took %s", time.Since(t0))
	}
}
