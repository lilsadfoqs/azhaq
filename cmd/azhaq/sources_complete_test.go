package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
)

// srcComplete is the summary's sources_complete: nil when no source was asked.
func srcComplete(rep report) string {
	if rep.SourcesComplete == nil {
		return "absent"
	}
	return fmt.Sprint(*rep.SourcesComplete)
}

// loopbackDown serves a source that answers 502, or the status given: a
// stand-in on 127.0.0.1. A subs source waits out a 5xx, so it is given a 403.
func loopbackDown(t *testing.T, status ...int) string {
	t.Helper()
	code := append(status, http.StatusBadGateway)[0]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(code), code)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func standIns(t *testing.T, srcs ...subcol.TestSource) func() {
	t.Helper()
	t.Chdir(t.TempDir())
	return subcol.UseTestSources(srcs...)
}

// subs: a source the user asked failed and another answered: sources_complete
// is false, the run still exits 0 and the text summary names the source.
func TestSubsSourcesCompleteFalseWhenOneFailed(t *testing.T) {
	defer standIns(t,
		subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.org"}},
		subcol.TestSource{Name: "bad", Default: true, URL: loopbackDown(t, http.StatusForbidden), Err: errors.New("HTTP 403")},
	)()
	_, rep, code := runContract(t, "subs", "-d", "example.org", "-no-history")
	if code != exitOK || !rep.Complete || srcComplete(rep) != "false" || rep.Failures != 1 {
		t.Errorf("exit %d, complete %v, sources_complete %s, failures %d", code, rep.Complete, srcComplete(rep), rep.Failures)
	}
	_, errOut, err := captureBoth(t, func() error { return run([]string{"subs", "-d", "example.org", "-no-history"}) })
	if err != nil || !strings.Contains(errOut, "sources incomplete: bad failed") {
		t.Errorf("exit %d, the text summary does not name the source:\n%s", exitCode(err), errOut)
	}
}

// subs: every passive source failed: the results are short, exit 3.
func TestSubsEverySourceFailedExits3(t *testing.T) {
	defer standIns(t,
		subcol.TestSource{Name: "bad", Default: true, Err: errors.New("boom")},
		subcol.TestSource{Name: "worse", Default: true, Err: errors.New("HTTP 504")},
	)()
	_, rep, code := runContract(t, "subs", "-d", "example.org", "-no-history")
	if code != exitPartial || rep.Complete || srcComplete(rep) != "false" {
		t.Errorf("exit %d, complete %v, sources_complete %s", code, rep.Complete, srcComplete(rep))
	}
}

// subs: every source answered: true, exit 0, nothing said.
func TestSubsEverySourceAnsweredIsSourcesComplete(t *testing.T) {
	defer standIns(t,
		subcol.TestSource{Name: "one", Default: true, Names: []string{"a.example.org"}},
		subcol.TestSource{Name: "two", Default: true, Names: []string{"b.example.org"}},
	)()
	_, rep, code := runContract(t, "subs", "-d", "example.org", "-no-history")
	if code != exitOK || !rep.Complete || srcComplete(rep) != "true" {
		t.Errorf("exit %d, complete %v, sources_complete %s", code, rep.Complete, srcComplete(rep))
	}
	_, errOut, _ := captureBoth(t, func() error { return run([]string{"subs", "-d", "example.org", "-no-history"}) })
	if strings.Contains(errOut, "sources incomplete") {
		t.Errorf("a complete run says it is incomplete:\n%s", errOut)
	}
}

// subs: -strict-exit keeps its meaning, any failure exits 3; and it does not
// make a run with all sources answering fail.
func TestSubsStrictExitUnchangedBySourcesComplete(t *testing.T) {
	defer standIns(t,
		subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.org"}},
		subcol.TestSource{Name: "bad", Default: true, Err: errors.New("boom")},
	)()
	_, rep, code := runContract(t, "subs", "-d", "example.org", "-no-history", "-strict-exit")
	if code != exitPartial || rep.Complete || srcComplete(rep) != "false" {
		t.Errorf("-strict-exit: exit %d, complete %v, sources_complete %s", code, rep.Complete, srcComplete(rep))
	}
	subcol.UseTestSources(subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.org"}})
	if _, rep, code = runContract(t, "subs", "-d", "example.org", "-no-history", "-strict-exit"); code != exitOK || srcComplete(rep) != "true" {
		t.Errorf("-strict-exit, all answered: exit %d, sources_complete %s", code, srcComplete(rep))
	}
}

// subs: a source that was not asked (outside the default set, no -all-sources)
// does not count as failed, and one that -all-sources asked does.
func TestSubsUnaskedSourceIsNotFailed(t *testing.T) {
	defer standIns(t,
		subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.org"}},
		subcol.TestSource{Name: "extra", Default: false, Err: errors.New("boom")},
	)()
	_, rep, code := runContract(t, "subs", "-d", "example.org", "-no-history")
	if code != exitOK || srcComplete(rep) != "true" || rep.Failures != 0 {
		t.Errorf("not asked: exit %d, sources_complete %s, failures %d", code, srcComplete(rep), rep.Failures)
	}
	if _, rep, code = runContract(t, "subs", "-d", "example.org", "-no-history", "-all-sources"); code != exitOK || srcComplete(rep) != "false" {
		t.Errorf("-all-sources asked it: exit %d, sources_complete %s", code, srcComplete(rep))
	}
}

// A source cut by -source-timeout did not answer: false, though another did.
func TestSubsSourceTimeoutCutMakesSourcesIncomplete(t *testing.T) {
	defer standIns(t,
		subcol.TestSource{Name: "good", Default: true, Names: []string{"a.example.org"}},
		subcol.TestSource{Name: "slow", Default: true, Names: []string{"b.example.org"}, Delay: 10 * time.Second},
	)()
	_, rep, code := runContract(t, "subs", "-d", "example.org", "-no-history", "-source-timeout", "300ms")
	if code != exitOK || srcComplete(rep) != "false" || rep.Sources == nil || rep.Sources.FailedSources["slow"] == "" {
		t.Errorf("exit %d, sources_complete %s, sources %+v", code, srcComplete(rep), rep.Sources)
	}
}

// What the tally counts: a row not asked is out, one still running is not an answer.
func TestSourceHealthCompleteCountsOnlyWhatWasAsked(t *testing.T) {
	h := newHealthTally(false)
	h.add("example.org", map[string]any{
		"good":  map[string]any{"count": 1.0, "default": true},
		"keyed": map[string]any{"skipped": "needs a key"},
	})
	if r := h.result(); !r.complete() || r.allFailed() || r.Asked != 1 {
		t.Errorf("a source that needs a key and was not asked: %+v", r)
	}
	h.add("example.net", map[string]any{"slow": map[string]any{"error": "still running when the run stopped", "running": true, "default": true}})
	if r := h.result(); r.complete() || r.allFailed() || !strings.Contains(r.incompleteLine(), "1 still running") {
		t.Errorf("a source still running: %+v, %q", r, r.incompleteLine())
	}
}

// urls: archives whose failure is a 502 from a loopback stand-in.
func TestURLsSourcesCompleteByHowTheArchivesAnswered(t *testing.T) {
	down := loopbackDown(t)
	t.Run("one failed, another answered", func(t *testing.T) {
		code, rep, _ := runCutWayback(t, "504", true)
		if code != exitOK || !rep.Complete || srcComplete(rep) != "false" || rep.Failures != 1 {
			t.Errorf("exit %d, complete %v, sources_complete %s, failures %d", code, rep.Complete, srcComplete(rep), rep.Failures)
		}
	})
	t.Run("every archive failed", func(t *testing.T) {
		t.Chdir(t.TempDir())
		_, errOut, err := urlsRun(t, "-d", "example.org", "-providers", "wayback,otx", "-urls-pause", "0", "-retries", "0", "-json",
			"-archive", "wayback="+down+"/wayback", "-archive", "otx="+down+"/otx")
		rep := lastReport(t, errOut)
		if exitCode(err) != exitPartial || rep.Complete || srcComplete(rep) != "false" || rep.Failures != 2 {
			t.Errorf("exit %d, complete %v, sources_complete %s, failures %d", exitCode(err), rep.Complete, srcComplete(rep), rep.Failures)
		}
	})
	t.Run("every archive answered", func(t *testing.T) {
		t.Chdir(t.TempDir())
		_, errOut, err := urlsRun(t, append([]string{"-d", "example.org", "-json", "-urls-pause", "0"}, recordedArchives(t, "")...)...)
		if rep := lastReport(t, errOut); exitCode(err) != exitOK || srcComplete(rep) != "true" {
			t.Errorf("exit %d, sources_complete %s", exitCode(err), srcComplete(rep))
		}
	})
	t.Run("an archive not asked", func(t *testing.T) {
		t.Chdir(t.TempDir())
		args := append([]string{"-d", "example.org", "-providers", "otx,commoncrawl", "-json", "-urls-pause", "0"}, recordedArchives(t, "504")...)
		_, errOut, err := urlsRun(t, args...)
		if rep := lastReport(t, errOut); exitCode(err) != exitOK || srcComplete(rep) != "true" || rep.Failures != 0 {
			t.Errorf("exit %d, sources_complete %s, failures %d: wayback was not asked", exitCode(err), srcComplete(rep), rep.Failures)
		}
	})
	t.Run("-strict-exit", func(t *testing.T) {
		code, rep, _ := runCutWayback(t, "504", true, "-strict-exit")
		if code != exitPartial || rep.Complete || srcComplete(rep) != "false" {
			t.Errorf("exit %d, complete %v, sources_complete %s", code, rep.Complete, srcComplete(rep))
		}
	})
	t.Run("the text line names the archive", func(t *testing.T) {
		t.Chdir(t.TempDir())
		args := append([]string{"urls", "-d", "example.org", "-providers", "wayback,otx", "-urls-pause", "0", "-retries", "0"}, cutWayback(t, "504", true)...)
		_, errOut, _ := captureBoth(t, func() error { return run(args) })
		if !strings.Contains(errOut, "sources incomplete: wayback failed") {
			t.Errorf("summary:\n%s", errOut)
		}
	})
}

// runStage runs `run` with only one collector on, so that nothing but the
// stand-ins is asked: no resolver, no RDAP, no real archive.
func runStage(t *testing.T, collector string, extra ...string) (int, report, string) {
	t.Helper()
	t.Setenv("AZHAQ_DATA_DIR", t.TempDir())
	args := append([]string{"run", "-domain", "example.org", "-passive", "-depth", "0", "-no-history", "-json", "-ledger", "off", "-skip", skipAllBut(collector)}, extra...)
	_, errOut, err := captureBoth(t, func() error { return run(args) })
	return exitCode(err), lastReport(t, errOut), errOut
}

// run asks the same sources: its subdomain stage has the field, and exit 3
// when every one of them failed.
func TestRunSubdomainStageSourcesComplete(t *testing.T) {
	cases := []struct {
		name string
		srcs []subcol.TestSource
		code int
		want string
	}{
		{"all answered", []subcol.TestSource{{Name: "one", Default: true, Names: []string{"a.example.org"}}, {Name: "two", Default: true, Names: []string{"b.example.org"}}}, exitOK, "true"},
		{"one failed", []subcol.TestSource{{Name: "one", Default: true, Names: []string{"a.example.org"}}, {Name: "bad", Default: true, Err: errors.New("boom")}}, exitOK, "false"},
		{"all failed", []subcol.TestSource{{Name: "bad", Default: true, Err: errors.New("boom")}, {Name: "worse", Default: true, Err: errors.New("boom")}}, exitPartial, "false"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer standIns(t, c.srcs...)()
			code, rep, errOut := runStage(t, "azhaq-subdomains")
			if code != c.code || srcComplete(rep) != c.want {
				t.Errorf("exit %d, sources_complete %s, want %d and %s\n%s", code, srcComplete(rep), c.code, c.want, errOut)
			}
		})
	}
}

// run's archive stage: the archives are loopback stand-ins, one answering and
// one not, then none answering.
func TestRunArchiveStageSourcesComplete(t *testing.T) {
	down := loopbackDown(t)
	only := func(names ...string) []string {
		var f []string
		for _, n := range names {
			f = append(f, "-urls-archive", n+"="+down+"/"+n)
		}
		return f
	}
	t.Run("every archive failed", func(t *testing.T) {
		t.Chdir(t.TempDir())
		code, rep, errOut := runStage(t, "azhaq-urls", append(only("wayback", "otx"), "-urls-sources", "wayback,otx", "-urls-retries", "0")...)
		if code != exitPartial || srcComplete(rep) != "false" {
			t.Errorf("exit %d, sources_complete %s\n%s", code, srcComplete(rep), errOut)
		}
	})
	t.Run("one failed, others answered", func(t *testing.T) {
		t.Chdir(t.TempDir())
		flags := recordedArchives(t, "504")
		var f []string
		for i, a := range flags {
			if a == "-archive" {
				f = append(f, "-urls-archive")
			} else {
				f = append(f, flags[i])
			}
		}
		code, rep, errOut := runStage(t, "azhaq-urls", append(f, "-urls-retries", "0")...)
		if code != exitOK || srcComplete(rep) != "false" {
			t.Errorf("exit %d, sources_complete %s\n%s", code, srcComplete(rep), errOut)
		}
	})
}
