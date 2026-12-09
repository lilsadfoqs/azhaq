package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// cutLab is a site whose /swagger-ui closes after cut(n) bytes of the 4096 it
// promises, n counting the cut answers it has sent.
func cutLab(t *testing.T, cut func(n int) int) (string, *atomic.Int32) {
	t.Helper()
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("<title>home</title><a href='/swagger-ui'>s</a>"))
			return
		}
		n := int(sent.Add(1)) - 1
		conn, buf, _ := w.(http.Hijacker).Hijack()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\n\r\n" + strings.Repeat("x", cut(n)))
		_ = buf.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &sent
}

func runCutLab(t *testing.T, url string) (string, report) {
	t.Helper()
	t.Chdir(t.TempDir())
	db := filepath.Join(t.TempDir(), "c.db")
	flags := []string{"-allow", "127.0.0.1", "-sources", "none", "-no-takeover", "-no-paths", "-no-favicon", "-no-tech", "-db", db, "-ledger", "off", "-retry", "0", "-json"}
	_, errOut, err := captureBoth(t, func() error { return run(append([]string{"run", "-url", url + "/"}, flags...)) })
	rep := lastReport(t, errOut)
	if exitCode(err) != exitOK || len(rep.Failed) != 1 || !rep.Failed[0].Retryable || rep.Repeatable != 0 || rep.Failures != 1 {
		t.Fatalf("first run: exit %d, failed %+v, repeatable %d\n%s", exitCode(err), rep.Failed, rep.Repeatable, errOut)
	}
	if e := rep.Failed[0].Error; !strings.HasPrefix(e, "closed after ") {
		t.Fatalf("first cut: %q", e)
	}
	return db, rep
}

// A server that always closes at 200 of 4096 bytes: the first cut is
// retryable, the same cut after -retry-failed is repeatable with its length,
// the hint no longer offers it and the summary counts it apart.
func TestRepeatedCutReadIsRepeatableAndNotOffered(t *testing.T) {
	url, sent := cutLab(t, func(int) int { return 200 })
	db, _ := runCutLab(t, url)
	if err := cmdResume([]string{"-db", db, "-json"}); err == nil || !strings.Contains(err.Error(), "-retry-failed asks them again") || !strings.Contains(err.Error(), "retryable") {
		t.Fatalf("after one cut the hint offers the retry: %v", err)
	}
	_, errOut, err := captureBoth(t, func() error { return cmdResume([]string{"-db", db, "-retry-failed", "-json"}) })
	rep := lastReport(t, errOut)
	if exitCode(err) != exitOK || sent.Load() != 2 {
		t.Fatalf("retry: exit %d after %d cut answers\n%s", exitCode(err), sent.Load(), errOut)
	}
	f := rep.Failed
	if len(f) != 1 || f[0].Error != "cut at 200 of 4096 bytes, twice (HTTP 200, application/octet-stream)" || f[0].Retryable || !f[0].Repeatable || f[0].Count != 1 {
		t.Fatalf("after the retry: %+v", f)
	}
	if rep.Failures != 1 || rep.Repeatable != 1 {
		t.Errorf("one failure, repeatable: failures %d, repeatable %d", rep.Failures, rep.Repeatable)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "-retry-failed: 1 failed targets of run "+rep.RunID+" asked again, 1 still fail") {
		t.Errorf("notes %v", rep.Notes)
	}
	// Not offered: resume says nothing is retryable, and -retry-failed asks nothing.
	err = cmdResume([]string{"-db", db, "-json"})
	if err == nil || strings.Contains(err.Error(), "-retry-failed asks") || !strings.Contains(err.Error(), "fail the same way every time") {
		t.Errorf("hint after a repeated cut: %v", err)
	}
	before := sent.Load()
	err = cmdResume([]string{"-db", db, "-retry-failed", "-json"})
	if err == nil || !strings.Contains(err.Error(), "nothing to retry") || sent.Load() != before {
		t.Errorf("-retry-failed after a repeated cut: %v, %d more requests", err, sent.Load()-before)
	}
	out, _, err := captureBoth(t, func() error { return run([]string{"query", "-db", db, "-failed"}) })
	if err != nil || !strings.Contains(out, "repeatable") || strings.Contains(out, "retryable") {
		t.Errorf("query -failed: %v\n%s", err, out)
	}
}

// A server that cuts at a new length every time is flaky, not repeatable:
// the failure stays retryable and the retry is offered.
func TestCutAtDifferentLengthsStaysRetryableInTheSummary(t *testing.T) {
	url, _ := cutLab(t, func(n int) int { return 100 + 10*n })
	db, _ := runCutLab(t, url)
	_, errOut, err := captureBoth(t, func() error { return cmdResume([]string{"-db", db, "-retry-failed", "-json"}) })
	rep := lastReport(t, errOut)
	f := rep.Failed
	if exitCode(err) != exitOK || len(f) != 1 || !f[0].Retryable || f[0].Repeatable || !strings.HasPrefix(f[0].Error, "closed after 110 of 4096 bytes") || rep.Repeatable != 0 {
		t.Fatalf("a cut at a new length: exit %d, failed %+v, repeatable %d", exitCode(err), f, rep.Repeatable)
	}
	if err := cmdResume([]string{"-db", db, "-json"}); err == nil || !strings.Contains(err.Error(), "-retry-failed asks them again") {
		t.Errorf("the hint still offers it: %v", err)
	}
}

// One input asked on several ports: a port that always closes at 200 of 4096
// bytes records its cut as any read does, and is repeatable after the retry.
func TestRepeatedCutOnOnePortOfSeveralIsRepeatable(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<title>ok</title>")) }))
	defer ok.Close()
	var sent atomic.Int32
	cutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		conn, buf, _ := w.(http.Hijacker).Hijack()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\n\r\n" + strings.Repeat("x", 200))
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer cutSrv.Close()
	cutURL := cutSrv.URL
	port := func(u string) string { return u[strings.LastIndex(u, ":")+1:] }
	t.Chdir(t.TempDir())
	db := filepath.Join(t.TempDir(), "p.db")
	_, errOut, err := captureBoth(t, func() error {
		return run([]string{"probe", "-u", "localhost", "-p", "http:" + port(ok.URL) + ",http:" + port(cutURL), "-allow", "localhost", "-allow", "127.0.0.1", "-db", db, "-ledger", "off", "-json"})
	})
	rep := lastReport(t, errOut)
	if len(rep.Failed) != 1 || !rep.Failed[0].Retryable || !strings.HasPrefix(rep.Failed[0].Error, "closed after 200 of 4096 bytes") {
		t.Fatalf("first run: exit %d, failed %+v\n%s", exitCode(err), rep.Failed, errOut)
	}
	_, errOut, err = captureBoth(t, func() error { return cmdResume([]string{"-db", db, "-retry-failed", "-json"}) })
	rep = lastReport(t, errOut)
	f := rep.Failed
	if len(f) != 1 || f[0].Error != "cut at 200 of 4096 bytes, twice (HTTP 200, application/octet-stream)" || f[0].Retryable || !f[0].Repeatable || rep.Repeatable != 1 {
		t.Fatalf("after the retry: exit %d, failed %+v, repeatable %d, %d cut answers\n%s", exitCode(err), f, rep.Repeatable, sent.Load(), errOut)
	}
	before := sent.Load()
	if err := cmdResume([]string{"-db", db, "-retry-failed", "-json"}); err == nil || !strings.Contains(err.Error(), "nothing to retry") || sent.Load() != before {
		t.Errorf("-retry-failed after a repeated cut: %v", err)
	}
}
