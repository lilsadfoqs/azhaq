package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
)

// silentFixture is a raw TCP stand-in that reads each request and then answers
// it with resp, or closes without a word when silent(n) says the n-th
// connection (from 1) gets none. It counts what it accepted.
type silentFixture struct {
	port    int
	accepts atomic.Int64
}

func newSilentFixture(t *testing.T, resp string, silent func(n int) bool) *silentFixture {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &silentFixture{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := int(f.accepts.Add(1))
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(make([]byte, 4096))
				if !silent(n) {
					_, _ = c.Write([]byte(resp))
				}
			}(c)
		}
	}()
	return f
}

func quickPause(t *testing.T) {
	t.Helper()
	old := verifyAskAgainPause
	verifyAskAgainPause = 10 * time.Millisecond
	t.Cleanup(func() { verifyAskAgainPause = old })
}

func openVerifyStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// A listener that drops the first connection and answers the second gives its
// result; the note counts one read sent again and answered; there is no failure.
func TestVerifyAReadThatGotNoAnswerIsAskedOnceMoreAndAnswers(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	quickPause(t)
	fx := newSilentFixture(t, redisInfoResp(), func(n int) bool { return n == 1 })
	results, failures, note := verifyStage(context.Background(), openVerifyStore(t), redisObs(fx.port, ""), nil, "azhaq run -verify")
	if len(failures) > 0 || len(results) != 1 || results[0].Label != verify.Observed {
		t.Fatalf("results %+v failures %v, want one observed result", results, failures)
	}
	if n := fx.accepts.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
	want := "1 verification reads got no answer and were sent again; 1 of them then answered"
	if !strings.Contains(note, want) {
		t.Errorf("note %q, want it to say %q", note, want)
	}
	if !strings.Contains(note, "1 results (0 proved, 1 observed,") {
		t.Errorf("note %q lost its count of results", note)
	}
}

// A listener that takes the connection and never answers is read exactly twice
// and named once, with the count in the printed line.
func TestVerifyAListenerThatNeverAnswersIsReadTwiceAndNamed(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	quickPause(t)
	fx := newSilentFixture(t, "", func(int) bool { return true })
	other := newSilentFixture(t, "", func(int) bool { return true })
	obs := append(redisObs(fx.port, ""), redisObs(other.port, "")...)
	results, failures, note := verifyStage(context.Background(), openVerifyStore(t), obs, nil, "azhaq run -verify")
	if len(results) != 0 {
		t.Fatalf("results %+v, want none", results)
	}
	if fx.accepts.Load() != 2 || other.accepts.Load() != 2 {
		t.Errorf("connections %d and %d, want 2 each", fx.accepts.Load(), other.accepts.Load())
	}
	if len(failures) != 1 {
		t.Fatalf("failures %+v, want one", failures)
	}
	f := failures[0]
	if f.Count != 2 || !f.Retryable || len(f.Targets) != 2 {
		t.Errorf("failure %+v, want count 2, retryable, two targets", f)
	}
	for _, port := range []int{fx.port, other.port} {
		want := fmt.Sprintf("127.0.0.1:%d redis-info", port)
		found := false
		for _, tg := range f.Targets {
			found = found || tg == want
		}
		if !found {
			t.Errorf("targets %v do not name %q", f.Targets, want)
		}
	}
	if want := "2 verification reads got no answer and were sent again; 0 of them then answered"; !strings.Contains(note, want) {
		t.Errorf("note %q, want %q", note, want)
	}
	var buf bytes.Buffer
	(&report{Command: "run", Failed: failures}).print(&buf)
	t.Logf("note: %s", note)
	t.Logf("printed: %s", strings.TrimSpace(buf.String()))
	line := buf.String()
	if !strings.Contains(line, "! azhaq-verify failed: a verification read still got no answer when asked again ×2 (127.0.0.1:") ||
		!strings.Contains(line, " redis-info") || !strings.Contains(line, "[retryable]") {
		t.Errorf("printed line %q", line)
	}
}

// A closed port is a refusal, which is an answer: read once, counted as before,
// and not named as a listener that stayed silent.
func TestVerifyAClosedPortIsReadOnce(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	quickPause(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	results, failures, note := verifyStage(context.Background(), openVerifyStore(t), redisObs(port, ""), nil, "azhaq run -verify")
	if len(results) != 0 || len(failures) != 1 || failures[0].Count != 1 || len(failures[0].Targets) != 0 {
		t.Fatalf("results %v failures %+v, want one failure of count 1 naming no silent listener", results, failures)
	}
	if got := egress.Current().Sent(); got != 1 {
		t.Errorf("%d reads taken from the budget, want 1", got)
	}
	if strings.Contains(note, "sent again") {
		t.Errorf("note %q says a read was sent again", note)
	}
}

// The second try takes budget and pace like the first and is a line of the
// ledger of its own.
func TestVerifySecondTryTakesBudgetPaceAndLedgerLine(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	quickPause(t)
	egress.SetRate(4) // burst 1: the second try waits a quarter of a second
	fx := newSilentFixture(t, redisInfoResp(), func(n int) bool { return n == 1 })
	dir := t.TempDir()
	ledPath := filepath.Join(dir, "ledger.jsonl")
	led, err := ledger.Open(ledPath)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(led)
	defer ledger.Use(nil)
	t0 := time.Now()
	results, failures, _ := verifyStage(context.Background(), openVerifyStore(t), redisObs(fx.port, ""), nil, "azhaq run -verify")
	took := time.Since(t0)
	if err := led.Close(); err != nil {
		t.Fatal(err)
	}
	if len(failures) > 0 || len(results) != 1 {
		t.Fatalf("results %v failures %v", results, failures)
	}
	if got := egress.Current().Sent(); got != 2 {
		t.Errorf("%d reads taken from the budget, want 2", got)
	}
	if took < 200*time.Millisecond {
		t.Errorf("both reads took %v: the second was not paced", took)
	}
	n := 0
	if err := ledger.Read(ledPath, func(e ledger.Entry) error {
		if e.Kind == "tcp" && e.Collector == "azhaq-verify" {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("ledger holds %d azhaq-verify connects, want 2", n)
	}
}

// With a budget of one request the read that got no answer is not asked again:
// a stop, which is no failure.
func TestVerifyBudgetOfOneDoesNotAskAgain(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	quickPause(t)
	egress.SetMaxRequests(1)
	fx := newSilentFixture(t, redisInfoResp(), func(n int) bool { return n == 1 })
	results, failures, note := verifyStage(context.Background(), openVerifyStore(t), redisObs(fx.port, ""), nil, "azhaq run -verify")
	if len(results) != 0 || len(failures) != 0 {
		t.Fatalf("results %v failures %v, want neither: a stop", results, failures)
	}
	if n := fx.accepts.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
	if !strings.Contains(note, "the run's limit stopped them") || strings.Contains(note, "then answered") {
		t.Errorf("note %q, want the limit named and no read sent again", note)
	}
}

// A run that was stopped does not ask again.
func TestVerifyACancelledRunDoesNotAskAgain(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	old := verifyAskAgainPause
	verifyAskAgainPause = time.Minute
	t.Cleanup(func() { verifyAskAgainPause = old })
	fx := newSilentFixture(t, redisInfoResp(), func(int) bool { return true })
	ctx, cancel := context.WithCancel(context.Background())
	run := newVerifyRun(ctx, openVerifyStore(t), "azhaq run -verify")
	reads := verify.Reads(advisory.ServicesAnyVersion(redisObs(fx.port, "")), nil)
	if len(reads) != 1 {
		t.Fatalf("%d reads", len(reads))
	}
	go func() {
		for fx.accepts.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	done := make(chan struct{})
	go func() { run.tcp(ctx, reads[0]); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the read waited out its pause after the run was stopped")
	}
	if n := fx.accepts.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// Which errors are a read that got no answer.
func TestVerifyAskAgainClassifiesErrors(t *testing.T) {
	dial := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", err)}
	}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"dial timeout", &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}, true},
		{"deadline", context.DeadlineExceeded, true},
		{"reset", dial(syscall.ECONNRESET), true},
		{"broken pipe", syscall.EPIPE, true},
		{"closed before an answer", io.EOF, true},
		{"cut short", io.ErrUnexpectedEOF, true},
		{"empty read", fmt.Errorf("x: %w", verify.ErrNoAnswer), true},
		{"refused", dial(syscall.ECONNREFUSED), false},
		{"no route", dial(syscall.EHOSTUNREACH), false},
		{"scope", neterr.ErrOutOfScope, false},
		{"port scope", neterr.ErrOutOfPort, false},
		{"budget", neterr.ErrBudget, false},
		{"kill file", neterr.ErrKilled, false},
		{"cancelled", context.Canceled, false},
		{"other", errors.New("check x has no request for y"), false},
	} {
		if got := readNoAnswer(c.err); got != c.want {
			t.Errorf("%s: asked again %v, want %v", c.name, got, c.want)
		}
	}
}
