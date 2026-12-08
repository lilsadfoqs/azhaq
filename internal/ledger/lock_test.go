package ledger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

const writerEnv = "LEDGER_TEST_WRITER"

// TestLedgerWriterProcess is the second process of the two-writer tests: it
// does nothing unless the test that started it set its environment.
func TestLedgerWriterProcess(t *testing.T) {
	path, name := os.Getenv(writerEnv), os.Getenv(writerEnv+"_NAME")
	if path == "" {
		t.Skip("started by TestTwoProcessesOnOneLedgerKeepTheChain")
	}
	n, _ := strconv.Atoi(os.Getenv(writerEnv + "_N"))
	batch, _ := strconv.Atoi(os.Getenv(writerEnv + "_BATCH"))
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Both writers are open before either writes, so their lines interleave.
	os.WriteFile(path+"."+name+".ready", nil, 0o644)
	for deadline := time.Now().Add(30 * time.Second); len(readyFiles(path)) < 2 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	entry := func(i int) Entry {
		return Entry{Kind: "http", Method: "GET", Target: fmt.Sprintf("http://a.test/%s/%d", name, i), Host: "a.test", Collector: name}
	}
	for i := 0; i < n; {
		if batch == 0 {
			l.Record(entry(i))
			i++
			continue
		}
		es := make([]Entry, batch)
		for j := range es {
			es[j] = entry(i + j)
		}
		l.RecordMany(es)
		i += batch
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func readyFiles(path string) []string {
	m, _ := filepath.Glob(path + ".*.ready")
	return m
}

// twoWriters runs two processes that append n entries each to one new file,
// batch lines at a time when batch is not 0, and returns the file.
func twoWriters(t *testing.T, n, batch int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "two.jsonl")
	var wg sync.WaitGroup
	outs := make([][]byte, 2)
	errs := make([]error, 2)
	for i, name := range []string{"one", "two"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestLedgerWriterProcess$")
			cmd.Env = append(os.Environ(), writerEnv+"="+path, writerEnv+"_NAME="+name,
				writerEnv+"_N="+strconv.Itoa(n), writerEnv+"_BATCH="+strconv.Itoa(batch))
			outs[i], errs[i] = cmd.CombinedOutput()
		}()
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("writer %d: %v\n%s", i, errs[i], outs[i])
		}
	}
	return path
}

// runsOf is the lengths of the runs of lines one writer wrote in a row, seals left out.
func runsOf(t *testing.T, path string) (runs []int, by map[string]int) {
	t.Helper()
	by = map[string]int{}
	last := ""
	if err := Read(path, func(e Entry) error {
		by[e.Collector]++
		if e.Collector != last {
			runs, last = append(runs, 0), e.Collector
		}
		runs[len(runs)-1]++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return runs, by
}

// Two processes that append 10,000 entries each to one file leave a chain
// that verifies, with every entry of both in it, and their lines mixed.
func TestTwoProcessesOnOneLedgerKeepTheChain(t *testing.T) {
	const n = 10000
	path := twoWriters(t, n, 0)
	c, err := Verify(path)
	if err != nil || c.BadLine != 0 || c.Entries != 2*n || c.Seals != 2 {
		t.Fatalf("verify: %+v %v", c, err)
	}
	runs, by := runsOf(t, path)
	if by["one"] != n || by["two"] != n {
		t.Fatalf("entries by writer: %v, want %d each", by, n)
	}
	if len(runs) <= 2 {
		t.Fatalf("the writers did not interleave: %d runs of lines", len(runs))
	}
}

// A batch whose lines are more than the 4096 bytes the buffer holds is
// written under one lock: no line of the other writer lands inside it.
func TestTwoProcessesWritingBatchesOverTheBufferKeepTheChain(t *testing.T) {
	const n, batch = 10000, 100
	path := twoWriters(t, n, batch)
	if c, err := Verify(path); err != nil || c.Entries != 2*n || c.Seals != 2 {
		t.Fatalf("verify: %+v %v", c, err)
	}
	runs, _ := runsOf(t, path)
	if len(runs) <= 2 {
		t.Fatalf("the writers did not interleave: %d runs", len(runs))
	}
	for _, r := range runs {
		if r%batch != 0 {
			t.Fatalf("a batch was split by the other writer: a run of %d lines, batches are %d", r, batch)
		}
	}
}

// Two handles of one process on one file, writing by turns, are two writers
// too: each continues from the line the other left.
func TestTwoHandlesOnOneFileInterleave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.jsonl")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		a.Record(Entry{Kind: "http", Target: "http://a.test/a"})
		b.Record(Entry{Kind: "http", Target: "http://a.test/b"})
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if c, err := Verify(path); err != nil || c.Entries != 100 || c.Seals != 2 {
		t.Fatalf("verify: %+v %v", c, err)
	}
	if lines, opened := a.Tally(); opened != 0 || lines[Kind3{ClassTarget, "http", ""}] != 50 {
		t.Fatalf("a counts %v after %d, want its own 50 after 0", lines, opened)
	}
	if a.Count() != 101 { // the 100 lines of both and a's seal: b's came after
		t.Fatalf("a counts %d lines in the file, want 101", a.Count())
	}
}

// A file that cannot be opened for appending is refused by Open, so a run
// stops before it sends anything.
func TestOpenRefusesAFileItCannotAppendTo(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "file")
	os.WriteFile(notDir, nil, 0o644)
	for _, path := range []string{filepath.Join(notDir, "l.jsonl"), dir} {
		if l, err := Open(path); err == nil {
			l.Close()
			t.Errorf("Open(%s) did not fail", path)
		}
	}
}

// A last line that was cut (a writer killed between two writes) is not
// continued: the ledger fails, keeps that first error, writes nothing more
// and no seal, and OnFail is told once.
func TestATornTailStopsTheLedgerForGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "torn.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var told int
	l.OnFail = func(error) { told++ }
	l.Record(Entry{Kind: "http", Target: "http://a.test/1"})
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"seq":2,"time":"2026-`) // no newline: a peer was killed here
	f.Close()
	before, _ := os.ReadFile(path)
	for i := 0; i < 3; i++ { // the second and third meet the same file
		l.Record(Entry{Kind: "http", Target: "http://a.test/x"})
	}
	if l.Failed() == nil || told != 1 {
		t.Fatalf("failed %v, told %d times", l.Failed(), told)
	}
	first := l.Failed()
	if err := l.Close(); err == nil || err != first {
		t.Fatalf("Close = %v, want the first error %v", err, first)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatalf("the file changed after the failure:\n%q\n%q", before, after)
	}
}

// A lock the file system refuses is a failure, in Open (before a request is
// sent) and in the middle of a run, and it says what to do.
func TestARefusedLockFailsOpenAndTheRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nolock.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	old := lockFn
	defer func() { lockFn = old }()
	lockFn = func(*os.File) error { return errors.New("no locks available") }
	if _, err := Open(filepath.Join(t.TempDir(), "x.jsonl")); err == nil || !strings.Contains(err.Error(), "local disk") {
		t.Fatalf("Open with a refused lock: %v", err)
	}
	var told error
	l.OnFail = func(err error) { told = err }
	l.Record(Entry{Kind: "http", Target: "http://a.test/1"})
	if told == nil || l.Failed() == nil || !strings.Contains(l.Failed().Error(), "local disk") || l.Count() != 0 {
		t.Fatalf("told %v, failed %v, count %d", told, l.Failed(), l.Count())
	}
}

// Once the ledger cannot take a line, no request of any of several senders
// goes out: each is refused before it is sent.
func TestAFailedLedgerRefusesEveryRequest(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "torn.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	Use(l)
	defer func() { Use(nil); l.Close() }()
	c := &http.Client{Transport: Wrap(&http.Transport{})}
	get := func() error {
		resp, err := c.Get(srv.URL + "/x")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"seq":2,"time":"2026-`)
	f.Close()
	before := hits.Load()
	var wg sync.WaitGroup
	var refused atomic.Int64
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if err := get(); errors.Is(err, neterr.ErrKilled) {
					refused.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if hits.Load() != before || refused.Load() != 100 {
		t.Fatalf("%d requests reached the server after the failure, %d of 100 refused", hits.Load()-before, refused.Load())
	}
}

// Bytes written on a connection that is already open are listed first, and
// are not sent when the ledger cannot list them.
func TestAProbeWriteAfterTheLedgerFailedIsNotSent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var got atomic.Int64
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		n, _ := io.Copy(io.Discard, c)
		got.Store(n)
	}()
	path := filepath.Join(t.TempDir(), "p.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	Use(l)
	defer func() { Use(nil); l.Close() }()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := WrapProbes(context.Background(), ClassTarget, "", ln.Addr().String(), false, raw)
	if _, err := c.Write([]byte("PING\r\n")); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"seq":2,"time":"2026-`)
	f.Close()
	if n, err := c.Write([]byte("PING\r\n")); n != 0 || !errors.Is(err, neterr.ErrKilled) {
		t.Fatalf("a write after the failure: %d bytes, %v", n, err)
	}
	c.Close()
	for deadline := time.Now().Add(2 * time.Second); got.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got.Load() != 6 {
		t.Fatalf("the listener got %d bytes, want the 6 of the first write only", got.Load())
	}
}
