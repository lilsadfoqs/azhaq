package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

func mysqlPkt(seq byte, payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...)
}

// mysqlGreetingPkt is an Initial Handshake Packet of protocol 10.
func mysqlGreetingPkt(version string) []byte {
	var p bytes.Buffer
	p.WriteByte(10)
	p.WriteString(version + "\x00")
	p.Write([]byte{9, 0, 0, 0})
	p.WriteString("SALTSALT\x00")
	p.Write([]byte{0xff, 0xf7, 0xff, 2, 0, 0xff, 0x81, 21})
	p.Write(make([]byte, 10))
	p.WriteString("PART2PART2PA\x00mysql_native_password\x00")
	return mysqlPkt(0, p.Bytes())
}

// mysqlStandIn sends greeting, reads the handshake response and answers it
// with answer (nothing: it closes). It counts the connections it got.
type mysqlStandIn struct {
	port  int
	mu    sync.Mutex
	conns int
}

func newMySQLStandIn(t *testing.T, greeting, answer []byte) *mysqlStandIn {
	t.Helper()
	f := &mysqlStandIn{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Write(greeting)
				buf := make([]byte, 4096)
				if n, _ := c.Read(buf); n > 0 && answer != nil {
					_, _ = c.Write(answer)
					_, _ = c.Read(buf) // the quit
				}
			}(c)
		}
	}()
	return f
}

func (f *mysqlStandIn) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns
}

func mysqlObs(port int) []types.StoredObservation {
	raw, _ := json.Marshal(map[string]any{
		"host": "127.0.0.1", "ip": "127.0.0.1",
		"services": []map[string]any{{"port": port, "service": "mysql", "product": "MySQL", "version": "8.0.35"}},
	})
	return []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw}}}
}

func runTCPLogins(t *testing.T, obs []types.StoredObservation) ([]verify.Result, string, int, int) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ledPath := filepath.Join(dir, "ledger.jsonl")
	led, err := ledger.Open(ledPath)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(led)
	defer ledger.Use(nil)
	results, failures, note := loginsStage(context.Background(), st, obs, "azhaq run -verify-logins")
	if err := led.Close(); err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := ledger.Read(ledPath, func(e ledger.Entry) error {
		if e.Kind == "tcp" && e.Collector == "azhaq-verify-logins" {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	failed := 0
	for _, f := range failures {
		failed += f.Count
	}
	stored, _ := st.Observations()
	if got := verifyResultsOf(stored); len(got) != len(results) {
		t.Errorf("stored verify results %d, results %d", len(got), len(results))
	}
	return results, note, failed, n
}

// An accepted empty-user login is a proved default-login result, one connect
// that is a ledger line of azhaq-verify-logins.
func TestVerifyLoginsMySQLEmptyUserAcceptedIsAProvedFinding(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newMySQLStandIn(t, mysqlGreetingPkt("8.0.35"), mysqlPkt(2, []byte{0, 0, 0, 2, 0, 0, 0}))
	results, note, failed, led := runTCPLogins(t, mysqlObs(fx.port))
	if len(results) != 1 || failed != 0 {
		t.Fatalf("results %+v failed %d, note %q", results, failed, note)
	}
	r := results[0]
	if r.Kind != verify.KindDefaultLogin || r.Label != verify.Proved || r.Port != fx.port || r.Severity != "critical" ||
		!strings.Contains(r.Request, "empty user name and no password") || r.Proof == nil || !r.Proof.Complete() {
		t.Errorf("result %+v", r)
	}
	if !strings.Contains(note, "1 accepted, 0 tried, refused") {
		t.Errorf("note %q", note)
	}
	if led != 1 || fx.count() != 1 {
		t.Errorf("ledger lines %d, connects %d, want 1 each", led, fx.count())
	}
}

// A refusal with 1045 is counted, "tried, refused", and is no result and no failure.
func TestVerifyLoginsMySQLEmptyUserRefusedIsCounted(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	refusal := mysqlPkt(2, append([]byte{0xff, 0x15, 0x04, '#', '2', '8', '0', '0', '0'}, "Access denied for user ''@'127.0.0.1' (using password: NO)"...))
	fx := newMySQLStandIn(t, mysqlGreetingPkt("8.0.35"), refusal)
	results, note, failed, led := runTCPLogins(t, mysqlObs(fx.port))
	if len(results) != 0 || failed != 0 {
		t.Fatalf("results %+v failed %d, want neither", results, failed)
	}
	if !strings.Contains(note, "0 accepted, 1 tried, refused") || !strings.Contains(note, "error 1045") || strings.Contains(note, "none asked") {
		t.Errorf("note %q", note)
	}
	if led != 1 {
		t.Errorf("ledger lines %d, want 1", led)
	}
}

func TestVerifyLoginsMySQLEmptyUserOtherErrorNamesItsCode(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	refusal := mysqlPkt(0, append([]byte{0xff, 0x6a, 0x04}, "Host '127.0.0.1' is not allowed to connect to this MySQL server"...))
	fx := newMySQLStandIn(t, refusal, nil)
	results, note, failed, _ := runTCPLogins(t, mysqlObs(fx.port))
	if len(results) != 0 || failed != 0 || !strings.Contains(note, "refused the connection before a login was sent") || !strings.Contains(note, "error 1130") {
		t.Errorf("results %+v failed %d note %q", results, failed, note)
	}
}

// A connection closed with no answer is counted as no answer: a failure, as a web pair's is.
func TestVerifyLoginsMySQLEmptyUserClosedIsNoAnswer(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newMySQLStandIn(t, mysqlGreetingPkt("8.0.35"), nil)
	results, note, failed, _ := runTCPLogins(t, mysqlObs(fx.port))
	if len(results) != 0 || failed != 1 || !strings.Contains(note, "1 got no answer") {
		t.Errorf("results %+v failed %d note %q", results, failed, note)
	}
}

// The budget stops a login like any request: it is a note, and nothing is sent.
func TestVerifyLoginsMySQLEmptyUserStopsAtTheBudget(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newMySQLStandIn(t, mysqlGreetingPkt("8.0.35"), mysqlPkt(2, []byte{0, 0, 0, 2, 0, 0, 0}))
	egress.Current().SetMaxRequests(1)
	_ = egress.Take()
	results, note, failed, _ := runTCPLogins(t, mysqlObs(fx.port))
	if len(results) != 0 || failed != 0 || fx.count() != 0 || !strings.Contains(note, "the run's limit stopped them") {
		t.Errorf("results %+v failed %d connects %d note %q", results, failed, fx.count(), note)
	}
}

// Nothing is sent without the flag, and plan lists the login with its request.
func TestPlanListsTheMySQLEmptyUserLogin(t *testing.T) {
	s := strings.Join(planJSON(t, "-url", "http://127.0.0.1:3001/", "-verify-logins").Sends, "\n")
	for _, want := range []string{"mysql-empty-user", "an empty user name and no password", "no query is sent"} {
		if !strings.Contains(s, want) {
			t.Errorf("plan sends lack %q:\n%s", want, s)
		}
	}
	if s := strings.Join(planJSON(t, "-url", "http://127.0.0.1:3001/").Sends, "\n"); strings.Contains(s, "mysql-empty-user") {
		t.Errorf("plan lists the login without -verify-logins:\n%s", s)
	}
}
