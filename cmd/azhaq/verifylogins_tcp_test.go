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

// ---- FTP: the anonymous account ----

// ftpStandIn greets, then answers each command by its first word from replies
// (502 for any other) until QUIT or a close. It keeps what it was sent.
type ftpStandIn struct {
	port  int
	mu    sync.Mutex
	conns int
	cmds  []string
}

func newFTPStandIn(t *testing.T, replies map[string]string) *ftpStandIn {
	t.Helper()
	f := &ftpStandIn{}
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
				_, _ = c.Write([]byte("220 (vsFTPd 3.0.5)\r\n"))
				buf := make([]byte, 4096)
				for {
					n, _ := c.Read(buf)
					if n == 0 {
						return
					}
					line := strings.TrimSpace(string(buf[:n]))
					f.mu.Lock()
					f.cmds = append(f.cmds, line)
					f.mu.Unlock()
					word, _, _ := strings.Cut(line, " ")
					r, ok := replies[word]
					if !ok {
						r = "502 Command not implemented.\r\n"
					}
					if word == "QUIT" || r == "" {
						return
					}
					_, _ = c.Write([]byte(r))
				}
			}(c)
		}
	}()
	return f
}

func (f *ftpStandIn) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns
}

func (f *ftpStandIn) sent() []string {
	for i := 0; i < 40; i++ {
		f.mu.Lock()
		n := len(f.cmds)
		f.mu.Unlock()
		if n > 0 && f.count() > 0 {
			time.Sleep(20 * time.Millisecond)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func ftpObs(port int, service, banner string) []types.StoredObservation {
	raw, _ := json.Marshal(map[string]any{
		"host": "127.0.0.1", "ip": "127.0.0.1",
		"services": []map[string]any{{"port": port, "service": service, "product": "vsftpd", "version": "3.0.5", "banner": banner}},
	})
	return []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw}}}
}

var ftpAccepts = map[string]string{
	"USER": "331 Please specify the password.\r\n", "PASS": "230 Login successful.\r\n", "PWD": "257 \"/\" is the current directory\r\n",
}

func TestVerifyLoginsFTPAnonymousAcceptedIsAProvedFinding(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newFTPStandIn(t, ftpAccepts)
	results, note, failed, led := runTCPLogins(t, ftpObs(fx.port, "ftp", "220 (vsFTPd 3.0.5)"))
	if len(results) != 1 || failed != 0 {
		t.Fatalf("results %+v failed %d, note %q", results, failed, note)
	}
	r := results[0]
	if r.Kind != verify.KindDefaultLogin || r.Label != verify.Proved || r.Port != fx.port || r.Service != "ftp" || r.Severity != "medium" ||
		!strings.Contains(r.Request, "USER anonymous") || r.Proof == nil || !r.Proof.Complete() {
		t.Errorf("result %+v", r)
	}
	for _, want := range []string{"USER anonymous: 331", "PASS azhaq: 230", "PWD: 257"} {
		if !strings.Contains(r.Evidence, want) {
			t.Errorf("evidence %q lacks %q", r.Evidence, want)
		}
	}
	if !strings.Contains(note, "1 accepted, 0 tried, refused") {
		t.Errorf("note %q", note)
	}
	if led != 1 || fx.count() != 1 {
		t.Errorf("ledger lines %d, connects %d, want 1 each", led, fx.count())
	}
	if got := strings.Join(fx.sent(), "|"); got != "USER anonymous|PASS azhaq|PWD|QUIT" {
		t.Errorf("sent %q", got)
	}
}

func TestVerifyLoginsFTPAnonymousRefusedIsCounted(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newFTPStandIn(t, map[string]string{"USER": "331 Password please.\r\n", "PASS": "530 Login incorrect.\r\n"})
	results, note, failed, led := runTCPLogins(t, ftpObs(fx.port, "ftp", "220 (vsFTPd 3.0.5)"))
	if len(results) != 0 || failed != 0 {
		t.Fatalf("results %+v failed %d, want neither", results, failed)
	}
	if !strings.Contains(note, "0 accepted, 1 tried, refused") || !strings.Contains(note, "error 530") || strings.Contains(note, "none asked") {
		t.Errorf("note %q", note)
	}
	if led != 1 {
		t.Errorf("ledger lines %d, want 1", led)
	}
}

func TestVerifyLoginsFTPAnonymousClosedIsNoAnswer(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newFTPStandIn(t, map[string]string{"USER": ""})
	results, note, failed, _ := runTCPLogins(t, ftpObs(fx.port, "ftp", "220 (vsFTPd 3.0.5)"))
	if len(results) != 0 || failed != 1 || !strings.Contains(note, "1 got no answer") {
		t.Errorf("results %+v failed %d note %q", results, failed, note)
	}
}

// A port the scan only guessed ("ftp?", from its number, with a greeting that
// is not a 220) is not asked, and nothing is sent.
func TestVerifyLoginsFTPAnonymousSkipsAGuessedPort(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newFTPStandIn(t, ftpAccepts)
	obs := ftpObs(fx.port, "ftp?", "SSH-2.0-OpenSSH_9.6")
	results, note, failed, led := runTCPLogins(t, obs)
	if len(results) != 0 || failed != 0 || led != 0 || fx.count() != 0 {
		t.Errorf("results %+v failed %d ledger %d connects %d note %q", results, failed, led, fx.count(), note)
	}
}

func TestVerifyLoginsFTPAnonymousStopsAtTheBudget(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newFTPStandIn(t, ftpAccepts)
	egress.Current().SetMaxRequests(1)
	_ = egress.Take()
	results, note, failed, _ := runTCPLogins(t, ftpObs(fx.port, "ftp", "220 (vsFTPd 3.0.5)"))
	if len(results) != 0 || failed != 0 || fx.count() != 0 || !strings.Contains(note, "the run's limit stopped them") {
		t.Errorf("results %+v failed %d connects %d note %q", results, failed, fx.count(), note)
	}
}

func TestPlanListsTheFTPAnonymousLogin(t *testing.T) {
	s := strings.Join(planJSON(t, "-url", "http://127.0.0.1:3001/", "-verify-logins").Sends, "\n")
	for _, want := range []string{"ftp-anonymous", "USER anonymous", "PASS azhaq", "no listing, no PASV or PORT, no data connection"} {
		if !strings.Contains(s, want) {
			t.Errorf("plan sends lack %q:\n%s", want, s)
		}
	}
	if s := strings.Join(planJSON(t, "-url", "http://127.0.0.1:3001/").Sends, "\n"); strings.Contains(s, "ftp-anonymous") {
		t.Errorf("plan lists the login without -verify-logins:\n%s", s)
	}
}
