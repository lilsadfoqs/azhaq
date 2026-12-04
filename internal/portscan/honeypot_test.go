package portscan

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// hpFixture is what a port sends: the bytes on connect, then the bytes after
// each write of the client (testdata/honeypot/*.hex).
type hpFixture struct {
	connect []byte
	replies [][]byte
}

func (f hpFixture) all() []byte {
	b := append([]byte(nil), f.connect...)
	for _, r := range f.replies {
		b = append(b, r...)
	}
	return b
}

func hpFile(name string) string { return strings.ToLower(strings.ReplaceAll(name, " ", "-")) }

func loadHoneypot(t *testing.T, file string) hpFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "honeypot", file+".hex"))
	if err != nil {
		t.Fatalf("no recorded answer: %v", err)
	}
	var f hpFixture
	for _, line := range strings.Split(string(raw), "\n") {
		kind, h, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || strings.HasPrefix(kind, "#") {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		switch kind {
		case "connect":
			f.connect = append(f.connect, b...)
		case "reply":
			f.replies = append(f.replies, b)
		default:
			t.Fatalf("%s: line %q", file, line)
		}
	}
	return f
}

// serveHoneypot replays a fixture to every connection: its bytes on connect,
// and each reply after the next write. It counts the connections.
func serveHoneypot(t *testing.T, f hpFixture, conns *atomic.Int32) int {
	t.Helper()
	return listen(t, func(c net.Conn) {
		conns.Add(1)
		if len(f.connect) > 0 {
			c.Write(f.connect)
		}
		buf := make([]byte, 4096)
		for _, r := range f.replies {
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			if n, err := c.Read(buf); n == 0 || err != nil {
				return
			}
			c.Write(r)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	})
}

func guardIdent(t *testing.T, o *Open, budget int) *ident {
	t.Helper()
	s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second}
	s.init()
	return &ident{s: s, ctx: context.Background(), o: o, host: "127.0.0.1", ip: "127.0.0.1", left: &probeBudget{n: budget}, tried: map[string]bool{}}
}

// Every signature has a recorded answer of its decoy that it matches, and the
// answer of a real service close to it that it does not.
func TestHoneypotSignatures(t *testing.T) {
	for _, h := range honeypots {
		file := hpFile(h.name)
		decoy, real := loadHoneypot(t, file), loadHoneypot(t, file+".near")
		judge := func(f hpFixture) bool {
			if h.first != nil {
				return h.first(f.connect)
			}
			return h.match(f.all())
		}
		if !judge(decoy) {
			t.Errorf("%s: its recorded answer is not matched", h.name)
		}
		if judge(real) {
			t.Errorf("%s: the answer of a real service is matched", h.name)
		}
	}
	// 13 templates, 11 signatures: the ADBHoney shell template runs a command
	// and GasPot's answer may be a real console's.
	if len(honeypots) != 11 {
		t.Errorf("%d signatures", len(honeypots))
	}
}

// A decoy is named after its one request; a real service's answer names none.
// Both are asked on a connection of their own.
func TestHoneypotAsk(t *testing.T) {
	for _, h := range honeypots {
		if h.send == nil {
			continue
		}
		for _, near := range []bool{false, true} {
			file := hpFile(h.name)
			if near {
				file += ".near"
			}
			var conns atomic.Int32
			port := serveHoneypot(t, loadHoneypot(t, file), &conns)
			o := &Open{Port: port, Service: h.service}
			guardIdent(t, o, 3).honeypot()
			want := h.name
			if near {
				want = ""
			}
			if o.Honeypot != want {
				t.Errorf("%s (near %v): honeypot %q, want %q", h.name, near, o.Honeypot, want)
			}
			if n := int(conns.Load()); n < 1 || n > 2 {
				t.Errorf("%s (near %v): %d connections", h.name, near, n)
			}
		}
	}
}

// The twisted disconnect of a server that does not speak SSH 1337 is a
// binary packet with the words in it.
func TestHoneypotCowrieTwistedDisconnect(t *testing.T) {
	var h *honeypot
	for _, c := range honeypots {
		if c.name == "Cowrie" {
			h = c
		}
	}
	packet := append([]byte("SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n"), 0, 0, 0, 0x1c, 0x08, 0x01, 0, 0, 0, 0x0a, 'b', 'a', 'd', ' ', 'v', 'e', 'r', 's', 'i', 'o', 'n', ' ', '1', '3', '3', '7')
	if !h.match(packet) {
		t.Error("bad version 1337 not matched")
	}
	if h.match([]byte("Protocol mismatch.\n")) || h.match([]byte("SSH-2.0-OpenSSH_7.4\r\nProtocol mismatch.\n")) {
		t.Error("an OpenSSH refusal is matched")
	}
}

// The guard asks nothing of a port the scan did not name, of a TLS one, nor
// with -detect banner, and nothing of one a decoy's own greeting settled.
func TestHoneypotGuardRunsOnIdentifiedServicesOnly(t *testing.T) {
	var conns atomic.Int32
	port := serveHoneypot(t, loadHoneypot(t, "cowrie"), &conns)
	for _, o := range []Open{{Port: port}, {Port: port, Service: "ssh?"}, {Port: port, Service: "ssh", TLS: true}, {Port: port, Service: "http"}, {Port: port, Service: "ssh", Honeypot: "Cowrie"}} {
		guardIdent(t, &o, 3).honeypot()
	}
	if conns.Load() != 0 {
		t.Errorf("%d connections for ports that were not named or already settled", conns.Load())
	}
	id := guardIdent(t, &Open{Port: port, Service: "ssh"}, 3)
	id.s.Detect = DetectBanner
	id.honeypot()
	if conns.Load() != 0 || id.o.Honeypot != "" {
		t.Errorf("-detect banner asked: %d connections, %q", conns.Load(), id.o.Honeypot)
	}
	// Without a connect left in the port's allowance, none is made.
	id = guardIdent(t, &Open{Port: port, Service: "ssh"}, 0)
	id.honeypot()
	if conns.Load() != 0 || id.o.Honeypot != "" {
		t.Errorf("a spent allowance asked: %d connections", conns.Load())
	}
}

// A scan names an SSH port a decoy greets as OpenSSH, keeps that, and flags it
// with one connect more; a real sshd is not flagged.
func TestScanFlagsAnSSHHoneypot(t *testing.T) {
	var conns atomic.Int32
	o := scanOne(t, serveHoneypot(t, loadHoneypot(t, "cowrie"), &conns))
	if o.Service != "ssh" || o.Product != "OpenSSH" || o.Version != "6.0p1" || o.Honeypot != "Cowrie" {
		t.Errorf("decoy: %+v", o)
	}
	if conns.Load() != 2 {
		t.Errorf("%d connections, want the scan's and the guard's", conns.Load())
	}
	conns.Store(0)
	o = scanOne(t, serveHoneypot(t, loadHoneypot(t, "cowrie.near"), &conns))
	if o.Product != "OpenSSH" || o.Version != "9.6p1" || o.Honeypot != "" {
		t.Errorf("real: %+v", o)
	}
}

// The greeting of a MySQL decoy settles it: no request is made, and not even
// -detect banner, which sends nothing, leaves it unflagged.
func TestScanFlagsAMySQLHoneypotFromItsGreeting(t *testing.T) {
	for _, detect := range []Detect{DetectAll, DetectBanner} {
		var conns atomic.Int32
		port := serveHoneypot(t, loadHoneypot(t, "dionaea-mysql"), &conns)
		s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second, Detect: detect}
		r, err := s.ScanEach(context.Background(), "localhost", "127.0.0.1", []int{port})
		if err != nil || len(r.Open) != 1 {
			t.Fatalf("scan: %v %+v", err, r)
		}
		if o := r.Open[0]; o.Service != "mysql" || o.Product != "MySQL" || o.Version != "5.7.16" || o.Honeypot != "Dionaea MySQL" {
			t.Errorf("decoy: %+v", o)
		}
		if conns.Load() != 1 {
			t.Errorf("detect %v: %d connections, want the scan's alone", detect, conns.Load())
		}
	}
	var conns atomic.Int32
	o := scanOne(t, serveHoneypot(t, loadHoneypot(t, "dionaea-mysql.near"), &conns))
	if o.Product != "MySQL" || o.Version != "5.7.16" || o.Honeypot != "" || conns.Load() != 1 {
		t.Errorf("real: %+v, %d connections", o, conns.Load())
	}
}

// redisStandIn answers QUIT with the decoy's text or, for a real one, nothing
// (it waits for the line end), and any other command with an unknown-command
// error, as the Redis that the HEAD names does.
func redisStandIn(t *testing.T, decoy bool) int {
	return listen(t, func(c net.Conn) {
		buf := make([]byte, 1024)
		for {
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			switch cmd := string(buf[:n]); {
			case cmd == "QUIT" && decoy:
				c.Write(loadHoneypot(t, "redis-honeypot").replies[0])
			case cmd == "QUIT":
			default:
				c.Write([]byte("-ERR unknown command 'x', with args beginning with: \r\n"))
			}
		}
	})
}

// A port named Redis by the ladder is asked QUIT after: a decoy that does not
// know it is flagged with its identification kept, and a real Redis is not.
func TestScanFlagsARedisHoneypot(t *testing.T) {
	o := scanOne(t, redisStandIn(t, true))
	if o.Service != "redis" || o.Product != "Redis" || o.Honeypot != "Redis honeypot" {
		t.Errorf("decoy: %+v", o)
	}
	o = scanOne(t, redisStandIn(t, false))
	if o.Service != "redis" || o.Product != "Redis" || o.Honeypot != "" {
		t.Errorf("real: %+v", o)
	}
}

func TestOpenHoneypotIsAJSONField(t *testing.T) {
	raw, _ := json.Marshal(Row{Host: "h", IP: "127.0.0.1", Services: []Open{{Port: 22, Service: "ssh", Honeypot: "Cowrie"}, {Port: 23}}})
	if !bytes.Contains(raw, []byte(`"honeypot":"Cowrie"`)) || bytes.Count(raw, []byte("honeypot")) != 1 {
		t.Errorf("%s", raw)
	}
	r, err := ParseRowStrict(raw)
	if err != nil || r.Services[0].Honeypot != "Cowrie" {
		t.Errorf("%v %+v", err, r)
	}
	if HoneypotLabel("Cowrie") != "likely honeypot: Cowrie" {
		t.Error(HoneypotLabel("Cowrie"))
	}
}

// No request of a signature signs in, sends a credential or writes: the text
// ones name no login or command that changes anything (the PASS has no
// argument and no USER before it), and the MQTT CONNECT carries no user name
// or password.
func TestEveryHoneypotRequestIsHarmless(t *testing.T) {
	deny := regexp.MustCompile(`(?i)\b(USER|AUTH|LOGIN|PASSWORD|SELECT|INSERT|UPDATE|DELETE|DROP|PUT|POST|SET|APPEND|STORE|EVAL|FLUSHALL|CONFIG|SLAVEOF|SHUTDOWN)\b`)
	for _, h := range honeypots {
		for _, req := range h.send {
			text := string(bytes.Map(func(r rune) rune {
				if r < 32 && r != '\r' && r != '\n' || r > 126 {
					return ' '
				}
				return r
			}, req))
			if m := deny.FindString(text); m != "" {
				t.Errorf("%s: the request %q has %q in it", h.name, text, m)
			}
			if strings.Contains(text, "PASS") && text != "PASS \r\n" {
				t.Errorf("%s: the request %q sends a password", h.name, text)
			}
			if h.service == "mqtt" && req[2+2+4+1]&0xc0 != 0 { // after the length, the name "MQTT" and the level
				t.Errorf("%s: a user name or password is sent", h.name)
			}
		}
	}
}

// ADBHoney is asked the connection message only, never a shell command.
func TestHoneypotADBAsksNoShellCommand(t *testing.T) {
	for _, h := range honeypots {
		if h.service != "adb" {
			continue
		}
		for _, req := range h.send {
			if bytes.HasPrefix(req, []byte("OPEN")) || bytes.Contains(req, []byte("shell:")) {
				t.Errorf("%s asks %q", h.name, req)
			}
		}
	}
}

// The wait of a guard that gets no answer is the port's own task's: real Redis
// ports scanned together are waited on together, not one after another.
func TestHoneypotWaitsDoNotSerialiseTheScan(t *testing.T) {
	var ports []int
	for range 8 {
		ports = append(ports, redisStandIn(t, false))
	}
	s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second}
	t0 := time.Now()
	r, err := s.ScanEach(context.Background(), "localhost", "127.0.0.1", ports)
	if err != nil || len(r.Open) != 8 {
		t.Fatalf("scan: %v %+v", err, r.Open)
	}
	// Each wait is 500 ms: one after another they would take 4 s.
	if d := time.Since(t0); d > 2500*time.Millisecond {
		t.Errorf("8 ports took %v", d)
	}
}
