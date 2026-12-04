package portscan

import (
	"bytes"
	"encoding/binary"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// bgpMsg is a BGP message: the marker, the length, the type and the body.
func bgpMsg(kind byte, body ...byte) []byte {
	b := append(slices.Clone(bgpMarker), 0, 0, kind)
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[16:], uint16(len(b)))
	return b
}

// bgpNotification is what FRR and others send to a peer they have no
// configuration for: a cease with the subcode "connection rejected".
func bgpNotification() []byte { return bgpMsg(3, 6, 5) }

func bgpOpen() []byte {
	return bgpMsg(1, 4, 0xfd, 0xe9, 0, 90, 10, 0, 0, 1, 0)
}

// pptpReply is a Start-Control-Connection-Reply of pptpd.
func pptpReply() []byte {
	b := make([]byte, 156)
	binary.BigEndian.PutUint16(b[0:], 156)
	binary.BigEndian.PutUint16(b[2:], 1)
	binary.BigEndian.PutUint32(b[4:], pptpCookie)
	binary.BigEndian.PutUint16(b[8:], 2)
	binary.BigEndian.PutUint16(b[12:], 0x0100)
	b[14] = 1
	binary.BigEndian.PutUint32(b[16:], 1)
	binary.BigEndian.PutUint32(b[20:], 1)
	binary.BigEndian.PutUint16(b[24:], 1)
	binary.BigEndian.PutUint16(b[26:], 1)
	copy(b[28:], "local")
	copy(b[92:], "linux")
	return b
}

const (
	cupsHead = "HTTP/1.1 200 OK\r\nServer: CUPS/2.4 IPP/2.1\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n"
	epmdNode = "\x00\x00\x11\x11name rabbit at port 25672\nname app at port 41765\n"
)

// The answers a daemon of each service gives, each read by its reader.
func TestLegacyReaders(t *testing.T) {
	for _, tt := range []struct {
		proto   string
		raw     []byte
		service string
		product string
		version string
		banner  string // a part of it
		extra   string // a part of it
	}{
		{"rsync", []byte("@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"), "rsync", "", "", "@RSYNCD: 31.0", "protocol 31.0"},
		{"rsync", []byte("@RSYNCD: 30.0\n"), "rsync", "", "", "@RSYNCD: 30.0", "protocol 30.0"},
		{"bgp", bgpNotification(), "bgp", "", "", "BGP NOTIFICATION", "cease: connection rejected"},
		{"bgp", bgpMsg(3, 2, 2), "bgp", "", "", "BGP NOTIFICATION", "OPEN message error: bad peer AS"},
		{"bgp", bgpMsg(3, 1, 1), "bgp", "", "", "BGP NOTIFICATION", "message header error, subcode 1"},
		{"bgp", bgpOpen(), "bgp", "", "", "BGP OPEN", "version 4, AS 65001, hold time 90 s, id 10.0.0.1"},
		{"bgp", bgpMsg(4), "bgp", "", "", "BGP KEEPALIVE", ""},
		{"ajp13", []byte{'A', 'B', 0, 1, 9}, "ajp13", "", "", "cpong", ""},
		{"epmd", []byte(epmdNode), "epmd", "Erlang epmd", "", "2 nodes", "rabbit (25672), app (41765)"},
		{"epmd", []byte("\x00\x00\x11\x11"), "epmd", "Erlang epmd", "", "0 nodes", ""},
		{"ipp", []byte(cupsHead), "ipp", "CUPS", "2.4", "CUPS/2.4 IPP/2.1", "IPP/2.1"},
		{"ipp", []byte("HTTP/1.1 426 Upgrade Required\r\nServer: CUPS/2.2 IPP/2.1\r\nUpgrade: TLS/1.2,HTTP/1.1\r\n\r\n"), "ipp", "CUPS", "2.2", "CUPS/2.2", "IPP/2.1"},
		{"ipp", []byte("HTTP/1.0 200 OK\r\nServer: HP HTTP Server; IPP/2.0\r\n\r\n"), "ipp", "", "", "IPP/2.0", ""},
		{"printer", []byte("no entries\n"), "printer", "", "", "no entries", ""},
		{"printer", []byte("lp is ready and printing\nno entries\n"), "printer", "", "", "lp is ready", ""},
		{"printer", []byte("Printer: lp@host 'lp'\n"), "printer", "", "", "Printer: lp@host", ""},
		{"printer", []byte("lpd: lp: unknown printer\n"), "printer", "", "", "unknown printer", ""},
		{"ident", []byte("113 , 54321 : ERROR : NO-USER\r\n"), "ident", "", "", "ident ERROR: NO-USER", ""},
		{"ident", []byte("113, 54321 : USERID : UNIX : root\r\n"), "ident", "", "", "ident USERID, os UNIX", ""},
		{"pptp", pptpReply(), "pptp", "", "", "start-control-connection-reply", `protocol 1.0, firmware 1, host "local", vendor "linux"`},
	} {
		p := protocolNamed(tt.proto)
		if p == nil {
			t.Fatalf("no protocol %s", tt.proto)
		}
		if p.frame != nil && p.frame(tt.raw) > len(tt.raw) {
			t.Errorf("%s: frame says %d of %d bytes", tt.proto, p.frame(tt.raw), len(tt.raw))
		}
		var o Open
		if !p.read(tt.raw, &o) {
			t.Errorf("%s: %q not recognised", tt.proto, tt.raw)
			continue
		}
		if o.Service != tt.service || o.Product != tt.product || o.Version != tt.version ||
			!strings.Contains(o.Banner, tt.banner) || !strings.Contains(o.Extra, tt.extra) {
			t.Errorf("%s: %+v", tt.proto, o)
		}
		if strings.Contains(o.Banner+o.Extra, "root") {
			t.Errorf("%s: the user name of the reply is in the row: %+v", tt.proto, o)
		}
	}
}

// Each reader refuses what is another service's: the answers of the other
// services, a half of its own, and the HTTP answer of a web port.
func TestLegacyReadersRefuseOthers(t *testing.T) {
	short := bgpNotification()
	badLen := bgpNotification()
	binary.BigEndian.PutUint16(badLen[16:], 40)
	refused := map[string][][]byte{
		"rsync":   {[]byte("@ERROR: protocol startup error\n"), []byte("@RSYNC: 31.0\n")},
		"bgp":     {short[:18], badLen, bgpMsg(2), bgpMsg(4, 0), bgpMsg(9)},
		"ajp13":   {{'A', 'B', 0, 1, 0x0a}, {'A', 'B', 0, 1}, []byte("HTTP/1.1 400 Bad Request\r\n\r\n")},
		"epmd":    {[]byte("\x00\x00\x11\x12"), []byte("\x00\x00\x11\x11name x at port 1"), []byte("\x00\x00\x11\x11hello\n")},
		"ipp":     {[]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n"), []byte(cupsHead[9:])},
		"printer": {[]byte("HTTP/1.1 400 Bad Request\r\nServer: nginx\r\n\r\nno entries\n"), []byte("500 Command not understood\r\n")},
		"ident":   {[]byte("HTTP/1.0 400 Bad Request\r\n\r\n"), []byte("113 , 54321 : OK\r\n"), []byte("lp is ready\n")},
		"pptp":    {pptpReply()[:100], bytes.Replace(pptpReply(), []byte{0x1a}, []byte{0x1b}, 1), []byte("HTTP/1.1 400 Bad Request\r\n\r\n")},
	}
	for proto, answers := range refused {
		p := protocolNamed(proto)
		for _, a := range answers {
			var o Open
			if p.read(a, &o) {
				t.Errorf("%s took %q: %+v", proto, a, o)
			}
		}
	}
	// A reply of another version of PPTP's message or an ident reply that is
	// not a reply of ours is not taken either: the type of the PPTP message
	// is the reply's (2), or the stop request's (3) at its length of 16.
	bad := pptpReply()
	binary.BigEndian.PutUint16(bad[8:], 5)
	if protocolNamed("pptp").read(bad, &Open{}) {
		t.Error("a PPTP message of another type was taken")
	}
}

// The request each service is sent is the one its protocol's hello, and
// none carries a credential or a user name.
func TestLegacyRequests(t *testing.T) {
	tgt := target{host: "example.com", port: 631, local: 40000, agent: "azhaq-test"}
	for _, tt := range []struct {
		proto string
		want  []byte
	}{
		{"ajp13", []byte{0x12, 0x34, 0x00, 0x01, 0x0a}},
		{"epmd", []byte{0x00, 0x01, 'n'}},
		{"printer", []byte("\x04lp\n")},
		{"ident", []byte("631 , 40000\r\n")},
		{"ipp", []byte("GET / HTTP/1.0\r\nHost: example.com:631\r\nUser-Agent: azhaq-test\r\nAccept: */*\r\n\r\n")},
	} {
		p := protocolNamed(tt.proto)
		if got := p.request(tgt); !bytes.Equal(got, tt.want) {
			t.Errorf("%s: request %q, want %q", tt.proto, got, tt.want)
		}
	}
	pp := pptpHello()
	if len(pp) != 156 || binary.BigEndian.Uint16(pp[8:]) != 1 || binary.BigEndian.Uint32(pp[4:]) != pptpCookie {
		t.Errorf("pptp: %x", pp)
	}
	if bytes.Contains(pp, []byte("USER")) || bytes.Count(pp[92:], []byte{0}) != 64 {
		t.Errorf("pptp: the hello names a vendor or a user: %x", pp)
	}
	// None of the nine has a request that is not above: rsync, BGP, rlogin and
	// rsh are asked nothing.
	for _, n := range []string{"rsync", "bgp"} {
		if protocolNamed(n).request != nil {
			t.Errorf("%s has a request", n)
		}
	}
	if _, ok := ProbeFor("ident", "127.0.0.1", 113); ok {
		t.Error("ident has a probe a check could send with no connection to name")
	}
}

// onPort makes port one of the usual ports of the protocol named name, and
// names it by the registry's name when nothing is read.
func onPort(t *testing.T, name string, port int, registered string) {
	t.Helper()
	if p := protocolNamed(name); p != nil {
		saved := p.ports
		p.ports = append(slices.Clone(saved), port)
		t.Cleanup(func() { p.ports = saved })
	}
	wellKnown[port] = registered
	t.Cleanup(func() { delete(wellKnown, port) })
}

// sink collects what the clients of a stand-in sent.
type sink struct {
	mu  sync.Mutex
	got []byte
	n   int // connections
}

func (s *sink) add(b []byte) {
	s.mu.Lock()
	s.got = append(s.got, b...)
	s.mu.Unlock()
}

func (s *sink) conn() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *sink) bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

func (s *sink) conns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// serve is a stand-in: on each connection reply(request) is sent after the
// first read, where greet is sent at once. The connection is closed after.
func serve(t *testing.T, sk *sink, greet []byte, reply func(req []byte, c net.Conn) []byte) int {
	return listen(t, func(c net.Conn) {
		sk.conn()
		reply := reply // each connection is answered once
		if len(greet) > 0 {
			c.Write(greet)
		}
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			sk.add(buf[:n])
			if n > 0 && reply != nil {
				out := reply(buf[:n], c)
				if len(out) == 0 {
					return // a service that does not know the request closes
				}
				c.Write(out)
				reply = nil // one answer: what follows is only collected
			}
			if err != nil {
				return
			}
		}
	})
}

func scanLegacy(t *testing.T, port int) Open {
	t.Helper()
	s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second}
	r, err := s.ScanEach(t.Context(), "", "127.0.0.1", []int{port})
	if err != nil || len(r.Open) != 1 {
		t.Fatalf("scan: %v %+v", err, r)
	}
	return r.Open[0]
}

// A stand-in that asks for a request: the service says its own hello back.
type helloCase struct {
	name       string // the protocol, and the name a confirmed port has
	registered string // what the port number alone names it
	reply      func(req []byte, c net.Conn) []byte
	product    string
	first      func(t *testing.T, got []byte) // checks what was sent
}

func helloCases() []helloCase {
	return []helloCase{
		{name: "ajp13", registered: "ajp13", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, []byte{0x12, 0x34, 0x00, 0x01, 0x0a}) {
				return []byte{'A', 'B', 0, 1, 9}
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.HasPrefix(got, []byte{0x12, 0x34, 0x00, 0x01, 0x0a}) {
				t.Errorf("ajp: first bytes %x", got)
			}
		}},
		{name: "epmd", registered: "epmd", product: "Erlang epmd", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, []byte{0, 1, 'n'}) {
				return []byte(epmdNode)
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.HasPrefix(got, []byte{0, 1, 'n'}) {
				t.Errorf("epmd: first bytes %x", got)
			}
		}},
		{name: "ipp", registered: "ipp", product: "CUPS", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.HasPrefix(req, []byte("GET / ")) {
				return []byte(cupsHead)
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.HasPrefix(got, []byte("GET / HTTP/1.0\r\n")) || bytes.Contains(got, []byte("POST")) || bytes.Contains(got, []byte("application/ipp")) {
				t.Errorf("ipp: sent %q, want a GET of / and no IPP operation", got)
			}
		}},
		{name: "printer", registered: "printer", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, []byte("\x04lp\n")) {
				return []byte("lp is ready and printing\nno entries\n")
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.HasPrefix(got, []byte("\x04lp\n")) {
				t.Errorf("lpd: first bytes %q, want the short queue state of lp", got)
			}
			for _, b := range [][]byte{{1}, {2}, {3}, {5}} {
				if bytes.HasPrefix(got, b) {
					t.Errorf("lpd: a job command %q was sent", got[:1])
				}
			}
		}},
		{name: "ident", registered: "ident", reply: func(req []byte, c net.Conn) []byte {
			m := regexp.MustCompile(`^(\d+) , (\d+)\r\n$`).FindStringSubmatch(string(req))
			remote := c.RemoteAddr().(*net.TCPAddr).Port
			local := c.LocalAddr().(*net.TCPAddr).Port
			if m == nil || m[1] != strconv.Itoa(local) || m[2] != strconv.Itoa(remote) {
				return nil // not a query for this connection's own pair
			}
			return []byte(m[1] + " , " + m[2] + " : USERID : UNIX : root\r\n")
		}},
		{name: "pptp", registered: "pptp", reply: func(req []byte, _ net.Conn) []byte {
			if len(req) == 156 && binary.BigEndian.Uint16(req[8:]) == 1 && binary.BigEndian.Uint32(req[4:]) == pptpCookie {
				return pptpReply()
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if len(got) != 156 {
				t.Errorf("pptp: %d bytes were sent, want the one 156-byte request and nothing after the reply", len(got))
			}
		}},
	}
}

// A stand-in that speaks the service is named without the "?"; the one
// request of its hello is all it is sent.
func TestLegacyServicesAreNamedFromTheirHello(t *testing.T) {
	for _, c := range helloCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, c.reply)
			onPort(t, c.name, port, c.registered)
			o := scanLegacy(t, port)
			if o.Service != c.name || o.Product != c.product {
				t.Fatalf("%+v", o)
			}
			if c.name == "ident" && (!strings.Contains(o.Banner, "USERID") || strings.Contains(o.Banner+o.Extra, "root")) {
				t.Errorf("ident row: %+v", o)
			}
			if c.name == "ipp" && o.Version != "2.4" {
				t.Errorf("ipp row: %+v", o)
			}
			if c.name == "epmd" && !strings.Contains(o.Extra, "rabbit (25672)") {
				t.Errorf("epmd row: %+v", o)
			}
			if c.name == "ipp" && !o.Web() {
				t.Error("an ipp port is no longer asked for its web page")
			}
			time.Sleep(100 * time.Millisecond)
			if c.first != nil {
				c.first(t, sk.bytes())
			}
			if n := sk.conns(); n > 1+MaxConnectsPerOpenPort {
				t.Errorf("%d connects, the allowance is 1 + %d", n, MaxConnectsPerOpenPort)
			}
		})
	}
}

// A stand-in that takes the request and closes, with no word, is not named
// without the "?": the registry's name stays a guess.
func TestLegacyServicesThatSayNothingKeepTheQuestionMark(t *testing.T) {
	cases := helloCases()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, func([]byte, net.Conn) []byte { return nil })
			onPort(t, c.name, port, c.registered)
			if o := scanLegacy(t, port); o.Service != c.registered+"?" {
				t.Errorf("%+v", o)
			}
		})
	}
	// A connection closed before any request is a wrapper, as for any port.
	for _, c := range cases {
		port := listen(t, func(net.Conn) {})
		onPort(t, c.name, port, c.registered)
		if o := scanLegacy(t, port); o.Service != "tcpwrapped" {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
}

// A port that answers something else is named by the answer.
func TestLegacyPortsThatAnswerSomethingElseKeepTheAnswersName(t *testing.T) {
	web := func(req []byte, _ net.Conn) []byte {
		return []byte("HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
	}
	for _, c := range helloCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, web)
			onPort(t, c.name, port, c.registered)
			o := scanLegacy(t, port)
			if o.Service != "http" || o.Product != "nginx" {
				t.Errorf("%+v", o)
			}
		})
	}
}

// A closed port stays closed: nothing is asked of it.
func TestLegacyPortsClosedStayClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	for _, c := range helloCases() {
		onPort(t, c.name, port, c.registered)
	}
	s := &Scanner{Banner: 100 * time.Millisecond, Timeout: 500 * time.Millisecond}
	r, err := s.ScanEach(t.Context(), "", "127.0.0.1", []int{port})
	if err != nil || len(r.Open) != 0 {
		t.Errorf("%v %+v", err, r.Open)
	}
}

// What a service volunteers names it, and is answered with nothing: rsync's
// greeting, a BGP speaker's NOTIFICATION or OPEN, and the error line of rlogin
// and rsh on their ports.
func TestLegacyServicesAreNamedFromWhatTheyVolunteer(t *testing.T) {
	for _, c := range []struct {
		name, registered, greet string
		port                    int // a port of rshPorts, or 0
		extra                   string
	}{
		{"rsync", "rsync", "@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n", 0, "protocol 31.0"},
		{"bgp", "bgp", string(bgpNotification()), 0, "cease: connection rejected"},
		{"bgp", "bgp", string(bgpOpen()), 0, "AS 65001"},
		{"login", "login", "\x01Permission denied.\n", 513, ""},
		{"shell", "shell", "\x01Permission denied.\n", 514, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, []byte(c.greet), nil)
			onPort(t, c.name, port, c.registered)
			if c.port != 0 {
				rshPorts[port] = rshPorts[c.port]
				t.Cleanup(func() { delete(rshPorts, port) })
			}
			o := scanLegacy(t, port)
			if o.Service != c.name || !strings.Contains(o.Extra, c.extra) {
				t.Errorf("%+v", o)
			}
			time.Sleep(200 * time.Millisecond)
			if got := sk.bytes(); len(got) != 0 {
				t.Errorf("%q was sent to a port that volunteered its name", got)
			}
			if n := sk.conns(); n != 1 {
				t.Errorf("%d connects, want the scan's alone", n)
			}
		})
	}
}

// A BGP speaker, rlogin and rsh that say nothing keep the "?": no OPEN and no
// first message with a user name is sent to name them. The scan's own
// requests on a silent port (its HEAD and the ladder) are what they were, and
// none of them is the first message of rlogin or rsh.
func TestBGPAndRemoteShellThatSayNothingKeepTheQuestionMark(t *testing.T) {
	for _, c := range []struct {
		name string
		port int
	}{{"bgp", 0}, {"login", 513}, {"shell", 514}} {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, nil)
			onPort(t, c.name, port, c.name)
			if c.port != 0 {
				rshPorts[port] = rshPorts[c.port]
				t.Cleanup(func() { delete(rshPorts, port) })
			}
			if o := scanLegacy(t, port); o.Service != c.name+"?" {
				t.Errorf("%+v", o)
			}
			time.Sleep(100 * time.Millisecond)
			got := sk.bytes()
			if bytes.Contains(got, bgpMarker) {
				t.Errorf("a BGP message was sent: %x", got)
			}
			if bytes.HasPrefix(got, []byte{0}) || bytes.Contains(got, []byte("root\x00")) {
				t.Errorf("a client message of rlogin or rsh was sent: %q", got)
			}
		})
	}
}

// An rsh error line is taken only on the ports of rlogin and rsh, and only as
// a byte 1 and one line of text.
func TestRemoteShellErrorLineIsTakenOnItsPortsOnly(t *testing.T) {
	line := []byte("\x01Permission denied.\n")
	for port, want := range map[int]string{513: "login", 514: "shell", 22: "", 8080: ""} {
		o := Open{Port: port}
		if got := rshRead(line, &o); got != (want != "") || o.Service != want {
			t.Errorf("port %d: %v %+v", port, got, o)
		}
	}
	for _, bad := range [][]byte{nil, []byte("\x01"), []byte("Permission denied.\n"), []byte("\x01no newline"), []byte("\x01a\x00b\n"), bytes.Repeat([]byte("\x01a"), 150)} {
		if rshRead(bad, &Open{Port: 514}) {
			t.Errorf("%q taken", bad)
		}
	}
}

// The nine names of the services are ones a scan can give, and the identified
// list says so (verify holds each to a check or a reason).
func TestLegacyNamesAreIdentifiedServices(t *testing.T) {
	got := IdentifiedServices()
	for _, n := range []string{"rsync", "bgp", "ajp13", "epmd", "ipp", "printer", "pptp", "ident", "login", "shell"} {
		if !slices.Contains(got, n) {
			t.Errorf("%s is not an identified service", n)
		}
	}
}
