package portscan

import (
	"bytes"
	"encoding/hex"
	"strings"
	"time"
)

// HoneypotLabel is how a row says a decoy was recognised.
func HoneypotLabel(name string) string { return "likely honeypot: " + name }

// A honeypot is a decoy that answers like the service it imitates and,
// somewhere, differently from it. Each is written from the answer the
// nuclei-templates "honeypot" matchers look for: what the decoy sends is
// fixed text or bytes no real server of that service sends.
type honeypot struct {
	// name is the decoy, as the row names it.
	name string
	// service is the identification the decoy imitates: the guard runs on a
	// port the scan named so, and never on one it did not name.
	service string
	// first reads what the port says on connect. It settles the port with no
	// request of its own.
	first func(greeting []byte) bool
	// send is written to a new connection, one write at a time; match judges
	// everything the port sent back.
	send [][]byte
	// together writes all of send before reading anything.
	together bool
	match    func(reply []byte) bool
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("honeypot: bad hex " + s)
	}
	return b
}

func contains(word string) func([]byte) bool {
	return func(r []byte) bool { return bytes.Contains(r, []byte(word)) }
}

func containsBytes(h string) func([]byte) bool {
	b := hx(h)
	return func(r []byte) bool { return bytes.Contains(r, b) }
}

func startsWith(b []byte) func([]byte) bool {
	return func(r []byte) bool { return bytes.HasPrefix(r, b) }
}

// The services that no reader of azhaq names yet (adb, s7comm, enip) are
// guarded by name all the same: the guard runs when a reader gives a port that
// name. GasPot is absent: its 9999FF1B may be a real tank gauge's answer too,
// and a wrong flag would hide that device's advisories.
var honeypots = []*honeypot{
	{
		// Cowrie, or any Twisted SSH server: a client that says it speaks SSH
		// 1337 is told so in Twisted's words, after the server's banner.
		name: "Cowrie", service: "ssh",
		send: [][]byte{[]byte("SSH-1337-OpenSSH_9.0\r\n")},
		match: func(r []byte) bool {
			return bytes.HasPrefix(r, []byte("SSH-")) &&
				(bytes.Contains(r, []byte("Protocol major versions differ.")) || bytes.Contains(r, []byte("bad version 1337")))
		},
	},
	{
		// Dionaea's FTP: a PASS with no argument. It is sent with no USER
		// before it, so it can sign in as no one; a real server asks for the
		// USER first.
		name: "Dionaea FTP", service: "ftp",
		send:  [][]byte{[]byte("PASS \r\n")},
		match: contains("500 Syntax error: PASS requires an argument"),
	},
	{
		// Mailoney: the HELP of a server that implements none of SMTP's.
		name: "Mailoney", service: "smtp",
		send:  [][]byte{[]byte("HELP\r\n")},
		match: contains(`502 Error: command "HELP" not implemented`),
	},
	{
		// A Redis decoy that does not know QUIT, which every Redis does. It is
		// sent without its line end, as the decoy answers it; a real Redis
		// waits for the rest and says nothing.
		name: "Redis honeypot", service: "redis",
		send:  [][]byte{[]byte("QUIT")},
		match: startsWith([]byte("-ERR unknown command `QUIT`, with args beginning with:")),
	},
	{
		// Dionaea's MQTT: a v5 CONNECT is answered with the four bytes of a
		// v3 CONNACK, with no properties.
		name: "Dionaea MQTT", service: "mqtt",
		send:  [][]byte{hx("101000044d5154540502003c032100140000")},
		match: startsWith([]byte{0x20, 0x02, 0x00, 0x00}),
	},
	{
		// Dionaea's MySQL greeting names 5.7.16 and has a salt of eight
		// "a": a real server's salt is random.
		name: "Dionaea MySQL", service: "mysql",
		first: func(g []byte) bool {
			return bytes.Contains(g, []byte("5.7.16")) && bytes.Contains(g, []byte("aaaaaaaa"))
		},
	},
	{
		// Dionaea's SMB: an SMB1 NEGOTIATE is answered with a fixed server
		// identifier.
		name: "Dionaea SMB", service: "smb",
		send:  [][]byte{hx("00000045ff534d4272000000000801c8000000000000000000000000ffff0100ffff0000002200024e54204c4d20302e31320002534d4220322e3030320002534d4220322e3f3f3f00")},
		match: containsBytes("6538547e6c42"),
	},
	{
		// CPPPO's default EtherNet/IP identity: the canned ListIdentity
		// answer of a 1756-L61/B.
		name: "CPPPO", service: "enip",
		send:  [][]byte{hx("63000000000000000000000000000000c1debed100000000")},
		match: containsBytes("63003c00000000000000000000000000c1debed10000000001000c00360001000002af1200000000000000000000000001000e003600140b60311a066c0014313735362d4c36312f42204c4f47495835353631ff"),
	},
	{
		// Conpot's Siemens template: its COTP connection confirm echoes no
		// TSAP, where a PLC echoes the two it was asked for.
		name: "Conpot", service: "s7comm",
		send:  [][]byte{hx("0300001611e00000000400c1020100c2020102c0010a")},
		match: containsBytes("030000130ed00000000000c1020000c2020000"),
	},
	{
		// Snap7's default server (honeyplc): a connection request, S7
		// setup and a read of the module identification, answered with one
		// fixed CPU, Boot Loader and a serial of spaces.
		name: "Snap7", service: "s7comm", together: true,
		send: [][]byte{
			hx("0300001611e00000001400c1020100c2020102c0010a"),
			hx("0300001902f08032010000000000080000f0000001000101e0"),
			hx("0300002102f080320700000000000800080001120411440100ff09000400110001"),
			hx("0300002102f080320700000000000800080001120411440100ff09000400110001"),
			hx("0300002102f080320700000000000800080001120411440100ff090004001c0001"),
		},
		match: containsBytes("0300001611d00014000100c1020100c2020102c0010a0300001b02f080320300000000000800000000f0000001000101e00300009902f080320700000000000c007c000112081284010000000000ff09007800110000001c0004000136455337203331352d32454831342d304142302000c000040001000636455337203331352d32454831342d304142302000c0000400010007202020202020202020202020202020202020202000c0560302060081426f6f74204c6f61646572202020202020202020000041200909"),
	},
	{
		// ADBHoney: a device that answers the connection with an
		// "http://ro.product.name " property, which no Android device
		// writes. (Its shell:pwd answer is not asked: that runs a command.)
		name: "ADBHoney", service: "adb",
		send: [][]byte{
			hx("434e584e0100000100001000ea000000445b0000bcb1a7b1"),
			hx("686f73743a3a66656174757265733d7368656c6c5f76322c636d642c737461745f76322c6c735f76322c66697865645f707573685f6d6b6469722c617065782c6162622c66697865645f707573685f73796d6c696e6b5f74696d657374616d702c6162625f657865632c72656d6f756e745f7368656c6c2c747261636b5f6170702c73656e64726563765f76322c73656e64726563765f76325f62726f746c692c73656e64726563765f76325f6c7a342c73656e64726563765f76325f7a7374642c73656e64726563765f76325f6472795f72756e5f73656e642c6f70656e73637265656e5f6d646e73"),
		},
		together: true,
		match:    contains("device::http://ro.product.name =starltexx;ro.product.model=SM-G960F"),
	},
}

// honeypotNamed says an identification is one a decoy can imitate: a name the
// port answered as, not one only its number suggests.
func honeypotNamed(o *Open) bool {
	return o.Service != "" && !strings.HasSuffix(o.Service, "?") && !o.TLS
}

// honeypotFirst reads what a port said on connect against the decoys of its
// service. It asks nothing.
func honeypotFirst(o *Open, greeting []byte) {
	if o.Honeypot != "" || !honeypotNamed(o) || len(greeting) == 0 {
		return
	}
	for _, h := range honeypots {
		if h.service == o.Service && h.first != nil && h.first(greeting) {
			o.Honeypot = h.name
			return
		}
	}
}

// honeypot asks a port the scan named, and whose own answers did not settle
// it, the one request of each decoy of its service, on a connection of its own
// out of the port's allowance. A decoy that matches is named on the row.
func (id *ident) honeypot() {
	o := id.o
	if o.Honeypot != "" || id.s.Detect != DetectAll || !honeypotNamed(o) {
		return
	}
	for _, h := range honeypots {
		if h.service != o.Service || h.send == nil {
			continue
		}
		reply, ok := id.converse(h)
		if !ok {
			return
		}
		if h.match(reply) {
			o.Honeypot = h.name
			return
		}
	}
}

// converse writes the decoy's requests to a new connection and returns what
// the port sent; false when no connection could be made.
func (id *ident) converse(h *honeypot) ([]byte, bool) {
	c, err := id.dial(false)
	if err != nil {
		return nil, false
	}
	defer c.Close() //nolint:errcheck // Best-effort resource teardown.
	defer id.guard(c)()
	label(c, "honeypot")
	wait := min(500*time.Millisecond, id.s.Timeout+id.s.Banner)
	if h.together {
		_ = c.SetDeadline(time.Now().Add(wait))
		for _, b := range h.send {
			if _, err := c.Write(b); err != nil {
				break
			}
		}
		return id.s.talk(c, nil, nil, wait), true
	}
	var reply []byte
	for _, b := range h.send {
		reply = append(reply, id.s.talk(c, b, nil, wait)...)
	}
	return reply, true
}
