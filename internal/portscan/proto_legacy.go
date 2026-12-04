package portscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
)

// The old network services a port is named by from what it volunteers or from
// its protocol's own hello. None of the requests below signs in, writes, asks
// for a job or opens a session: each is the read-only first message of the
// protocol, sent to the port's usual number only. BGP, rlogin and rsh have no
// such message (an OPEN is a peering attempt, a first message carries user
// names), so they are named from what the port says and nothing else.
func init() {
	register(
		// rsync: the "@RSYNCD: version" line a daemon sends on connect
		// (rsync's daemon protocol); nothing is sent back.
		&protocol{name: "rsync", passive: true, read: rsyncRead},
		// BGP: a message of the speaker's own, read when it volunteers one
		// (RFC 4271, 4.1): an OPEN, or the NOTIFICATION many send to a peer
		// they are not configured for. No OPEN is sent.
		&protocol{name: "bgp", passive: true, read: bgpRead},
		// AJP: the CPing, which the connector answers with a CPong
		// (AJP13 protocol reference, "Ping and CPing").
		&protocol{name: "ajp13", ports: []int{8009},
			request: func(target) []byte { return []byte{0x12, 0x34, 0x00, 0x01, 0x0a} },
			frame:   ajpFrame, read: ajpRead},
		// Erlang's epmd: NAMES_REQ, the list of the nodes registered (Erlang
		// Distribution Protocol, "EPMD Protocol"). No other request is sent.
		&protocol{name: "epmd", ports: []int{4369},
			request: func(target) []byte { return []byte{0x00, 0x01, 'n'} },
			read:    epmdRead},
		// IPP: a GET of / on the port, as a CUPS or printer web page is asked;
		// the Server header names IPP. No IPP operation (POST) is sent.
		&protocol{name: "ipp", ports: []int{631}, request: ippGet, frame: headFrame, read: ippRead},
		// LPD: the "send queue state (short)" command for the queue lp and no
		// agent list (RFC 1179, 5.4).
		&protocol{name: "printer", ports: []int{515},
			request: func(target) []byte { return []byte("\x04lp\n") }, read: lpdRead},
		// ident: a query for the connection's own port pair (RFC 1413, 3).
		&protocol{name: "ident", ports: []int{113}, needsLocal: true, request: identQuery,
			frame: identFrame, read: identRead},
		// PPTP: the Start-Control-Connection-Request (RFC 2637, 2.1), read for
		// its reply; the connection is closed and no call is set up.
		&protocol{name: "pptp", ports: []int{1723},
			request: func(target) []byte { return pptpHello() }, frame: pptpFrame, read: pptpRead},
	)
}

// rshPorts are the ports whose service sends only an error line of its own,
// starting with a byte 1 (rsh's and rlogin's protocol error), to a client that
// has said nothing it understands. Their first client message carries user
// names, so it is never sent: a port that stays silent keeps its "?".
var rshPorts = map[int]string{513: "login", 514: "shell"}

// rshRead names a port of rshPorts from an error line it sent: a byte 1, a
// line of plain text.
func rshRead(raw []byte, o *Open) bool {
	name, ok := rshPorts[o.Port]
	if !ok || len(raw) < 3 || len(raw) > 200 || raw[0] != 1 || raw[len(raw)-1] != '\n' {
		return false
	}
	text := raw[1 : len(raw)-1]
	for _, c := range text {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	o.Service, o.Banner = name, strings.TrimSpace(string(text))
	return true
}

var rsyncGreeting = lazyre.New(`^@RSYNCD: (\d+)\.(\d+)`)

func rsyncRead(r []byte, o *Open) bool {
	m := rsyncGreeting.FindSubmatch(r)
	if m == nil {
		return false
	}
	o.Service, o.Banner, o.Extra = "rsync", printable(r), "protocol "+string(m[1])+"."+string(m[2])
	return true
}

var bgpMarker = bytes.Repeat([]byte{0xff}, 16)

var bgpErrors = map[byte]string{
	1: "message header error", 2: "OPEN message error", 3: "UPDATE message error",
	4: "hold timer expired", 5: "finite state machine error", 6: "cease",
}

// bgpSubcodes are the subcodes of the errors a speaker sends before any OPEN
// of ours: a refused OPEN (RFC 4271, 6.2) and a cease (RFC 4486).
var bgpSubcodes = map[[2]byte]string{
	{2, 1}: "unsupported version", {2, 2}: "bad peer AS", {2, 3}: "bad BGP identifier",
	{2, 4}: "unsupported optional parameter", {2, 6}: "unacceptable hold time", {2, 7}: "unsupported capability",
	{6, 1}: "maximum prefixes reached", {6, 2}: "administrative shutdown", {6, 3}: "peer de-configured",
	{6, 4}: "administrative reset", {6, 5}: "connection rejected", {6, 6}: "other configuration change",
	{6, 7}: "connection collision resolution", {6, 8}: "out of resources",
}

// bgpRead reads one BGP message: sixteen 0xff bytes, a length and a type that
// agree.
func bgpRead(r []byte, o *Open) bool {
	if len(r) < 19 || !bytes.HasPrefix(r, bgpMarker) {
		return false
	}
	n := int(binary.BigEndian.Uint16(r[16:]))
	if n < 19 || n > 4096 || n > len(r) {
		return false
	}
	switch r[18] {
	case 1: // OPEN: version, AS, hold time, identifier
		if n < 29 {
			return false
		}
		o.Banner = "BGP OPEN"
		o.Extra = fmt.Sprintf("version %d, AS %d, hold time %d s, id %s", r[19], binary.BigEndian.Uint16(r[20:]),
			binary.BigEndian.Uint16(r[22:]), net.IP(r[24:28]))
	case 3: // NOTIFICATION: code, subcode
		if n < 21 {
			return false
		}
		o.Banner = "BGP NOTIFICATION"
		name := bgpErrors[r[19]]
		if name == "" {
			name = "error " + strconv.Itoa(int(r[19]))
		}
		o.Extra = name
		if s, ok := bgpSubcodes[[2]byte{r[19], r[20]}]; ok {
			o.Extra += ": " + s
		} else if r[20] != 0 {
			o.Extra += ", subcode " + strconv.Itoa(int(r[20]))
		}
	case 4: // KEEPALIVE
		if n != 19 {
			return false
		}
		o.Banner = "BGP KEEPALIVE"
	default:
		return false
	}
	o.Service = "bgp"
	return true
}

func ajpFrame(b []byte) int {
	if len(b) >= 1 && b[0] != 'A' || len(b) >= 2 && b[1] != 'B' {
		return -1
	}
	return 5
}

// ajpRead takes a CPong: the packet's magic "AB", a length of 1 and the
// type 9.
func ajpRead(r []byte, o *Open) bool {
	if !bytes.Equal(r, []byte{'A', 'B', 0x00, 0x01, 0x09}) {
		return false
	}
	o.Service, o.Banner = "ajp13", "ajp13 cpong"
	return true
}

var epmdName = lazyre.New(`^name (\S{1,64}) at port (\d{1,5})$`)

// epmdRead takes the answer to NAMES_REQ: the epmd port, 4369, as four bytes,
// then a line for each node registered.
func epmdRead(r []byte, o *Open) bool {
	if len(r) < 4 || binary.BigEndian.Uint32(r) != 4369 {
		return false
	}
	var nodes []string
	if rest := r[4:]; len(rest) > 0 {
		if rest[len(rest)-1] != '\n' {
			return false
		}
		for _, l := range strings.Split(strings.TrimSuffix(string(rest), "\n"), "\n") {
			m := epmdName.FindStringSubmatch(l)
			if m == nil {
				return false
			}
			nodes = append(nodes, m[1]+" ("+m[2]+")")
		}
	}
	o.Service, o.Product, o.Banner = "epmd", "Erlang epmd", fmt.Sprintf("epmd names: %d nodes", len(nodes))
	if len(nodes) == 1 {
		o.Banner = "epmd names: 1 node"
	}
	const show = 8
	o.Extra = strings.Join(nodes[:min(len(nodes), show)], ", ")
	if len(nodes) > show {
		o.Extra += fmt.Sprintf(", and %d more", len(nodes)-show)
	}
	return true
}

func ippGet(t target) []byte {
	req := "GET / HTTP/1.0\r\nHost: " + net.JoinHostPort(t.host, strconv.Itoa(t.port)) + "\r\n"
	if t.agent != "" {
		req += "User-Agent: " + t.agent + "\r\n"
	}
	return []byte(req + "Accept: */*\r\n\r\n")
}

var ippServer = lazyre.New(`(?i)\bIPP/\d|\bCUPS\b`)

// ippRead takes an HTTP answer whose Server header names IPP or CUPS
// ("CUPS/2.4 IPP/2.1"), whatever its status: CUPS answers a plain GET with
// 426 where it wants TLS.
func ippRead(r []byte, o *Open) bool {
	h, ok := parseHead(r)
	if !ok || !ippServer.MatchString(h.server) {
		return false
	}
	o.Service, o.Banner = "ipp", h.server
	if p, v := headProduct(h); p == "CUPS" {
		o.Product, o.Version, o.Extra = p, v, headExtra(h)
	}
	return true
}

// lpdAnswer are the lines the queue state of an LPD server is made of: BSD's
// and LPRng's headings and "ready" lines, "no entries", and the complaint of a
// queue that does not exist. A server that closes on an unknown queue says
// none of them.
var lpdAnswer = lazyre.New(`(?im)^(no entries\b|rank\s+owner\s+job|\S+ is (ready|not ready|disabled)\b|printer: \S+@|(lpd|lprng|cups-lpd)\b[^\n:]*:|[^\n]*\bunknown (printer|destination|queue)\b|[^\n]*\bno such (printer|queue)\b|(printer|queue)\b[^\n]*\b(does not exist|not found|disabled|idle|ready)\b)`)

func lpdRead(r []byte, o *Open) bool {
	if bytes.HasPrefix(r, []byte("HTTP/")) || !isText(r) || !lpdAnswer.Match(r) {
		return false
	}
	o.Service, o.Banner = "printer", printable(r)
	return true
}

// identQuery asks about the connection it is sent on: the port on the
// server's side and the port on ours.
func identQuery(t target) []byte {
	return []byte(strconv.Itoa(t.port) + " , " + strconv.Itoa(t.local) + "\r\n")
}

func identFrame(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	if c := b[0]; (c < '0' || c > '9') && c != ' ' {
		return -1
	}
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return i + 1
	}
	return 0
}

var identReply = lazyre.New(`^ *\d+ *, *\d+ *: *(?:USERID *: *([^:\r\n]*):|ERROR *: *([A-Z-]+))`)

// identRead takes a reply of RFC 1413's grammar. The user name of a USERID
// reply is left out: the row says the server answered, not who it says owns
// the connection.
func identRead(r []byte, o *Open) bool {
	m := identReply.FindSubmatch(r)
	if m == nil {
		return false
	}
	o.Service = "ident"
	if len(m[2]) > 0 {
		o.Banner = "ident ERROR: " + string(m[2])
	} else {
		o.Banner = "ident USERID, os " + strings.TrimSpace(printable(m[1]))
	}
	return true
}

const pptpCookie = 0x1a2b3c4d

// pptpHello is a Start-Control-Connection-Request: version 1.0, asynchronous
// framing and analog bearer, our name and no vendor.
func pptpHello() []byte {
	b := make([]byte, 156)
	binary.BigEndian.PutUint16(b[0:], 156)
	binary.BigEndian.PutUint16(b[2:], 1) // control message
	binary.BigEndian.PutUint32(b[4:], pptpCookie)
	binary.BigEndian.PutUint16(b[8:], 1) // Start-Control-Connection-Request
	binary.BigEndian.PutUint16(b[12:], 0x0100)
	binary.BigEndian.PutUint32(b[16:], 1)
	binary.BigEndian.PutUint32(b[20:], 1)
	copy(b[28:92], "azhaq")
	return b
}

func pptpFrame(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	n := int(binary.BigEndian.Uint16(b))
	if n < 16 || n > 256 || len(b) >= 8 && binary.BigEndian.Uint32(b[4:]) != pptpCookie {
		return -1
	}
	return n
}

// pptpRead takes a Start-Control-Connection-Reply, and the
// Stop-Control-Connection-Request of a server that turns the asker away.
func pptpRead(r []byte, o *Open) bool {
	if len(r) < 16 || binary.BigEndian.Uint16(r[2:]) != 1 || binary.BigEndian.Uint32(r[4:]) != pptpCookie {
		return false
	}
	n := int(binary.BigEndian.Uint16(r))
	switch kind := binary.BigEndian.Uint16(r[8:]); {
	case kind == 2 && n == 156 && len(r) >= 156:
		field := func(b []byte) string { return strings.TrimSpace(strings.Trim(string(b), "\x00")) }
		o.Extra = fmt.Sprintf("protocol %d.%d, firmware %d", r[12], r[13], binary.BigEndian.Uint16(r[26:]))
		if h := field(r[28:92]); h != "" {
			o.Extra += ", host " + strconv.Quote(printable([]byte(h)))
		}
		if v := field(r[92:156]); v != "" {
			o.Extra += ", vendor " + strconv.Quote(printable([]byte(v)))
		}
		o.Banner = "pptp start-control-connection-reply"
	case kind == 3 && n == 16:
		o.Banner = "pptp stop-control-connection-request"
	default:
		return false
	}
	o.Service = "pptp"
	return true
}
