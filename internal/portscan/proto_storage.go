package portscan

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// iSCSI and NDMP. NDMP says its name on connect, so nothing is sent to it.
// iSCSI answers only a Login Request, which is the first PDU of the protocol;
// the one sent here asks for a discovery session, offers no authentication
// and stays in the security phase (the transit bit is clear), so no session
// comes of it. The connection is closed after its answer.
func init() {
	register(
		&protocol{name: "iscsi", ports: []int{3260},
			request: func(target) []byte { return iscsiLogin() }, frame: iscsiFrame, read: iscsiRead},
		// NDMP: the NDMP_NOTIFY_CONNECTION_STATUS the server sends on connect.
		// Port 10000 is also Webmin's, so the reader takes only a message that
		// agrees in every field.
		&protocol{name: "ndmp", passive: true, read: ndmpRead},
	)
}

// iscsiTag is the initiator task tag of our login, which the response echoes.
const iscsiTag = 0x617a6871

// iscsiLogin is a Login Request (RFC 7143, 11.12): immediate delivery clear,
// security negotiation, no transit, a random-type ISID, and the text keys of
// a discovery session with no authentication.
func iscsiLogin() []byte {
	text := "InitiatorName=iqn.2024-01.com.example:azhaq\x00SessionType=Discovery\x00AuthMethod=None\x00"
	b := make([]byte, 48)
	b[0] = 0x03
	b[5], b[6], b[7] = byte(len(text)>>16), byte(len(text)>>8), byte(len(text))
	copy(b[8:], []byte{0x80, 0x00, 0x00, 0x61, 0x7a, 0x01}) // ISID
	binary.BigEndian.PutUint32(b[16:], iscsiTag)
	binary.BigEndian.PutUint32(b[24:], 1) // CmdSN
	b = append(b, text...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// iscsiFrame says how long a Login Response is: its 48 bytes and the data
// segment, padded to four.
func iscsiFrame(b []byte) int {
	if len(b) >= 1 && b[0]&0x3f != 0x23 || len(b) >= 5 && b[4] != 0 {
		return -1
	}
	if len(b) < 8 {
		return 0
	}
	n := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
	if n > 8192 {
		return -1
	}
	return 48 + (n+3)&^3
}

var iscsiStatus = map[[2]byte]string{
	{0, 0}: "success", {1, 1}: "target moved temporarily", {1, 2}: "target moved permanently",
	{2, 0}: "initiator error", {2, 1}: "authentication failed", {2, 2}: "authorization failure",
	{2, 3}: "target not found", {2, 4}: "target removed", {2, 5}: "unsupported version",
	{2, 6}: "too many connections", {2, 7}: "missing parameter", {2, 8}: "cannot include in a session",
	{2, 9}: "session type not supported", {2, 10}: "session does not exist", {2, 11}: "invalid during login",
	{3, 0}: "target error", {3, 1}: "service unavailable", {3, 2}: "out of resources",
}

// iscsiRead takes the Login Response (RFC 7143, 11.13) to our login: the
// opcode 0x23, our task tag, the reserved bytes clear and a status class of
// 0 to 3. The status says how far the target let the login go, and the
// authentication method it offers is the one text key kept.
func iscsiRead(r []byte, o *Open) bool {
	if len(r) < 48 || iscsiFrame(r) != len(r) || r[0] != 0x23 || binary.BigEndian.Uint32(r[16:]) != iscsiTag ||
		binary.BigEndian.Uint32(r[20:]) != 0 || r[36] > 3 || binary.BigEndian.Uint16(r[38:]) != 0 ||
		binary.BigEndian.Uint64(r[40:]) != 0 {
		return false
	}
	st := iscsiStatus[[2]byte{r[36], r[37]}]
	if st == "" {
		st = fmt.Sprintf("status %d/%d", r[36], r[37])
	}
	o.Extra = "login response: " + st
	for _, kv := range strings.Split(string(r[48:]), "\x00") {
		if v, ok := strings.CutPrefix(kv, "AuthMethod="); ok && len(v) <= 40 && isText([]byte(v)) {
			o.Extra += ", AuthMethod=" + v
		}
	}
	o.Service, o.Banner = "iscsi", "iscsi login response"
	return true
}

var ndmpReasons = []string{"connected", "shutdown", "refused"}

// ndmpRead takes NDMP_NOTIFY_CONNECTION_STATUS (message 0x502): one record
// with the last-fragment bit, a request header with no error, and the reason,
// protocol version (1 to 5) and text the message is made of.
func ndmpRead(r []byte, o *Open) bool {
	if len(r) < 4+24+12 {
		return false
	}
	h := binary.BigEndian.Uint32(r)
	n := int(h &^ 0x80000000)
	m := r[4:]
	if h&0x80000000 == 0 || n != len(m) || n > 4096 ||
		binary.BigEndian.Uint32(m[8:]) != 0 || binary.BigEndian.Uint32(m[12:]) != 0x502 ||
		binary.BigEndian.Uint32(m[16:]) != 0 || binary.BigEndian.Uint32(m[20:]) != 0 {
		return false
	}
	reason, ver := binary.BigEndian.Uint32(m[24:]), binary.BigEndian.Uint32(m[28:])
	tl := int(binary.BigEndian.Uint32(m[32:]))
	if reason >= uint32(len(ndmpReasons)) || ver < 1 || ver > 5 || tl > n-12 || n != 36+(tl+3)&^3 {
		return false
	}
	o.Extra = fmt.Sprintf("ndmp version %d, connection %s", ver, ndmpReasons[reason])
	if t := string(m[36 : 36+tl]); t != "" && isText([]byte(t)) {
		o.Extra += ", " + strconv.Quote(printable([]byte(t)))
	}
	o.Service, o.Banner = "ndmp", "ndmp notify connection status"
	return true
}
