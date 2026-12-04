package verify

// The default logins of -verify-logins that are not a web request: a
// published account a database accepts without a name or a password. Like the
// catalog's pairs these are writes only in the sense that a sign-in is
// attempted: one attempt, closed at once on success, with no query sent.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// TCPLogin is one default login sent over a service's own protocol.
type TCPLogin struct {
	ID           string
	Service      string // the service name the scan gives it, as a check's
	Product      string
	Source       string // the vendor page that states the account
	Request      string // as printed in plan and in the result
	Precondition string

	attempt func(conn net.Conn, svc advisory.Service) (TCPLoginOutcome, error)
}

// TCPLoginOutcome is what one attempt showed.
type TCPLoginOutcome struct {
	Tried    bool // a credential was sent
	Success  bool
	Refused  bool // the server answered and did not accept
	Code     int  // the server's error code, when it sent one
	Evidence string
	Proof    *proof.Proof
	request  []byte // what was sent, for the command that sends it again
}

// tcpLogins lists every login, in the order they run.
var tcpLogins = []TCPLogin{mysqlEmptyUser}

// TCPLogins lists the default logins that are not web requests.
func TCPLogins() []TCPLogin { return append([]TCPLogin(nil), tcpLogins...) }

// TCPLoginRead is one login to attempt on one listener.
type TCPLoginRead struct {
	Login TCPLogin
	Svc   advisory.Service
	Names []string
}

// TCPLoginReads is the logins to attempt on the services a run confirmed: one
// for each listener, whatever names reached it. A service the scan only
// guessed from its port ("mysql?") or found inside TLS is not one.
func TCPLoginReads(svcs []advisory.Service, addrs map[string]string) []TCPLoginRead {
	var out []TCPLoginRead
	seen := map[string]bool{}
	for _, rd := range Reads(svcs, addrs) {
		if rd.Svc.TLS || strings.HasSuffix(rd.Svc.Service, "?") {
			continue
		}
		for _, l := range tcpLogins {
			key := l.ID + "|" + listenerOf(rd.Svc, addrs)
			if l.Service != rd.Check.Service || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, TCPLoginRead{Login: l, Svc: rd.Svc, Names: rd.Names})
		}
	}
	return out
}

// Attempt dials svc, makes the login's one attempt and closes the connection.
// An error is an attempt that got no answer: a refused or timed out connect,
// a connection closed before an answer.
func (l TCPLogin) Attempt(ctx context.Context, svc advisory.Service, dial DialFunc) (TCPLoginOutcome, error) {
	host := firstNonEmpty(svc.Host, svc.IP)
	target := svc.Target()
	if dial == nil {
		return TCPLoginOutcome{}, fmt.Errorf("login %s has no dialer: ask egress for one", l.ID)
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dial(dctx, host, svc.IP, svc.Port)
	if err != nil {
		return TCPLoginOutcome{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if c, ok := conn.(interface{ Label(proto string) }); ok {
		c.Label(l.Service)
	}
	out, err := l.attempt(conn, svc)
	if err != nil {
		return out, fmt.Errorf("%s on %s: %w", l.ID, target, err)
	}
	if out.Proof != nil {
		out.Proof.Target = target
		out.Proof.Method = l.Request
		out.Proof.Reproduce = proof.NC(host, svc.Port, out.request)
	}
	return out, nil
}

// ---- MySQL and MariaDB: a handshake response with an empty user name ----

// mysqlEmptyUser answers the greeting with a HandshakeResponse41 whose user
// name is empty and whose authentication response is empty: the login a
// mysql client cannot send, since it fills the name in with the local user.
// No database, no TLS upgrade; when the server asks to switch the
// authentication method, the one answer is an empty response; anything it
// asks beyond that (a full authentication that needs a password) is a
// refusal.
var mysqlEmptyUser = TCPLogin{
	ID: "mysql-empty-user", Service: "mysql", Product: "MySQL, MariaDB",
	Source:       "https://dev.mysql.com/doc/refman/8.4/en/connection-access.html",
	Request:      "a MySQL handshake response with an empty user name and no password, sent after the greeting (no database, no TLS, no query)",
	Precondition: "the service sends its greeting and the greeting offers protocol 41 with a secure connection",
	attempt:      mysqlEmptyUserAttempt,
}

func mysqlEmptyUserAttempt(conn net.Conn, svc advisory.Service) (TCPLoginOutcome, error) {
	seq, greeting, err := readMySQLPacket(conn)
	if err != nil {
		return TCPLoginOutcome{}, fmt.Errorf("no greeting: %w", err)
	}
	if greeting[0] == 0xff { // the server refused the connection before any login
		code, msg := mysqlError(greeting)
		return TCPLoginOutcome{Refused: true, Code: code, Evidence: fmt.Sprintf("the server refused the connection before a login was sent: error %d, %s", code, msg)}, nil
	}
	version, plugin, caps, ok := mysqlGreetingFields(mysqlPacket(seq, greeting))
	if !ok {
		return TCPLoginOutcome{Evidence: "not a MySQL greeting: nothing was sent"}, nil
	}
	if caps&mysqlProtocol41 == 0 || caps&mysqlSecureConn == 0 {
		return TCPLoginOutcome{Evidence: fmt.Sprintf("greeting: server version %q offers no protocol 41 with a secure connection: nothing was sent", version)}, nil
	}
	shownPlugin := plugin
	if shownPlugin == "" {
		shownPlugin = "not stated"
	}
	said := fmt.Sprintf("greeting: server version %q, authentication plugin %q; ", version, shownPlugin)
	if plugin == "" {
		plugin = "mysql_native_password"
	}
	resp := mysqlEmptyUserResponse(seq+1, caps&mysqlDefaultCapFlags, plugin)
	out := TCPLoginOutcome{Tried: true, request: resp}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(resp); err != nil {
		return out, err
	}
	rseq, answer, err := readMySQLPacket(conn)
	if err != nil {
		return out, fmt.Errorf("no answer to the login: %w", err)
	}
	proofOf := func(a []byte) *proof.Proof {
		return &proof.Proof{
			ObservedAt: time.Now().UTC().Format(time.RFC3339), RequestBytes: proof.EscapeBytes(resp),
			Excerpt: proof.Printable(mysqlPacket(rseq, a), proof.MaxExcerpt), ExcerptPart: "response",
			ExcerptOffset: proof.Offset(0), How: "azhaq-verify-logins",
		}
	}
	for switched := false; ; switched = true {
		switch answer[0] {
		case 0x00:
			if len(answer) < 3 {
				break
			}
			out.Success = true
			out.Evidence = said + "handshake response with an empty user name and no password: OK packet, the login was accepted"
			if switched {
				out.Evidence = said + "handshake response with an empty user name and no password, and an empty answer to the server's authentication switch: OK packet, the login was accepted"
			}
			out.Proof = proofOf(answer)
			_, _ = conn.Write([]byte{1, 0, 0, 0, 1}) // COM_QUIT: closes the session, runs nothing
			return out, nil
		case 0xff:
			out.Refused = true
			var msg string
			out.Code, msg = mysqlError(answer)
			out.Evidence = fmt.Sprintf("%shandshake response with an empty user name and no password: error %d, %s", said, out.Code, msg)
			return out, nil
		case 0xfe, 0x01:
			if switched || answer[0] == 0x01 || len(answer) == 1 {
				// Full authentication, or a second switch, needs more than an empty response.
				out.Refused = true
				out.Evidence = said + "handshake response with an empty user name and no password: the server asked for more than an empty response (a password exchange), nothing more was sent"
				return out, nil
			}
			// An authentication switch: the one reply is an empty response.
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(mysqlPacket(rseq+1, nil)); err != nil {
				return out, err
			}
			if rseq, answer, err = readMySQLPacket(conn); err != nil {
				return out, fmt.Errorf("no answer to the login: %w", err)
			}
			continue
		}
		out.Refused = true
		out.Evidence = said + "handshake response with an empty user name and no password: an answer that is not an OK or an error packet (first byte 0x" + hex.EncodeToString(answer[:1]) + ")"
		return out, nil
	}
}

// mysqlEmptyUserResponse is a HandshakeResponse41: the capability flags, the
// largest packet, the character set, 23 reserved bytes, an empty user name, an
// empty authentication response and the plugin it names.
func mysqlEmptyUserResponse(seq byte, caps uint32, plugin string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = binary.LittleEndian.AppendUint32(b, 1<<24)
	b = append(b, 45)                  // utf8mb4_general_ci
	b = append(b, make([]byte, 23)...) // reserved
	b = append(b, 0)                   // user name: empty, NUL-terminated
	b = append(b, 0)                   // authentication response: length 0
	if caps&mysqlPluginAuth != 0 {
		b = append(append(b, plugin...), 0)
	}
	return mysqlPacket(seq, b)
}

// mysqlPacket is payload with the 4-byte header: its length and the sequence id.
func mysqlPacket(seq byte, payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...)
}

// readMySQLPacket reads one packet: its sequence id and its payload (never
// empty: an empty packet is an error here). A connection closed before a
// packet is an error.
func readMySQLPacket(conn net.Conn) (seq byte, payload []byte, err error) {
	var h [4]byte
	if _, err = io.ReadFull(conn, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n == 0 || n > 64<<10 {
		return 0, nil, fmt.Errorf("a packet of %d bytes", n)
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	return h[3], payload, nil
}

// mysqlError reads an error packet: the code, and the server's message with
// the SQL state marker and anything not text left out, cut to 120 characters.
func mysqlError(p []byte) (code int, msg string) {
	if len(p) < 3 {
		return 0, ""
	}
	code = int(binary.LittleEndian.Uint16(p[1:]))
	rest := p[3:]
	if len(rest) >= 6 && rest[0] == '#' {
		rest = rest[6:]
	}
	var sb strings.Builder
	for _, c := range rest {
		if c >= 0x20 && c < 0x7f && sb.Len() < 120 {
			sb.WriteByte(c)
		}
	}
	return code, sb.String()
}
