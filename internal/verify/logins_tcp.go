package verify

// The default logins of -verify-logins that are not a web request: a
// published account a service accepts without a password (a database's empty
// user, FTP's anonymous). Like the catalog's pairs these are writes only in
// the sense that a sign-in is attempted: one attempt, closed at once on
// success, with no query, listing or data connection.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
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
	Limits       string // what is never sent after the attempt, as plan prints it
	Severity     string // the rank of an accepted login, when not the default-login's

	// eligible says whether a listener the scan named Service is one the login
	// may be sent to; nil asks nothing more.
	eligible func(svc advisory.Service) bool
	attempt  func(conn net.Conn, svc advisory.Service) (TCPLoginOutcome, error)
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
var tcpLogins = []TCPLogin{mysqlEmptyUser, ftpAnonymous}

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
	for _, l := range tcpLogins {
		// A login has no check of its own: a stand-in with a request that is
		// the same for every name makes readsOf merge a listener's names.
		stub := Check{ID: l.ID, Service: l.Service, prepare: func(advisory.Service) ([]byte, func([]byte, *Result)) {
			return []byte{}, nil
		}}
		pick := func(svc advisory.Service) (Check, bool) {
			name := strings.ToLower(strings.TrimSuffix(firstNonEmpty(svc.Service, svc.Product), "?"))
			if svc.Proto == "udp" || svc.TLS || strings.HasSuffix(svc.Service, "?") || name != l.Service {
				return Check{}, false
			}
			return stub, l.eligible == nil || l.eligible(svc)
		}
		// The attempt does not depend on the product or version a name's scan
		// row gave, so a listener is one attempt however its names differ.
		at := map[string]int{}
		for _, rd := range readsOf(svcs, addrs, pick) {
			key := listenerOf(rd.Svc, addrs)
			if i, ok := at[key]; ok {
				for _, n := range rd.Names {
					if !containsFold(out[i].Names, n) {
						out[i].Names = append(out[i].Names, n)
					}
				}
				sort.Strings(out[i].Names)
				continue
			}
			at[key] = len(out)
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
	defer conn.Close() //nolint:errcheck // Best-effort resource teardown.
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
	Limits:       "an accepted login is closed at once and no query is sent; an authentication switch is answered with an empty response and nothing else",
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

// ---- FTP: the anonymous account ----

// ftpAnonymousPass is the password sent for the anonymous account. It is the
// tool's name, not an address: the field is read as an address by some servers
// and logged by most, and a made-up address would be a false statement in the
// target's log.
const ftpAnonymousPass = "azhaq"

// ftpAnonymous sends the account every FTP server may publish: USER
// anonymous and a fixed PASS. An accepted login gets one PWD and a QUIT; no
// listing, no data connection (so no PASV or PORT), no directory change.
var ftpAnonymous = TCPLogin{
	ID: "ftp-anonymous", Service: "ftp", Product: "FTP servers",
	Source:       "https://www.rfc-editor.org/rfc/rfc1635",
	Request:      "USER anonymous, then PASS " + ftpAnonymousPass + " when the server asks for one, then PWD and QUIT once it is accepted, sent after the 220 greeting (no listing, no data connection, no directory change)",
	Precondition: "the scan named the service ftp from its 220 greeting (not a port guess, not inside TLS) and the greeting is a 220 reply",
	Limits:       "an accepted login gets one PWD and a QUIT and nothing else: no listing, no PASV or PORT, no data connection, no directory change",
	// Anonymous FTP is often a public archive by design; nuclei's
	// ftp-anonymous-login template ranks it medium too.
	Severity: "medium",
	eligible: func(svc advisory.Service) bool { return strings.HasPrefix(svc.Banner, "220") },
	attempt:  ftpAnonymousAttempt,
}

func ftpAnonymousAttempt(conn net.Conn, svc advisory.Service) (TCPLoginOutcome, error) {
	br := bufio.NewReaderSize(conn, 4096)
	greet, err := readFTPReply(br)
	if err != nil {
		return TCPLoginOutcome{}, fmt.Errorf("no greeting: %w", err)
	}
	switch {
	case greet.code >= 400 && greet.code < 600: // e.g. 421: the server turns the client away
		return TCPLoginOutcome{Refused: true, Code: greet.code, Evidence: "the server refused the connection before a login was sent: " + greet.shown()}, nil
	case greet.code != 220:
		return TCPLoginOutcome{Evidence: "not an FTP 220 greeting (" + greet.shown() + "): nothing was sent"}, nil
	}

	var sent bytes.Buffer
	var seen []string // the replies, as the proof's excerpt
	ask := func(cmd string) (ftpReply, error) {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		sent.WriteString(cmd + "\r\n")
		if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
			return ftpReply{}, err
		}
		r, err := readFTPReply(br)
		if err == nil {
			seen = append(seen, r.raw)
		}
		return r, err
	}
	out := TCPLoginOutcome{Tried: true}
	refused := func(said string, r ftpReply) (TCPLoginOutcome, error) {
		out.Refused, out.Code, out.Evidence = true, r.code, said
		return out, nil
	}

	user, err := ask("USER anonymous")
	out.request = sent.Bytes()
	if err != nil {
		return out, fmt.Errorf("no answer to USER: %w", err)
	}
	said := "USER anonymous: " + user.shown()
	switch user.code {
	case 230: // accepted with no password
		said += "; PASS: not sent, the server asked for none"
	case 331:
		pass, err := ask("PASS " + ftpAnonymousPass)
		out.request = sent.Bytes()
		if err != nil {
			return out, fmt.Errorf("no answer to PASS: %w", err)
		}
		said += "; PASS " + ftpAnonymousPass + ": " + pass.shown()
		if pass.code != 230 {
			return refused(said, pass)
		}
	default:
		return refused(said, user)
	}

	// The login is accepted whatever PWD answers: it is the third answer shown.
	pwd, err := ask("PWD")
	out.request = sent.Bytes()
	if err != nil {
		said += "; PWD: no answer"
	} else {
		said += "; PWD: " + pwd.shown()
	}
	_, _ = io.WriteString(conn, "QUIT\r\n") // closes the session, runs nothing
	sent.WriteString("QUIT\r\n")
	out.request = sent.Bytes()
	out.Success = true
	out.Evidence = said
	out.Proof = &proof.Proof{
		ObservedAt: time.Now().UTC().Format(time.RFC3339), RequestBytes: proof.EscapeBytes(out.request),
		Excerpt: proof.Printable([]byte(strings.Join(seen, "")), proof.MaxExcerpt), ExcerptPart: "response",
		ExcerptOffset: proof.Offset(0), How: "azhaq-verify-logins",
	}
	return out, nil
}

// ftpReply is one reply (RFC 959): its code, its text lines and the bytes
// as they came.
type ftpReply struct {
	code int
	text string // the last line, without the code
	raw  string
}

// shown is the reply as evidence: the code and the server's text, cut.
func (r ftpReply) shown() string {
	t := proof.Printable([]byte(r.text), 120)
	return strings.TrimSpace(strconv.Itoa(r.code) + " " + t)
}

// readFTPReply reads one reply, a multi-line one up to its closing line. A
// reply that is not an FTP reply, or a connection closed inside one, is an
// error.
func readFTPReply(br *bufio.Reader) (ftpReply, error) {
	var r ftpReply
	var raw strings.Builder
	var lead string
	for i := 0; i < 40; i++ {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return r, err
		}
		raw.Write(line)
		l := strings.TrimRight(string(line), "\r\n")
		if i == 0 {
			code, cerr := strconv.Atoi(l[:min(3, len(l))])
			if cerr != nil || len(l) < 3 || (len(l) > 3 && l[3] != ' ' && l[3] != '-') {
				return r, fmt.Errorf("not an FTP reply")
			}
			r.code, lead = code, l[:3]
			if len(l) == 3 || l[3] == ' ' {
				r.text, r.raw = strings.TrimSpace(l[3:]), raw.String()
				return r, nil
			}
			continue
		}
		// Inside a multi-line reply the text lines carry any words; the reply
		// ends at the line that opens with the code and a space.
		if strings.HasPrefix(l, lead+" ") || l == lead {
			r.text, r.raw = strings.TrimSpace(l[3:]), raw.String()
			return r, nil
		}
	}
	return r, fmt.Errorf("a reply of more than 40 lines")
}
