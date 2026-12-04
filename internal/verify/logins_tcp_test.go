package verify

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
)

// The stand-ins answer in MySQL's packets: seq 2 follows the client's
// handshake response (seq 1).
func mysqlOK() []byte { return mysqlPacket(2, []byte{0, 0, 0, 2, 0, 0, 0}) }

func mysqlERR(seq byte, code uint16, msg string) []byte {
	return mysqlPacket(seq, append([]byte{0xff, byte(code), byte(code >> 8), '#', 'H', 'Y', '0', '0', '0'}, msg...))
}

func attemptMySQL(t *testing.T, f *fixture) (TCPLoginOutcome, error) {
	t.Helper()
	svc := advisory.Service{Service: "mysql", Host: "127.0.0.1", IP: "127.0.0.1", Port: f.port}
	return mysqlEmptyUser.Attempt(context.Background(), svc, dial)
}

// sentAfter is what the stand-in got, once the connection is done.
func sentAfter(f *fixture, n int) [][]byte {
	for i := 0; i < 40 && len(f.requests()) < n; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	return f.requests()
}

// The handshake response has an empty user name, an empty authentication
// response and no database, and nothing but a quit follows an accepted login.
func TestMySQLEmptyUserAcceptedIsProvedAndNothingIsAsked(t *testing.T) {
	for _, version := range []string{"8.0.35", "5.5.5-10.11.6-MariaDB"} {
		f := listenAfter(t, mysqlGreetingOf(version, "mysql_native_password"), func(req []byte) []byte {
			if req[3] == 1 {
				return mysqlOK()
			}
			return nil
		})
		out, err := attemptMySQL(t, f)
		if err != nil || !out.Success || !out.Tried || out.Refused {
			t.Fatalf("%s: outcome %+v, err %v, want a success", version, out, err)
		}
		if !strings.Contains(out.Evidence, `server version "`+version+`"`) || !strings.Contains(out.Evidence, "OK packet") {
			t.Errorf("evidence %q", out.Evidence)
		}
		if out.Proof == nil || out.Proof.Excerpt == "" || out.Proof.Reproduce == "" || out.Proof.How != "azhaq-verify-logins" {
			t.Errorf("proof %+v", out.Proof)
		}
		sent := sentAfter(f, 2)
		req := sent[0]
		// header 4, flags 4, max packet 4, charset 1, 23 reserved: the user name is at 36.
		if req[3] != 1 || len(req) < 38 || req[36] != 0 || req[37] != 0 {
			t.Fatalf("handshake response % x: want seq 1, an empty user name and an empty authentication response", req)
		}
		caps := uint32(req[4]) | uint32(req[5])<<8 | uint32(req[6])<<16 | uint32(req[7])<<24
		if caps&mysqlProtocol41 == 0 || caps&mysqlSecureConn == 0 || caps&(1<<3) != 0 {
			t.Errorf("capability flags %#x: want protocol 41 and a secure connection, and no database", caps)
		}
		if !strings.HasSuffix(string(req), "mysql_native_password\x00") {
			t.Errorf("handshake response % x does not name the plugin the greeting offers", req)
		}
		for _, r := range sent[1:] {
			if len(r) != 5 || r[4] != 1 { // COM_QUIT only: never COM_QUERY
				t.Errorf("sent % x after the login, want nothing but a quit", r)
			}
		}
	}
}

func TestMySQLEmptyUserRefusedWith1045IsTriedAndRefused(t *testing.T) {
	f := listenAfter(t, mysqlGreetingOf("8.0.35", "caching_sha2_password"), func([]byte) []byte {
		return mysqlERR(2, 1045, "Access denied for user ''@'127.0.0.1' (using password: NO)")
	})
	out, err := attemptMySQL(t, f)
	if err != nil || out.Success || !out.Tried || !out.Refused || out.Code != 1045 {
		t.Fatalf("outcome %+v, err %v, want tried and refused with 1045", out, err)
	}
	if !strings.Contains(out.Evidence, "error 1045") || !strings.Contains(out.Evidence, "Access denied") || out.Proof != nil {
		t.Errorf("evidence %q proof %v", out.Evidence, out.Proof)
	}
	if got := sentAfter(f, 1); len(got) != 1 {
		t.Errorf("%d packets sent, want the one handshake response", len(got))
	}
}

func TestMySQLEmptyUserOtherErrorIsRefusedWithItsCode(t *testing.T) {
	msg := "Host '127.0.0.1' is not allowed to connect to this MySQL server"
	// Sent in place of the greeting, as a server does that checks the host first.
	early := listenAfter(t, mysqlERR(0, 1130, msg), func([]byte) []byte { return nil })
	out, err := attemptMySQL(t, early)
	if err != nil || out.Success || out.Tried || !out.Refused || out.Code != 1130 || !strings.Contains(out.Evidence, "error 1130") {
		t.Fatalf("early: outcome %+v, err %v, want refused with 1130 and nothing sent", out, err)
	}
	if got := sentAfter(early, 0); len(got) != 0 {
		// the stand-in logs the read that found the connection closed: it is empty
		for _, r := range got {
			if len(r) != 0 {
				t.Errorf("sent % x to a server that refused the connection", r)
			}
		}
	}
	// Sent after the handshake response.
	late := listenAfter(t, mysqlGreetingOf("8.0.35", "mysql_native_password"), func([]byte) []byte {
		return mysqlERR(2, 1130, msg)
	})
	out, err = attemptMySQL(t, late)
	if err != nil || !out.Tried || !out.Refused || out.Code != 1130 || !strings.Contains(out.Evidence, "error 1130") {
		t.Fatalf("late: outcome %+v, err %v, want tried and refused with 1130", out, err)
	}
}

func TestMySQLEmptyUserClosedConnectionIsNoAnswer(t *testing.T) {
	// Closed after the handshake response.
	f := listenAfter(t, mysqlGreetingOf("8.0.35", "mysql_native_password"), func([]byte) []byte { return nil })
	if out, err := attemptMySQL(t, f); err == nil || out.Success || out.Refused {
		t.Errorf("closed after the login: outcome %+v, err %v, want an error", out, err)
	}
	// Closed with no greeting at all.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	svc := advisory.Service{Service: "mysql", Host: "127.0.0.1", IP: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	if out, err := mysqlEmptyUser.Attempt(context.Background(), svc, dial); err == nil || out.Tried {
		t.Errorf("closed before the greeting: outcome %+v, err %v, want an error and nothing tried", out, err)
	}
}

// A server that asks to switch the authentication method gets one empty
// answer; one that asks for more than that gets nothing.
func TestMySQLEmptyUserAuthSwitchIsAnsweredEmptyOnce(t *testing.T) {
	sw := mysqlPacket(2, append([]byte{0xfe}, "mysql_native_password\x00SALTSALTSALTSALTSALT\x00"...))
	f := listenAfter(t, mysqlGreetingOf("8.0.35", "caching_sha2_password"), func(req []byte) []byte {
		switch {
		case req[3] == 1:
			return sw
		case req[3] == 3 && len(req) == 4: // the empty response
			return mysqlPacket(4, []byte{0, 0, 0, 2, 0, 0, 0})
		}
		return nil
	})
	out, err := attemptMySQL(t, f)
	if err != nil || !out.Success {
		t.Fatalf("outcome %+v, err %v, want a success after the one empty answer", out, err)
	}
	if got := sentAfter(f, 2); len(got) < 2 || string(got[1]) != "\x00\x00\x00\x03" {
		t.Errorf("sent % x, want the empty response as the second packet", got)
	}

	// The switch is asked again, and so is a full authentication: both stop.
	for name, more := range map[string][]byte{
		"a second switch":     sw,
		"full authentication": mysqlPacket(4, []byte{1, 4}),
	} {
		f := listenAfter(t, mysqlGreetingOf("8.0.35", "caching_sha2_password"), func(req []byte) []byte {
			if req[3] == 1 {
				return sw
			}
			return more
		})
		out, err := attemptMySQL(t, f)
		if err != nil || out.Success || !out.Tried || !out.Refused || !strings.Contains(out.Evidence, "more than an empty response") {
			t.Errorf("%s: outcome %+v, err %v, want tried and refused", name, out, err)
		}
		if got := sentAfter(f, 3); len(got) != 2 {
			t.Errorf("%s: %d packets sent, want the response and one empty answer", name, len(got))
		}
	}
}

func TestMySQLEmptyUserFullAuthenticationIsRefusedWithNothingMoreSent(t *testing.T) {
	f := listenAfter(t, mysqlGreetingOf("8.0.35", "caching_sha2_password"), func([]byte) []byte {
		return mysqlPacket(2, []byte{1, 4}) // perform full authentication
	})
	out, err := attemptMySQL(t, f)
	if err != nil || out.Success || !out.Tried || !out.Refused {
		t.Fatalf("outcome %+v, err %v, want tried and refused", out, err)
	}
	if got := sentAfter(f, 2); len(got) != 1 {
		t.Errorf("%d packets sent, want only the handshake response", len(got))
	}
}

func TestMySQLEmptyUserSendsNothingToAServerThatIsNotMySQL(t *testing.T) {
	f := listenAfter(t, []byte("220 mail.example.com ESMTP\r\n"), func([]byte) []byte { return nil })
	out, err := attemptMySQL(t, f)
	if err == nil && (out.Tried || out.Success || out.Refused) {
		t.Errorf("outcome %+v, want nothing tried", out)
	}
	for _, r := range f.requests() {
		if len(r) != 0 {
			t.Errorf("sent % x to a server that is not MySQL", r)
		}
	}
}

// Only a confirmed plain MySQL listener is asked, once.
func TestTCPLoginReadsAreOneForEachConfirmedMySQLListener(t *testing.T) {
	svcs := []advisory.Service{
		{Service: "mysql", Product: "MySQL", Host: "a.example.com", IP: "127.0.0.1", Port: 3306},
		{Service: "mysql", Product: "MySQL", Host: "b.example.com", IP: "127.0.0.1", Port: 3306},
		{Service: "mysql?", Host: "c.example.com", IP: "127.0.0.2", Port: 3306},
		{Service: "mysql", Host: "d.example.com", IP: "127.0.0.3", Port: 3306, TLS: true},
		{Service: "redis", Product: "Redis", Host: "e.example.com", IP: "127.0.0.4", Port: 6379},
	}
	got := TCPLoginReads(svcs, nil)
	if len(got) != 1 || got[0].Login.ID != "mysql-empty-user" || got[0].Svc.Port != 3306 {
		t.Fatalf("reads %+v, want the one confirmed plain listener", got)
	}
}

func TestMySQLGreetingFieldsReadsTheCapabilityFlags(t *testing.T) {
	version, plugin, caps, ok := mysqlGreetingFields(mysqlGreetingOf("8.0.35", "caching_sha2_password"))
	if !ok || version != "8.0.35" || plugin != "caching_sha2_password" || caps&mysqlProtocol41 == 0 || caps&mysqlSecureConn == 0 || caps&mysqlPluginAuth == 0 {
		t.Errorf("version %q plugin %q caps %#x ok %v", version, plugin, caps, ok)
	}
}

// ---- FTP: the anonymous account ----

func attemptFTP(t *testing.T, f *fixture) (TCPLoginOutcome, error) {
	t.Helper()
	svc := advisory.Service{Service: "ftp", Host: "127.0.0.1", IP: "127.0.0.1", Port: f.port, Banner: "220 ready"}
	return ftpAnonymous.Attempt(context.Background(), svc, dial)
}

// ftpServer answers by command: a table of the first word to the reply. A
// command not in it is answered 502 and is kept in the fixture's requests.
func ftpServer(t *testing.T, greeting string, replies map[string]string) *fixture {
	t.Helper()
	return listenAfter(t, []byte(greeting), func(req []byte) []byte {
		cmd, _, _ := strings.Cut(strings.TrimSpace(string(req)), " ")
		if cmd == "QUIT" {
			return nil
		}
		if r, ok := replies[cmd]; ok {
			return []byte(r)
		}
		return []byte("502 Command not implemented.\r\n")
	})
}

const ftpGreeting = "220 (vsFTPd 3.0.5)\r\n"

func ftpSent(f *fixture) []string {
	var out []string
	for _, r := range sentAfter(f, 4) {
		if len(r) != 0 {
			out = append(out, string(r))
		}
	}
	return out
}

func TestFTPAnonymousAcceptedIsProvedWithThreeAnswers(t *testing.T) {
	f := ftpServer(t, ftpGreeting, map[string]string{
		"USER": "331 Please specify the password.\r\n",
		"PASS": "230 Login successful.\r\n",
		"PWD":  "257 \"/\" is the current directory\r\n",
	})
	out, err := attemptFTP(t, f)
	if err != nil || !out.Success || !out.Tried || out.Refused {
		t.Fatalf("outcome %+v, err %v, want a success", out, err)
	}
	for _, want := range []string{"USER anonymous: 331 Please specify the password.", "PASS azhaq: 230 Login successful.", `PWD: 257 "/" is the current directory`} {
		if !strings.Contains(out.Evidence, want) {
			t.Errorf("evidence %q lacks %q", out.Evidence, want)
		}
	}
	if out.Proof == nil || out.Proof.Excerpt == "" || out.Proof.Reproduce == "" || out.Proof.How != "azhaq-verify-logins" ||
		!strings.Contains(out.Proof.Excerpt, "230 Login successful.") {
		t.Errorf("proof %+v", out.Proof)
	}
	want := []string{"USER anonymous\r\n", "PASS azhaq\r\n", "PWD\r\n", "QUIT\r\n"}
	if got := ftpSent(f); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("sent %q, want %q", got, want)
	}
}

// A 230 straight after USER needs no password: PASS is not sent.
func TestFTPAnonymousAcceptedByUserAloneSendsNoPass(t *testing.T) {
	f := ftpServer(t, ftpGreeting, map[string]string{
		"USER": "230 Anonymous access granted.\r\n",
		"PWD":  "257 \"/pub\" is the current directory\r\n",
	})
	out, err := attemptFTP(t, f)
	if err != nil || !out.Success || !strings.Contains(out.Evidence, "USER anonymous: 230 Anonymous access granted.") ||
		!strings.Contains(out.Evidence, "PASS: not sent") || !strings.Contains(out.Evidence, `PWD: 257 "/pub"`) {
		t.Fatalf("outcome %+v, err %v", out, err)
	}
	want := []string{"USER anonymous\r\n", "PWD\r\n", "QUIT\r\n"}
	if got := ftpSent(f); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("sent %q, want %q", got, want)
	}
}

// The login is accepted when PASS says 230, whatever PWD does, and multi-line
// replies are read to their last line.
func TestFTPAnonymousPWDRefusedOrMissingStillAccepted(t *testing.T) {
	multi := "230-Welcome\r\n  to the site\r\n230 Login successful.\r\n"
	f := ftpServer(t, "220-Hello\r\n220 ready\r\n", map[string]string{"USER": "331 Password please.\r\n", "PASS": multi, "PWD": "550 no.\r\n"})
	out, err := attemptFTP(t, f)
	if err != nil || !out.Success || !strings.Contains(out.Evidence, "PASS azhaq: 230 Login successful.") || !strings.Contains(out.Evidence, "PWD: 550 no.") {
		t.Fatalf("outcome %+v, err %v", out, err)
	}
	// PWD closes the connection.
	g := listenAfter(t, []byte(ftpGreeting), func(req []byte) []byte {
		switch {
		case strings.HasPrefix(string(req), "USER"):
			return []byte("331 Password please.\r\n")
		case strings.HasPrefix(string(req), "PASS"):
			return []byte("230 ok\r\n")
		}
		return nil
	})
	out, err = attemptFTP(t, g)
	if err != nil || !out.Success || !strings.Contains(out.Evidence, "PWD: no answer") {
		t.Fatalf("outcome %+v, err %v, want a success with PWD unanswered", out, err)
	}
}

func TestFTPAnonymousRefusedWith530IsTriedAndRefused(t *testing.T) {
	// At PASS.
	f := ftpServer(t, ftpGreeting, map[string]string{"USER": "331 Please specify the password.\r\n", "PASS": "530 Login incorrect.\r\n"})
	out, err := attemptFTP(t, f)
	if err != nil || out.Success || !out.Tried || !out.Refused || out.Code != 530 || out.Proof != nil || !strings.Contains(out.Evidence, "PASS azhaq: 530 Login incorrect.") {
		t.Fatalf("at PASS: outcome %+v, err %v", out, err)
	}
	if got := ftpSent(f); len(got) < 2 || got[len(got)-1] != "PASS azhaq\r\n" && got[len(got)-1] != "QUIT\r\n" {
		t.Errorf("sent %q", got)
	}
	for _, s := range sentAfter(f, 2) {
		if strings.HasPrefix(string(s), "PWD") {
			t.Errorf("PWD sent after a refusal")
		}
	}
	// At USER: no PASS follows.
	g := ftpServer(t, ftpGreeting, map[string]string{"USER": "530 This FTP server is not public.\r\n"})
	out, err = attemptFTP(t, g)
	if err != nil || !out.Refused || !out.Tried || out.Code != 530 {
		t.Fatalf("at USER: outcome %+v, err %v", out, err)
	}
	for _, s := range sentAfter(g, 2) {
		if strings.HasPrefix(string(s), "PASS") {
			t.Errorf("PASS sent after USER was refused: %q", s)
		}
	}
	// Another 4xx or 5xx names its code too; an account request (332) is a refusal.
	for code, reply := range map[int]string{421: "421 Too many users.\r\n", 450: "450 No.\r\n", 332: "332 Need account.\r\n"} {
		h := ftpServer(t, ftpGreeting, map[string]string{"USER": "331 pw\r\n", "PASS": reply})
		out, err := attemptFTP(t, h)
		if err != nil || out.Success || !out.Refused || out.Code != code {
			t.Errorf("%d: outcome %+v, err %v", code, out, err)
		}
	}
}

// A 421 for a greeting turns the client away before a login: nothing is sent.
func TestFTPAnonymousGreetingRefusalSendsNothing(t *testing.T) {
	f := ftpServer(t, "421 Service not available.\r\n", nil)
	out, err := attemptFTP(t, f)
	if err != nil || out.Tried || !out.Refused || out.Code != 421 {
		t.Fatalf("outcome %+v, err %v", out, err)
	}
	for _, r := range f.requests() {
		if len(r) != 0 {
			t.Errorf("sent %q to a server that turned the client away", r)
		}
	}
}

func TestFTPAnonymousClosedConnectionIsNoAnswer(t *testing.T) {
	// Closed after USER.
	f := listenAfter(t, []byte(ftpGreeting), func([]byte) []byte { return nil })
	if out, err := attemptFTP(t, f); err == nil || out.Success || out.Refused || !out.Tried {
		t.Errorf("closed after USER: outcome %+v, err %v, want an error", out, err)
	}
	// Closed after PASS.
	g := listenAfter(t, []byte(ftpGreeting), func(req []byte) []byte {
		if strings.HasPrefix(string(req), "USER") {
			return []byte("331 pw\r\n")
		}
		return nil
	})
	if out, err := attemptFTP(t, g); err == nil || out.Success || out.Refused {
		t.Errorf("closed after PASS: outcome %+v, err %v, want an error", out, err)
	}
	// Closed with no greeting.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	svc := advisory.Service{Service: "ftp", Host: "127.0.0.1", IP: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Banner: "220 x"}
	if out, err := ftpAnonymous.Attempt(context.Background(), svc, dial); err == nil || out.Tried {
		t.Errorf("closed before the greeting: outcome %+v, err %v, want an error and nothing tried", out, err)
	}
}

// Whatever the server says, only USER, PASS, PWD and QUIT are ever sent:
// never a listing, a data connection, a directory change or a transfer.
func TestFTPAnonymousSendsNoListingOrDataConnectionCommand(t *testing.T) {
	replies := []map[string]string{
		{"USER": "331 pw\r\n", "PASS": "230 ok\r\n", "PWD": "257 \"/\" ok\r\n", "LIST": "150 here\r\n", "PASV": "227 (127,0,0,1,1,1)\r\n", "PORT": "200 ok\r\n", "CWD": "250 ok\r\n"},
		{"USER": "230 ok\r\n", "PWD": "257 \"/\" ok\r\n"},
		{"USER": "331 pw\r\n", "PASS": "530 no\r\n"},
	}
	for i, r := range replies {
		f := ftpServer(t, ftpGreeting, r)
		if _, err := attemptFTP(t, f); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		for _, line := range sentAfter(f, 2) {
			cmd, _, _ := strings.Cut(strings.TrimSpace(string(line)), " ")
			if len(line) != 0 && cmd != "USER" && cmd != "PASS" && cmd != "PWD" && cmd != "QUIT" {
				t.Errorf("case %d: sent %q", i, line)
			}
		}
	}
}

func TestFTPAnonymousSendsNothingToAServerThatIsNotFTP(t *testing.T) {
	for _, greeting := range []string{"SSH-2.0-OpenSSH_9.6\r\n", "+OK POP3 ready\r\n"} {
		f := listenAfter(t, []byte(greeting), func([]byte) []byte { return nil })
		out, err := attemptFTP(t, f)
		if out.Tried || out.Success || out.Refused {
			t.Errorf("%q: outcome %+v, err %v, want nothing tried", greeting, out, err)
		}
		for _, r := range f.requests() {
			if len(r) != 0 {
				t.Errorf("sent %q to %q", r, greeting)
			}
		}
	}
}

func TestReadFTPReplyReadsMultiLineReplies(t *testing.T) {
	for in, want := range map[string]ftpReply{
		"220 ready\r\n":               {code: 220, text: "ready"},
		"230-a\r\n b\r\n230 done\r\n": {code: 230, text: "done"},
		"220-x\r\n220-y\r\n220 z\r\n": {code: 220, text: "z"},
		"530\r\n":                     {code: 530},
		"211-Features:\r\n 230 not an end\r\n211 End\r\n": {code: 211, text: "End"},
	} {
		got, err := readFTPReply(bufio.NewReader(strings.NewReader(in)))
		if err != nil || got.code != want.code || got.text != want.text || got.raw != in {
			t.Errorf("%q: got %+v, err %v, want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"hello\r\n", "22\r\n", "2200 x\r\n", "230-open\r\nnever closed\r\n", ""} {
		if _, err := readFTPReply(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("%q: want an error", in)
		}
	}
}

// Only a confirmed plain FTP listener whose greeting is a 220 is asked, once.
func TestTCPLoginReadsAreOneForEachConfirmedFTPListener(t *testing.T) {
	svcs := []advisory.Service{
		{Service: "ftp", Product: "vsftpd", Host: "a.example.com", IP: "127.0.0.1", Port: 21, Banner: "220 (vsFTPd 3.0.5)"},
		{Service: "ftp", Host: "b.example.com", IP: "127.0.0.1", Port: 21, Banner: "220 (vsFTPd 3.0.5)"},
		{Service: "ftp?", Host: "c.example.com", IP: "127.0.0.2", Port: 21, Banner: "220 x"},
		{Service: "ftp", Host: "d.example.com", IP: "127.0.0.3", Port: 21, Banner: "220 x", TLS: true},
		{Service: "ftp-or-smtp", Host: "e.example.com", IP: "127.0.0.4", Port: 21, Banner: "220 x"},
		{Service: "ftp", Host: "f.example.com", IP: "127.0.0.5", Port: 21, Banner: "SSH-2.0-x"},
		{Service: "ftp", Host: "g.example.com", IP: "127.0.0.6", Port: 21},
		{Service: "ftps", Host: "h.example.com", IP: "127.0.0.7", Port: 990, Banner: "220 x"},
	}
	got := TCPLoginReads(svcs, nil)
	if len(got) != 1 || got[0].Login.ID != "ftp-anonymous" || got[0].Svc.IP != "127.0.0.1" || len(got[0].Names) != 2 {
		t.Fatalf("reads %+v, want the one confirmed plain listener with its two names", got)
	}
}

// The password is a fixed string that is not an address.
func TestFTPAnonymousPasswordIsNotAnAddress(t *testing.T) {
	if ftpAnonymousPass == "" || strings.ContainsAny(ftpAnonymousPass, "@. ") {
		t.Errorf("password %q reads as an address", ftpAnonymousPass)
	}
}
