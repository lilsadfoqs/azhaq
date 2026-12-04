package verify

import (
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
