package hosts

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// speak serves one made-up service: greet is sent at once, and an answer
// follows each question that begins as the key does.
func speak(t *testing.T, greet string, answers map[string]string) netip.AddrPort {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, greet)
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					if err != nil {
						return
					}
					hit := false
					for k, v := range answers {
						if strings.HasPrefix(string(b[:n]), k) {
							io.WriteString(c, v)
							hit = true
						}
					}
					if !hit {
						return
					}
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// held is a connection of which some was read ahead.
type held struct {
	net.Conn
	r *bufio.Reader
}

func (h held) Read(b []byte) (int, error) { return h.r.Read(b) }

func TestTell(t *testing.T) {
	x := NewTeller()
	x.Wait = 200 * time.Millisecond
	x.Known = func(kind, said string) (string, string) {
		if kind == "smtp" && said == "box Some Mailer ready" {
			return "Some Mailer", "9.1"
		}
		return "", ""
	}
	web := httptest.NewServer(http.NotFoundHandler())
	defer web.Close()
	safe := httptest.NewTLSServer(http.NotFoundHandler())
	defer safe.Close()
	both := func(notice string, secure bool) netip.AddrPort {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					r := bufio.NewReader(c)
					if b, err := r.Peek(1); err != nil || b[0] != 0x16 {
						fmt.Fprintf(c, "HTTP/1.0 200 Document follows\r\nContent-Type: text/html\r\n\r\n%s", notice)
						return
					}
					if secure {
						x := tls.Server(held{c, r}, &tls.Config{Certificates: safe.TLS.Certificates})
						if _, err := x.Read(make([]byte, 100)); err == nil {
							io.WriteString(x, "HTTP/1.0 200 OK\r\n\r\nhello")
						}
						x.Close()
					}
				}()
			}
		}()
		return netip.MustParseAddrPort(l.Addr().String())
	}
	at := func(u string) netip.AddrPort { p, _ := url.Parse(u); return netip.MustParseAddrPort(p.Host) }
	for name, c := range map[string]struct {
		at   netip.AddrPort
		want Service
	}{
		"web":          {at(web.URL), Service{Name: "http"}},
		"safe web":     {at(safe.URL), Service{Name: "http", TLS: true, Names: []string{"example.com", "*.example.com"}}},
		"asks for TLS": {both("This web server is running in SSL mode. Try the URL https://box:10000/ instead.", true), Service{Name: "http", TLS: true, Names: []string{"example.com", "*.example.com"}}},
		"tells of TLS": {both("We sell TLS certificates", false), Service{Name: "http"}},
		"ssh":          {speak(t, "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n", nil), Service{Name: "ssh", Product: "OpenSSH", Version: "7.2p2", Said: "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8"}},
		"other ssh":    {speak(t, "SSH-2.0-libssh_0.8.1\r\n", nil), Service{Name: "ssh", Product: "libssh", Version: "0.8.1", Said: "SSH-2.0-libssh_0.8.1"}},
		"mysql":        {speak(t, "J\x00\x00\x00\x0a5.7.44\x00\x02\x00\x00\x00", nil), Service{Name: "mysql", Product: "MySQL", Version: "5.7.44"}},
		"mariadb":      {speak(t, "Z\x00\x00\x00\x0a5.5.5-10.3.22-MariaDB-1\x00\x02\x00", nil), Service{Name: "mysql", Product: "MariaDB", Version: "10.3.22"}},
		"mail":         {speak(t, "220 box ESMTP OpenSMTPD\r\n", nil), Service{Name: "smtp", Product: "OpenSMTPD", Said: "220 box ESMTP OpenSMTPD"}},
		"broker":       {speak(t, "\x00\x00\x01\x4d\x01ActiveMQ\x00\x00\x00\x0c\x0fProviderVersion\x09\x00\x065.11.1", nil), Service{Name: "openwire", Product: "ActiveMQ", Version: "5.11.1"}},
		"redis":        {speak(t, "", map[string]string{"*1": "$99\r\n# Server\r\nredis_version:4.0.14\r\n"}), Service{Name: "redis", Product: "Redis", Version: "4.0.14"}},
		"redis shut":   {speak(t, "", map[string]string{"*1": "-NOAUTH Authentication required.\r\n", "GET": "-ERR wrong number of arguments for 'get' command\r\n"}), Service{Name: "redis", Product: "Redis"}},
		"mongo":        {speak(t, "", map[string]string{"GET": "It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n", mongo("query")[:4]: "xx\x02version\x00\x07\x00\x00\x003.4.24\x00\x02git"}), Service{Name: "mongodb", Product: "MongoDB", Version: "3.4.24"}},
		"mongo, web":   {speak(t, "", map[string]string{"GET": "HTTP/1.0 200 OK\r\nContent-Length: 85\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n", mongo("query")[:4]: "xx\x02version\x00\x07\x00\x00\x003.4.24\x00\x02git"}), Service{Name: "mongodb", Product: "MongoDB", Version: "3.4.24"}},
		"postgres":     {speak(t, "", map[string]string{"\x00\x00\x00\x08": "N"}), Service{Name: "postgresql", Product: "PostgreSQL"}},
		"debugger":     {speak(t, "", map[string]string{"JDWP": "JDWP-Handshake", "\x00\x00\x00\x0b": "\x00\x00\x00\x99\x00\x00\x00\x01\x80\x00\x00JVM Debug Interface version 1.2 JVM version 1.8.0_102 (OpenJDK)"}), Service{Name: "jdwp", Product: "Java Debug Wire Protocol", Version: "1.8.0_102"}},
		"files":        {speak(t, "", map[string]string{"\x00\x00\x00\x85": "\x00\x00\x00\x55\xffSMBr", "\x00\x00\x00\x4b": "\x00\x00\x00\x55\xffSMBsUnix\x00Samba 4.6.3\x00"}), Service{Name: "smb", Product: "Samba", Version: "4.6.3"}},
		"names":        {speak(t, "", map[string]string{"\x00\x1e\x12\x34": "\x00\x3e\x12\x34\x85\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00\x00\x10\x0f9.9.5-9+deb8u19"}), Service{Name: "dns", Product: "BIND", Version: "9.9.5-9"}},
		"by its data":  {speak(t, "SSH-2.0-SSHD-CORE-0.14.0\r\n", nil), Service{Name: "ssh", Product: "SSHD-CORE", Version: "0.14.0", Said: "SSH-2.0-SSHD-CORE-0.14.0"}},
		"mail, data":   {speak(t, "220 box Some Mailer ready\r\n", nil), Service{Name: "smtp", Product: "Some Mailer", Version: "9.1", Said: "220 box Some Mailer ready"}},
		"x protocol":   {speak(t, "\x05\x00\x00\x00\x0b\x08\x05\x1a\x00", nil), Service{Name: "mysqlx", Product: "MySQL X Protocol"}},
		"stranger":     {speak(t, "", map[string]string{"GET": "what?\r\n"}), Service{Said: "what?"}},
	} {
		got := x.Tell(context.Background(), c.at)
		if got.Name != c.want.Name || got.Product != c.want.Product || got.Version != c.want.Version || got.TLS != c.want.TLS || got.Said != c.want.Said || !slices.Equal(got.Names, c.want.Names) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

func TestRun(t *testing.T) {
	ssh := speak(t, "SSH-2.0-OpenSSH_9.6\r\n", nil)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	var mu sync.Mutex
	var got, webs []string
	s := NewScan(1000, 0)
	r := &Run{Scan: s, Teller: NewTeller(), Webs: 2, Emit: func(f Fact) {
		mu.Lock()
		defer mu.Unlock()
		if f.Port == int(ssh.Port()) || srv.URL == "http://127.0.0.1:"+strings.TrimPrefix(u.Host, "127.0.0.1:") && f.Service == "http" && u.Port() == strings.Fields(f.Check)[3] {
			got = append(got, f.Kind+" "+f.Service+f.Product+f.Version)
		}
	}, Web: func(_ context.Context, u *url.URL) { mu.Lock(); webs = append(webs, u.String()); mu.Unlock() }}
	r.Teller.Wait = 200 * time.Millisecond
	all, err := Addresses("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// Only the ports of this test are called: the machine has others.
	dial := s.Dial
	s.Dial = func(ctx context.Context, to netip.AddrPort) error {
		if to == ssh || to.String() == u.Host {
			return dial(ctx, to)
		}
		return errShut
	}
	sum := r.Do(context.Background(), all)
	slices.Sort(got)
	if want := []string{"port http", "port ssh", "product OpenSSH9.6"}; !slices.Equal(got, want) || sum.Ports != 2 || !slices.Equal(webs, []string{srv.URL + "/"}) {
		t.Errorf("%v, want %v; %+v; %v", got, want, sum, webs)
	}
}

func TestAddresses(t *testing.T) {
	for in, want := range map[string]int{"192.0.2.0/24": 254, "192.0.2.7": 1, "192.0.2.6/31": 2, "2001:db8::/126": 4} {
		if all, err := Addresses(in); err != nil || len(all) != want {
			t.Errorf("%s: %d, %v", in, len(all), err)
		}
	}
	if _, err := Addresses("10.0.0.0/8"); err == nil {
		t.Error("a range too large was taken")
	}
}

// Behind TLS the same questions are asked.
func TestTellBehindTLS(t *testing.T) {
	web := httptest.NewTLSServer(http.NotFoundHandler())
	defer web.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64)
				if n, _ := c.Read(b); strings.HasPrefix(string(b[:n]), "JRMI") {
					io.WriteString(c, "\x4e\x00\x09127.0.0.1\x00\x00\x80\x01")
				}
			}()
		}
	}()
	x := NewTeller()
	x.Wait = 200 * time.Millisecond
	if s := x.Tell(context.Background(), netip.MustParseAddrPort(l.Addr().String())); s.Product != "Java RMI" || !s.TLS || len(s.Names) == 0 {
		t.Errorf("%+v", s)
	}
}
