package portscan

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Stand-in telnet daemons: what each says, and when.
var (
	// GNU inetutils telnetd opens with option requests.
	telnetOptions = []byte("\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27")
	telnetLogin   = []byte("\r\nDebian GNU/Linux 12\r\nhost login: ")
)

func telnetDaemon(t *testing.T, speak func(c net.Conn)) int {
	t.Helper()
	return listen(t, speak)
}

// A daemon that sends its option requests at once.
func optionsFirst(c net.Conn) { c.Write(telnetOptions); time.Sleep(time.Second) }

// A daemon that sends only a login prompt.
func promptOnly(c net.Conn) { c.Write(telnetLogin); time.Sleep(time.Second) }

// A daemon that is mute until it is sent anything, then negotiates.
func answersAnyData(c net.Conn) {
	if n, _ := c.Read(make([]byte, 512)); n > 0 {
		c.Write(telnetOptions)
	}
	time.Sleep(time.Second)
}

// A daemon that ignores text and answers only a telnet option (a Do or Will).
func answersOptionOnly(c net.Conn) {
	buf := make([]byte, 512)
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if i := bytes.IndexByte(buf[:n], 0xff); i >= 0 && i+2 < n && (buf[i+1] == 253 || buf[i+1] == 251) {
			c.Write([]byte{0xff, 252, buf[i+2]}) // IAC WONT option
			c.Write(telnetOptions)
		}
	}
}

// An echo server: it sends back what it gets, option bytes too.
func echoes(c net.Conn) {
	buf := make([]byte, 512)
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		c.Write(buf[:n])
	}
}

func TestTelnetStandInsAreNamedOnAnyPort(t *testing.T) {
	for _, tt := range []struct {
		name  string
		speak func(c net.Conn)
	}{
		{"options at once", optionsFirst},
		{"login prompt only", promptOnly},
		{"mute until sent data", answersAnyData},
		{"answers only an option", answersOptionOnly},
		{"banner text, then options", func(c net.Conn) {
			c.Write(append([]byte("\r\nWelcome\r\n"), telnetOptions...))
			time.Sleep(time.Second)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := scanOne(t, telnetDaemon(t, tt.speak))
			if o.Service != "telnet" || o.Banner == "" {
				t.Errorf("%+v, want telnet with a banner", o)
			}
		})
	}
}

// On 23 the service is named by the port even when the daemon is mute; the
// port is bound only if the machine lets a user do it, else a stand-in on a
// port that is treated as server-first, as 23 is.
func TestTelnetOnPort23(t *testing.T) {
	for _, tt := range []struct {
		name  string
		speak func(c net.Conn)
	}{
		{"options at once", optionsFirst},
		{"login prompt only", promptOnly},
		{"answers only an option", answersOptionOnly},
	} {
		t.Run(tt.name, func(t *testing.T) {
			port := 23
			ln, err := net.Listen("tcp", "127.0.0.1:23")
			if err != nil {
				port = telnetDaemon(t, tt.speak)
				saved := speaksFirst
				t.Cleanup(func() { speaksFirst = saved })
				speaksFirst = func(p int) bool { return p == port }
			} else {
				t.Cleanup(func() { ln.Close() })
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						go func() { defer c.Close(); tt.speak(c) }()
					}
				}()
			}
			o := scanOne(t, port)
			if o.Service != "telnet" || o.Banner == "" {
				t.Errorf("%+v, want telnet with a banner", o)
			}
		})
	}
	if guess(23, "") != "telnet?" {
		t.Errorf("port 23 is not named telnet by its number")
	}
}

// A closed port gives nothing, and an echo server is not a telnet daemon.
func TestTelnetClosedPortAndEchoServer(t *testing.T) {
	port, stop := listener(t)
	stop()
	s := &Scanner{Banner: 100 * time.Millisecond, Timeout: 500 * time.Millisecond}
	r, err := s.ScanEach(t.Context(), "localhost", "127.0.0.1", []int{port})
	if err != nil || len(r.Open) != 0 {
		t.Errorf("closed port: %v %+v", err, r)
	}
	if o := scanOne(t, telnetDaemon(t, echoes)); o.Service == "telnet" {
		t.Errorf("an echo server is named telnet: %+v", o)
	}
}

// A silent port that is not telnet gets 3 bytes more on the connection of the
// HEAD, once the HEAD was unanswered, and no connect more than the ladder's.
func TestSilentPortGetsOneHelloAndNoMoreConnects(t *testing.T) {
	var accepted atomic.Int32
	var mu sync.Mutex
	var got [][]byte
	mute := listen(t, func(c net.Conn) {
		accepted.Add(1)
		c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		b, _ := io.ReadAll(c)
		mu.Lock()
		got = append(got, b)
		mu.Unlock()
	})
	s := &Scanner{Banner: 100 * time.Millisecond, Timeout: 500 * time.Millisecond}
	t0 := time.Now()
	r, err := s.ScanEach(t.Context(), "", "127.0.0.1", []int{mute})
	took := time.Since(t0)
	if err != nil || len(r.Open) != 1 || r.Open[0].Service != "" {
		t.Fatalf("%+v %v", r, err)
	}
	time.Sleep(1300 * time.Millisecond)
	if n := int(accepted.Load()); n > 1+maxProbes {
		t.Errorf("%d connects, want at most %d", n, 1+maxProbes)
	}
	mu.Lock()
	defer mu.Unlock()
	hellos := 0
	for _, b := range got {
		if bytes.Contains(b, telnetHello) {
			hellos++
			if !bytes.HasPrefix(b, []byte("HEAD ")) || !bytes.HasSuffix(b, telnetHello) || bytes.Count(b, []byte{0xff}) != 1 {
				t.Errorf("the hello is not the last 3 bytes after the HEAD: %q", b)
			}
		}
	}
	if hellos != 1 {
		t.Errorf("%d connections got the hello, want 1", hellos)
	}
	t.Logf("silent port: %d connects, %v", accepted.Load(), took)
}
