package ledger

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// closeLate answers each request on a raw socket without saying it will
// close, then closes the connection later, unread: the next request written
// on it is written in vain, and the HTTP client sends it again.
func closeLate(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				time.Sleep(40 * time.Millisecond)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestASecondWriteIsCountedLikeTheFirst(t *testing.T) {
	l, path := open(t)
	Use(l)
	defer Use(nil)
	addr := closeLate(t)
	var writes []int
	tr := &Transport{Base: &http.Transport{}, Resent: func(_ *http.Request, n int) { writes = append(writes, n) }}
	c := &http.Client{Transport: tr}
	before := Account()
	for i := 0; i < 2; i++ {
		resp, err := c.Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	after := Account()
	var reqs, conns int64
	for k, n := range after {
		if k.Class == ClassTarget && k.Kind == "http" {
			reqs += n - before[k]
		}
		if k.Kind == KindHTTPConn {
			conns += n - before[k]
		}
	}
	if reqs != 3 || conns != 2 {
		t.Errorf("the account has %d requests and %d connections, want 3 and 2", reqs, conns)
	}
	if len(writes) != 1 || writes[0] != 2 {
		t.Errorf("the second write was told as %v, want [2]", writes)
	}
	got := linesOf(t, l, path)
	if len(got) != 3 || got[0].Conn != ConnNew || got[1].Conn != ConnReused || got[2].Conn != ConnNew || got[2].Attempt != 2 {
		t.Fatalf("lines %+v, want new, reused, new with attempt 2", got)
	}
}

func TestAnOriginNoReuseIsAskedOnNewConnections(t *testing.T) {
	l, path := open(t)
	Use(l)
	defer Use(nil)
	addr := closeLate(t)
	tr := &Transport{Base: &http.Transport{}, NoReuse: func(*http.Request) bool { return true }}
	c := &http.Client{Transport: tr}
	for i := 0; i < 3; i++ {
		resp, err := c.Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	got := linesOf(t, l, path)
	if len(got) != 3 {
		t.Fatalf("%d lines for 3 requests: %+v", len(got), got)
	}
	for _, e := range got {
		if e.Conn != ConnNew || e.Attempt != 0 {
			t.Errorf("line %+v, want a first send on a new connection", e)
		}
	}
}
