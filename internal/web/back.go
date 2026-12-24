package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Back listens for calls. Some holes show only by the target calling an address
// that a request gave it; each such request names a port of its own.
type Back struct {
	host     string // this machine, as the target reaches it
	from, to int    // the ports to use; 0: any

	mu   sync.Mutex
	next int
	open chan struct{}
}

const (
	backLife = 5 * time.Second // that a port waits for its call, and
	backMost = 1000            // how many wait at once: choices
)

// NewBack reads HOST or HOST:FROM-TO.
func NewBack(s string) (*Back, error) {
	b := &Back{host: s, open: make(chan struct{}, backMost)}
	if host, ports, ok := strings.Cut(s, ":"); ok && net.ParseIP(s) == nil {
		lo, hi, _ := strings.Cut(ports, "-")
		b.host = host
		var err1, err2 error
		b.from, err1 = strconv.Atoi(lo)
		b.to, err2 = strconv.Atoi(hi)
		if err1 != nil || err2 != nil || b.from < 1 || b.to < b.from || b.to > 65535 {
			return nil, fmt.Errorf("%q is not HOST or HOST:FROM-TO", s)
		}
	}
	if b.host == "" || strings.ContainsAny(b.host, "/ ") {
		return nil, fmt.Errorf("%q is not HOST or HOST:FROM-TO", s)
	}
	return b, nil
}

// A call is a port that one request knows of.
type call struct {
	at   string        // as the target is told it
	came chan struct{} // closed when somebody called
	over chan struct{} // closed when nobody can any more
	l    net.Listener
	once sync.Once
	from string // who called, and what was said
	said []byte
}

func (b *Back) listen() (net.Listener, error) {
	if b.from == 0 {
		return net.Listen("tcp", ":0")
	}
	n := b.to - b.from + 1
	for range n {
		b.mu.Lock()
		port := b.from + b.next%n
		b.next++
		b.mu.Unlock()
		if l, err := net.Listen("tcp", ":"+strconv.Itoa(port)); err == nil {
			return l, nil
		}
	}
	return nil, errors.New("no port is free")
}

// wait opens a port for a while; close it when it is of no more use.
func (b *Back) wait(ctx context.Context, life time.Duration) (*call, error) {
	select {
	case b.open <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	l, err := b.listen()
	if err != nil {
		<-b.open
		return nil, err
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	c := &call{at: net.JoinHostPort(b.host, port), came: make(chan struct{}), over: make(chan struct{}), l: l}
	stop := time.AfterFunc(life, c.close)
	go func() {
		defer func() { stop.Stop(); <-b.open; close(c.over) }()
		for {
			x, err := l.Accept()
			if err != nil {
				return
			}
			go c.hear(x)
		}
	}()
	return c, nil
}

func (c *call) close() { c.l.Close() }

// hear takes what a caller says and answers one that speaks HTTP. The answer
// has the words that templates look for in what a page took from there.
func (c *call) hear(x net.Conn) {
	defer x.Close()
	x.SetDeadline(time.Now().Add(time.Second))
	said, b := []byte(nil), make([]byte, 4096)
	for len(said) < len(b) && !bytes.Contains(said, []byte("\r\n\r\n")) {
		n, err := x.Read(b)
		if said = append(said, b[:n]...); err != nil || !bytes.Contains(said, []byte("HTTP/1.")) && n < len(b) {
			break
		}
	}
	if bytes.Contains(said, []byte(" HTTP/1.")) {
		const page = "<html><head></head><body><h1> Interactsh Server </h1></body></html>"
		fmt.Fprintf(x, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Interactsh-Version: 1\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(page), page)
	}
	c.once.Do(func() {
		c.from, _, _ = net.SplitHostPort(x.RemoteAddr().String())
		c.said = said
		close(c.came)
	})
}

// called waits for the call, or until it is not to be expected any more.
func (c *call) called(ctx context.Context) bool {
	select {
	case <-c.came:
		return true
	default:
	}
	select {
	case <-c.came:
		return true
	case <-time.After(backLife):
	case <-c.over:
	case <-ctx.Done():
	}
	return false
}
