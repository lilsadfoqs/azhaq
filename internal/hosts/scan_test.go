package hosts

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
)

var errShut error = syscall.ECONNREFUSED

// A network that loses some of the first calls, a machine that hides all but
// one port, one that is not there.
func TestScan(t *testing.T) {
	a, hides, gone := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	var mu sync.Mutex
	called := map[netip.AddrPort]int{}
	s := NewScan(2000, 0)
	s.Dial = func(ctx context.Context, to netip.AddrPort) error {
		mu.Lock()
		called[to]++
		n := called[to]
		mu.Unlock()
		switch {
		case to.Addr() == gone:
			return syscall.EHOSTUNREACH
		case to.Addr() == a && to.Port()%1000 == 7 && n == 1, to.Addr() == hides && to.Port() != 443 && to.Port()%8 == 0:
			return context.DeadlineExceeded
		case to.Addr() == hides && to.Port() != 443:
			return syscall.ECONNREFUSED
		case to.Port() == 443, to.Port() == 7, to.Port() == 65007, to.Port() == 65535:
			return nil
		}
		return syscall.ECONNREFUSED
	}
	ctx := context.Background()
	if !s.Alive(ctx, a) || !s.Alive(ctx, hides) || s.Alive(ctx, gone) {
		t.Error("alive")
	}
	var got []string
	left := s.Ports(ctx, []netip.Addr{a, hides}, func(p netip.AddrPort) { mu.Lock(); got = append(got, p.String()); mu.Unlock() })
	slices.Sort(got)
	if want := []string{"192.0.2.1:443", "192.0.2.1:65007", "192.0.2.1:65535", "192.0.2.1:7", "192.0.2.2:443"}; !slices.Equal(got, want) || left != 0 {
		t.Errorf("%v, want %v; left %d", got, want, left)
	}
}

func TestScanStopsInTime(t *testing.T) {
	s := NewScan(100, 1000)
	s.Dial = func(ctx context.Context, _ netip.AddrPort) error { <-ctx.Done(); return ctx.Err() }
	ctx, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	begin := time.Now()
	left := s.Ports(ctx, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, func(netip.AddrPort) {})
	if d := time.Since(begin); d > 2*time.Second || left < 60000 {
		t.Errorf("%s, left %d", d, left)
	}
}

// A service that starts late is asked again. Nothing is called here but the
// listener of the test.
func TestAskAgainWhatSaysNothing(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ready := time.Now().Add(700 * time.Millisecond)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := c.Read(make([]byte, 1024)); err == nil && time.Now().After(ready) {
					fmt.Fprint(c, "HTTP/1.0 200 OK\r\n\r\nhello")
				}
			}()
		}
	}()
	here := netip.MustParseAddrPort(l.Addr().String())
	s := NewScan(2000, 0)
	s.Dial = func(_ context.Context, to netip.AddrPort) error { // calls nobody
		if to == here {
			return nil
		}
		return syscall.ECONNREFUSED
	}
	x := NewTeller()
	x.Wait = 50 * time.Millisecond
	var mu sync.Mutex
	var got []Fact
	web := 0
	r := &Run{Scan: s, Teller: x, Pause: 1500 * time.Millisecond, Emit: func(f Fact) { mu.Lock(); got = append(got, f); mu.Unlock() }, Web: func(context.Context, *url.URL) { web++ }}
	r.Do(context.Background(), []netip.Addr{here.Addr()})
	if len(got) != 1 || got[0].Service != "http" || web != 1 {
		t.Errorf("%+v, %d webs", got, web)
	}
}
