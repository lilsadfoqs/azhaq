// Package hosts finds the machines of a range, their open ports, and what
// runs behind each.
package hosts

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// state is what a port did when it was called.
type state int

const (
	silent state = iota // no answer, which says nothing
	shut                // refused: a machine is there
	open
	nobody // the network says there is no such machine
)

// Scan calls ports, as many at a time as come back.
type Scan struct {
	Rate float64 // calls a second; 0: as fast as they come back
	Dial func(ctx context.Context, to netip.AddrPort) error

	mu    sync.Mutex
	free  *sync.Cond
	busy  int
	room  float64
	most  float64
	slow  time.Duration // the slowest answer so far, smoothed
	next  time.Time
	Calls int
}

func NewScan(most int, rate float64) *Scan {
	d := net.Dialer{KeepAlive: -1}
	s := &Scan{Rate: rate, room: min(200, float64(most)), most: float64(most), slow: 300 * time.Millisecond}
	s.free = sync.NewCond(&s.mu)
	s.Dial = func(ctx context.Context, to netip.AddrPort) error {
		c, err := d.DialContext(ctx, "tcp", to.String())
		if err == nil {
			c.(*net.TCPConn).SetLinger(0) // no trace is left on either side
			c.Close()
		}
		return err
	}
	return s
}

// patience is how long an answer may take: several times what others took.
func (s *Scan) patience() time.Duration {
	return min(max(4*s.slow, 250*time.Millisecond), 3*time.Second)
}

func (s *Scan) call(ctx context.Context, to netip.AddrPort) state {
	s.mu.Lock()
	for float64(s.busy) >= s.room {
		s.free.Wait()
	}
	s.busy++
	s.Calls++
	wait, now := s.patience(), time.Now()
	at := now
	if s.next.After(at) {
		at = s.next
	}
	if s.Rate > 0 {
		s.next = at.Add(time.Duration(float64(time.Second) / s.Rate))
	}
	s.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
	sub, stop := context.WithTimeout(ctx, wait)
	begin := time.Now()
	err := s.Dial(sub, to)
	took := time.Since(begin)
	stop()
	st := silent
	switch {
	case err == nil:
		st = open
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		st = shut
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		st = nobody
	}
	s.mu.Lock()
	s.busy--
	if st == open || st == shut {
		s.slow += (took - s.slow) / 8
		if took > s.slow {
			s.slow = took
		}
		s.room = min(s.room+1, s.most)
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENOBUFS) {
		s.room = max(s.room/2, 10) // this machine, not the other, had enough
	}
	s.free.Broadcast()
	s.mu.Unlock()
	return st
}

// First are the ports asked of a machine that has not shown itself.
var First = []uint16{80, 443, 22, 445, 3389, 8080, 53, 25, 3306, 8443, 5432, 6379, 21, 23, 111, 135, 139, 8000, 9200, 27017}

// Alive says whether a machine shows itself: something is open, or refused.
func (s *Scan) Alive(ctx context.Context, a netip.Addr) bool {
	got := make(chan state, len(First))
	sub, stop := context.WithCancel(ctx)
	defer stop()
	for _, p := range First {
		go func() { got <- s.call(sub, netip.AddrPortFrom(a, p)) }()
	}
	gone := 0
	for range First {
		switch <-got {
		case open, shut:
			return true
		case nobody:
			gone++
		}
	}
	return false
}

// Ports calls every port of the machines, in no order, and gives the open
// ones as they are found. A port that stays silent on a machine that answers
// elsewhere is called again.
func (s *Scan) Ports(ctx context.Context, machines []netip.Addr, found func(netip.AddrPort)) (left int) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	quiet := map[netip.Addr][]uint16{}
	spoke := map[netip.Addr]bool{}
	hands := make(chan struct{}, int(s.most))
	one := func(to netip.AddrPort, last bool) {
		defer wg.Done()
		defer func() { <-hands }()
		st := s.call(ctx, to)
		mu.Lock()
		switch st {
		case open, shut:
			spoke[to.Addr()] = true
		case silent:
			if !last {
				quiet[to.Addr()] = append(quiet[to.Addr()], to.Port())
			}
		}
		mu.Unlock()
		if st == open {
			found(to)
		}
	}
	// Ports in use come first; the machines take turns, so none is flooded.
	order := rand.Perm(65535)
	early := map[uint16]bool{}
	for _, p := range First {
		early[p] = true
	}
	all := append([]uint16(nil), First...)
	for _, p := range order {
		if !early[uint16(p+1)] {
			all = append(all, uint16(p+1))
		}
	}
	for i, p := range all {
		for _, a := range machines {
			if ctx.Err() != nil {
				wg.Wait()
				return (len(all) - i) * len(machines)
			}
			hands <- struct{}{}
			wg.Add(1)
			go one(netip.AddrPortFrom(a, p), false)
		}
	}
	wg.Wait()
	for a := range quiet {
		if !spoke[a] {
			delete(quiet, a)
		}
	}
	for a, ports := range quiet { // the calls below write to spoke
		for _, p := range ports {
			if ctx.Err() != nil {
				left++
				continue
			}
			hands <- struct{}{}
			wg.Add(1)
			go one(netip.AddrPortFrom(a, p), true)
		}
	}
	wg.Wait()
	return left
}
