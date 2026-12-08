package egress

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// Once the ledger cannot take a line, a batch of port connects reserves
// nothing and no connect of it, one by one or in a batch, reaches the listener.
func TestAFailedLedgerRefusesEveryPortConnect(t *testing.T) {
	Reset()
	defer Reset()
	addr, accepted := listener(t)
	_, p, _ := net.SplitHostPort(addr)
	port := atoiPort(t, p)
	l := tornLedger(t)
	d := NewPortDialer(time.Second, nil, "", "")
	addrs := []string{addr, addr, addr}
	d.Reserve(context.Background(), "", addrs)
	if l.Failed() == nil {
		t.Fatal("the ledger did not fail")
	}
	if len(d.pre) != 0 {
		t.Errorf("%d connects reserved after the ledger failed", len(d.pre))
	}
	for range addrs {
		if err := Take(); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range runBatch(t, d, context.Background(), "127.0.0.1", []int{port, port, port}) {
		if r.conn != nil || !errors.Is(r.err, neterr.ErrKilled) {
			t.Errorf("port %d of the batch: %+v", i, r)
		}
	}
	if c, err := d.TCP(context.Background(), "", addr); err == nil || !errors.Is(err, neterr.ErrKilled) {
		if c != nil {
			c.Close()
		}
		t.Errorf("a connect after the failure: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Errorf("%d connects reached the listener", n)
	}
}
