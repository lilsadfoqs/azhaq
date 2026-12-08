package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// tornLedger opens a ledger in use and cuts its tail, as a peer killed between
// two writes would: the next line it writes is refused.
func tornLedger(t *testing.T) *ledger.Ledger {
	t.Helper()
	path := filepath.Join(t.TempDir(), "torn.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(l)
	t.Cleanup(func() { ledger.Use(nil); l.Close() })
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"seq":1,"time":"2026-`)
	f.Close()
	return l
}

// Every path that records a line before it sends is refused when the ledger
// cannot take the line, and nothing reaches the stand-in. A new ledger with a
// cut tail is made for each row, so each hook is the one that finds the failure.
func TestAFailedLedgerRefusesEverySendPath(t *testing.T) {
	// The HTTP request and the Chrome hooks are covered elsewhere (the ledger's
	// RoundTrip check); a tunnel of the -role-cmd proxy is the row at the end.
	tcpAddr, tcpAccepted := listener(t)
	dnsAddr, dnsGot := fakeDNS(t)
	ua, _ := net.ResolveUDPAddr("udp", dnsAddr)
	ctx := context.Background()
	rows := []struct {
		name string
		run  func(t *testing.T) error
		hits func() int32
	}{
		{"dns exchange", func(t *testing.T) error {
			q := new(dns.Msg)
			q.SetQuestion("a.test.", dns.TypeA)
			_, err := NewDNSExchanger(time.Second, "").Exchange(ctx, q, DNSServer{Key: dnsAddr, Net: DNSUDP, Addr: dnsAddr})
			return err
		}, dnsGot.Load},
		{"system lookup", func(t *testing.T) error {
			defer SetSystemResolver(&net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
			}})()
			_, err := SystemLookup(ctx, "a.test")
			return err
		}, dnsGot.Load},
		{"system reverse", func(t *testing.T) error {
			defer SetSystemResolver(&net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
			}})()
			_, err := SystemReverse(ctx, "10.0.0.1")
			return err
		}, dnsGot.Load},
		{"udp", func(t *testing.T) error {
			c, err := NewPortDialer(time.Second, nil, "", "").UDP(ctx, "", ua)
			if c != nil {
				c.Close()
				t.Error("a UDP socket was returned")
			}
			return err
		}, func() int32 { return 0 }}, // a UDP socket sends nothing until it is written to: none is returned
		{"udp any source", func(t *testing.T) error {
			c, err := NewPortDialer(time.Second, nil, "", "").UDPAnySource(ctx, "", ua)
			if c != nil {
				c.Close()
				t.Error("a UDP socket was returned")
			}
			return err
		}, func() int32 { return 0 }},
		{"dial source", func(t *testing.T) error {
			c, err := DialSource(ctx, "tcp", tcpAddr)
			if c != nil {
				c.Close()
			}
			return err
		}, tcpAccepted.Load},
		{"connect target", func(t *testing.T) error {
			c, err := ConnectTarget(ctx, tcpAddr)
			if c != nil {
				c.Close()
			}
			return err
		}, tcpAccepted.Load},
		{"source database dialer", func(t *testing.T) error {
			c, err := (&sourceDialer{via: &net.Dialer{}}).DialContext(ctx, "tcp", tcpAddr)
			if c != nil {
				c.Close()
			}
			return err
		}, tcpAccepted.Load},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			Reset()
			defer Reset()
			tornLedger(t)
			before := r.hits()
			err := r.run(t)
			time.Sleep(30 * time.Millisecond)
			if !errors.Is(err, neterr.ErrKilled) || !strings.Contains(err.Error(), "cannot be written") {
				t.Errorf("error %v, want the ledger's refusal", err)
			}
			if n := r.hits() - before; n != 0 {
				t.Errorf("%d packets or connections reached the stand-in", n)
			}
		})
	}

	// A tunnel of the -role-cmd proxy: the client's CONNECT is refused with 503.
	t.Run("role-cmd CONNECT", func(t *testing.T) {
		Reset()
		defer Reset()
		var reached atomic.Int32
		secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1) }))
		defer secure.Close()
		su, _ := url.Parse(secure.URL)
		tornLedger(t)
		cp, err := StartCmdProxy("bob", CmdScope{Allow: func(h string) bool { return h == "127.0.0.1" }, AllowAddr: func(h, p string) bool { return h == "127.0.0.1" && p == su.Port() }})
		if err != nil {
			t.Fatal(err)
		}
		defer cp.Close()
		if resp, err := viaCmdProxy(cp).Get(secure.URL + "/"); err == nil {
			resp.Body.Close()
			t.Error("a request through the tunnel was answered")
		}
		if !errors.Is(cp.Refused(), neterr.ErrKilled) || reached.Load() != 0 {
			t.Errorf("refused %v, %d requests reached the server", cp.Refused(), reached.Load())
		}
	})
}
