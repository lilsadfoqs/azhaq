package egress

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// lateCloser is a listener on a raw socket that answers each request with a
// length and no Connection: close. The connections for which closes says so
// are closed delay after the answer, without a word and unread; the others
// are kept open for more requests. It counts the connections it accepted.
func lateCloser(t *testing.T, delay time.Duration, closes func(conn int) bool) (addr string, accepted *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := int(accepted.Add(1))
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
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
					if closes(n) {
						time.Sleep(delay)
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), accepted
}

func always(int) bool { return true }

// writeCounter counts the Write calls of a connection that start a GET or a POST.
type writeCounter struct {
	net.Conn
	n *atomic.Int32
}

func (w writeCounter) Write(b []byte) (int, error) {
	if s := string(b); strings.HasPrefix(s, "GET ") || strings.HasPrefix(s, "POST ") {
		w.n.Add(1)
	}
	return w.Conn.Write(b)
}

type sentLine struct {
	conn    string
	attempt int
}

// countedClient is a target client whose dialed connections count their
// request writes, and a reader of the ledger lines it made.
func countedClient(t *testing.T, opt TargetOptions) (c *http.Client, wrote *atomic.Int32, lines func() []sentLine) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(l)
	t.Cleanup(func() { ledger.Use(nil) })
	wrote = new(atomic.Int32)
	c = Tweak(TargetClient(opt), func(tr *http.Transport) {
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return writeCounter{conn, wrote}, nil
		}
	})
	return c, wrote, func() []sentLine {
		var out []sentLine
		if err := ledger.Read(path, func(e ledger.Entry) error {
			if e.Kind == "http" {
				out = append(out, sentLine{e.Conn, e.Attempt})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
}

func getOK(t *testing.T, c *http.Client, raw string) {
	t.Helper()
	resp, err := c.Get(raw)
	if err != nil {
		t.Fatalf("GET %s: %v", raw, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// A request the HTTP client writes on a reused connection the listener
// closes late is written again by the client, on a new connection: the
// ledger has a line for each write, and the second is a send of its own.
func TestSecondSendIsALineOfItsOwn(t *testing.T) {
	Reset()
	defer Reset()
	addr, _ := lateCloser(t, 40*time.Millisecond, always)
	c, wrote, lines := countedClient(t, TargetOptions{})
	getOK(t, c, "http://"+addr+"/")
	getOK(t, c, "http://"+addr+"/")
	got := lines()
	t.Logf("2 requests, written %d, ledger lines %d: %+v", wrote.Load(), len(got), got)
	want := []sentLine{{"new", 0}, {"reused", 0}, {"new", 2}}
	if int(wrote.Load()) != len(got) || len(got) != len(want) {
		t.Fatalf("written %d, ledger %d, want %d of each", wrote.Load(), len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d is %+v, want %+v", i, got[i], want[i])
		}
	}
}

// The second send is charged to the budget though the request was counted
// once by its sender; a budget it spends leaves the answer alone and the
// next request refused.
func TestSecondSendIsChargedToTheBudget(t *testing.T) {
	Reset()
	defer Reset()
	addr, _ := lateCloser(t, 40*time.Millisecond, always)
	c, _, lines := countedClient(t, TargetOptions{})
	SetMaxRequests(2)
	for i := 0; i < 2; i++ {
		if err := Spend(context.Background()); err != nil {
			t.Fatal(err)
		}
		getOK(t, c, "http://"+addr+"/")
	}
	if got := Sent(); got != 3 {
		t.Fatalf("the budget counts %d requests for 3 sends (%d lines)", got, len(lines()))
	}
	if err := Spend(context.Background()); !errors.Is(err, neterr.ErrBudget) {
		t.Fatalf("the request after the budget was spent by a second send got %v, want the budget refusal", err)
	}
}

// After the second request of an origin that had to be sent again, each
// request to it is written once, on a connection of its own.
func TestOriginThatKeepsClosingIsAskedOnNewConnections(t *testing.T) {
	Reset()
	defer Reset()
	addr, accepted := lateCloser(t, 40*time.Millisecond, always)
	c, wrote, lines := countedClient(t, TargetOptions{})
	origin := "http://" + addr + "/"
	for i := 0; i < 3; i++ { // the first, a send again, another send again
		getOK(t, c, origin)
	}
	req, _ := http.NewRequest("GET", origin, nil)
	if !Current().noReuse(req) {
		t.Fatal("the origin is still given pooled connections after two sends again")
	}
	before, conns := wrote.Load(), accepted.Load()
	const more = 6
	for i := 0; i < more; i++ {
		getOK(t, c, origin)
	}
	if got := wrote.Load() - before; got != more {
		t.Errorf("%d requests were written %d times", more, got)
	}
	if got := accepted.Load() - conns; got != more {
		t.Errorf("%d requests opened %d connections", more, got)
	}
	got := lines()
	if len(got) != int(wrote.Load()) {
		t.Fatalf("written %d, ledger %d", wrote.Load(), len(got))
	}
	for _, l := range got[len(got)-more:] {
		if l.conn != "new" || l.attempt != 0 {
			t.Errorf("a request of the origin said %+v, want a first send on a new connection", l)
		}
	}
	Reset()
	if Current().noReuse(req) {
		t.Error("a new run still holds the origin")
	}
}

// One request sent again, with the listener keeping the connection the
// retry opened, changes nothing: the next requests reuse it.
func TestOneSecondSendAloneKeepsReusingConnections(t *testing.T) {
	Reset()
	defer Reset()
	addr, accepted := lateCloser(t, 40*time.Millisecond, func(conn int) bool { return conn == 1 })
	c, wrote, lines := countedClient(t, TargetOptions{})
	const n = 8
	for i := 0; i < n; i++ {
		getOK(t, c, "http://"+addr+"/")
	}
	got := lines()
	if int(wrote.Load()) != len(got) || len(got) != n+1 {
		t.Fatalf("%d requests: written %d, ledger %d, want %d of each", n, wrote.Load(), len(got), n+1)
	}
	if accepted.Load() != 2 {
		t.Errorf("%d connections, want 2", accepted.Load())
	}
	for _, l := range got[3:] {
		if l.conn != "reused" || l.attempt != 0 {
			t.Errorf("a later request said %+v, want a first send on a reused connection", l)
		}
	}
}

// A listener that keeps its connections is asked on one, and no request is
// written twice.
func TestOriginThatKeepsConnectionsIsReused(t *testing.T) {
	Reset()
	defer Reset()
	addr, accepted := lateCloser(t, 0, func(int) bool { return false })
	c, wrote, lines := countedClient(t, TargetOptions{})
	const n = 12
	for i := 0; i < n; i++ {
		getOK(t, c, "http://"+addr+"/")
	}
	if got := lines(); int(wrote.Load()) != n || len(got) != n || accepted.Load() != 1 {
		t.Fatalf("%d requests: written %d, ledger %d, connections %d", n, wrote.Load(), len(got), accepted.Load())
	}
}
