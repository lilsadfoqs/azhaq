package whole

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEdge(t *testing.T) {
	for a, want := range map[string]string{"104.16.1.1": "cloudflare", "::ffff:104.16.1.1": "cloudflare", "151.101.1.1": "fastly", "192.0.2.1": ""} {
		if got := Edge(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %q, not %q", a, got, want)
		}
	}
}

func site(s, face string) Site {
	u, _ := url.Parse(s)
	return Site{URL: u, Face: face}
}

func TestWhole(t *testing.T) {
	addr := func(all ...string) (out []netip.Addr) {
		for _, a := range all {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	var mu sync.Mutex
	var read, skipped, fronts []string
	var called []netip.Addr
	s := &Steps{
		Names: func(context.Context) []Name {
			return []Name{{"www.example.com", addr("192.0.2.1")}, {"example.com", addr("192.0.2.1", "2001:db8::1")}, {"shop.example.com", addr("104.16.1.1")}, {"db.example.com", addr("10.0.0.7")}}
		},
		Fronts: func(_ context.Context, names []string) []Site {
			fronts = names
			return []Site{site("https://www.example.com/", "a"), site("https://example.com/", "a"), site("https://shop.example.com/", "b")}
		},
		Ports: func(_ context.Context, all []netip.Addr) []Site {
			called = all
			return []Site{site("http://192.0.2.1:8080/", "")}
		},
		Read:    func(_ context.Context, x Site) { mu.Lock(); read = append(read, x.URL.String()); mu.Unlock() },
		Skipped: func(name, why string) { skipped = append(skipped, name+": "+why) },
		AtOnce:  2,
	}
	sum := s.Do(context.Background())
	slices.Sort(read)
	if got := strings.Join(read, " "); got != "http://example.com:8080/ https://example.com/ https://shop.example.com/" {
		t.Error("read", got)
	}
	if got := fmt.Sprint(called); got != "[192.0.2.1 2001:db8::1]" {
		t.Error("called", got)
	}
	if got := strings.Join(fronts, " "); got != "www.example.com example.com shop.example.com" {
		t.Error("asked", got)
	}
	if got := strings.Join(skipped, "|"); got != "db.example.com: it points into a private network|https://www.example.com/: it shows the page of another site" {
		t.Error("skipped", got)
	}
	if sum.Names != 4 || sum.Machines != 2 || sum.Sites != 4 || sum.Alike != 1 || sum.Read != 3 || sum.Edges["cloudflare"] != 1 {
		t.Errorf("%+v", sum)
	}
}

// Every part takes all it is given: the later ones have their share still, and
// what could not be read is said.
func TestWholeInTime(t *testing.T) {
	var reads sync.Map
	wait := func(ctx context.Context) { <-ctx.Done() }
	s := &Steps{
		Names: func(ctx context.Context) []Name { wait(ctx); return []Name{{"example.com", nil}} },
		Fronts: func(ctx context.Context, _ []string) []Site {
			wait(ctx)
			return []Site{site("https://example.com/", "a"), site("https://b.example.com/", "b")}
		},
		Ports:   func(ctx context.Context, _ []netip.Addr) []Site { wait(ctx); return nil },
		Read:    func(ctx context.Context, x Site) { reads.Store(x.URL.Host, true); wait(ctx) },
		Skipped: func(string, string) {},
		AtOnce:  1,
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	begin := time.Now()
	sum := s.Do(ctx)
	if took := time.Since(begin); took > 1500*time.Millisecond {
		t.Error(took)
	}
	if _, ok := reads.Load("example.com"); !ok || sum.Read != 1 || len(sum.Unread) != 1 {
		t.Errorf("%+v", sum)
	}
}
