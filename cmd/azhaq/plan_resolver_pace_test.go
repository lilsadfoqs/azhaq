package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/collectors/brutecol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/dnscol"
	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/types"
)

// planLimits runs azhaq plan and returns its text and the limits of its JSON.
func planLimits(t *testing.T, extra ...string) (text string, limits map[string]string) {
	t.Helper()
	t.Chdir(t.TempDir())
	base := []string{"plan", "-url", "http://127.0.0.1:9/", "-allow", "127.0.0.1", "-ports", "80"}
	text, _, _ = cli(t, append(base, extra...)...)
	raw, _, _ := cli(t, append(append(base, "-json"), extra...)...)
	var p struct {
		Limits map[string]string `json:"limits"`
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("plan -json: %v\n%s", err, raw)
	}
	return text, p.Limits
}

// The plan says how resolver queries are paced beside -rate, which does not
// pace them, in its text and in the limits of its JSON (#802).
func TestPlanSaysTheResolverPace(t *testing.T) {
	text, lim := planLimits(t, "-rate", "200")
	m := regexp.MustCompile(`, resolver queries: unpaced, (\d+) in flight; -rate does not pace resolver queries\n`).FindStringSubmatch(text)
	if m == nil || !strings.Contains(text, "pace: requests 200/s, ") {
		t.Fatalf("the pace line does not state the unpaced resolver queries:\n%s", text)
	}
	if want := "unpaced, " + m[1] + " in flight; -rate does not pace resolver queries"; lim["resolver-pace"] != want {
		t.Errorf("limits resolver-pace %q, want %q", lim["resolver-pace"], want)
	}
	// What a run keeps in flight with these flags: its DNS collector's workers
	// over the pool the flags make, as the guesses of subs -live take them.
	pool := dnsr.New(dnsr.Options{})
	if n, _ := strconv.Atoi(m[1]); n != pool.Window(dnscol.New(pool).Workers) {
		t.Errorf("the plan says %d in flight; a run keeps %d", n, pool.Window(dnscol.New(pool).Workers))
	}

	text, lim = planLimits(t, "-rate", "200", "-dns-rate", "7")
	if want := ", resolver queries: -dns-rate 7 a second to each resolver\n"; !strings.Contains(text, want) || strings.Contains(text, "in flight") {
		t.Errorf("with -dns-rate the pace line does not end in %q:\n%s", want, text)
	}
	if want := "-dns-rate 7 a second to each resolver"; lim["resolver-pace"] != want {
		t.Errorf("limits resolver-pace %q, want %q", lim["resolver-pace"], want)
	}
}

// The number the plan gives is what a guessing run keeps in flight: a run of
// -dns-brute with no -dns-rate sends to a stand-in resolver on 127.0.0.1, and
// the most names it has asked and not had answered is the plan's number.
func TestPlanResolverInFlightIsWhatARunKeeps(t *testing.T) {
	_, lim := planLimits(t)
	var n int
	if _, err := fmt.Sscanf(lim["resolver-pace"], "unpaced, %d in flight", &n); err != nil || n <= 0 {
		t.Fatalf("limits resolver-pace %q has no number in flight", lim["resolver-pace"])
	}
	egress.Reset() // the plans above left their -allow on the process
	t.Cleanup(egress.Reset)
	var mu sync.Mutex
	open, peak := map[string]int{}, 0
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		name := r.Question[0].Name
		mu.Lock()
		open[name]++
		peak = max(peak, len(open))
		mu.Unlock()
		time.Sleep(60 * time.Millisecond)
		mu.Lock()
		if open[name]--; open[name] == 0 {
			delete(open, name)
		}
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	words := make([]string, 4*n)
	for i := range words {
		words[i] = fmt.Sprintf("w%d", i)
	}
	pool := dnsr.New(dnsr.Options{Resolvers: []string{pc.LocalAddr().String()}, Timeout: 5 * time.Second})
	b := &brutecol.Brute{Pool: pool, Wild: dnsr.NewWildcards(pool), Words: words}
	if _, err := b.Run(context.Background(), types.Seed{Type: types.TypeDomain, Keys: map[string]string{"domain": "example.com"}}, func(_ types.Observation) error { return nil }); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if peak != n {
		t.Errorf("the plan says %d in flight; the run had at most %d names in flight", n, peak)
	}
}
