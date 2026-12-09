package portscan

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// connectTimes are the tcp lines to targets of a ledger file, in the order they
// were written.
func connectTimes(t *testing.T, path string) []time.Time {
	t.Helper()
	var ts []time.Time
	if err := ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == "tcp" && e.IsTarget() && !e.NotSent {
			ts = append(ts, e.Time)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(ts) == 0 {
		t.Fatal("the ledger holds no connect")
	}
	return ts
}

// refRate counts the one-second windows of connect times as ledger.Rate
// documents them, apart from the ledger's own code: a gap of a second and three
// times the stretch's mean gap ends a stretch; windows start at a stretch's
// first line, and the partial one at its end is left out.
func refRate(ts []time.Time) (r ledger.Rate) {
	total := 0
	flush := func(s []time.Time) {
		n := int(s[len(s)-1].Sub(s[0]) / time.Second)
		counts := make([]int, n)
		for _, at := range s {
			if k := int(at.Sub(s[0]) / time.Second); k < n {
				counts[k]++
			}
		}
		for _, c := range counts {
			if r.Windows == 0 {
				r.Peak, r.Lowest = c, c
			}
			r.Peak, r.Lowest = max(r.Peak, c), min(r.Lowest, c)
			total += c
			r.Windows++
		}
	}
	cur := ts[:1]
	for i := 1; i < len(ts); i++ {
		mean := time.Second
		if len(cur) >= 2 {
			mean = cur[len(cur)-1].Sub(cur[0]) / time.Duration(len(cur)-1)
		}
		if ts[i].Sub(ts[i-1]) >= max(time.Second, 3*mean) {
			flush(cur)
			cur = ts[i : i+1]
			continue
		}
		cur = ts[i-len(cur) : i+1]
	}
	flush(cur)
	if r.Windows > 0 {
		r.Mean = float64(total) / float64(r.Windows)
	}
	return r
}

// slidingMost is the most lines within any one second (a window that starts at
// a line), which is what a rate is a ceiling of.
func slidingMost(ts []time.Time) (most int) {
	ts = slices.Clone(ts)
	slices.SortFunc(ts, func(a, b time.Time) int { return a.Compare(b) })
	for i, j := 0, 0; i < len(ts); i++ {
		for ts[i].Sub(ts[j]) >= time.Second {
			j++
		}
		most = max(most, i-j+1)
	}
	return most
}

// within is the bound a given rate holds a second to: 5% over it, or one
// request over it where that is more (a bucket holds one at the least).
func within(rate float64) int { return max(int(rate*1.05), int(rate)+1) }

// scanThroughLedger runs s over ports of ip with a ledger on, and says what the
// ledger counted of the scan, and the times of the lines in its file.
func scanThroughLedger(t *testing.T, s *Scanner, ip string, ports []int) (got ledger.Rate, ts []time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(l)
	defer ledger.Use(nil)
	if _, err := s.ScanEach(context.Background(), "", ip, ports); err != nil {
		t.Fatal(err)
	}
	got = l.ConnectRate("")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return got, connectTimes(t, path)
}

func portSpan(lo, n int) []int {
	ports := make([]int, n)
	for i := range ports {
		ports[i] = lo + i
	}
	return ports
}

// silentPorts listens on ip at n ports of [lo, hi) and holds each connection
// open without a word: an open port that says nothing, which the scan asks the
// protocols of, each on a connect of its own.
func silentPorts(t *testing.T, ip string, lo, hi, n int) {
	t.Helper()
	got := 0
	for p := lo + 11; p < hi && got < n; p += (hi - lo) / n {
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
		if err != nil {
			continue
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }()
			}
		}()
		got++
	}
	if got < n/2 {
		t.Skip("the ports of the stand-in are taken")
	}
}

func sameRate(a, b ledger.Rate) bool {
	return a.Windows == b.Windows && a.Peak == b.Peak && a.Lowest == b.Lowest && a.Mean == b.Mean
}

// A -rate given holds in every second the scanner lets connects go, whatever the
// size of the first burst: at -rate 500 never more than 525 in any second, and
// at -rate 10 never more than 11 (the larger of 5% over and one over: a bucket
// holds one at the least). Only an upper bound is tried, which a machine that
// is slow or busy cannot break by being slow: a delay lengthens the scan, and
// the bucket, 4% of a second, makes up for no more than that.
func TestAGivenRateHoldsInEverySecond(t *testing.T) {
	for _, c := range []struct {
		rate  float64
		waits int
	}{{10, 35}, {500, 1200}, {5000, 6000}} {
		s := &Scanner{Rate: c.rate, Detect: DetectNone}
		s.init()
		var at []time.Time
		for i := 0; i < c.waits; i++ {
			if err := s.wait(context.Background(), "127.0.0.1"); err != nil {
				t.Fatal(err)
			}
			at = append(at, time.Now())
		}
		if most := slidingMost(at); most > within(c.rate) {
			t.Errorf("%d connects were let go within one second at -rate %g, want at most %d", most, c.rate, within(c.rate))
		}
	}
}

// What the summary says of a scan at -rate 500 is what its ledger's timestamps
// give, and no second of the ledger passes 525. The bound is tried twice: the
// ledger stamps a line when it takes it, so a disk that stalls the lock for
// 50 ms bunches the stamps of the connects held at it, once, which no pacer
// can prevent; the pace being wrong (the first burst of 550 it once let
// through) shows on every try.
func TestSummaryRateOfAGivenRateIsTheLedgers(t *testing.T) {
	var most int
	for try := 0; try < 2; try++ {
		got, ts := scanThroughLedger(t, &Scanner{Rate: 500, Detect: DetectNone}, "127.0.0.1", portSpan(41000, 1300))
		ref := refRate(ts)
		if !sameRate(got, ref) {
			t.Fatalf("the summary says %+v, the ledger's timestamps give %+v", got, ref)
		}
		// 1,300 connects at no more than 500 a second last 2.6 s whatever the machine does.
		if ref.Windows < 2 {
			t.Fatalf("%+v: fewer than two windows of a scan of at least 2.6 s", ref)
		}
		if most = slidingMost(ts); most <= within(500) {
			break
		}
	}
	if most > within(500) {
		t.Errorf("%d connects within one second of the ledger at -rate 500, want at most %d", most, within(500))
	}
}

// The ports of a pass that were lost are asked again after a wait: the few
// connects of that pass, 1.2 s after the first, are no window of the rate. The
// summary counts the pass alone, as its own lines do up to the silence.
func TestSummaryRateLeavesTheRetryPassAfterASilence(t *testing.T) {
	lost := map[int]bool{}
	var mu sync.Mutex
	drop := func(_ string, port int) bool { // the first connect to each of 30 ports is lost
		mu.Lock()
		defer mu.Unlock()
		if port >= 30000 && port < 30030 && !lost[port] {
			lost[port] = true
			return true
		}
		return false
	}
	s := &Scanner{Rate: 1000, Detect: DetectNone, Timeout: 1200 * time.Millisecond, paceLoop: true}
	s.init()
	s.pd.SimulateLoss(drop)
	got, ts := scanThroughLedger(t, s, "127.0.0.2", portSpan(30000, 3300))
	// The silence the retry pass follows: the widest gap between two lines.
	cut, gap := 0, time.Duration(0)
	for i := 1; i < len(ts); i++ {
		if d := ts[i].Sub(ts[i-1]); d > gap {
			cut, gap = i, d
		}
	}
	if gap < time.Second || len(ts)-cut > 64 {
		t.Fatalf("no retry pass: the widest gap is %s before %d of %d lines", gap, len(ts)-cut, len(ts))
	}
	if pass := refRate(ts[:cut]); !sameRate(got, pass) || got.Windows < 2 {
		t.Errorf("the summary says %+v, the pass alone (%d lines before a gap of %s) gives %+v", got, cut, gap.Round(time.Millisecond), pass)
	}
}

// On a path that loses connects over 3,000 a second the default pace backs
// off, and the summary says how many times: the figure is the pace's own count
// of its back-offs, and the windows are what the timestamps give, none over the
// ceiling. The scan is long enough for windows whatever the machine: the path
// carries no more than 3,000 a second, so 12,000 ports take four seconds.
func TestSummaryRateShowsTheBackOff(t *testing.T) {
	const lo, hi = 21000, 33000
	path := &lossyPath{capacity: 3000}
	s := &Scanner{paceLoop: true, Seed: 7, Detect: DetectNone}
	s.init()
	s.pd.SimulateLoss(path.drop)
	before := Backoffs()
	got, ts := scanThroughLedger(t, s, "127.0.0.2", portSpan(lo, hi-lo))
	ref := refRate(ts)
	if !sameRate(got, ref) {
		t.Fatalf("the summary says %+v, the ledger's timestamps give %+v", got, ref)
	}
	if path.dropped.Load() == 0 || s.pacer.Backoffs() == 0 {
		t.Fatalf("%d back-offs, %d connects lost: the path did not bite", s.pacer.Backoffs(), path.dropped.Load())
	}
	if n := Backoffs() - before; n != int64(s.pacer.Backoffs()) {
		t.Errorf("the summary's back-offs are %d, the pace's own count is %d", n, s.pacer.Backoffs())
	}
	if ref.Windows < 2 {
		t.Fatalf("%+v: fewer than two windows of a scan the path holds to 3,000 a second", ref)
	}
	if most, ceil := slidingMost(ts), AdaptiveCeiling*105/100; most > ceil {
		t.Errorf("%d connects within one second, over the ceiling of %d a second (5%% over)", most, AdaptiveCeiling)
	}
	t.Logf("windows %d, mean %.0f, peak %d, lowest %d, %d back-offs", ref.Windows, ref.Mean, ref.Peak, ref.Lowest, s.pacer.Backoffs())
}

// A ceiling given (-host-rate) holds for every connect of the scan: the probes
// of the open ports and the second looks go through the same pace as the
// connects of a pass, not a bucket of their own beside it. 80 open ports that
// say nothing are asked 25 protocols each beside a pass of 2,000 ports, and no
// second of the ledger passes the ceiling. Tried twice, as the others of the
// ledger are.
func TestEveryConnectCountsAgainstTheCeiling(t *testing.T) {
	const lo, hi, ceil = 22000, 24000, 1500
	silentPorts(t, "127.0.0.2", lo, hi, 80)
	var most int
	var n int
	for try := 0; try < 2; try++ {
		s := &Scanner{Ceiling: ceil, paceLoop: true, Banner: 20 * time.Millisecond, Timeout: 200 * time.Millisecond, Seed: 3}
		_, ts := scanThroughLedger(t, s, "127.0.0.2", portSpan(lo, hi-lo))
		n = len(ts)
		if most = slidingMost(ts); most <= within(ceil) {
			break
		}
	}
	if n < hi-lo+400 {
		t.Fatalf("%d connects for %d ports and 80 open ones: the open ports were not asked", n, hi-lo)
	}
	if most > within(ceil) {
		t.Errorf("%d connects within one second at a ceiling of %d, want at most %d: the probes have a pace of their own", most, ceil, within(ceil))
	}
}
