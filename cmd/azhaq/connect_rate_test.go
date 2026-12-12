package main

import (
	"bytes"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/collectors/portcol"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// ledgerRate counts what the summary's connect rate is of, from the ledger
// file alone and as OUTPUT.md says: the tcp lines the port scan wrote to
// targets, in one-second windows. A gap of a second and three times the
// stretch's mean gap ends a stretch; windows start at a stretch's first line,
// and the partial one at its end is left out. sliding is the most lines in any
// one second.
func ledgerRate(t *testing.T, path string) (windows, peak, lowest int, mean float64, sliding int) {
	t.Helper()
	var ts []time.Time
	if err := ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == "tcp" && e.IsTarget() && !e.NotSent && e.Collector == portcol.Name {
			ts = append(ts, e.Time)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(ts) == 0 {
		t.Fatal("the ledger holds no connect of the port scan")
	}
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
			if windows == 0 {
				peak, lowest = c, c
			}
			peak, lowest = max(peak, c), min(lowest, c)
			total += c
			windows++
		}
	}
	cur := ts[:1]
	for i := 1; i < len(ts); i++ {
		gap := time.Second
		if len(cur) >= 2 {
			gap = cur[len(cur)-1].Sub(cur[0]) / time.Duration(len(cur)-1)
		}
		if ts[i].Sub(ts[i-1]) >= max(time.Second, 3*gap) {
			flush(cur)
			cur = ts[i : i+1]
			continue
		}
		cur = ts[i-len(cur) : i+1]
	}
	flush(cur)
	if windows > 0 {
		mean = float64(total) / float64(windows)
	}
	sorted := slices.Clone(ts)
	slices.SortFunc(sorted, func(a, b time.Time) int { return a.Compare(b) })
	for i, j := 0, 0; i < len(sorted); i++ {
		for sorted[i].Sub(sorted[j]) >= time.Second {
			j++
		}
		sliding = max(sliding, i-j+1)
	}
	return windows, peak, lowest, mean, sliding
}

// A scan at -rate 500 says in its summary the connect rate it achieved beside
// the pace it was given, from the same lines the ledger holds: the summary's
// mean, peak and lowest are what the ledger's timestamps give, in the text
// and in the JSON, and no second of the ledger passes the rate by 5%.
//
// Only an upper bound is tried against the clock: 1,300 connects at no more
// than 500 a second take 2.6 s on any machine, so two windows are certain,
// whereas a lower bound on the rate would fail on a busy one. The bound is
// tried twice, since a disk that stalls the ledger's lock for 50 ms stamps the
// connects held at it together, once; a pace that is wrong (it once let 549
// through in the first second) shows on both tries.
func TestSummaryStatesTheConnectRateAchievedAtAGivenRate(t *testing.T) {
	t.Chdir(t.TempDir())
	var most int
	ports := closedPortList(t, 50000, 1300)
	for try := 0; try < 2; try++ {
		led := filepath.Join(t.TempDir(), "l.jsonl")
		_, errOut, code := cli(t, "ports", "-host", "127.0.0.1", "-p", ports, "-detect", "none", "-rate", "500", "-allow", "127.0.0.1", "-ledger", led, "-json")
		if code != exitOK {
			t.Fatalf("exit %d:\n%s", code, errOut)
		}
		rep := lastReport(t, errOut)
		windows, peak, lowest, mean, sliding := ledgerRate(t, led)
		cr := rep.ConnectRate
		if cr == nil {
			t.Fatalf("no connect_rate in the summary:\n%s", errOut)
		}
		if cr.Windows != windows || cr.Peak != peak || cr.Lowest != lowest || math.Abs(cr.Mean-mean) > 0.05 {
			t.Fatalf("the summary says %+v, the ledger's timestamps give %d windows, mean %.2f, peak %d, lowest %d", *cr, windows, mean, peak, lowest)
		}
		if cr.Backoffs != 0 {
			t.Errorf("%d back-offs at a given rate: the pace is fixed", cr.Backoffs)
		}
		if cr.Pace != "500/s" || windows < 2 {
			t.Errorf("pace %q over %d windows, want the stated 500/s over at least 2", cr.Pace, windows)
		}
		var text bytes.Buffer
		rep.print(&text)
		if want := "connect rate: mean "; !strings.Contains(text.String(), want) || !strings.Contains(text.String(), "; the pace is 500/s\n") {
			t.Errorf("the text summary does not say the rate beside the pace:\n%s", text.String())
		}
		if most = sliding; most <= 525 {
			break
		}
	}
	if most > 525 {
		t.Errorf("%d connects within one second of the ledger at -rate 500, want at most 525", most)
	}
}

// The summary's rate comes from the ledger: with no ledger, or a scan with no
// window to count, it says nothing and never an invented number. One connect
// has no window however fast the machine is.
func TestSummaryStatesNoConnectRateWithoutLedgerLinesToCountIt(t *testing.T) {
	t.Chdir(t.TempDir())
	_, errOut, _ := cli(t, "ports", "-host", "127.0.0.1", "-p", "50000", "-detect", "none", "-rate", "500", "-allow", "127.0.0.1", "-ledger", "off", "-json")
	if cr := lastReport(t, errOut).ConnectRate; cr != nil {
		t.Errorf("-ledger off: connect_rate %+v", *cr)
	}
	_, errOut, _ = cli(t, "ports", "-host", "127.0.0.1", "-p", "50000", "-detect", "none", "-rate", "500", "-allow", "127.0.0.1", "-ledger", filepath.Join(t.TempDir(), "l.jsonl"), "-json")
	if cr := lastReport(t, errOut).ConnectRate; cr != nil {
		t.Errorf("one connect: connect_rate %+v", *cr)
	}
}

// The line states the pace beside the rate, in the words of the plan, and the
// back-offs when the pace made any.
func TestConnectRateLine(t *testing.T) {
	c := connectRate{Pace: "adaptive from 1500/s up to 20000/s, 127.0.0.1 unpaced", Mean: 2174.5, Peak: 3456, Lowest: 1052, Windows: 6, Backoffs: 5}
	want := "connect rate: mean 2174.5/s, peak 3456/s, lowest 1052/s over 6 one-second windows; the pace is adaptive from 1500/s up to 20000/s, 127.0.0.1 unpaced; the pace backed off 5 times"
	if got := c.line(); got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := (&connectRate{Mean: 500, Peak: 500, Lowest: 500, Windows: 1}).line(); got != "connect rate: mean 500/s, peak 500/s, lowest 500/s over 1 one-second window" {
		t.Errorf("no pace: %q", got)
	}
}

// Through a SOCKS5 -port-proxy the scanner is not adaptive: with no rate its
// connects keep the start rate, and the plan and the summary say that, not
// `adaptive`; a rate given or a -port-min-rate over the start say what they did.
func TestStatedPaceThroughAPortProxyIsTheScannersOwn(t *testing.T) {
	for _, c := range []struct {
		rate, port, min, host float64
		proxied               bool
		want                  string
	}{
		{0, 0, 0, 0, true, "1500/s, 127.0.0.1 unpaced"},
		{0, 0, 600, 4000, true, "1500/s, 127.0.0.1 unpaced"},
		{0, 0, 3000, 0, true, "3000/s"},
		{0, 700, 0, 0, true, "700/s"},
		{5, 0, 0, 0, true, "5/s"},
		{0, 0, 0, 0, false, "adaptive from 1500/s up to 20000/s, 127.0.0.1 unpaced"},
	} {
		if got := stagePacesVia(c.rate, c.port, c.min, c.host, c.proxied)["connects-pace"]; got != c.want {
			t.Errorf("%+v: connects %q, want %q", c, got, c.want)
		}
	}
	// The scanner does what is stated: a Scanner with a proxy and no rate has a
	// fixed pace at the start rate (portscan: TestPaceNeverPassesAUserCap).
	t.Chdir(t.TempDir())
	out, _, _ := cli(t, "plan", "-url", "http://127.0.0.1:9/", "-allow", "127.0.0.1", "-ports", "80", "-port-proxy", "127.0.0.1:1")
	if want := "connects 1500/s, 127.0.0.1 unpaced"; !strings.Contains(out, want) || strings.Contains(out, "adaptive") {
		t.Errorf("the plan through -port-proxy does not say %q:\n%s", want, out)
	}
}
