package ledger

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// at is a time s seconds after a fixed start.
func at(s float64) time.Time {
	return time.Unix(1_700_000_000, 0).UTC().Add(time.Duration(s * float64(time.Second)))
}

// ticks is n connects every step from start (seconds).
func ticks(start float64, step time.Duration, n int) []time.Time {
	out := make([]time.Time, n)
	for i := range out {
		out[i] = at(start).Add(time.Duration(i) * step)
	}
	return out
}

func secs(ss ...float64) []time.Time {
	var out []time.Time
	for _, s := range ss {
		out = append(out, at(s))
	}
	return out
}

// The windows start at the first connect of a stretch; the partial one at the
// end of a stretch is left out, and a silence splits the lines into stretches.
func TestRateCountsCompleteWindowsOfEachStretch(t *testing.T) {
	pass := ticks(0, 2*time.Millisecond, 1650)                                                 // 500 a second for 3.3 s
	retry := ticks(4.8, 5*time.Millisecond, 10)                                                // the silent ports asked again after 1.5 s
	twice := append(ticks(0, 10*time.Millisecond, 201), ticks(7, 10*time.Millisecond, 201)...) // two stretches of 100 a second
	for _, c := range []struct {
		name  string
		times []time.Time
		want  Rate
	}{
		{"none", nil, Rate{}},
		{"under a window", secs(0, 0.2, 0.9), Rate{}},
		{"the last connect closes a window at one second", secs(0, 0.5, 1), Rate{Windows: 1, Mean: 2, Peak: 2, Lowest: 2}},
		{"the partial last window is left out", secs(0, 0.1, 0.2, 1.1, 1.2, 2.05, 2.5), Rate{Windows: 2, Mean: 2.5, Peak: 3, Lowest: 2}},
		{"a pass, 1.5 s of silence and a retry of ten", append(slices.Clone(pass), retry...), Rate{Windows: 3, Mean: 500, Peak: 500, Lowest: 500}},
		{"the retry alone has no window", retry, Rate{}},
		{"two stretches count their own windows", twice, Rate{Windows: 4, Mean: 100, Peak: 100, Lowest: 100}},
		{"-rate 1 is not split", secs(0, 1, 2.05, 3.1, 4.2), Rate{Windows: 4, Mean: 1, Peak: 1, Lowest: 1}},
		{"-rate 10", ticks(0, 100*time.Millisecond, 36), Rate{Windows: 3, Mean: 10, Peak: 10, Lowest: 10}},
		{"-rate 0.5: a window with no connect inside a stretch is a window", secs(0, 2, 4, 6.1), Rate{Windows: 6, Mean: 0.5, Peak: 1, Lowest: 0}},
		{"a line stamped before the first is in no window counted", secs(1, 1.5, 2, 2.5, 3, 3.5, 0.5), Rate{Windows: 2, Mean: 2, Peak: 2, Lowest: 2}},
	} {
		var rc RateCount
		for _, tm := range c.times {
			rc.Add(tm)
		}
		got := rc.Rate()
		if got.Windows != c.want.Windows || got.Peak != c.want.Peak || got.Lowest != c.want.Lowest || got.Mean < c.want.Mean-1e-9 || got.Mean > c.want.Mean+1e-9 {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// The ledger counts the windows of the lines it writes, by collector, and a
// file read back gives the same.
func TestLedgerConnectRateIsOfTheLinesItWrote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var back RateCount
	for i, s := range []float64{0, 0.4, 0.9, 1.1, 1.5, 2.2, 2.6, 2.7, 3.4} {
		l.Record(Entry{Kind: "tcp", Target: "127.0.0.1:1", Collector: "azhaq-ports", Time: at(s)})
		if i%2 == 0 { // other collectors, kinds and classes are not the port scan's
			l.Record(Entry{Kind: "tcp", Target: "127.0.0.1:2", Collector: "azhaq-tls", Time: at(s)})
			l.Record(Entry{Kind: "http", Target: "http://127.0.0.1/", Collector: "azhaq-ports", Time: at(s)})
			l.Record(Entry{Kind: "tcp", Class: ClassSource, Target: "198.51.100.1:1", Collector: "azhaq-ports", Time: at(s)})
		}
	}
	l.Record(Entry{Kind: "tcp", Target: "127.0.0.1:3", Collector: "azhaq-ports", Time: at(3.5), NotSent: true})
	got := l.ConnectRate("azhaq-ports")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Read(path, func(e Entry) error {
		if e.Kind == "tcp" && e.IsTarget() && !e.NotSent && e.Collector == "azhaq-ports" {
			back.Add(e.Time)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := Rate{Windows: 3, Mean: 8.0 / 3, Peak: 3, Lowest: 2}
	if got != want {
		t.Errorf("the ledger says %+v, want %+v", got, want)
	}
	if b := back.Rate(); b != got {
		t.Errorf("the file read back says %+v, the ledger said %+v", b, got)
	}
	if r := l.ConnectRate("nobody"); r.Windows != 0 {
		t.Errorf("a collector that connected nothing has %+v", r)
	}
}
