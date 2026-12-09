package ledger

import "time"

// RateWindow is the length of the windows the connect rate is counted in.
const RateWindow = time.Second

// Rate is how fast a collector connected, counted in the lines the ledger
// holds: its tcp lines to targets, in consecutive windows of one second.
//
// A silence splits the lines into stretches: a gap of at least one second and
// at least three times the stretch's mean gap so far (a scan that waits before
// it asks its silent ports again, the gap between two commands). Windows start
// at each stretch's first connect, and the partial one at the end of each
// stretch is left out, so the few connects after a gap are no window of their
// own. A stretch of connects further apart than that (-rate 1) is not split.
// A window inside a stretch counts even when it holds no connect. A stretch
// shorter than one window has none to count.
type Rate struct {
	Windows int     // windows counted
	Mean    float64 // connects in them, over their number
	Peak    int     // the most connects in one of them
	Lowest  int     // the fewest
}

// stretch is the connects since the last silence.
type stretch struct {
	first, last time.Time
	n           int
	cells       map[int64]int
}

// silence is how long a gap must be to end the stretch.
func (s *stretch) silence() time.Duration {
	mean := RateWindow // a stretch of one connect has no gap to take the mean of
	if s.n >= 2 {
		mean = s.last.Sub(s.first) / time.Duration(s.n-1)
	}
	return max(RateWindow, 3*mean)
}

// tally is what the stretches closed so far counted.
type tally struct {
	windows, total, peak, lowest int
}

// fold counts the complete windows of s.
func (t *tally) fold(s *stretch) {
	if s.n == 0 {
		return
	}
	for k, n := int64(0), int64(s.last.Sub(s.first)/RateWindow); k < n; k++ {
		c := s.cells[k]
		if t.windows == 0 {
			t.peak, t.lowest = c, c
		}
		t.peak, t.lowest = max(t.peak, c), min(t.lowest, c)
		t.total += c
		t.windows++
	}
}

// RateCount counts connect times as they come, in the order the lines were
// written: the ledger keeps one for each collector, and a summary that reads
// the file back feeds one the same way.
type RateCount struct {
	closed tally
	cur    stretch
}

// Add counts a connect at the time of its line.
func (t *RateCount) Add(at time.Time) {
	if t.cur.n > 0 && at.Sub(t.cur.last) >= t.cur.silence() {
		t.closed.fold(&t.cur)
		t.cur = stretch{}
	}
	s := &t.cur
	if s.n == 0 {
		s.first, s.last, s.cells = at, at, map[int64]int{}
	}
	s.n++
	if at.After(s.last) {
		s.last = at
	}
	d := at.Sub(s.first)
	k := int64(d / RateWindow)
	if d < 0 && d%RateWindow != 0 {
		k-- // a line stamped before the first: floor, not truncate
	}
	s.cells[k]++
}

// Rate is what the connects counted show.
func (t *RateCount) Rate() Rate {
	if t == nil {
		return Rate{}
	}
	a := t.closed
	a.fold(&t.cur)
	r := Rate{Windows: a.windows, Peak: a.peak, Lowest: a.lowest}
	if a.windows > 0 {
		r.Mean = float64(a.total) / float64(a.windows)
	}
	return r
}

// ConnectRate is the Rate of the tcp lines to targets that collector wrote
// since the ledger was opened, from the lines as it recorded them.
func (l *Ledger) ConnectRate(collector string) Rate {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rates[collector].Rate()
}
