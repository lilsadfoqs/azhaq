package main

import (
	"fmt"
	"math"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// connectRate is the port scan's achieved connect rate: the windows are the
// ledger's (ledger.Rate), the pace is what `plan` says of the connects.
type connectRate struct {
	Pace    string  `json:"pace,omitempty"` // the stated pace: 500/s, or adaptive from 1500/s up to 20000/s
	Mean    float64 `json:"mean"`           // connects a second over the windows, to 0.1
	Peak    int     `json:"peak"`           // the most in a window
	Lowest  int     `json:"lowest"`         // the fewest in a window
	Windows int     `json:"windows"`        // one-second windows counted
	// Backoffs is how many times the adaptive pace backed off on loss during the
	// run, counted by the pace itself: 0 when it never did, and with a given rate.
	Backoffs int64 `json:"backoffs"`
}

// setConnectRate keeps what the ledger's connect lines show of the port scan's
// pace; a run with no window to count says nothing.
func (r *report) setConnectRate(c ledger.Rate) {
	if c.Windows == 0 {
		return
	}
	r.ConnectRate = &connectRate{Pace: r.connectPace, Mean: math.Round(c.Mean*10) / 10, Peak: c.Peak, Lowest: c.Lowest, Windows: c.Windows, Backoffs: portscan.Backoffs() - r.backoffsFrom}
}

func (c *connectRate) line() string {
	s := fmt.Sprintf("connect rate: mean %g/s, peak %d/s, lowest %d/s over %s", c.Mean, c.Peak, c.Lowest, nOf(c.Windows, "one-second window", "one-second windows"))
	if c.Pace != "" {
		s += "; the pace is " + c.Pace
	}
	if c.Backoffs > 0 {
		s += fmt.Sprintf("; the pace backed off %s", nOf(int(c.Backoffs), "time", "times"))
	}
	return s
}
