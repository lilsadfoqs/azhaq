package paramcol

import (
	"context"
	"testing"
	"time"
)

// A -rate given is the most a host is asked in a second, 5% over (one over, below 20 a second) at the
// outside: the bucket is 4% of a second. Only an upper bound is tried, on the
// times the collector's own pace lets requests go.
func TestRateHoldsInEverySecondOfAHost(t *testing.T) {
	for _, c := range []struct {
		rate  float64
		waits int
	}{{10, 35}, {50, 130}, {1000, 2600}} {
		l := New(nil, Options{Rate: c.rate}).limiter
		var at []time.Time
		for i := 0; i < c.waits; i++ {
			if err := l.Wait(context.Background(), "h.test"); err != nil {
				t.Fatal(err)
			}
			at = append(at, time.Now())
		}
		most := 0
		for i, j := 0, 0; i < len(at); i++ {
			for at[i].Sub(at[j]) >= time.Second {
				j++
			}
			most = max(most, i-j+1)
		}
		if limit := max(int(c.rate*1.05), int(c.rate)+1); most > limit {
			t.Errorf("-rate %g: %d requests let go within one second, want at most %d", c.rate, most, limit)
		}
	}
}
