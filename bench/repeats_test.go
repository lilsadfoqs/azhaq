package main

import "testing"

// A short run takes more runs before its median is the measure: a check of
// two sub-second times on one build passed and failed by one slow run.
func TestShortRunsTakeMoreRuns(t *testing.T) {
	for _, c := range []struct {
		first float64
		want  int
	}{{0.12, 9}, {0.99, 9}, {1, 5}, {5.7, 5}, {19.9, 5}, {slowRun, 1}, {120, 1}} {
		if got := repeats(c.first); got != c.want {
			t.Errorf("repeats(%v) = %d, want %d", c.first, got, c.want)
		}
	}
}

func TestEveryRunIsNamed(t *testing.T) {
	r := smallRow{}
	r.setMem(runMeasure{Samples: []float64{0.16, 0.29}}, runMeasure{Samples: []float64{0.12, 0.13}})
	if got := runsText(r.AzhaqRuns) + " | " + runsText(r.RefRuns); got != "0.16 0.29 | 0.12 0.13" {
		t.Errorf("runs %q", got)
	}
}
