package main

import "testing"

// A run below a minute takes more runs before its median is the measure:
// checks of one build passed and failed by one slow run.
func TestShortRunsTakeMoreRuns(t *testing.T) {
	for _, c := range []struct {
		first float64
		want  int
	}{{0.12, 9}, {0.99, 9}, {1, 9}, {5.7, 9}, {19.9, 9}, {slowRun, 3}, {36, 3}, {longRun, 1}, {120, 1}} {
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

// A ref becomes a file name: a slash or a caret never reaches a path.
func TestRefName(t *testing.T) {
	for in, want := range map[string]string{"v0.29.0": "v0.29.0", "origin/next": "origin_next", "HEAD^": "HEAD_", "17acc8b5": "17acc8b5"} {
		if got := refName(in); got != want {
			t.Errorf("refName(%q) = %q, want %q", in, got, want)
		}
	}
}

// A whole map may take 1.05 times the release before's on the same machine.
func TestSlowerThanBefore(t *testing.T) {
	for _, c := range []struct {
		now, before float64
		want        bool
	}{{20.4, 20.4, false}, {21.4, 20.4, false}, {21.5, 20.4, true}, {28.9, 20.4, true}, {12.0, 20.4, false}} {
		if got := slowerThanBefore(c.now, c.before); got != c.want {
			t.Errorf("slowerThanBefore(%v, %v) = %v, want %v", c.now, c.before, got, c.want)
		}
	}
}
