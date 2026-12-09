package portcol

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/types"
)

// A name whose task a cap stops loses the whole rows it holds, as the engine
// drops them: only the kept rows reach the workspace. An address that was
// asked every port before the stop must still be known as asked, or a resume
// asks its ports again.
func TestNameStoppedAfterAnAddressFinishedAsksNoPortTwiceOnResume(t *testing.T) {
	ips := []string{"127.0.11.1", "127.0.11.2"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	keep, noPorts := quietPass2()
	perAddr := len(first) + keep
	var mu sync.Mutex
	asked := map[string]int{}
	run := func(budget int, prior map[string]Prior) (kept []types.StoredObservation, err error) {
		takes := 0
		c := New(zonePool(map[string][]string{"done.example.org": ips}), first, 0)
		c.Apply(Config{Escalate: true, AllIPs: true, NoPorts: noPorts, Prior: prior, Detect: portscan.DetectNone})
		c.Workers = 1
		c.Scanner.Take = func() error {
			mu.Lock()
			defer mu.Unlock()
			if budget > 0 && takes >= budget {
				return neterr.ErrBudget
			}
			takes++
			return nil
		}
		var held []types.Observation
		_, err = c.Run(context.Background(), nameSeed("done.example.org"), func(o types.Observation) error {
			o.ObservedAt = time.Now()
			held = append(held, o)
			return nil
		})
		for _, o := range held {
			// The engine keeps a stopped task's kept rows and drops the rest.
			if o.Keep || !stopped(err) {
				kept = append(kept, types.StoredObservation{Observation: o})
			}
		}
		mu.Lock()
		asked["total"] += takes
		mu.Unlock()
		return kept, err
	}
	// The cap leaves the second address its second pass, part-asked.
	cut, err := run(2*len(first)+keep+10, nil)
	if !stopped(err) {
		t.Fatalf("the cap did not stop the scan: %v", err)
	}
	prior := Priors(cut)
	if p := prior[ips[0]]; len(p.Asked) != perAddr {
		t.Errorf("the first address finished all %d ports and is kept as having asked %d", perAddr, len(p.Asked))
	}
	_, left := NotAsked(cut, len(first))
	if want := keep - 10; left != want {
		t.Errorf("%d ports left after the stop, want the %d the second address was not asked", left, want)
	}
	if _, err := run(0, prior); err != nil {
		t.Fatalf("the resume: %v", err)
	}
	if got := asked["total"]; got != 2*perAddr {
		t.Errorf("the stop and the resume asked %d ports in all, the two addresses have %d", got, 2*perAddr)
	}
}
