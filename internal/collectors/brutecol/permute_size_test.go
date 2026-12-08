package brutecol

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/types"
)

// PermuteNames is what Permute asks for the seeds: the count the plan and the
// summary state is the one the generator makes, each name once.
func TestPermuteNamesAreWhatPermuteAsks(t *testing.T) {
	hosts := []string{"api.example.org", "dev.example.org", "staging.example.org"}
	var seeds []types.Seed
	for _, h := range hosts {
		seeds = append(seeds, types.Seed{Type: types.TypeHostname, Keys: map[string]string{"fqdn": h}})
	}
	want := PermuteNames(PermuteHosts(seeds))
	if len(want) == 0 || len(want) >= 3*PermuteCount(hosts[0]) {
		t.Fatalf("%d names for three seeds, %d for each alone", len(want), PermuteCount(hosts[0]))
	}
	ResetPermuteProgress()
	p := pool(t)
	perm := &Permute{Pool: p, Wild: dnsr.NewWildcards(p)}
	var mu sync.Mutex
	tried := 0
	for _, s := range seeds {
		if _, err := perm.Run(context.Background(), s, func(o types.Observation) error {
			var pl struct{ Tried int }
			_ = json.Unmarshal(o.Payload, &pl)
			mu.Lock()
			tried += pl.Tried
			mu.Unlock()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if tried != len(want) {
		t.Errorf("Permute asked %d names, PermuteNames counts %d", tried, len(want))
	}
	if asked, total := PermuteProgress(nil); asked != len(want) || total != asked {
		t.Errorf("progress %d of %d, want %d of %d", asked, total, len(want), len(want))
	}
	// A name of a task not run is left until it is asked.
	if left := PermuteLeft([]string{"other.example.org"}); left == 0 {
		t.Errorf("no names left for a name not varied")
	}
}

// A second process that takes the names the first one's payloads list asks
// only the rest of a name two seeds make, and counts both processes' names.
func TestResumePermuteProgressCountsAndSkipsTheStoredNames(t *testing.T) {
	hosts := []string{"api.example.org", "dev.example.org"}
	seed := func(h string) types.Seed {
		return types.Seed{Type: types.TypeHostname, Keys: map[string]string{"fqdn": h}}
	}
	var stored []types.StoredObservation
	ResetPermuteProgress()
	p := pool(t)
	first := &Permute{Pool: p, Wild: dnsr.NewWildcards(p)}
	if _, err := first.Run(context.Background(), seed(hosts[0]), func(o types.Observation) error {
		stored = append(stored, types.StoredObservation{Observation: o})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ResetPermuteProgress() // the next process
	ResumePermuteProgress(stored)
	asked, _ := PermuteProgress(nil)
	if asked != len(PermuteNames(hosts[:1])) {
		t.Fatalf("the stored run asked %d names, the resume counts %d", asked, len(PermuteNames(hosts[:1])))
	}
	second := &Permute{Pool: p, Wild: dnsr.NewWildcards(p)}
	tried := 0
	if _, err := second.Run(context.Background(), seed(hosts[1]), func(o types.Observation) error {
		var pl struct{ Tried int }
		_ = json.Unmarshal(o.Payload, &pl)
		tried = pl.Tried
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	all := len(PermuteNames(hosts))
	if want := all - asked; tried != want {
		t.Errorf("the resume asked %d names, want the %d the first run did not", tried, want)
	}
	if got, _ := PermuteProgress(nil); got != all {
		t.Errorf("both processes asked %d names, the note counts %d", all, got)
	}
}
