package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/collectors/brutecol"
)

// The -permute note's "asked" counts the names asked over the whole run, the
// stopped try and the resume together: after a resume that finishes the job
// it is every variation name to ask, none held out, and a name two of the
// seeds make is asked once, not again by the resume.
func TestResumeNoteCountsThePermutationNamesAskedOverTheWholeRun(t *testing.T) {
	t.Chdir(t.TempDir())
	z := &countingZone{
		a:      map[string]string{"api.example.org": "192.0.2.1", "dev.example.org": "192.0.2.2", "staging.example.org": "192.0.2.3"},
		byType: map[string]int{}, byName: map[string]int{},
	}
	resolver := serveCounting(t, z, 1)
	all := brutecol.PermuteNames(permuteSeeds)
	cap := len(all) * 2 / 3 // the three -w words count against it too

	_, rep, code := runContract(t, permuteSubsArgs(t, resolver, "-dns-rate", "0", "-max-names", strconv.Itoa(cap))...)
	if code != exitLimit {
		t.Fatalf("first run: exit %d, stopped %q", code, rep.Stopped)
	}
	first := permuteNote(rep.Notes)
	if !strings.Contains(first, fmt.Sprintf("%d asked", cap-3)) {
		t.Fatalf("the stopped run asked %d variation names: %q", cap-3, first)
	}

	_, rep, code = runContract(t, "resume", "-db", "p.db", "-dns-rate", "0")
	if code != exitOK {
		t.Fatalf("resume: exit %d, stopped %q", code, rep.Stopped)
	}
	note := permuteNote(rep.Notes)
	if !strings.Contains(note, fmt.Sprintf("%d variation names to ask", len(all))) || !regexp.MustCompile(fmt.Sprintf(`; %d asked\b`, len(all))).MatchString(note) {
		t.Errorf("after the resume all %d variation names are asked: %q", len(all), note)
	}
	if strings.Contains(note, "not asked") || strings.Contains(note, "held out") {
		t.Errorf("nothing is left or held out: %q", note)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	twice := 0
	for _, n := range all {
		if z.byName[n] == 0 {
			t.Errorf("%s was never asked", n)
		}
		if z.byName[n] > 1 {
			twice++
		}
	}
	if twice > 0 {
		t.Errorf("%d variation names were asked more than once", twice)
	}
}

func permuteNote(notes []string) string {
	for _, n := range notes {
		if strings.HasPrefix(n, "-permute: ") {
			return n
		}
	}
	return ""
}

// With a scope that holds some variations out, the resumed note still adds
// up: the names asked over both runs and the names held out are the
// variation names to ask, and the held-out ones were asked by neither.
func TestResumeNoteAddsUpWithTheScopeHoldingNamesOut(t *testing.T) {
	t.Chdir(t.TempDir())
	z := &countingZone{
		a:      map[string]string{"api.example.org": "192.0.2.1", "dev.example.org": "192.0.2.2", "staging.example.org": "192.0.2.3"},
		byType: map[string]int{}, byName: map[string]int{},
	}
	resolver := serveCounting(t, z, 1)
	// Every third sibling name the variations make is denied; those under a
	// seed and the seeds are not, so the sources of the three stay in scope.
	all := brutecol.PermuteNames(permuteSeeds)
	var scopeArgs []string
	held := map[string]bool{}
	for i, n := range all {
		if i%3 == 0 && !slices.Contains(permuteSeeds, n) && strings.Count(n, ".") == 2 {
			scopeArgs = append(scopeArgs, "-deny", n)
			held[n] = true
		}
	}
	want := len(all) - len(held)
	if len(held) < 50 || want < len(all)/2 {
		t.Fatalf("%d of %d names held out: the fixture needs some held out and most asked", len(held), len(all))
	}
	args := permuteSubsArgs(t, resolver, append([]string{"-dns-rate", "0"}, scopeArgs...)...)
	_, rep, code := runContract(t, append(args, "-max-names", strconv.Itoa(want/2))...)
	if code != exitLimit {
		t.Fatalf("first run: exit %d, stopped %q, notes %q, error %q", code, rep.Stopped, rep.Notes, rep.Error)
	}
	_, rep, code = runContract(t, append([]string{"resume", "-db", "p.db", "-dns-rate", "0", "-max-names", "100000"}, scopeArgs...)...)
	if code != exitOK {
		t.Fatalf("resume: exit %d, stopped %q, notes %q", code, rep.Stopped, rep.Notes)
	}
	note := permuteNote(rep.Notes)
	if !strings.Contains(note, fmt.Sprintf("%d variation names to ask", len(all))) ||
		!regexp.MustCompile(fmt.Sprintf(`; %d asked, %d held out by the scope`, want, len(all)-want)).MatchString(note) || strings.Contains(note, "not asked") {
		t.Errorf("want %d asked and %d held out of %d: %q", want, len(all)-want, len(all), note)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, n := range all {
		if got := z.byName[n]; (!held[n] && got != 1) || (held[n] && got != 0) {
			t.Errorf("%s was asked %d times, held out: %v", n, got, held[n])
		}
	}
}
