package main

import (
	"strings"
	"testing"
)

// A collector is described by whom it asks: the prefix's arithmetic asks
// nothing, a reverse lookup asks the run's resolvers, and no collector of an
// address range with -sources none is said to ask a third party.
func TestPlanSaysWhomEachCollectorAsks(t *testing.T) {
	out, _, err := captureBoth(t, func() error {
		return cmdPlan([]string{"-cidr", "127.0.0.0/24", "-allow", "127.0.0.0/24", "-sources", "none", "-json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"azhaq-prefix":"asks nothing, arithmetic only"`) {
		t.Errorf("azhaq-prefix is not described as asking nothing: %s", out)
	}
	if strings.Contains(out, "third parties") {
		t.Errorf("a collector of an address range with -sources none is said to ask a third party: %s", out)
	}
}
