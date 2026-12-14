package main

import (
	"strings"
	"testing"
)

func TestBudgetRefusalPreservesZeroSpend(t *testing.T) {
	var c costReport
	c.markRefused([]string{"azhaq-ports", "azhaq-ports"})
	if len(c.Stages) != 1 || !c.Stages[0].BudgetRefused || c.Stages[0].Actual.contacts() != 0 {
		t.Fatalf("unexpected stages: %+v", c.Stages)
	}
	if got := strings.Join(c.lines(), " "); !strings.Contains(got, "request budget exhausted") {
		t.Fatal(got)
	}
}
