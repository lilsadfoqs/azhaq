package main

import "testing"

// Every check of the regress section that runs a claims case is given the
// section's lab set: a case asks it whether its app is up.
func TestRegressClaimsCaseHasTheLabSet(t *testing.T) {
	labs := newLabSet()
	r := &regressRow{}
	c := r.saf03Claims(t.TempDir(), labs)
	if c.labs != labs {
		t.Fatal("the SAF-03 claims case has no lab set")
	}
}
