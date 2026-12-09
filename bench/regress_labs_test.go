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

// PRB-13 counts a hit azhaq holds back by default as state-changing on
// neither side, as the fuzz section does: /restore is one.
func TestRegressDirsHoldsBackWhatAzhaqHolds(t *testing.T) {
	if !heldBack("http://127.0.0.1:3001/restore") {
		t.Fatal("/restore is not held back by the rule the bench reads")
	}
	if heldBack("http://127.0.0.1:3001/ftp") {
		t.Fatal("/ftp is held back")
	}
}
