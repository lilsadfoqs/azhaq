package main

import (
	"strings"
	"testing"
)

// Every command prints its page for -h and exits 0; resume, whose flags are the
// run's, too, and without -h it still asks for -db.
func TestEveryCommandPrintsItsPageForDashH(t *testing.T) {
	for _, c := range commands {
		if c.run == nil {
			continue
		}
		for _, h := range []string{"-h", "-help"} {
			out, errOut, err := captureBoth(t, func() error { return run([]string{c.name, h}) })
			if code := exitCode(err); code != exitOK {
				t.Errorf("azhaq %s %s: exit %d (%v)", c.name, h, code, err)
			}
			if strings.TrimSpace(out+errOut) == "" {
				t.Errorf("azhaq %s %s printed nothing", c.name, h)
			}
		}
	}
	_, errOut, err := captureBoth(t, func() error { return run([]string{"resume"}) })
	if exitCode(err) != exitUsage || !strings.Contains(err.Error()+errOut, "-db") {
		t.Errorf("azhaq resume with no -db: exit %d, %v", exitCode(err), err)
	}
	out, _, err := captureBoth(t, func() error { return run([]string{"resume", "-h"}) })
	if err != nil || !strings.Contains(out, "usage: azhaq resume") {
		t.Errorf("azhaq resume -h: %v, %q", err, out)
	}
}
