package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
)

func TestRunHelpCountsDefaultWebRequests(t *testing.T) {
	out, _, err := captureBoth(t, func() error { return run([]string{"run", "-h"}) })
	if exitCode(err) != exitOK {
		t.Fatal(err)
	}
	paths, products, exposures := len(pathscol.DefaultWordlist), productChecks(), exposureChecks()
	total := 2 + paths + products + exposures // page and favicon
	lines := strings.Split(out, "\n")
	if !hasLine(lines, fmt.Sprintf("about %d requests per web service", total), "azhaq plan", "before sending") {
		t.Errorf("run -h should give the default estimate of %d and point to azhaq plan", total)
	}
	if !hasLine(lines, "  -no-paths ", fmt.Sprintf("%d built-in paths", paths), fmt.Sprintf("%d product checks", products), fmt.Sprintf("%d exposure checks", exposures)) {
		t.Errorf("-no-paths should list %d built-in paths, %d product checks and %d exposure checks", paths, products, exposures)
	}
}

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
