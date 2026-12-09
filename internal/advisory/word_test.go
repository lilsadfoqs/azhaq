package advisory

import (
	"strings"
	"testing"
)

// The stored "affected" is "version-only" to a user, until a read makes it
// more; the words are the ones verify.AdvisoryResult gives the same lead.
func TestWordIsTheLabelAUserReads(t *testing.T) {
	for _, c := range []struct{ label, conf, want string }{
		{LabelAffected, "", "version-only"},
		{LabelAffected, Claimed, "version-only"},
		{LabelAffected, Observed, "version-read"},
		{LabelAffected, Inferred, "conditional"},
		{LabelConditional, "", "conditional"},
		{LabelConditional, Observed, "conditional"},
		{LabelNotAffected, "", "not affected"},
		{"proved", "", "proved"},
	} {
		if got := Word(c.label, c.conf); got != c.want {
			t.Errorf("Word(%q, %q) = %q, want %q", c.label, c.conf, got, c.want)
		}
	}
}

func TestTallyTellsTheLabelsAUserReads(t *testing.T) {
	leads := []Lead{{Host: "h", Port: 80, Advisories: []Ref{
		{ID: "CVE-1", Label: LabelAffected}, {ID: "CVE-2", Label: LabelAffected, Confidence: Observed},
		{ID: "CVE-3", Label: LabelConditional}, {ID: "CVE-4", Label: LabelNotAffected},
	}}}
	d := Distinct(leads)
	if got := d.WordsText(); got != "1 version-read, 1 version-only, 1 conditional, 1 not affected" {
		t.Errorf("words %q", got)
	}
	if d.ByLabel[LabelAffected] != 2 {
		t.Errorf("the stored labels are kept: %v", d.ByLabel)
	}
	l := Lead{Label: LabelAffected, Confidence: Observed, Product: "p", VersionSeen: "1", Target: "h:80", Host: "h", Port: 80}
	if line := l.Line(); !strings.Contains(line, " is version-read ") || strings.Contains(line, "affected") {
		t.Errorf("line %q", line)
	}
}
