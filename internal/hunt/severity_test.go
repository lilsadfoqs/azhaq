package hunt

import (
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

func TestEveryVerificationAndAdvisoryLabelHasSeverityCeilings(t *testing.T) {
	labels := append(verify.Labels(), advisory.Labels()...)
	labels = append(labels, advisory.ConfidenceLabels()...)
	kinds := []string{verify.KindDefaultLogin, verify.KindUnauthenticatedBypass, verify.KindAdvisoryPrecond}
	for _, check := range verify.Checks() {
		kinds = append(kinds, check.Kind)
	}
	kinds = uniqueStrings(kinds)
	for _, label := range uniqueStrings(labels) {
		for _, kind := range kinds {
			ceiling, ok := SeverityCeiling(label, kind)
			if !ok {
				t.Errorf("no severity ceiling for label %q and check kind %q", label, kind)
				continue
			}
			if _, ok := severityRank[ceiling]; !ok {
				t.Errorf("unknown ceiling %q for label %q and check kind %q", ceiling, label, kind)
				continue
			}
			for severity := range severityRank {
				capped := CapSeverity(label, kind, severity)
				if severityRank[capped] > severityRank[ceiling] {
					t.Errorf("%s exceeds %s for label %q and check kind %q", capped, ceiling, label, kind)
				}
			}
		}
	}
}

func TestSeverityCeilingsBoundProofLevels(t *testing.T) {
	kinds := []string{verify.KindDefaultLogin, verify.KindUnauthenticatedBypass, verify.KindAdvisoryPrecond}
	for _, check := range verify.Checks() {
		kinds = append(kinds, check.Kind)
	}
	kinds = uniqueStrings(kinds)
	for label, maxSeverity := range map[string]string{
		verify.VersionOnly:       "medium",
		advisory.LabelAffected:   "medium",
		advisory.Claimed:         "medium",
		advisory.Inferred:        "medium",
		verify.Conditional:       "medium",
		advisory.Observed:        "low",
		advisory.WordVersionRead: "low",
	} {
		for _, kind := range kinds {
			ceiling, ok := SeverityCeiling(label, kind)
			if !ok {
				t.Errorf("no severity ceiling for %q and %q", label, kind)
				continue
			}
			if severityRank[ceiling] > severityRank[maxSeverity] {
				t.Errorf("%s ceiling for %q and %q exceeds %s", ceiling, label, kind, maxSeverity)
			}
		}
	}
	for _, tc := range []struct {
		label, kind, severity, want string
	}{
		{verify.Proved, verify.KindUnauthenticatedRead, "critical", "medium"},
		{verify.Proved, verify.KindDefaultLogin, "critical", "medium"},
		{verify.Proved, verify.KindUnauthenticatedBypass, "high", "medium"},
		{verify.VersionOnly, verify.KindAdvisoryPrecond, "critical", "medium"},
		{verify.Conditional, verify.KindAdvisoryPrecond, "high", "medium"},
		{advisory.Observed, verify.KindAdvisoryPrecond, "medium", "low"},
		{verify.Proved, verify.KindUnauthenticatedRead, "info", "info"},
		{verify.Proved, verify.KindUnauthenticatedRead, "unranked", "medium"},
		{"unrelated", verify.KindUnauthenticatedRead, "critical", "critical"},
	} {
		if got := CapSeverity(tc.label, tc.kind, tc.severity); got != tc.want {
			t.Errorf("CapSeverity(%q, %q, %q) = %q, want %q", tc.label, tc.kind, tc.severity, got, tc.want)
		}
	}
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
