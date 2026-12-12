package hunt

import (
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

func TestEveryVerificationAndAdvisoryLabelHasSeverityCeilings(t *testing.T) {
	labels := []string{verify.Proved, verify.Handshake, verify.VersionRead, verify.VersionOnly, verify.Conditional,
		advisory.Observed, advisory.Inferred, advisory.Claimed, advisory.LabelAffected, advisory.LabelConditional, advisory.LabelNotAffected}
	kinds := []string{verify.KindDefaultLogin, verify.KindUnauthenticatedBypass, verify.KindAdvisoryPrecond}
	for _, check := range verify.Checks() {
		kinds = append(kinds, check.Kind)
	}
	kinds = uniqueStrings(kinds)
	for _, label := range labels {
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
