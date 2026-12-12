package hunt

var severityRank = map[string]int{
	"info":     0,
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// severityCeilings bound a result by what its proof label and check kind
// establish. They are ceilings, not severity estimates.
var severityCeilings = map[string]map[string]string{
	"proved": {
		"unauthenticated-read":      "medium",
		"unauthenticated-handshake": "info",
		"advisory-precondition":     "medium",
		"default-login":             "medium",
		"unauthenticated-bypass":    "medium",
	},
	"handshake": {
		"unauthenticated-read":      "info",
		"unauthenticated-handshake": "info",
		"advisory-precondition":     "info",
		"default-login":             "info",
		"unauthenticated-bypass":    "info",
	},
	"version-read": {
		"unauthenticated-read":      "low",
		"unauthenticated-handshake": "low",
		"advisory-precondition":     "low",
		"default-login":             "low",
		"unauthenticated-bypass":    "low",
	},
	"version-only": {
		"unauthenticated-read":      "medium",
		"unauthenticated-handshake": "medium",
		"advisory-precondition":     "medium",
		"default-login":             "medium",
		"unauthenticated-bypass":    "medium",
	},
	"conditional": {
		"unauthenticated-read":      "medium",
		"unauthenticated-handshake": "medium",
		"advisory-precondition":     "medium",
		"default-login":             "medium",
		"unauthenticated-bypass":    "medium",
	},
	"observed": {
		"unauthenticated-read":      "low",
		"unauthenticated-handshake": "low",
		"advisory-precondition":     "low",
		"default-login":             "low",
		"unauthenticated-bypass":    "low",
	},
	"inferred": {
		"unauthenticated-read":      "medium",
		"unauthenticated-handshake": "medium",
		"advisory-precondition":     "medium",
		"default-login":             "medium",
		"unauthenticated-bypass":    "medium",
	},
	"claimed": {
		"unauthenticated-read":      "medium",
		"unauthenticated-handshake": "medium",
		"advisory-precondition":     "medium",
		"default-login":             "medium",
		"unauthenticated-bypass":    "medium",
	},
	"affected": {
		"unauthenticated-read":      "medium",
		"unauthenticated-handshake": "medium",
		"advisory-precondition":     "medium",
		"default-login":             "medium",
		"unauthenticated-bypass":    "medium",
	},
	"not affected": {
		"unauthenticated-read":      "info",
		"unauthenticated-handshake": "info",
		"advisory-precondition":     "info",
		"default-login":             "info",
		"unauthenticated-bypass":    "info",
	},
}

// SeverityCeiling returns the highest severity allowed for a label and check
// kind. The bool is false for records outside the proof-level policy.
func SeverityCeiling(label, kind string) (string, bool) {
	byKind, ok := severityCeilings[label]
	if !ok {
		return "", false
	}
	ceiling, ok := byKind[kind]
	return ceiling, ok
}

// CapSeverity applies the proof-level ceiling while preserving lower
// severities and unrelated records.
func CapSeverity(label, kind, severity string) string {
	ceiling, ok := SeverityCeiling(label, kind)
	if !ok {
		return severity
	}
	got, known := severityRank[severity]
	if !known {
		return severity
	}
	if got > severityRank[ceiling] {
		return ceiling
	}
	return severity
}
