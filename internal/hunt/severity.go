package hunt

// The highest severity a row may carry, by its proof label and, where the kind
// of check changes what one answer shows, by its kind. A severity ranks how
// directly the read shows the fact; it is not a CVSS score, and a row never
// ranks above what its proof shows: one request that proved access proved
// access and nothing more.
//
// Every place that prints a severity takes it through Cap.

var severityOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// anyKind is the ceiling of a label for a kind the label has no row for.
const anyKind = "*"

// ceilings are by label, then kind. An unlisted kind has its label's anyKind
// row, so a new kind starts at the label's ceiling until it is listed.
var ceilings = map[string]map[string]string{
	// proved: an answer compared with a control. A kind that no row names is
	// medium: raising it is a decision made here. observed takes these rows too
	// (see init): each rates what the answer shows, compared or not.
	"proved": {
		anyKind:                     "medium",
		"default-login":             "critical", // a published pair signed in, against two controls
		"unauthenticated-bypass":    "high",     // a gated resource answered with no credential
		"cross-role-access":         "high",
		"takeover":                  "high",
		"secret":                    "high",
		"exposed-file":              "critical", // the template's own severity
		"exposed-panel":             "medium",
		"unauthenticated-read":      "medium", // one read with no credential: access, nothing more
		"advisory-precondition":     "medium",
		"sql-error":                 "medium",
		"debug-page":                "medium",
		"directory-listing":         "low",
		"error-disclosure":          "low",
		"api-description":           "low",
		"graphql-schema":            "low",
		"unauthenticated-handshake": "info",
	},
	"handshake":            {anyKind: "info"}, // the service opened its protocol; no data was read
	"version-read":         {anyKind: "medium"},
	"version-only":         {anyKind: "medium"},
	"conditional":          {anyKind: "medium"},
	"named":                {anyKind: "info"}, // no advisory was matched: it says what is there
	"observed":             {anyKind: "low"},  // and each row of proved (see init)
	"observed-dangling":    {anyKind: "low"},
	"observed-certificate": {anyKind: "low"},
	"lead":                 {anyKind: "info"},
	"candidate":            {anyKind: "info"},
}

// One answer, compared with nothing (observed), shows as much of its kind as
// it did with a control beside it, so it is not ranked lower for lacking one.
func init() {
	for kind, sev := range ceilings["proved"] {
		if kind != anyKind {
			ceilings["observed"][kind] = sev
		}
	}
}

// Ceiling is the highest severity a row with this label and kind may carry;
// ok is false for a label the table does not know.
func Ceiling(label, kind string) (sev string, ok bool) {
	byKind, ok := ceilings[label]
	if !ok {
		return "", false
	}
	if sev, ok := byKind[kind]; ok {
		return sev, true
	}
	return byKind[anyKind], true
}

// Cap is sev, lowered to the ceiling of its label and kind. A label the table
// does not know, and a severity it does not rank, are left as they are.
func Cap(label, kind, sev string) string {
	max, ok := Ceiling(label, kind)
	if !ok {
		return sev
	}
	if r, known := severityOrder[sev]; known && r > severityOrder[max] {
		return max
	}
	return sev
}

// CapSecret is the severity of a secret a script carried, through the table:
// a secret of a known format is an observed finding, a guess from a name a lead.
func CapSecret(known bool, sev string) string {
	label := "lead"
	if known {
		label = "observed"
	}
	return Cap(label, "secret", sev)
}

// Above says sev is higher than the ceiling of its label and kind.
func Above(label, kind, sev string) bool {
	max, ok := Ceiling(label, kind)
	if !ok {
		return false
	}
	return severityOrder[sev] > severityOrder[max]
}

// Labels are every label the table has a row for.
func Labels() []string {
	var out []string
	for l := range ceilings {
		out = append(out, l)
	}
	return out
}

// NotTested says what a row whose proof is one read left untested, "" for a
// row compared with a control (proved). It is printed with the row, so the severity is not
// read as more than the read shows.
func NotTested(label, kind string) string {
	switch label {
	case "handshake":
		return "any read: the service only answered its protocol's opening"
	case "version-read":
		return "whether the flaw is present: the read re-stated the version and nothing else"
	case "version-only":
		return "anything but the version: no read settled more"
	case "conditional":
		return "the precondition the advisory names: the read did not show it"
	case "observed":
		if kind == "unauthenticated-read" || kind == "advisory-precondition" {
			return "what the data holds, and whether a command or a write is accepted: one read was made"
		}
		return "any comparison: one answer was seen"
	}
	return ""
}
