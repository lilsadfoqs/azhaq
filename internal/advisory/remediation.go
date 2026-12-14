package advisory

import (
	"slices"
	"strings"
)

// Remediation holds the published fix and outstanding conditions of one match.
type Remediation struct {
	AffectedRange     string   `json:"affected_range"`
	FixedIn           *string  `json:"fixed_in,omitempty"`
	OpenPreconditions []string `json:"open_preconditions"`
}

// Remediation also reads leads saved before conditions had individual fields.
func (l Lead) Remediation(condition string) *Remediation {
	open := l.OpenPreconditions
	if len(open) == 0 {
		switch {
		case l.Precondition != "":
			open = []string{l.Precondition}
		case l.Settled != "":
			open = []string{}
		default:
			open = []string{"none stated in the record"}
		}
	}
	if condition != "" && condition != strings.Join(open, "; ") && !slices.Contains(open, condition) {
		if len(open) == 1 && open[0] == "none stated in the record" {
			open = nil
		}
		open = append(slices.Clone(open), condition)
	}
	return &Remediation{l.AffectedRange, l.FixedIn, open}
}

// Text is shared by the listener and report renderers.
func (r *Remediation) Text() string {
	if r == nil {
		return ""
	}
	var s string
	if r.AffectedRange != "" {
		s = "; range " + r.AffectedRange
	}
	// Older workspaces did not record a fix, even when one was published.
	if r.FixedIn != nil {
		fixed := *r.FixedIn
		if fixed == "" {
			fixed = "not specified"
		}
		s += "; fixed in " + fixed
	}
	if len(r.OpenPreconditions) > 0 {
		s += "; open preconditions: " + strings.Join(r.OpenPreconditions, "; ")
	}
	return s
}
