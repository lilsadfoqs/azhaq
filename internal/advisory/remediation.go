package advisory

import "strings"

// Remediation holds the published fix and outstanding conditions of one match.
type Remediation struct {
	AffectedRange     string   `json:"affected_range"`
	FixedIn           string   `json:"fixed_in"`
	OpenPreconditions []string `json:"open_preconditions"`
}

// Remediation also reads leads saved before conditions had individual fields.
func (l Lead) Remediation() *Remediation {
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
	return &Remediation{l.AffectedRange, l.FixedIn, open}
}

// Text is shared by the listener and report renderers.
func (r *Remediation) Text() string {
	if r == nil {
		return ""
	}
	fixed := r.FixedIn
	if fixed == "" {
		fixed = "not specified"
	}
	var s string
	if r.AffectedRange != "" {
		s = "; range " + r.AffectedRange
	}
	s += "; fixed in " + fixed
	if len(r.OpenPreconditions) > 0 {
		s += "; open preconditions: " + strings.Join(r.OpenPreconditions, "; ")
	}
	return s
}
