package hunt

import (
	"strconv"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// The default list of hunt, and what a run's summary says of it: the rows a
// reader takes first, few enough to read in one sitting.
const (
	HeadlineMax         = 49 // rows the headline holds at most
	HeadlineVersionOnly = 19 // of them, identifications whose advisory rests on the version alone
	HeadlineLeads       = 25 // the other rows fill the list up to this many rows
)

// VersionOnlyAdvisory says the row is an identification whose top advisory
// rests on the version alone: nothing else was checked.
func (r Row) VersionOnlyAdvisory() bool {
	return r.Tier == proof.TierIdentification && r.Ident != nil && r.Label == "version-only" && r.AdvisoryID != ""
}

// advised says the row is a listener the run named with an advisory for what
// it named.
func (r Row) advised() bool {
	return r.Tier == proof.TierIdentification && r.Ident != nil && r.AdvisoryID != ""
}

// iconLead says the row is a product only an icon named on a listener
// (Lead.row).
func (r Row) iconLead() bool {
	return r.Tier == proof.TierLead && r.Ident == nil && r.Type == "Service" && len(r.Reasons) > 0 && r.Reasons[0].Signal == "favicon"
}

// headed says the row is in the headline whatever its weight: a finding, a
// lead whose name an outsider can register, or a listener named with an
// advisory. A product named with no advisory says what is there, not what
// to read first: it comes after them, a listener's first one before the rest.
func (r Row) headed() bool {
	return r.Tier == proof.TierFinding || r.claimable || r.advised()
}

// Headline splits ranked rows into the default list and the rest, each in
// rank order and with its ranks kept. The list holds every finding, every
// lead whose name an outsider can register and every identification with an
// advisory: HeadlineMax rows at most, HeadlineVersionOnly version-only
// advisory candidates at most. A listener it names no product of then gets
// one row: an identification, else the lead of its icon; the other products
// the run named follow while there is room. When that is fewer than
// HeadlineLeads rows the best other rows fill it up to there.
func Headline(rows []Row) (list, rest []Row) {
	keep := make([]bool, len(rows))
	n, versionOnly := 0, 0
	named := listeners{}
	for i, r := range rows {
		if n == HeadlineMax {
			break
		}
		if !r.headed() {
			continue
		}
		if r.VersionOnlyAdvisory() {
			if versionOnly == HeadlineVersionOnly {
				continue
			}
			versionOnly++
		}
		keep[i] = true
		n++
		named.add(r)
	}
	// One identification for each listener the list names no product of: its
	// best one with no advisory (the advised ones are in, or past their limit),
	// so every service the run named is in the list once.
	for i, r := range rows {
		if n == HeadlineMax {
			break
		}
		if keep[i] || r.Tier != proof.TierIdentification || r.advised() || r.Ident == nil || r.Product == "" || named.has(r) {
			continue
		}
		keep[i] = true
		n++
		named.add(r)
	}
	// And one icon lead for each listener the list still names no product of:
	// the icon is then the only name the run has for it.
	for i, r := range rows {
		if n == HeadlineMax {
			break
		}
		if keep[i] || !r.iconLead() || named.has(r) {
			continue
		}
		keep[i] = true
		n++
		named.add(r)
	}
	// Then the other products the run named, a listener's second one too: the
	// list says what is on each listener while it has room.
	for i, r := range rows {
		if n == HeadlineMax {
			break
		}
		if keep[i] || r.Tier != proof.TierIdentification || r.advised() || r.Ident == nil || r.Product == "" {
			continue
		}
		keep[i] = true
		n++
	}
	for i, r := range rows {
		if n >= HeadlineLeads {
			break
		}
		if !keep[i] && !r.headed() {
			keep[i] = true
			n++
		}
	}
	for i, r := range rows {
		if keep[i] {
			list = append(list, r)
		} else {
			rest = append(rest, r)
		}
	}
	return list, rest
}

// RestLabel names a row left out of a list by what it is: an identification
// by its label, any other row by its heaviest signal.
func (r Row) RestLabel() string {
	switch {
	case r.Tier == proof.TierIdentification && r.Ident != nil && r.Label != "":
		return "identification, " + r.Label
	case r.Tier == proof.TierIdentification:
		return "identification"
	case len(r.Reasons) > 0:
		return r.Reasons[0].Signal
	}
	return r.Tier
}

// listeners are the services (host and port, under each name they were named
// by) the list holds a product of.
type listeners map[string]bool

func (l listeners) keys(r Row) []string {
	if r.iconLead() {
		return []string{strings.ToLower(r.Key)} // Lead.row: the key is the listener
	}
	if r.Ident == nil || r.Product == "" {
		return nil
	}
	port := ":" + strconv.Itoa(r.Port)
	out := []string{strings.ToLower(r.Host) + port}
	for _, h := range r.Also {
		out = append(out, strings.ToLower(h)+port)
	}
	return out
}

func (l listeners) add(r Row) {
	for _, k := range l.keys(r) {
		l[k] = true
	}
}

func (l listeners) has(r Row) bool {
	for _, k := range l.keys(r) {
		if l[k] {
			return true
		}
	}
	return false
}
