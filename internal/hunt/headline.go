package hunt

import "github.com/lilsadfoqs/azhaq/internal/proof"

// The default list of hunt, and what a run's summary says of it: the rows a
// reader takes first, few enough to read in one sitting.
const (
	HeadlineMax         = 49 // rows the headline holds at most
	HeadlineVersionOnly = 19 // of them, identifications whose advisory rests on the version alone
	HeadlineLeads       = 25 // the other leads fill the list up to this many rows
)

// VersionOnlyAdvisory says the row is an identification whose top advisory
// rests on the version alone: nothing else was checked.
func (r Row) VersionOnlyAdvisory() bool {
	return r.Tier == proof.TierIdentification && r.Ident != nil && r.Ident.Label == "version-only" && r.Ident.AdvisoryID != ""
}

// headed says the row is in the headline whatever its weight: a finding, a
// lead whose name an outsider can register, or what the run named on a
// listener.
func (r Row) headed() bool {
	return r.Tier == proof.TierFinding || r.Tier == proof.TierIdentification || r.claimable
}

// Headline splits ranked rows into the default list and the rest, each in
// rank order and with its ranks kept. The list holds every finding, every
// lead whose name an outsider can register and every identification:
// HeadlineMax rows at most, HeadlineVersionOnly version-only advisory
// candidates at most. When that is fewer than HeadlineLeads rows the best
// other leads fill it up to there.
func Headline(rows []Row) (list, rest []Row) {
	keep := make([]bool, len(rows))
	n, versionOnly := 0, 0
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
	case r.Tier == proof.TierIdentification && r.Ident != nil && r.Ident.Label != "":
		return "identification, " + r.Ident.Label
	case r.Tier == proof.TierIdentification:
		return "identification"
	case len(r.Reasons) > 0:
		return r.Reasons[0].Signal
	}
	return r.Tier
}
