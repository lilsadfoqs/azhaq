package advisory

import (
	"fmt"
	"sort"
	"strings"
)

// Ref is one advisory of a service's lead: what a reader needs to find it
// again and to tell it from the others.
type Ref struct {
	ID                string   `json:"id"`
	URL               string   `json:"url"`
	Label             string   `json:"label"`
	FixedIn           *string  `json:"fixed_in,omitempty"`
	OpenPreconditions []string `json:"open_preconditions,omitempty"`
	Range             string   `json:"range,omitempty"`
	KEV               bool     `json:"kev,omitempty"`
	CVSS              float64  `json:"cvss,omitempty"`
	Index             bool     `json:"index,omitempty"` // it came from the built-in index
	Precondition      string   `json:"precondition,omitempty"`
	Needs             []string `json:"needs,omitempty"`      // the protocols and features its text states that the run did not settle
	Settled           string   `json:"settled,omitempty"`    // what the run observed that settles one of them
	Component         string   `json:"component,omitempty"`  // what the record's own CNA names as affected, when it is not the product
	CPE               string   `json:"cpe,omitempty"`        // the NVD product the record is of, when the product's name is the name of more than one
	Confidence        string   `json:"confidence,omitempty"` // when a confirmation ran
	ConfirmReq        string   `json:"confirm_request,omitempty"`
	Read              string   `json:"read,omitempty"` // what the read said of this advisory, when it differs from the lead's
}

func applies(label string) bool { return label != LabelNotAffected }

// Group makes one lead of each listener (address and port), product and
// version out of the leads of its advisories; a name and its address are one
// listener. An advisory id counts once in a lead, as its strongest label.
// The lead's own fields are those of its top advisory, and Advisories lists
// them all: the ones that apply first, those whose record names the product
// before those whose record names another (Component), affected before
// conditional (a conditional one waits on something the run did not see),
// CISA KEV before the rest, the higher score first, then by id. Counts, KEVCount and MaxCVSS summarise the list.
func Group(leads []Lead) []Lead {
	type key struct{ listener, product, version string }
	at := map[key]int{}
	var members [][]Lead
	for _, l := range leads {
		k := key{l.Listener(), identity(l.Product), l.VersionSeen}
		i, ok := at[k]
		if !ok {
			i = len(members)
			at[k] = i
			members = append(members, nil)
		}
		members[i] = append(members[i], l)
	}
	var out []Lead
	for _, ms := range members {
		ms = oneOfEachID(ms)
		sort.SliceStable(ms, func(i, j int) bool {
			a, b := ms[i], ms[j]
			if applies(a.Label) != applies(b.Label) {
				return applies(a.Label)
			}
			if (a.Component != "") != (b.Component != "") {
				return a.Component == ""
			}
			// A match with a condition open ranks below one with none, whatever
			// either scores.
			if ra, rb := labelRank(a.Label), labelRank(b.Label); ra != rb {
				return ra < rb
			}
			if a.KEV != b.KEV {
				return a.KEV
			}
			if a.CVSS != b.CVSS {
				return a.CVSS > b.CVSS
			}
			return a.AdvisoryID < b.AdvisoryID
		})
		g := ms[0]
		g.Counts = map[string]int{}
		g.Advisories = nil
		g.KEVCount, g.MaxCVSS = 0, 0
		for _, m := range ms {
			g.Counts[m.Label]++
			ref := Ref{ID: m.AdvisoryID, URL: m.URL, Label: m.Label, Range: m.AffectedRange, FixedIn: m.FixedIn, OpenPreconditions: m.OpenPreconditions, KEV: m.KEV, CVSS: m.CVSS, Precondition: m.Precondition, Needs: m.Needs, Settled: m.Settled, Component: m.Component, CPE: m.CPE}
			if m.Source != "" {
				ref.Index = true
				g.IndexLabel = m.Source
			}
			g.Advisories = append(g.Advisories, ref)
			if applies(m.Label) {
				if m.KEV {
					g.KEVCount++
				}
				if m.CVSS > g.MaxCVSS {
					g.MaxCVSS = m.CVSS
				}
			}
		}
		out = append(out, g)
	}
	sortLeadsByTarget(out)
	return out
}

// stronger says lead a says more of an advisory than b: a label that applies
// more, or the same label under a name the record gives the product itself.
func stronger(a, b Lead) bool {
	if ra, rb := labelRank(a.Label), labelRank(b.Label); ra != rb {
		return ra < rb
	}
	return a.Component == "" && b.Component != ""
}

// oneOfEachID keeps the strongest lead of each advisory id: a record that
// names the product twice, or a record of yours and the index's, is one
// advisory on the listener.
func oneOfEachID(ms []Lead) []Lead {
	at := map[string]int{}
	var out []Lead
	for _, m := range ms {
		i, ok := at[m.AdvisoryID]
		if !ok || m.AdvisoryID == "" {
			at[m.AdvisoryID] = len(out)
			out = append(out, m)
			continue
		}
		if stronger(m, out[i]) {
			out[i] = m
		}
	}
	return out
}

// Tally is the distinct advisories of a set of leads: an advisory id counts
// once on a listener however many leads (products, records) name it, as its
// strongest label and, with a confirmation, its strongest confidence.
type Tally struct {
	Advisories int
	ByLabel    map[string]int // by stored label
	ByWord     map[string]int // by the label a user reads (Word), as report -findings counts them
	KEV        int            // of those that apply, how many CISA lists as exploited
	ByConf     map[string]int
}

// Distinct counts the advisories of leads by listener and id.
func Distinct(leads []Lead) Tally {
	type adv struct {
		label, conf string
		kev         bool
	}
	seen := map[string]*adv{}
	var order []string
	confRank := func(c string) int {
		switch c {
		case Observed:
			return 3
		case Inferred:
			return 2
		case Claimed:
			return 1
		}
		return 0
	}
	for _, l := range leads {
		for _, r := range l.Advisories {
			k := l.Listener() + "|" + r.ID
			a, ok := seen[k]
			if !ok {
				a = &adv{label: r.Label}
				seen[k] = a
				order = append(order, k)
			}
			if labelRank(r.Label) < labelRank(a.label) {
				a.label = r.Label
			}
			if confRank(r.Confidence) > confRank(a.conf) {
				a.conf = r.Confidence
			}
			a.kev = a.kev || r.KEV
		}
	}
	t := Tally{ByLabel: map[string]int{}, ByWord: map[string]int{}, ByConf: map[string]int{}}
	for _, k := range order {
		a := seen[k]
		t.Advisories++
		t.ByLabel[a.label]++
		t.ByWord[Word(a.label, a.conf)]++
		if a.conf != "" {
			t.ByConf[a.conf]++
		}
		if applies(a.label) && a.kev {
			t.KEV++
		}
	}
	return t
}

// WordsText tells the tally as "3 version-only, 1 conditional, 0 not
// affected": a user's labels, version-read only when a read made one.
func (t Tally) WordsText() string {
	order := []string{WordVersionOnly, LabelConditional, LabelNotAffected}
	if t.ByWord[WordVersionRead] > 0 {
		order = append([]string{WordVersionRead}, order...)
	}
	var parts []string
	for _, w := range order {
		parts = append(parts, fmt.Sprintf("%d %s", t.ByWord[w], w))
	}
	return strings.Join(parts, ", ")
}

func sortLeadsByTarget(out []Lead) {
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].Product != out[j].Product {
			return out[i].Product < out[j].Product
		}
		return out[i].VersionSeen < out[j].VersionSeen
	})
}

// Expand is the advisories of a service's lead as one lead each, as
// Match made them: for the findings, which list every advisory.
func (l Lead) Expand() []Lead {
	if len(l.Advisories) == 0 {
		return []Lead{l}
	}
	out := make([]Lead, 0, len(l.Advisories))
	for i, r := range l.Advisories {
		e := l
		e.Counts, e.Advisories, e.KEVCount, e.MaxCVSS, e.IndexLabel = nil, nil, 0, 0, ""
		e.AdvisoryID, e.URL, e.Label, e.AffectedRange, e.KEV, e.CVSS = r.ID, r.URL, r.Label, r.Range, r.KEV, r.CVSS
		e.Precondition, e.Confidence, e.ConfirmReq, e.Source, e.Component = r.Precondition, r.Confidence, r.ConfirmReq, "", r.Component
		e.Needs, e.Settled, e.CPE = r.Needs, r.Settled, r.CPE
		e.FixedIn, e.OpenPreconditions = r.FixedIn, r.OpenPreconditions
		if r.Index {
			e.Source = l.IndexLabel
		}
		if i > 0 {
			// What the lead says was read stands for the advisories that say nothing else.
			e.Read = r.Read
			if e.Read == "" && r.Confidence != "" {
				e.Read = l.Read
			}
		}
		out = append(out, e)
	}
	return out
}

// TopAdvisories is how many advisories of a listener and product a summary
// names (in the order Group ranks them) before it counts the rest by label.
// The records, the JSON rows and the JSON Lines keep every one.
const TopAdvisories = 3

// advisoryLabels are the labels of a lead's advisories, in the order they
// are told.
var advisoryLabels = []string{LabelAffected, LabelConditional, LabelNotAffected}

// CountLabels tells counts as "30 version-only, 8 conditional, 3 not affected":
// the labels in order, as a user reads them (Word), the ones with none left out.
func CountLabels(counts map[string]int, order []string) string {
	var parts []string
	for _, lb := range order {
		if n := counts[lb]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, Word(lb, "")))
		}
	}
	return strings.Join(parts, ", ")
}

// Fold is a lead's advisories as a summary shows them: the first n that
// apply (the list is ranked already), and how many others there are, told by
// label ("30 version-only, 8 conditional, 3 not affected").
func (l Lead) Fold(n int) (top []Ref, more int, rest string) {
	counts := map[string]int{}
	for _, r := range l.Advisories {
		if len(top) < n && applies(r.Label) {
			top = append(top, r)
			continue
		}
		counts[r.Label]++
		more++
	}
	return top, more, CountLabels(counts, advisoryLabels)
}

// LabelTag is a label as a summary tags it: a conditional one names the
// protocols and features it waits on ("conditional: needs HTTP/2, mod_rewrite").
func LabelTag(label string, needs []string) string {
	if label != LabelConditional || len(needs) == 0 {
		return label
	}
	return label + ": needs " + strings.Join(needs, ", ")
}

// Tags are what a summary says of a ref beside its id: its label, CISA KEV
// and its score.
func (r Ref) Tags() string {
	t := []string{LabelTag(Word(r.Label, r.Confidence), r.Needs)}
	if r.KEV {
		t = append(t, "KEV")
	}
	if r.CVSS > 0 {
		t = append(t, fmt.Sprintf("CVSS %.1f", r.CVSS))
	}
	return strings.Join(t, ", ")
}

// CountsText is the labels of a lead's advisories as a phrase: "90
// version-only, 2 conditional, 3 not affected (12 on KEV; highest CVSS 9.8)".
func (l Lead) CountsText() string {
	s := CountLabels(l.Counts, advisoryLabels)
	if s == "" {
		s = "no advisory"
	}
	var extra []string
	if l.KEVCount > 0 {
		extra = append(extra, fmt.Sprintf("%d on KEV", l.KEVCount))
	}
	if l.MaxCVSS > 0 {
		extra = append(extra, fmt.Sprintf("highest CVSS %.1f", l.MaxCVSS))
	}
	if len(extra) > 0 {
		s += " (" + strings.Join(extra, "; ") + ")"
	}
	return s
}

// Brief is a lead as the short line of the run's observations:
// "Apache httpd 2.4.49: 90 version-only (12 on KEV; highest CVSS 9.8), top
// CVE-2021-41773 (KEV, 9.8)".
func (l Lead) Brief() string {
	s := fmt.Sprintf("%s %s: %s, top %s", l.Product, l.VersionSeen, l.CountsText(), l.AdvisoryID)
	var tags []string
	if l.KEV {
		tags = append(tags, "KEV")
	}
	if l.CVSS > 0 {
		tags = append(tags, fmt.Sprintf("%.1f", l.CVSS))
	}
	if len(tags) > 0 {
		s += " (" + strings.Join(tags, ", ") + ")"
	}
	return s
}

// IDs is the advisory ids of a lead, the first max of them, and how many
// more there are: "CVE-A, CVE-B and 88 more". max <= 0 lists all.
func (l Lead) IDs(max int) string {
	var ids []string
	for _, r := range l.Advisories {
		ids = append(ids, r.ID)
	}
	if len(ids) == 0 {
		ids = []string{l.AdvisoryID}
	}
	return CollapseIDs(ids, max)
}

// CollapseIDs lists the first max ids and says how many more there are.
func CollapseIDs(ids []string, max int) string {
	if max <= 0 || len(ids) <= max {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:max], ", "), len(ids)-max)
}
