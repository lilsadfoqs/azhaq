package hunt

import (
	"fmt"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/proof"
)

func headRows(findings, claimable, versionOnly, named, leads int) []Row {
	var rows []Row
	add := func(r Row) {
		r.Rank = len(rows) + 1
		r.Key = fmt.Sprintf("row-%d", r.Rank)
		rows = append(rows, r)
	}
	for i := 0; i < findings; i++ {
		add(Row{Tier: proof.TierFinding, Reasons: []Reason{{Signal: "listing"}}})
	}
	for i := 0; i < claimable; i++ {
		add(Row{Tier: proof.TierLead, claimable: true, Reasons: []Reason{{Signal: "dangling-dns"}}})
	}
	for i := 0; i < versionOnly; i++ {
		add(Row{Tier: proof.TierIdentification, Ident: &Ident{Label: "version-only", Version: "1.0", AdvisoryID: "CVE-2020-0001"}})
	}
	for i := 0; i < named; i++ {
		add(Row{Tier: proof.TierIdentification, Ident: &Ident{Label: "version-only"}})
	}
	for i := 0; i < leads; i++ {
		add(Row{Tier: proof.TierLead, Reasons: []Reason{{Signal: "object-id"}}})
	}
	return rows
}

// The default list holds every finding, every name an outsider can register
// and every identification with an advisory, and no other row once it has 25:
// a product named with no advisory is left out with the leads.
func TestHeadlineHoldsFindingsClaimableNamesAndIdentificationsWithAnAdvisory(t *testing.T) {
	rows := headRows(21, 2, 7, 9, 414) // the shape of a multi-host range
	list, rest := Headline(rows)
	if len(list) != 30 || len(rest) != 9+414 {
		t.Fatalf("list %d, rest %d, want 30 and 423", len(list), len(rest))
	}
	for i, r := range list {
		if r.Rank != i+1 || !r.headed() {
			t.Fatalf("row %d of the list: rank %d, tier %s", i, r.Rank, r.Tier)
		}
	}
	named := 0
	for _, r := range rest {
		if r.headed() {
			t.Fatalf("left out: rank %d, tier %s", r.Rank, r.Tier)
		}
		if r.Tier == proof.TierIdentification {
			named++
		}
	}
	if named != 9 {
		t.Errorf("%d identifications with no advisory are left out, want 9", named)
	}
}

// A short headline is filled with the best other rows up to 25, as the list
// always was: an identification with no advisory first, by its rank, then
// the leads.
func TestHeadlineFillsWithTheBestOtherRowsUpTo25(t *testing.T) {
	list, rest := Headline(headRows(3, 0, 2, 1, 100))
	if len(list) != HeadlineLeads || len(rest) != 81 {
		t.Fatalf("list %d, rest %d, want 25 and 81", len(list), len(rest))
	}
	if list[5].Rank != 6 || list[5].Tier != proof.TierIdentification || list[5].advised() || list[24].Rank != 25 || list[24].Tier != proof.TierLead {
		t.Errorf("the fill is the next rows in rank order: %+v … %+v", list[5], list[24])
	}
	// Fewer rows than 25: all of them, nothing left out.
	if list, rest := Headline(headRows(1, 0, 0, 0, 4)); len(list) != 5 || len(rest) != 0 {
		t.Errorf("a small workspace: list %d, rest %d", len(list), len(rest))
	}
}

// The headline is fewer than 50 rows and holds fewer than 20 version-only
// advisory candidates, whatever the workspace holds; the rows past either
// limit are left out, not the rows after them.
func TestHeadlineStaysUnder50RowsAnd20VersionOnlyCandidates(t *testing.T) {
	// 30 version-only candidates: 19 are kept; the list has its 25 rows, so nothing fills it.
	list, rest := Headline(headRows(5, 1, 30, 9, 50))
	vo := 0
	for _, r := range list {
		if r.VersionOnlyAdvisory() {
			vo++
		}
	}
	if vo != HeadlineVersionOnly || len(list) != 5+1+19 || len(rest) != 11+9+50 {
		t.Fatalf("version-only %d, list %d, rest %d; want 19, 25 and 70", vo, len(list), len(rest))
	}
	if rest[0].Rank != 5+1+19+1 || !rest[0].VersionOnlyAdvisory() {
		t.Errorf("the first row left out is the 20th version-only candidate: %+v", rest[0])
	}
	// 80 findings: the first 49, in rank order.
	list, rest = Headline(headRows(80, 2, 10, 10, 10))
	if len(list) != HeadlineMax || list[48].Rank != 49 || len(rest) != 63 {
		t.Fatalf("list %d (last rank %d), rest %d; want 49, 49 and 63", len(list), list[len(list)-1].Rank, len(rest))
	}
}

// A row left out is counted under what it is.
func TestRestLabel(t *testing.T) {
	for _, c := range []struct {
		r    Row
		want string
	}{
		{Row{Tier: proof.TierLead, Reasons: []Reason{{Signal: "object-id"}, {Signal: "input"}}}, "object-id"},
		{Row{Tier: proof.TierIdentification, Ident: &Ident{Label: "version-only", AdvisoryID: "CVE-2020-0001"}}, "identification, version-only"},
		{Row{Tier: proof.TierIdentification, Ident: &Ident{Label: "version-only"}}, "identification, no advisory"},
		{Row{Tier: proof.TierIdentification, Ident: &Ident{}}, "identification, no advisory"},
		{Row{Tier: proof.TierIdentification}, "identification, no advisory"},
		{Row{Tier: proof.TierFinding, Reasons: []Reason{{Signal: "listing"}}}, "listing"},
	} {
		if got := c.r.RestLabel(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}
