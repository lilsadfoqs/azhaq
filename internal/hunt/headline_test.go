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
		add(Row{Tier: proof.TierIdentification, Ident: &Ident{Host: "127.0.0.1", Port: 9000 + i, Product: fmt.Sprintf("product-%d", i), Label: "named"}})
	}
	for i := 0; i < leads; i++ {
		add(Row{Tier: proof.TierLead, Reasons: []Reason{{Signal: "object-id"}}})
	}
	return rows
}

// The default list holds every finding, every name an outsider can register
// and every identification, with an advisory or not, and no lead beside them
// once it has 25 rows.
func TestHeadlineHoldsFindingsClaimableNamesAndIdentifications(t *testing.T) {
	rows := headRows(21, 2, 7, 9, 414) // the shape of a multi-host range
	list, rest := Headline(rows)
	if len(list) != 39 || len(rest) != 414 {
		t.Fatalf("list %d, rest %d, want 39 and 414", len(list), len(rest))
	}
	for i, r := range list {
		if r.Rank != i+1 || !r.headed() && r.Tier != proof.TierIdentification {
			t.Fatalf("row %d of the list: rank %d, tier %s", i, r.Rank, r.Tier)
		}
	}
	for _, r := range rest {
		if r.headed() || r.Tier == proof.TierIdentification {
			t.Fatalf("left out: rank %d, tier %s", r.Rank, r.Tier)
		}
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
	// 30 version-only candidates: 19 are kept, and the 9 products named with no advisory follow;
	// the list has its 25 rows, so no lead fills it.
	list, rest := Headline(headRows(5, 1, 30, 9, 50))
	vo := 0
	for _, r := range list {
		if r.VersionOnlyAdvisory() {
			vo++
		}
	}
	if vo != HeadlineVersionOnly || len(list) != 5+1+19+9 || len(rest) != 11+50 {
		t.Fatalf("version-only %d, list %d, rest %d; want 19, 34 and 61", vo, len(list), len(rest))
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
		{Row{Tier: proof.TierIdentification, Ident: &Ident{Label: "named"}}, "identification, named"},
		{Row{Tier: proof.TierIdentification, Ident: &Ident{}}, "identification"},
		{Row{Tier: proof.TierIdentification}, "identification"},
		{Row{Tier: proof.TierFinding, Reasons: []Reason{{Signal: "listing"}}}, "listing"},
	} {
		if got := c.r.RestLabel(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}

// A listener the list names no product of gets one row: its best
// identification, with no advisory. A listener an advised row already names,
// under its address or under a name of it, gets none, and neither does a
// second product of one listener.
func TestHeadlineNamesEachListenerOnce(t *testing.T) {
	id := func(host string, port int, product, adv string, also ...string) Row {
		return Row{Tier: proof.TierIdentification, Ident: &Ident{Host: host, Port: port, Product: product, AdvisoryID: adv, Label: "version-only", Also: also}}
	}
	var rows []Row
	add := func(r Row) {
		r.Rank = len(rows) + 1
		r.Key = fmt.Sprintf("row-%d", r.Rank)
		rows = append(rows, r)
	}
	add(id("127.0.0.1", 8080, "Jenkins", "CVE-2024-0001", "ci.example.com")) // 1: advised
	for i := 0; i < 30; i++ {
		add(Row{Tier: proof.TierLead, Reasons: []Reason{{Signal: "object-id"}}}) // 2..31
	}
	add(id("ci.example.com", 8080, "Jetty", ""))      // 32: the listener of row 1, by its name
	add(id("127.0.0.1", 8086, "InfluxDB", ""))        // 33: a listener the list does not name
	add(id("127.0.0.1", 8086, "Go", ""))              // 34: its second product
	add(id("db.example.com", 9000, "phpMyAdmin", "")) // 35: another one
	list, rest := Headline(rows)
	in := map[int]bool{}
	for _, r := range list {
		in[r.Rank] = true
	}
	if !in[1] || !in[32] || !in[33] || !in[34] || !in[35] {
		t.Errorf("list holds rows 1 %v, 32 %v, 33 %v, 34 %v, 35 %v: want every product the run named", in[1], in[32], in[33], in[34], in[35])
	}
	if len(list) != HeadlineLeads || len(rest) != len(rows)-HeadlineLeads {
		t.Errorf("list %d, rest %d: the listeners' rows take the place of fill rows", len(list), len(rest))
	}
}

// With no room for every product, a listener the list does not name gets its
// row before a second product of one it names.
func TestHeadlineNamesAListenerBeforeASecondProduct(t *testing.T) {
	id := func(host string, port int, product, adv string) Row {
		return Row{Tier: proof.TierIdentification, Ident: &Ident{Host: host, Port: port, Product: product, AdvisoryID: adv, Label: "version-only"}}
	}
	var rows []Row
	add := func(r Row) {
		r.Rank = len(rows) + 1
		r.Key = fmt.Sprintf("row-%d", r.Rank)
		rows = append(rows, r)
	}
	for i := 0; i < HeadlineMax-1; i++ {
		add(Row{Tier: proof.TierFinding, Reasons: []Reason{{Signal: "listing"}}}) // 1..48
	}
	add(id("127.0.0.1", 8080, "Jenkins", ""))  // 49
	add(id("127.0.0.1", 8080, "Jetty", ""))    // 50: the second product of that listener
	add(id("127.0.0.1", 8086, "InfluxDB", "")) // 51: a listener the list does not name
	list, _ := Headline(rows)
	in := map[int]bool{}
	for _, r := range list {
		in[r.Rank] = true
	}
	if len(list) != HeadlineMax || !in[49] || in[50] || in[51] {
		t.Errorf("list of %d holds rows 49 %v, 50 %v, 51 %v: want 49 rows, the first listener's row the last", len(list), in[49], in[50], in[51])
	}
	rows = append(rows[:10], rows[11:]...) // one row fewer before them: room for one more
	list, _ = Headline(rows)
	in = map[int]bool{}
	for _, r := range list {
		in[r.Rank] = true
	}
	if !in[49] || in[50] || !in[51] {
		t.Errorf("with room for one more the list holds rows 49 %v, 50 %v, 51 %v: want the other listener's row, not the second product", in[49], in[50], in[51])
	}
}

// A listener only an icon names is in the list once, by its icon lead; a
// listener the list names a product of keeps its icon lead with the rest.
func TestHeadlineHoldsTheIconLeadOfAListenerNothingElseNames(t *testing.T) {
	var rows []Row
	add := func(r Row) {
		r.Rank = len(rows) + 1
		if r.Key == "" {
			r.Key = fmt.Sprintf("row-%d", r.Rank)
		}
		rows = append(rows, r)
	}
	add(Row{Tier: proof.TierIdentification, Ident: &Ident{Host: "127.0.0.1", Port: 8080, Product: "Jenkins", AdvisoryID: "CVE-2024-0001", Label: "version-only"}}) // 1
	for i := 0; i < 30; i++ {
		add(Row{Tier: proof.TierLead, Reasons: []Reason{{Signal: "object-id"}}}) // 2..31
	}
	add(Lead{Host: "127.0.0.1", Port: 8080, Evidence: "favicon matches Jenkins"}.row()) // 32: a listener the list names
	add(Lead{Host: "127.0.0.1", Port: 5000, Evidence: "favicon matches Grafana"}.row()) // 33: one nothing else names
	add(Lead{Host: "127.0.0.1", Port: 5000, Evidence: "favicon matches Kibana"}.row())  // 34: its second icon
	list, rest := Headline(rows)
	in := map[int]bool{}
	for _, r := range list {
		in[r.Rank] = true
	}
	if !in[1] || in[32] || !in[33] || in[34] {
		t.Errorf("list holds rows 1 %v, 32 %v, 33 %v, 34 %v: want the identification and the one icon lead of the other listener", in[1], in[32], in[33], in[34])
	}
	if len(list) != HeadlineLeads || len(rest) != len(rows)-HeadlineLeads {
		t.Errorf("list %d, rest %d: the icon lead takes the place of a fill row", len(list), len(rest))
	}
}
