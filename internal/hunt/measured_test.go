package hunt

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/types"
)

// A dangling-dns row that is a finding (the service's own answer showed the name
// unclaimed) ranks by its severity with the other findings, before every lead:
// among forty leads, first of the list. A takeover lead for the same name stays
// a lead, after every finding and identification.
func TestDanglingDNSRanksWithTheFindings(t *testing.T) {
	var rows []engine.MapEntry
	for i := 0; i < 40; i++ {
		key := fmt.Sprintf("http://t.test/api/users/%d/orders", i)
		rows = append(rows, urlRow(key, "api", "visited", 200, nil))
	}
	p := &proof.Proof{ObservedAt: "2026-11-13T00:00:00Z", Method: "dns A", Target: "old.t.test", Excerpt: "old.t.test -> x.cloud.example; status: NXDOMAIN", ExcerptPart: "dns",
		How: "azhaq-dns", Reproduce: "dig @1.1.1.1 +noall +comments +answer A 'old.t.test'"}
	got := Build(Input{DB: "w.db", Rows: rows, Now: time.Now(), Since: 7 * 24 * time.Hour,
		Takeovers: []Takeover{{Host: "old.t.test", Dangling: true, Detail: "unverified: claim not attempted"}},
		Measured:  []Measured{{Kind: "dangling-dns", Host: "old.t.test", Severity: "low", Evidence: "x.cloud.example answered NXDOMAIN", Proof: p}}})
	var finding, lead *Row
	for i := range got {
		if got[i].Key == "old.t.test" && got[i].Tier == proof.TierFinding {
			finding = &got[i]
		}
		if got[i].Key == "old.t.test" && got[i].Tier == proof.TierLead {
			lead = &got[i]
		}
	}
	if finding == nil || finding.Rank > 3 || finding.Reasons[0].Signal != "dangling-dns" || finding.Next != p.Reproduce || finding.Proof == nil {
		t.Fatalf("finding %+v of %d rows", finding, len(got))
	}
	if lead == nil || lead.Rank <= finding.Rank || !has(lead, "takeover-candidate") || has(lead, "dangling-dns") {
		t.Errorf("the takeover lead stays a lead after it: %+v", lead)
	}
}

// A stack trace is a finding row of its own, a measured record: the route's
// 5xx lead does not repeat it, and a 5xx whose error text names a stack but
// has no record (fewer than three frames) is a lead, never a finding.
func TestTraceRecordIsOneFindingAndNoLead(t *testing.T) {
	row := func(path string) engine.MapEntry {
		return urlRow("http://t.test"+path, "api", "visited", 500, func(r *engine.MapEntry) { r.Title = "Error" })
	}
	payload, _ := json.Marshal(map[string]any{"url": "http://t.test/bare", "status": 500, "error_text": "stack", "error_sample": "Traceback (most recent call last)"})
	got := Build(Input{DB: "w.db", Now: time.Now(), Since: 7 * 24 * time.Hour,
		Rows:     []engine.MapEntry{row("/api"), row("/bare")},
		Obs:      []types.StoredObservation{{EntityID: "http://t.test/bare", Observation: types.Observation{Collector: "azhaq-http", Kind: "application", Payload: payload}}},
		Measured: []Measured{{Kind: "error-disclosure", Type: "URL", Host: "http://t.test/api", Severity: "low", Evidence: "HTTP 500: boom (3 java frames)"}}})
	tiers := map[string]string{}
	for _, r := range got {
		if _, dup := tiers[r.Key]; dup {
			t.Errorf("%s is listed twice: %+v", r.Key, got)
		}
		tiers[r.Key] = r.Tier
	}
	if tiers["http://t.test/api"] != proof.TierFinding || tiers["http://t.test/bare"] != proof.TierLead || len(got) != 2 {
		t.Errorf("tiers %v, want /api a finding and /bare a lead", tiers)
	}
}

// A tls-certificate row is a finding of severity low for a service, keyed by
// host:port, ranked before every lead and with its reproduce line as next.
func TestCertificateRowRanksWithTheFindings(t *testing.T) {
	var rows []engine.MapEntry
	for i := 0; i < 40; i++ {
		rows = append(rows, urlRow(fmt.Sprintf("http://t.test/api/users/%d/orders", i), "api", "visited", 200, nil))
	}
	p := &proof.Proof{ObservedAt: "2026-11-16T00:00:00Z", Method: "tls handshake", Target: "t.test:8443", Excerpt: "subject CN=self; issuer CN=self",
		ExcerptPart: "certificate", How: "azhaq-ports", Reproduce: "openssl s_client -connect t.test:8443 -servername 't.test' </dev/null | openssl x509 -noout -subject -issuer -dates"}
	got := Build(Input{DB: "w.db", Rows: rows, Now: time.Now(), Since: 7 * 24 * time.Hour,
		Measured: []Measured{{Kind: "tls-certificate", Type: "Service", Host: "t.test:8443", Severity: "low", Evidence: "expired", Proof: p}}})
	var f *Row
	for i := range got {
		if got[i].Key == "t.test:8443" {
			f = &got[i]
		}
	}
	if f == nil || f.Rank != 1 || f.Tier != proof.TierFinding || f.Type != "Service" || f.Reasons[0].Signal != "tls-certificate" || f.Next != p.Reproduce || f.Score != 30 {
		t.Fatalf("row %+v of %d rows", f, len(got))
	}
}

// /assets that answers an empty 302 and /assets/ that answers 500 with a trace
// are one route: the 5xx reason names the URL that gave it, so the 302 is not
// read as the answer that failed (#588).
func TestServerErrorNamesTheURLOfAFoldedRoute(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"url": "http://t.test/assets/", "status": 500, "error_text": "stack", "error_sample": "Traceback (most recent call last)"})
	got := Build(Input{DB: "w.db", Now: time.Now(), Since: 7 * 24 * time.Hour,
		Rows: []engine.MapEntry{
			urlRow("http://t.test/assets", "page", "visited", 302, nil),
			urlRow("http://t.test/assets/", "page", "visited", 500, nil),
		},
		Obs: []types.StoredObservation{{EntityID: "http://t.test/assets/", Observation: types.Observation{Collector: "azhaq-http", Kind: "application", Payload: payload}}}})
	r := find(got, "http://t.test/assets")
	if r == nil || len(r.Reasons) != 1 || r.Reasons[0].Detail != `http://t.test/assets/ answers 500 with a stack trace: "Traceback (most recent call last)"` {
		t.Errorf("row %+v", r)
	}
}

// A dangling-dns candidate is a lead row with its check: after every row a
// server answered, never among the findings, and the dig command is its next.
func TestDanglingDNSCandidateIsALead(t *testing.T) {
	p := &proof.Proof{ObservedAt: "2026-11-13T00:00:00Z", Method: "dns A", Target: "old.t.test", Excerpt: "old.t.test -> x.cloud.example; status: NXDOMAIN", ExcerptPart: "dns",
		How: "azhaq-dns", Reproduce: "dig @1.1.1.1 +noall +comments +answer A 'old.t.test'"}
	got := Build(Input{DB: "w.db", Now: time.Now(), Since: 7 * 24 * time.Hour,
		Rows: []engine.MapEntry{urlRow("http://t.test/api/users/1/orders", "api", "visited", 200, nil)},
		Measured: []Measured{{Kind: "dangling-dns", Host: "old.t.test", Severity: "info", Evidence: "Candidate: x.cloud.example answered NXDOMAIN", Proof: p,
			Lead: true, Check: "ask who holds x.cloud.example"}}})
	var row *Row
	for i := range got {
		if got[i].Tier == proof.TierFinding {
			t.Errorf("a finding row: %+v", got[i])
		}
		if got[i].Key == "old.t.test" {
			row = &got[i]
		}
	}
	if row == nil || row.Tier != proof.TierLead || row.Check != "ask who holds x.cloud.example" || row.Next != p.Reproduce || row.Rank != len(got) || row.Score >= weights["takeover"] {
		t.Errorf("row %+v of %d", row, len(got))
	}
}

func danglingLead(host string, claimable bool) Measured {
	p := &proof.Proof{ObservedAt: "2026-11-13T00:00:00Z", Method: "dns A", Target: host, Excerpt: host + " -> x.cloud.example; status: NXDOMAIN", ExcerptPart: "dns",
		How: "azhaq-dns", Reproduce: "dig @1.1.1.1 +noall +comments +answer A '" + host + "'"}
	return Measured{Kind: "dangling-dns", Host: host, Severity: "info", Evidence: "Candidate: x.cloud.example answered NXDOMAIN", Proof: p,
		Lead: true, Check: "ask who holds x.cloud.example", Claimable: claimable}
}

// A dangling lead whose target is under a zone an outsider can register a name in
// ranks straight after the findings, before every identification; one that is not
// stays last among the leads. Both rows stay leads with their check and dig command.
func TestClaimableDanglingLeadRanksAfterTheFindings(t *testing.T) {
	var rows []engine.MapEntry
	for i := 0; i < 40; i++ {
		rows = append(rows, urlRow(fmt.Sprintf("http://t.test/api/users/%d/orders", i), "api", "visited", 200, nil))
	}
	var ls []Listener
	for i := 0; i < 30; i++ {
		v := fmt.Sprintf("1.%d.0", i)
		if i%3 == 0 {
			v = ""
		}
		ls = append(ls, listener("identification", fmt.Sprintf("10.0.0.%d", i+1), 8080, "ActiveMQ", v, "CVE-1", "version-only"))
	}
	for i := 0; i < 3; i++ {
		ls = append(ls, listener("finding", fmt.Sprintf("10.0.1.%d", i+1), 6379, "Redis", "", "", "proved"))
	}
	got := Build(Input{DB: "w.db", Rows: rows, Listeners: ls, Now: now, Since: 7 * 24 * time.Hour,
		Measured: []Measured{danglingLead("free.t.test", true), danglingLead("other.t.test", false)}})
	free, other := find(got, "free.t.test"), find(got, "other.t.test")
	if free == nil || other == nil {
		t.Fatalf("rows missing: %+v %+v", free, other)
	}
	if free.Rank != 4 {
		t.Errorf("claimable row at rank %d, want 4: straight after the three findings", free.Rank)
	}
	for _, r := range got[:3] {
		if r.Tier != proof.TierFinding {
			t.Errorf("rank %d is %s, want a finding: %+v", r.Rank, r.Tier, r)
		}
	}
	if got[4].Tier != proof.TierIdentification {
		t.Errorf("rank 5 is %s, want the first identification", got[4].Tier)
	}
	if other.Rank != len(got) {
		t.Errorf("the unset row is at %d of %d, want last", other.Rank, len(got))
	}
	for _, r := range []*Row{free, other} {
		if r.Tier != proof.TierLead || r.Check != "ask who holds x.cloud.example" || !strings.HasPrefix(r.Next, "dig @1.1.1.1") || r.Score != weights["takeover-candidate"] || r.Proof == nil {
			t.Errorf("row %+v: want the lead it was, with its check, dig command and weight", r)
		}
	}
	if !free.Claimable() || other.Claimable() {
		t.Errorf("Claimable: %v %v", free.Claimable(), other.Claimable())
	}
	// The JSON line has no new field.
	a, _ := json.Marshal(free)
	var m map[string]any
	_ = json.Unmarshal(a, &m)
	if _, ok := m["claimable"]; ok || m["tier"] != "lead" {
		t.Errorf("JSON %v", m)
	}
}

// Among several claimable rows the old tie-breaks hold: weight, then name.
func TestClaimableDanglingLeadsKeepTheirTieBreaks(t *testing.T) {
	got := Build(Input{DB: "w.db", Now: now, Since: 7 * 24 * time.Hour,
		Listeners: []Listener{listener("identification", "10.0.0.5", 22, "OpenSSH", "9.6", "", "version-only")},
		Measured:  []Measured{danglingLead("b.t.test", true), danglingLead("a.t.test", true)}})
	var keys []string
	for _, r := range got {
		keys = append(keys, r.Key)
	}
	if want := "a.t.test b.t.test 10.0.0.5:22"; strings.Join(keys, " ") != want {
		t.Errorf("order %v, want %s", keys, want)
	}
}
