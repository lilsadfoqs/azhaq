package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/types"
)

const (
	expiredCert = `{"subject":"CN=hr","issuer":"CN=CA","not_before":"2020-01-01T00:00:00Z","not_after":"2021-01-01T00:00:00Z","expired":true,"sans":["hr.example.com","www.example.com"]}`
	otherCert   = `{"subject":"CN=other","issuer":"CN=CA","not_before":"2020-01-01T00:00:00Z","not_after":"2021-01-01T00:00:00Z","expired":true,"sans":["other.example.com"]}`
)

// certPageObs is a page row by name that resolved to ip.
func certPageObs(host, ip, cert string) types.StoredObservation {
	return types.StoredObservation{Observation: types.Observation{Collector: "azhaq-http", Kind: "application",
		Payload: json.RawMessage(`{"url":"https://` + host + `:10000/","ip":"` + ip + `","status":200,"certificate":` + cert + `}`), ObservedAt: time.Now()}}
}

func certAddrObs(t *testing.T, ip, cert string) types.StoredObservation {
	return certPortsObs(t, ip, `[{"port":10000,"tls":true,"certificate":`+cert+`}]`)
}

func certHosts(set findingSet) []string {
	var out []string
	for _, f := range set.Findings {
		if f.Kind == certKind {
			out = append(out, f.Host)
		}
	}
	return out
}

// A port row by address and a page row by name with the same expired
// certificate are one finding: the name, with the address in also_at.
func TestCertificateOfAddressAndNameIsOneFinding(t *testing.T) {
	set := buildFindings(&graphView{obs: []types.StoredObservation{
		certAddrObs(t, "127.0.0.1", expiredCert),
		certPageObs("hr.example.com", "127.0.0.1", expiredCert),
	}})
	if got := certHosts(set); len(got) != 1 || got[0] != "hr.example.com" {
		t.Fatalf("findings of %v, want hr.example.com alone", got)
	}
	f := set.Findings[0]
	if len(f.Also) != 1 || f.Also[0] != "127.0.0.1" || f.Collector != "azhaq-http" {
		t.Errorf("also_at %v collector %s", f.Also, f.Collector)
	}
	raw, _ := json.Marshal(f)
	if !strings.Contains(string(raw), `"also_at":["127.0.0.1"]`) {
		t.Errorf("json: %s", raw)
	}
	if !strings.Contains(findingMarkdown(f), "127.0.0.1") {
		t.Errorf("text row: %s", findingMarkdown(f))
	}
}

// Three spellings of one address give one record with two also_at entries,
// whatever the order of the rows.
func TestCertificateThreeSpellingsAreOneFinding(t *testing.T) {
	rows := []types.StoredObservation{
		certPageObs("www.example.com", "127.0.0.1", expiredCert),
		certAddrObs(t, "127.0.0.1", expiredCert),
		certPageObs("hr.example.com", "127.0.0.1", expiredCert),
	}
	for i := 0; i < 2; i++ {
		set := buildFindings(&graphView{obs: rows})
		if got := certHosts(set); len(got) != 1 || got[0] != "hr.example.com" {
			t.Fatalf("findings of %v", got)
		}
		if a := set.Findings[0].Also; len(a) != 2 || a[0] != "127.0.0.1" || a[1] != "www.example.com" {
			t.Errorf("also_at %v", a)
		}
		rows[0], rows[2] = rows[2], rows[0]
	}
}

// Two certificates on one address and port stay two findings.
func TestCertificateTwoCertificatesOnOneAddressStayTwo(t *testing.T) {
	set := buildFindings(&graphView{obs: []types.StoredObservation{
		certAddrObs(t, "127.0.0.1", expiredCert),
		certPageObs("other.example.com", "127.0.0.1", otherCert),
	}})
	if got := certHosts(set); len(got) != 2 {
		t.Errorf("findings of %v, want two", got)
	}
}

// One certificate on two addresses is two findings.
func TestCertificateOnTwoAddressesStaysTwo(t *testing.T) {
	set := buildFindings(&graphView{obs: []types.StoredObservation{
		certPageObs("hr.example.com", "127.0.0.1", expiredCert),
		certPageObs("www.example.com", "127.0.0.2", expiredCert),
		certAddrObs(t, "127.0.0.2", expiredCert),
	}})
	got := certHosts(set)
	if len(got) != 2 {
		t.Fatalf("findings of %v, want hr.example.com and www.example.com", got)
	}
	for _, f := range set.Findings {
		if f.Host == "hr.example.com" && len(f.Also) != 0 {
			t.Errorf("hr.example.com folded: %v", f.Also)
		}
	}
}

// A name with no stored address is never folded into an address.
func TestCertificateNameWithoutAddressIsNotFolded(t *testing.T) {
	page := certHTTPObs("https://hr.example.com:10000/", expiredCert) // no ip on the row
	set := buildFindings(&graphView{obs: []types.StoredObservation{certAddrObs(t, "127.0.0.1", expiredCert), page}})
	if got := certHosts(set); len(got) != 2 {
		t.Errorf("findings of %v, want two", got)
	}
}

// The same certificate on another port is another finding.
func TestCertificateOnAnotherPortStaysTwo(t *testing.T) {
	set := buildFindings(&graphView{obs: []types.StoredObservation{
		certAddrObs(t, "127.0.0.1", expiredCert),
		certPortsObs(t, "127.0.0.1", `[{"port":8443,"tls":true,"certificate":`+expiredCert+`}]`),
	}})
	if got := certHosts(set); len(got) != 2 {
		t.Errorf("findings of %v, want two", got)
	}
}
