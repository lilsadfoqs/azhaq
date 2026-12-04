package advisory

import (
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/types"
)

// A technology a root's body named ("Elasticsearch:1.1.1") reaches the index
// by the product's name, and a record whose range has no lower bound
// ("[|1.2.0)") holds every version below its upper one (#658). Each product is
// matched alike.
func TestATechnologyOfARootBodyIsMatchedToTheIndex(t *testing.T) {
	ix, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ tech, id, label string }{
		{"Elasticsearch:1.1.1", "CVE-2014-3120", LabelAffected},   // [|1.2.0)
		{"Elasticsearch:0.90.13", "CVE-2014-3120", LabelAffected}, // a version below any lower bound
		{"Elasticsearch:1.2.0", "CVE-2014-3120", LabelNotAffected},
		{"etcd:3.3.10", "CVE-2018-16886", LabelConditional}, // [3.3.0|3.3.11), needs RBAC with client-cert-auth
		{"etcd:3.3.11", "CVE-2018-16886", LabelNotAffected},
	} {
		obs := []types.StoredObservation{obsOf("azhaq-http", "http", map[string]any{
			"url": "http://127.0.0.1:9200/", "ip": "127.0.0.1", "tech": []string{tt.tech}})}
		svcs := Services(obs)
		if len(svcs) != 1 || svcs[0].Source != SourceTech {
			t.Fatalf("%s: services %+v", tt.tech, svcs)
		}
		leads, err := MatchIndex(svcs, ix)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(leads, func(l Lead) bool { return l.AdvisoryID == tt.id })
		if i < 0 || leads[i].Label != tt.label {
			t.Errorf("%s / %s: %+v, want %s", tt.tech, tt.id, leads[i:min(i+1, len(leads))], tt.label)
		}
	}
	// The record of the issue is the one CISA lists.
	leads, _ := MatchIndex(Services([]types.StoredObservation{obsOf("azhaq-http", "http", map[string]any{
		"url": "http://127.0.0.1:9200/", "tech": []string{"Elasticsearch:1.1.1"}})}), ix)
	for _, l := range leads {
		if l.AdvisoryID == "CVE-2014-3120" && (!l.KEV || !strings.Contains(l.AffectedRange, "<1.2.0")) {
			t.Errorf("CVE-2014-3120: %+v", l)
		}
	}
}

// A listener named by product alone is unread, whichever stage named it, and a
// name and its address are one listener: a version read on either settles it.
func TestUnreadListenersAreThoseNamedWithNoVersion(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-ports", "ports", map[string]any{"host": "10.0.0.5", "ip": "10.0.0.5", "services": []map[string]any{
			{"port": 9300, "service": "elasticsearch-transport", "product": "Elasticsearch"},
			{"port": 80, "service": "http", "product": "nginx"},
		}}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:80/", "ip": "10.0.0.5", "server": "nginx/1.18.0"}),
	}
	got := Unread(obs, Services(obs))
	if len(got) != 1 || got[0].Product != "Elasticsearch" || got[0].Port != 9300 {
		t.Fatalf("unread %+v, want Elasticsearch on 9300 only (nginx's version was read, under its name)", got)
	}
}
