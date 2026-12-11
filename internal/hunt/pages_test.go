package hunt

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/types"
)

func pageObs(collector, kind, source string, payload map[string]any) types.StoredObservation {
	b, _ := json.Marshal(payload)
	return types.StoredObservation{EntityID: source, Observation: types.Observation{Collector: collector, Kind: kind, Source: source, Payload: b, ObservedAt: time.Now()}}
}

// A Swagger UI or GraphQL IDE title is a lead with the check that would prove
// it; a panel's title is still a finding.
func TestViewerPagesAreLeads(t *testing.T) {
	answer := func(path, title string) proof.Answer {
		return proof.Answer{URL: "http://t.test" + path, Origin: "http://t.test", Path: path, Status: 200, ContentType: "text/html", Title: title,
			Head: []byte("<title>" + title + "</title>"), Read: true, Observed: time.Now(), Via: "azhaq-http"}
	}
	got := Verdicts([]proof.Answer{answer("/swagger-ui.html", "Swagger UI"), answer("/graphiql", "GraphiQL"), answer("/phpmyadmin", "phpMyAdmin")})
	for _, path := range []string{"/swagger-ui.html", "/graphiql"} {
		v := got["http://t.test"+path]
		if v.Tier != proof.TierLead || v.Check == "" || v.Proof != nil {
			t.Errorf("%s: %+v, want a lead with a check", path, v)
		}
	}
	if v := got["http://t.test/phpmyadmin"]; v.Tier != proof.TierFinding {
		t.Errorf("phpMyAdmin: %+v, want a finding", v)
	}
}

func TestAPIEffectNeedsAnUnauthenticatedAnswerWithData(t *testing.T) {
	zero := 0
	two := 2
	desc := func(route string, auth bool) types.StoredObservation {
		return pageObs("azhaq-openapi", "url", "http://t.test/openapi.json", map[string]any{"url": route, "ops": []map[string]any{{"method": "GET", "auth": auth}}})
	}
	answer := func(route string, row map[string]any) types.StoredObservation {
		row["url"] = route
		return pageObs("azhaq-http", "application", route, row)
	}
	json2 := map[string]any{"status": 200, "content_type": "application/json", "json_keys": []string{"[]id", "[]name"}, "json_items": two}
	for _, c := range []struct {
		name string
		row  map[string]any
		want bool
	}{
		{"data", json2, true},
		{"401", map[string]any{"status": 401, "content_type": "application/json", "json_keys": []string{"error"}}, false},
		{"empty list", map[string]any{"status": 200, "content_type": "application/json", "json_keys": []string{"[]"}, "json_items": zero}, false},
		{"html", map[string]any{"status": 200, "content_type": "text/html"}, false},
		{"catch-all", map[string]any{"status": 200, "content_type": "application/json", "json_keys": []string{"a"}, "catchall": true}, false},
		{"sent a session", map[string]any{"status": 200, "content_type": "application/json", "json_keys": []string{"a"}, "auth": "cookie"}, false},
	} {
		e, ok := APIEffects([]types.StoredObservation{desc("http://t.test/api/items", false), answer("http://t.test/api/items", c.row)})["http://t.test/openapi.json"]
		if ok != c.want {
			t.Errorf("%s: effect %v (%+v), want %v", c.name, ok, e, c.want)
		}
	}
	e := APIEffects([]types.StoredObservation{desc("http://t.test/api/items", true), answer("http://t.test/api/items", json2)})["http://t.test/openapi.json"]
	if !e.Secured || e.Endpoint != "http://t.test/api/items" || e.Count != 1 {
		t.Errorf("a route the description secures that answers: %+v", e)
	}
}
