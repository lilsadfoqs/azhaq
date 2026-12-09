package engine_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/types"
)

func paramsObs(id, collector, payload string) types.StoredObservation {
	return types.StoredObservation{EntityID: id, Observation: types.Observation{Collector: collector, Kind: "params", Payload: json.RawMessage(payload)}}
}

func pathRows(keys []string, obs []types.StoredObservation) map[string]engine.MapEntry {
	var ents []types.Entity
	for i, k := range keys {
		ents = append(ents, types.Entity{ID: string(rune('a' + i)), Type: types.TypeURL, Key: k})
	}
	seeds := []types.Seed{{Type: types.TypeURL, Keys: map[string]string{"url": "https://shop.test/"}}}
	got := map[string]engine.MapEntry{}
	for _, m := range engine.BuildMap(ents, seeds, obs, nil, false) {
		got[m.Entity.Key] = m
	}
	return got
}

// The search stores its names under the path it asked; every row of the
// path lists them, whatever its query, and a bare path too.
func TestMapParamsJoinTheRowsOfAPath(t *testing.T) {
	const h = "https://shop.test"
	got := pathRows([]string{h + "/search?q=x", h + "/search?page=2", h + "/search"}, []types.StoredObservation{
		httpObs("a", `{"status":200,"url":"`+h+`/search?q=x"}`),
		httpObs("b", `{"status":200,"url":"`+h+`/search?page=2"}`),
		httpObs("c", `{"status":200,"url":"`+h+`/search"}`),
		paramsObs("a", "azhaq-params", `{"url":"`+h+`/search","params":["zebra"]}`),
	})
	for key, want := range map[string][]string{
		h + "/search?q=x":    {"q", "zebra"},
		h + "/search?page=2": {"page", "zebra"},
		h + "/search":        {"zebra"},
	} {
		g := slices.Clone(got[key].Params)
		slices.Sort(g)
		if !slices.Equal(g, want) {
			t.Errorf("%s params %v, want %v", key, g, want)
		}
	}
}

// A path where the search found names is an endpoint: a catch-all answer
// that no GET handler is behind is a hint, with a query or without.
func TestMapParamsFoundOnACatchAllPathIsAHint(t *testing.T) {
	const h = "https://shop.test"
	got := pathRows([]string{h + "/any?q=x", h + "/other?q=x"}, []types.StoredObservation{
		httpObs("a", `{"status":200,"catchall":true,"url":"`+h+`/any?q=x"}`),
		httpObs("b", `{"status":200,"catchall":true,"url":"`+h+`/other?q=x"}`),
		paramsObs("a", "azhaq-params", `{"url":"`+h+`/any","params":["zebra"]}`),
	})
	if m := got[h+"/any?q=x"]; m.Coverage != "hint" || m.Proof != "GET answers like an unknown path" {
		t.Errorf("a catch-all path with names found: %q, %q", m.Coverage, m.Proof)
	}
	if m := got[h+"/other?q=x"]; m.Coverage != "catchall" {
		t.Errorf("a catch-all path with none found: %q", m.Coverage)
	}
}

// An imported tool's row keeps its URL's query and its write names.
func TestMapParamsRowKeepsItsMethodAndBody(t *testing.T) {
	const h = "https://shop.test"
	got := pathRows([]string{h + "/login?next=/"}, []types.StoredObservation{
		httpObs("a", `{"status":200,"url":"`+h+`/login?next=/"}`),
		paramsObs("a", "arjun", `{"url":"`+h+`/login?next=/","via":"arjun","methods":["POST"],"body":["user"]}`),
	})
	if m := got[h+"/login?next=/"]; !slices.Equal(m.Methods, []string{"POST"}) || !slices.Equal(m.Body, []string{"user"}) {
		t.Errorf("methods %v, body %v", m.Methods, m.Body)
	}
}
