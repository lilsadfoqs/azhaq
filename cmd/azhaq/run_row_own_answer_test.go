package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/store"
)

// An app's REST list is asked in one burst; each URL's row holds its own
// answer: its url, its hops, and the item count of its own body.
func TestRunRowHoldsOwnAnswerOfManyAPIURLs(t *testing.T) {
	const n = 26
	var calls []string
	count := map[string]int{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("/api/%c%cs", 'A'+i, 'a'+i)
		calls = append(calls, fmt.Sprintf("fetch('%s')", name))
		count[name] = 1 + i%9
	}
	for _, twin := range []string{"/api/Twin1", "/api/Twin2"} { // two URLs, one body
		calls = append(calls, fmt.Sprintf("fetch('%s')", twin))
		count[twin] = 4
	}
	pad := strings.Repeat("x", 2048) // bodies above 1 KiB take the shared-copy path of the fetch cache
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/main.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, strings.Join(calls, ";\n")+";")
		case count[r.URL.Path] > 0:
			w.Header().Set("Content-Type", "application/json")
			tag := r.URL.Path
			if strings.HasPrefix(tag, "/api/Twin") {
				tag = "twin"
			}
			items := make([]string, count[r.URL.Path])
			for i := range items {
				items[i] = fmt.Sprintf(`{"id":%d,"path":%q}`, i, tag)
			}
			fmt.Fprintf(w, `{"status":"success","pad":%q,"data":[%s]}`, pad, strings.Join(items, ","))
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>App</title></head><body><script src="/main.js"></script></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	db := filepath.Join(t.TempDir(), "w.db")
	_, _, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-allow", "127.0.0.1", "-json", "-quiet", "-db", db})
	})
	if err != nil && exitCode(err) != exitPartial {
		t.Fatal(err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ents, err := st.Entities()
	if err != nil {
		t.Fatal(err)
	}
	key := map[string]string{}
	for _, e := range ents {
		key[e.ID] = e.Key
	}
	obs, err := st.Observations()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, o := range obs {
		ek := key[o.EntityID]
		path := strings.TrimPrefix(ek, srv.URL)
		want := count[path]
		if want == 0 || o.Collector != "azhaq-http" || o.Kind != "application" {
			continue
		}
		seen++
		var row struct {
			URL       string           `json:"url"`
			FinalURL  string           `json:"final_url"`
			Hops      []map[string]any `json:"hops"`
			JSONItems int              `json:"json_items"`
		}
		if err := json.Unmarshal(o.Payload, &row); err != nil {
			t.Fatal(err)
		}
		if row.URL != ek || (row.FinalURL != "" && row.FinalURL != path && row.FinalURL != ek) || row.JSONItems != want {
			t.Errorf("row of %s holds url=%s final_url=%s json_items=%d (want %d) hops=%v", ek, row.URL, row.FinalURL, row.JSONItems, want, row.Hops)
		}
		for _, h := range row.Hops {
			if u, _ := h["url"].(string); u != "" && u != ek && u != path {
				t.Errorf("row of %s has a hop at %s", ek, u)
			}
		}
	}
	if seen < n+2 {
		t.Fatalf("%d of %d API rows seen", seen, n+2)
	}
}
