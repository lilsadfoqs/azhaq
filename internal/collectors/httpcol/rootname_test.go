package httpcol

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/types"
)

// A root that names its product and version in its body is a technology of the
// row, as the port scan reads it, whichever product it is (#658). Each body is
// a recorded answer of that product's root or version document.
func TestRootBodyNamesTheProductAndVersion(t *testing.T) {
	for _, tt := range []struct{ name, body, want string }{
		{"elasticsearch 1.x", `{"status":200,"name":"Node","version":{"number":"1.1.1","build_hash":"f1585f0","lucene_version":"4.7"},"tagline":"You Know, for Search"}`, "Elasticsearch:1.1.1"},
		{"elasticsearch 8", `{"name":"n1","cluster_name":"docker-cluster","version":{"number":"8.11.1","build_flavor":"default","lucene_version":"9.8.0"},"tagline":"You Know, for Search"}`, "Elasticsearch:8.11.1"},
		{"opensearch", `{"name":"n1","version":{"distribution":"opensearch","number":"2.11.0"},"tagline":"The OpenSearch Project: https://opensearch.org/"}`, "OpenSearch:2.11.0"},
		{"etcd", `{"etcdserver":"3.3.10","etcdcluster":"3.3.0"}`, "etcd:3.3.10"},
		{"someone's api", `{"version":{"number":"1.2.3"}}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fetch.Reset()
			t.Cleanup(fetch.Reset)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json; charset=UTF-8")
				fmt.Fprint(w, tt.body)
			}))
			defer srv.Close()
			ask := func(path string, noTech bool) map[string]any {
				fetch.Reset()
				c := New(srv.Client())
				c.NoFavicon, c.NoTech = true, noTech
				return payloadOf(t, c, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + path}})
			}
			p := ask("/", false)
			tech := fmt.Sprint(p["tech"])
			if tt.want == "" {
				if p["tech"] != nil {
					t.Errorf("tech %v, want none", tech)
				}
			} else if list, _ := p["tech"].([]any); !slices.Contains(list, any(tt.want)) {
				t.Errorf("tech %v, want %s", tech, tt.want)
			}
			// Only the root is read for it, and -no-tech reads none.
			if p := ask("/api", false); p["tech"] != nil {
				t.Errorf("a path that is not the root named %v", p["tech"])
			}
			if p := ask("/", true); p["tech"] != nil {
				t.Errorf("-no-tech: %v", p["tech"])
			}
		})
	}
}

// A page is not read for a product: only a body of a few hundred bytes is.
func TestRootBodyOfAPageNamesNothing(t *testing.T) {
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	pad := strings.Repeat(" ", rootNameBody)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":{"number":"1.1.1"},"tagline":"You Know, for Search"}`+pad)
	}))
	defer srv.Close()
	c := New(srv.Client())
	c.NoFavicon = true
	if p := payloadOf(t, c, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}); p["tech"] != nil {
		t.Errorf("a body of %d bytes named %v", rootNameBody+60, p["tech"])
	}
}
