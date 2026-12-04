package pathscol

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/types"
)

type productSweep struct {
	named    []string // "product version" of each detected row
	dropped  map[string]int
	controls int
}

// sweepProducts runs a root sweep with the product checks on (or off) and
// reads what it named and what the guard did.
func sweepProducts(t *testing.T, base string, products bool) productSweep {
	t.Helper()
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	var r productSweep
	col := &Collector{Client: http.DefaultClient, Wordlist: []string{"login"}, ProductChecks: products}
	_, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": base + "/"}}, func(o types.Observation) error {
		switch o.Kind {
		case DetectedKind:
			var p struct {
				Detected []map[string]string `json:"detected"`
			}
			_ = json.Unmarshal(o.Payload, &p)
			for _, d := range p.Detected {
				r.named = append(r.named, d["product"]+" "+d["version"])
			}
		case GuardKind:
			var p struct {
				Controls int            `json:"controls"`
				Dropped  map[string]int `json:"dropped"`
			}
			_ = json.Unmarshal(o.Payload, &p)
			r.controls, r.dropped = p.Controls, p.Dropped
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A host that answers every path with one JSON body names no product by it:
// the check mitel-version-detect needs only a 200 and {"version":.
func TestJSONHostThatAnswersEveryPathNamesNoProduct(t *testing.T) {
	var mu sync.Mutex
	refs := 0 // requests for the path that cannot exist, the guard's reference
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.URL.Path == "/"+fetch.ProbeToken() {
			refs++
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":{"number":"1.1.1"},"tagline":"You Know, for Search"}`))
	}))
	t.Cleanup(srv.Close)

	withProducts := sweepProducts(t, srv.URL, true)
	if len(withProducts.named) != 0 {
		t.Fatalf("named %v on a host that answers every path alike", withProducts.named)
	}
	n := 0
	for why, c := range withProducts.dropped {
		if strings.HasPrefix(why, "no product named: ") {
			n += c
		}
	}
	if n == 0 || withProducts.dropped[ProductDrop(DropReference)] == 0 {
		t.Fatalf("no detection counted under a named reason: %v", withProducts.dropped)
	}
	// The reference the path checks asked is the one the product checks use:
	// asked once for the sweep, and the same guard record as without them.
	mu.Lock()
	got := refs
	mu.Unlock()
	if got != 1 {
		t.Errorf("the reference was asked %d times, want once for the whole sweep", got)
	}
	withoutProducts := sweepProducts(t, srv.URL, false)
	if withProducts.controls != withoutProducts.controls || withProducts.controls > MaxControls {
		t.Errorf("the guard sent %d controls with product checks, %d without (at most %d)", withProducts.controls, withoutProducts.controls, MaxControls)
	}
}

// The same product check, on a host that serves the file at its own path
// only, still names the product.
func TestRealMiCollabVersionFileIsStillNamed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><title>Portal</title></html>`))
		case "/ucs/micollab/version.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"9.8.1.5","build":"127"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	got := sweepProducts(t, srv.URL, true)
	named := false
	for _, n := range got.named {
		named = named || strings.Contains(n, "MiCollab")
	}
	if !named {
		t.Fatalf("named %v, want MiCollab", got.named)
	}
	if len(got.dropped) != 0 {
		t.Errorf("a real answer was dropped: %v", got.dropped)
	}
}
