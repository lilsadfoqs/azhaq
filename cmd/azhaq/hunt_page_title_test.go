package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/types"
)

// httpObs are stored answers of the web stage, one for each JSON row.
func httpObs(t *testing.T, rows ...string) []types.StoredObservation {
	t.Helper()
	var out []types.StoredObservation
	for _, r := range rows {
		out = append(out, types.StoredObservation{Observation: types.Observation{Collector: "azhaq-http", Kind: "application", Payload: []byte(r)}})
	}
	return out
}

// A listener row says what its root page calls itself, beside the product a
// rule named: the title of a root that answered, not of an error page.
func TestHuntListenerRowSaysItsRootPageTitle(t *testing.T) {
	useBuiltinIndex(t)
	titled := func(status int, version, title string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "Apache/"+version+" (Unix)")
			w.WriteHeader(status)
			fmt.Fprintf(w, "<html><head><title>%s</title></head><body>hello</body></html>", title)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	answered, refused := titled(200, "2.4.49", "  Team\n   Console "), titled(404, "2.4.50", "404 Not Found")
	list := filepath.Join(t.TempDir(), "seeds.txt")
	if err := os.WriteFile(list, []byte(answered.URL+"/\n"+refused.URL+"/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	egress.Reset()
	db := filepath.Join(t.TempDir(), "w.db")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-list", list, "-db", db, "-json", "-depth", "0", "-no-paths", "-no-tech", "-no-favicon"})
	}); err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	rows, _ := huntJSON(t, db)
	byVersion := map[string]map[string]any{}
	for _, r := range identsOf(rows) {
		byVersion[fmt.Sprint(r["version"])] = r
	}
	with, without := byVersion["2.4.49"], byVersion["2.4.50"]
	if with == nil || without == nil {
		t.Fatalf("the two listeners are not both identified: %v", rows)
	}
	if with["page_title"] != "Team Console" || !strings.Contains(fmt.Sprint(with["reasons"]), `its root page is titled "Team Console"`) {
		t.Errorf("the row of the root that answered: page_title %v, reasons %v", with["page_title"], with["reasons"])
	}
	if _, has := without["page_title"]; has || strings.Contains(fmt.Sprint(without["reasons"]), "is titled") {
		t.Errorf("the row of a root that answered 404 has a page title: %v", without)
	}
	// The text row says it too.
	out, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db}) })
	if err != nil || !strings.Contains(out, `its root page is titled "Team Console"`) {
		t.Errorf("the text list does not say the title (%v):\n%s", err, out)
	}
}

// The title is the listener's own root's: a root that redirects to another
// origin has none, a name of the same listener lends its own, and a product
// the title itself named does not say the title twice.
func TestRootTitlesAreOfTheListenersOwnRoot(t *testing.T) {
	obs := httpObs(t,
		`{"url":"http://127.0.0.1:8080/","status":200,"title":"Own Page"}`,
		`{"url":"http://127.0.0.1:8081/","status":302,"final_status":200,"final_url":"http://127.0.0.1:9000/","title":"Elsewhere"}`,
		`{"url":"http://127.0.0.1:8082/","status":302,"final_status":200,"final_url":"http://127.0.0.1:8082/login","title":"Sign in"}`,
		`{"url":"http://127.0.0.1:8083/admin","status":200,"title":"Inner Page"}`,
		`{"url":"http://127.0.0.1:8084/?q=1","status":200,"title":"With A Query"}`,
		`{"url":"http://127.0.0.1:8085/","status":500,"title":"Server Error"}`,
		`{"url":"https://app.example.com/","status":200,"title":"By Name"}`,
	)
	got := rootTitles(obs)
	want := map[string]string{"127.0.0.1:8080": "Own Page", "127.0.0.1:8082": "Sign in", "app.example.com:443": "By Name"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if title := pageTitleOf(got, "127.0.0.9", 443, []string{"other.example.com", "app.example.com"}); title != "By Name" {
		t.Errorf("a listener with no root of its own takes a name's: %q", title)
	}
	if title := pageTitleOf(got, "127.0.0.9", 80, []string{"app.example.com"}); title != "" {
		t.Errorf("another port has no title: %q", title)
	}
}
