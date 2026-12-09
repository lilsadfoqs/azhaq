package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
)

// runOnStandIn runs a workspace against one loopback stand-in and gives the
// rows hunt lists for its listener, and the stand-in's host:port.
func runOnStandIn(t *testing.T, h http.HandlerFunc) ([]hunt.Row, string) {
	t.Helper()
	t.Cleanup(advisory.SetBuiltin(nil)) // the embedded index, with the product map the fold reads
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Chdir(t.TempDir())
	out, stderr, code := cli(t, "run", "-url", srv.URL+"/", "-allow", "127.0.0.1", "-ports", strings.TrimPrefix(srv.URL, "http://127.0.0.1:"),
		"-no-favicon", "-sources", "none", "-db", "w.db", "-ledger", "w.ledger")
	if code != 0 {
		t.Fatalf("exit %d:\n%s\n%s", code, out, stderr)
	}
	g, err := readGraph("w.db")
	if err != nil {
		t.Fatal(err)
	}
	var rows []hunt.Row
	for _, r := range huntRows(g, "w.db", nil, 7*24*time.Hour) {
		if r.Ident != nil {
			rows = append(rows, r)
		}
	}
	return rows, strings.TrimPrefix(srv.URL, "http://")
}

// productRows are the identification rows of a product by name.
func productRows(rows []hunt.Row, word string) []hunt.Row {
	var out []hunt.Row
	for _, r := range rows {
		if r.Tier == "identification" && strings.Contains(strings.ToLower(r.Product), strings.ToLower(word)) {
			out = append(out, r)
		}
	}
	return out
}

// detectedBy is the templates a row says named its product too: the row's
// detected_by field, read as hunt -json prints it.
func detectedBy(r hunt.Row) []string {
	raw, _ := json.Marshal(r.Ident)
	var f struct {
		By []string `json:"detected_by"`
	}
	_ = json.Unmarshal(raw, &f)
	return f.By
}

func rowNames(rows []hunt.Row) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Product+" "+r.Version+" ("+r.Source+")")
	}
	return out
}

// A Jenkins listener (X-Jenkins on every answer, a login page and an API page
// that templates name) is one row for the product, with the version it stated
// and every template that named it as evidence on that row: the API template
// calls it "Jenkins API", and its own vendor and product are Jenkins'.
func TestHuntOneRowForAJenkinsListenerWithItsTemplatesAsEvidence(t *testing.T) {
	rows, key := runOnStandIn(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Jenkins", "2.138")
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>Dashboard [Jenkins]</title>Jenkins</html>"))
		case "/login":
			_, _ = w.Write([]byte("<html><title>Sign in [Jenkins]</title><form action=j_spring_security_check data-rooturl=''>Jenkins</form></html>"))
		case "/api/xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte("<hudson.model.Hudson><mode>NORMAL</mode></hudson.model.Hudson>"))
		default:
			http.NotFound(w, r)
		}
	})
	var jenkins []hunt.Row
	for _, r := range rows {
		if r.Key == key {
			jenkins = append(jenkins, productRows([]hunt.Row{r}, "jenkins")...)
		}
	}
	if len(jenkins) != 1 {
		t.Fatalf("%d rows for Jenkins on %s, want 1: %v", len(jenkins), key, rowNames(rows))
	}
	id := jenkins[0].Ident
	if id.Version != "2.138" {
		t.Errorf("version %q, want 2.138", id.Version)
	}
	said := strings.Join(detectedBy(jenkins[0]), "\n")
	for _, want := range []string{"jenkins-login", "jenkins-api-panel", "Jenkins API"} {
		if !strings.Contains(said, want) {
			t.Errorf("the row does not say %q:\n%s", want, said)
		}
	}
	if !strings.Contains(jenkins[0].Reasons[0].Detail, "also named by") {
		t.Errorf("the row's text does not say what else named it: %v", jenkins[0].Reasons[0])
	}
}

// nginx answers with its Server header and its stock page: the Server header
// names nginx 1.13.2 and the default-page template, which states nginx as its
// product, is evidence on that row, not "Nginx Default Test" beside it.
func TestHuntOneRowForNginxWithItsDefaultPageAsEvidence(t *testing.T) {
	rows, _ := runOnStandIn(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.13.2")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"))
	})
	ng := productRows(rows, "nginx")
	if len(ng) != 1 {
		t.Fatalf("%d rows for nginx, want 1: %v", len(ng), rowNames(rows))
	}
	if ng[0].Version != "1.13.2" || !strings.Contains(strings.Join(detectedBy(ng[0]), "\n"), "default-nginx-page") {
		t.Errorf("the row is %+v, want 1.13.2 with default-nginx-page as evidence", ng[0].Ident)
	}
}

// A template that states no product stays a row of its own, labelled by the
// template: nothing joins it to nginx by its name's likeness.
func TestHuntATemplateWithNoProductDataStaysItsOwnRow(t *testing.T) {
	rows, _ := runOnStandIn(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.13.2")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("<html><head><title>Nginx Admin Manager</title></head><body>sign in</body></html>"))
	})
	ng := productRows(rows, "nginx")
	if len(ng) != 2 {
		t.Fatalf("%d rows for nginx, want its own and the template's: %v", len(ng), rowNames(rows))
	}
	var own, tmpl hunt.Row
	for _, r := range ng {
		if strings.Contains(r.Product, "Admin") {
			tmpl = r
		} else {
			own = r
		}
	}
	if tmpl.Ident == nil || own.Ident == nil || !strings.Contains(tmpl.Source, "detection template") || strings.Contains(strings.Join(detectedBy(own), "\n"), "nginx-admin-panel") {
		t.Errorf("rows %v: the template's own row and nginx's, with nothing of that template on nginx's", rowNames(ng))
	}
}

// The summary's counts are the rows: one for each listener and product.
func TestHuntCountsAreTheRowsOfOneListenerAndProduct(t *testing.T) {
	t.Cleanup(advisory.SetBuiltin(nil))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.13.2")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("<html><head><title>Welcome to nginx!</title></head></html>"))
	}))
	t.Cleanup(srv.Close)
	t.Chdir(t.TempDir())
	if _, stderr, code := cli(t, "run", "-url", srv.URL+"/", "-allow", "127.0.0.1", "-ports", strings.TrimPrefix(srv.URL, "http://127.0.0.1:"),
		"-no-favicon", "-sources", "none", "-db", "w.db", "-ledger", "w.ledger"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, stderr)
	}
	out, stderr, code := cli(t, "hunt", "-db", "w.db", "-json")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, stderr)
	}
	idents, nginx := 0, 0
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var o map[string]any
		if json.Unmarshal([]byte(l), &o) != nil || o["type"] == "summary" || o["tier"] != "identification" {
			continue
		}
		idents++
		if p, _ := o["product"].(string); strings.Contains(strings.ToLower(p), "nginx") {
			nginx++
		}
	}
	tiers, _ := sumMap(t, stderr)["tiers"].(map[string]any)
	if n, _ := tiers["identifications"].(float64); int(n) != idents {
		t.Errorf("the summary counts %v identifications, hunt -json lists %d", tiers["identifications"], idents)
	}
	if nginx != 1 {
		t.Errorf("%d nginx rows in hunt -json, want 1", nginx)
	}
}
