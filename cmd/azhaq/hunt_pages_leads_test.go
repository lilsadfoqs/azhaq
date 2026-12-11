package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pageRow is a record of `report -findings` or a row of `hunt -json`: its tier,
// its kind (report) or best signal (hunt) and, for a lead, its check.
type pageRow struct{ tier, kind, check string }

// pagesOf lists both outputs of a workspace by the path of the URL they name.
func pagesOf(t *testing.T, site *httptest.Server, db string) (report, hunt map[string][]pageRow, headline int) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "f.jsonl")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdReport([]string{"-findings", "-db", db, "-format", "jsonl", "-o", out})
	}); err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	raw, _ := os.ReadFile(out)
	report, hunt = map[string][]pageRow{}, map[string][]pageRow{}
	for _, r := range jsonLines(t, string(raw)) {
		if u, ok := r["url"].(string); ok {
			p := strings.TrimPrefix(u, site.URL)
			report[p] = append(report[p], pageRow{fmt.Sprint(r["tier"]), fmt.Sprint(r["kind"]), fmt.Sprint(r["check"])})
		}
	}
	hout, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	for _, r := range jsonLines(t, hout) {
		p := strings.TrimPrefix(fmt.Sprint(r["key"]), site.URL)
		sig := ""
		if rs, ok := r["reasons"].([]any); ok && len(rs) > 0 {
			sig = fmt.Sprint(rs[0].(map[string]any)["signal"])
		}
		check := ""
		if c, ok := r["check"].(string); ok {
			check = c
		}
		hunt[p] = append(hunt[p], pageRow{fmt.Sprint(r["tier"]), sig, check})
	}
	if h := lastReport(t, errOut).Tiers; h != nil {
		headline = h.Findings
	}
	return report, hunt, headline
}

func runPagesSite(t *testing.T, site *httptest.Server, extra ...string) string {
	t.Helper()
	t.Chdir(t.TempDir())
	db := filepath.Join(t.TempDir(), "p.db")
	args := append([]string{"run", "-url", site.URL + "/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-favicon", "-sources", "none", "-ledger", "off"}, extra...)
	_, rep, code := runContract(t, args...)
	if code != exitOK && code != exitPartial {
		t.Fatalf("exit %d: failed %+v", code, rep.Failed)
	}
	return db
}

func wantRow(t *testing.T, where string, rows map[string][]pageRow, path, tier, kind string) pageRow {
	t.Helper()
	if len(rows[path]) != 1 || rows[path][0].tier != tier || rows[path][0].kind != kind {
		t.Errorf("%s: %s is %v, want one %s %s", where, path, rows[path], tier, kind)
		return pageRow{}
	}
	return rows[path][0]
}

// A Swagger UI page and a plain 500 page are leads, each saying what would
// prove it; a 500 page that holds a stack trace is the one finding. A bare
// status is nothing to a reader, and a viewer's title shows no data.
func TestPagesSwaggerAndPlain500AreLeadsATraceIsAFinding(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<html><title>Acme</title><body><a href="/swagger-ui.html">docs</a> <a href="/plain">a</a> <a href="/trace">b</a></body></html>`)
		case "/swagger-ui.html":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<html><head><title>Swagger UI</title></head><body><div id="swagger-ui"></div></body></html>`)
		case "/plain":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(500)
			io.WriteString(w, `<html><title>Error</title><body>Internal Server Error</body></html>`)
		case "/trace":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(500)
			io.WriteString(w, "java.lang.NullPointerException: user is null\n\tat com.shop.UserController.get(UserController.java:42)\n\tat com.shop.Dispatcher.run(Dispatcher.java:10)\n\tat com.shop.Main.main(Main.java:5)\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	report, hunt, headline := pagesOf(t, site, runPagesSite(t, site))
	swagger := wantRow(t, "hunt", hunt, "/swagger-ui.html", "lead", "api-description")
	plain := wantRow(t, "hunt", hunt, "/plain", "lead", "server-error")
	wantRow(t, "hunt", hunt, "/trace", "finding", "error-disclosure")
	if headline != 1 {
		t.Errorf("hunt's headline counts %d findings, want 1 (the trace)", headline)
	}
	if !strings.Contains(swagger.check, "no credential") {
		t.Errorf("the Swagger UI lead's check %q does not say what would prove it", swagger.check)
	}
	if !strings.Contains(plain.check, "stack trace") {
		t.Errorf("the 500 lead's check %q does not say what would prove it", plain.check)
	}
	if sw := wantRow(t, "report", report, "/swagger-ui.html", "lead", "exposed-panel"); !strings.Contains(sw.check, "no credential") {
		t.Errorf("report's Swagger UI lead check %q", sw.check)
	}
	wantRow(t, "report", report, "/trace", "finding", "error-disclosure")
	for _, r := range report["/plain"] {
		if r.tier == "finding" {
			t.Errorf("report lists a finding for a bare 500: %v", r)
		}
	}
}

// An API description is a finding only when a route it lists, asked with no
// credential, answered with data; a route that answers 401, an empty list or a
// page leaves it a lead, with the check that would prove it.
func TestAPIDescriptionIsALeadUnlessARouteAnswersWithData(t *testing.T) {
	const spec = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/api/items":{"get":{"operationId":"items","responses":{"200":{"description":"ok"}}}}}}`
	for _, c := range []struct {
		name, ct, body string
		status         int
		tier           string
	}{
		{"data", "application/json", `[{"id":1,"name":"a"},{"id":2,"name":"b"}]`, 200, "finding"},
		{"refused", "application/json", `{"error":"no"}`, 401, "lead"},
		{"empty", "application/json", `[]`, 200, "lead"},
		{"page", "text/html", `<html><title>Items</title></html>`, 200, "lead"},
	} {
		t.Run(c.name, func(t *testing.T) {
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Content-Type", "text/html")
					io.WriteString(w, `<html><title>Acme</title><body><a href="/openapi.json">o</a></body></html>`)
				case "/openapi.json":
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, spec)
				case "/api/items":
					w.Header().Set("Content-Type", c.ct)
					w.WriteHeader(c.status)
					io.WriteString(w, c.body)
				default:
					http.NotFound(w, r)
				}
			}))
			defer site.Close()
			report, hunt, _ := pagesOf(t, site, runPagesSite(t, site))
			rec := wantRow(t, "report", report, "/openapi.json", c.tier, "api-description")
			row := wantRow(t, "hunt", hunt, "/openapi.json", c.tier, "api-description")
			if c.tier == "lead" && (!strings.Contains(rec.check, "no credential") || !strings.Contains(row.check, "no credential")) {
				t.Errorf("the lead does not say what control would prove it: report %q, hunt %q", rec.check, row.check)
			}
		})
	}
}

// A GraphQL schema read and an IDE page are leads: names and a page are not data.
func TestGraphQLSchemaAndIDEAreLeads(t *testing.T) {
	site := everyKindSite()
	defer site.Close()
	t.Chdir(t.TempDir())
	db := filepath.Join(t.TempDir(), "g.db")
	if _, rep, code := runContract(t, "run", "-url", site.URL+"/", "-db", db, "-allow", "127.0.0.1", "-graphql", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off"); code != exitOK && code != exitPartial {
		t.Fatalf("exit %d: failed %+v", code, rep.Failed)
	}
	report, hunt, _ := pagesOf(t, site, db)
	rec := wantRow(t, "report", report, "/graphql", "lead", gqlSchemaKind)
	row := wantRow(t, "hunt", hunt, "/graphql", "lead", "graphql")
	if !strings.Contains(rec.check, "no credential") || !strings.Contains(row.check, "no credential") {
		t.Errorf("the lead does not say what control would prove it: report %q, hunt %q", rec.check, row.check)
	}
}
