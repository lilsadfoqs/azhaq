package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
)

// ShowDoc's published account, end to end: the two controls and the pair are
// three POSTs, the session is ended with the product's logout, all four are
// ledger lines of azhaq-verify-logins, and the password is nowhere in the
// output.
func TestVerifyLoginsShowDocDefaultIsProvedAndLoggedOut(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "ShowDoc/3.2.0", func(n int, w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case "/server/index.php?s=/api/user/login":
			r.ParseForm()
			switch {
			case r.Form.Get("password") == "":
				w.Write([]byte(`{"error_code":10206,"error_message":"no empty password"}`))
			case r.Form.Get("username") == "showdoc" && r.Form.Get("password") == "123456":
				w.Header().Set("Set-Cookie", "cookie_token=tok; Path=/")
				w.Write([]byte(`{"error_code":0,"data":{"username":"showdoc","user_token":"tok"}}`))
			default:
				w.Write([]byte(`{"error_code":10210,"error_message":"username or password incorrect"}`))
			}
		case "/server/index.php?s=/api/user/logout":
			w.Write([]byte(`{"error_code":0}`))
		default:
			w.Write([]byte("<html>front page</html>"))
		}
	})
	db := filepath.Join(t.TempDir(), "w.db")
	out, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify-logins")) })
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	var logins, logouts int
	for _, r := range fx.requests() {
		switch {
		case strings.HasPrefix(r, "POST /server/index.php?s=/api/user/login"):
			logins++
		case strings.HasPrefix(r, "POST /server/index.php?s=/api/user/logout"):
			logouts++
		}
	}
	if logins != 3 || logouts != 1 {
		t.Errorf("%d sign-in POSTs and %d logouts, want 3 and 1: %v", logins, logouts, fx.requests())
	}
	f := loginFindingOf(t, db, "default-login")
	if f.Label != "proved" && !strings.Contains(strings.ToLower(out+errOut), "proved") {
		t.Errorf("finding %+v is not proved", f)
	}
	if strings.Contains(out+errOut, "123456") {
		t.Error("the password is in the output")
	}
	n := 0
	if err := ledger.Read(db+".ledger.jsonl", func(e ledger.Entry) error {
		if e.Collector == "azhaq-verify-logins" && e.Kind == "http" {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Errorf("%d azhaq-verify-logins http lines, want 4 (two controls, the pair, the logout)", n)
	}
}

// OpenTSDB's two reads under -verify alone, end to end: one GET of each, sent
// with no credential, two stored findings, each a request of the budget and a
// ledger line of azhaq-verify.
func TestVerifyOpenTSDBReadsAreFoundAndCounted(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "OpenTSDB/2.4.1", func(n int, w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/config":
			w.Write([]byte(`{"tsd.network.port":"4242","tsd.core.auto_create_metrics":"true"}`))
		case "/api/stats":
			w.Write([]byte(`[{"metric":"tsd.connectionmgr.connections","timestamp":1,"value":"1","tags":{"host":"h"}}]`))
		default:
			w.Write([]byte("<html>front page</html>"))
		}
	})
	db := filepath.Join(t.TempDir(), "w.db")
	_, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) })
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	got := map[string]int{}
	for _, r := range fx.requests() {
		if strings.HasPrefix(r, "GET /api/config") || strings.HasPrefix(r, "GET /api/stats") {
			got[strings.Fields(r)[1]]++
			if !strings.HasSuffix(r, " auth=") {
				t.Errorf("a read carried a credential: %s", r)
			}
		}
	}
	if got["/api/config"] != 1 || got["/api/stats"] != 1 {
		t.Errorf("requests %v, want one GET of each", got)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	stored, _ := st.Observations()
	paths := map[string]bool{}
	for _, r := range verifyResultsOf(stored) {
		if r.Kind == verify.KindUnauthenticatedRead && r.Label == verify.Observed && r.Severity == "info" {
			paths[strings.TrimPrefix(r.URL, fx.URL)] = true
		}
	}
	if !paths["/api/config"] || !paths["/api/stats"] {
		t.Errorf("stored findings %v, want both reads", paths)
	}
	n := 0
	if err := ledger.Read(db+".ledger.jsonl", func(e ledger.Entry) error {
		if e.Collector == "azhaq-verify" && e.Kind == "http" {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("%d azhaq-verify http ledger lines, want the two reads", n)
	}
}

// Without -verify the reads are not sent, and -verify-logins alone does not
// send them either: they belong to -verify.
func TestPlainReadsAreNotSentWithoutVerify(t *testing.T) {
	for _, extra := range [][]string{nil, {"-verify-logins"}} {
		egress.Reset()
		fx := newLoginFixture(t, "OpenTSDB/2.4.1", func(n int, w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"tsd.network.port":"4242"}`))
		})
		db := filepath.Join(t.TempDir(), "w.db")
		if _, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, extra...)) }); err != nil {
			t.Fatalf("run %v: %v\n%s", extra, err, errOut)
		}
		for _, r := range fx.requests() {
			if strings.HasPrefix(r, "GET /api/config") || strings.HasPrefix(r, "GET /api/stats") {
				t.Errorf("%v: %s was sent", extra, r)
			}
		}
		egress.Reset()
	}
}

// A stand-in that gates the API answers 401 to the reads: they are asked once
// each, and nothing is reported.
func TestVerifyGatedOpenTSDBIsNotReported(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "OpenTSDB/2.4.1", func(n int, w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"code":401,"message":"Authentication required"}}`))
			return
		}
		w.Write([]byte("<html>front page</html>"))
	})
	db := filepath.Join(t.TempDir(), "w.db")
	out, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) })
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	asked := 0
	for _, r := range fx.requests() {
		if strings.HasPrefix(r, "GET /api/config") || strings.HasPrefix(r, "GET /api/stats") {
			asked++
		}
	}
	if asked != 2 {
		t.Errorf("%d reads asked, want one of each", asked)
	}
	for _, r := range verifyRowsOf(t, out) {
		if r["kind"] == "unauthenticated-read" {
			t.Errorf("a gated API was reported: %v", r)
		}
	}
	if g, err := readGraph(db); err != nil {
		t.Fatal(err)
	} else if strings.Contains(string(mustJSON(buildFindings(g))), "tsd.network.port") {
		t.Error("a finding names the configuration of a gated API")
	}
}

// A configuration read that sits beside a password shows the matched key and
// nothing of the password: not in the run's output, the stored result, its
// proof, the findings, `report -findings` or `hunt`.
func TestVerifyOpenTSDBConfigNeverPrintsASecret(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "OpenTSDB/2.4.1", func(n int, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/config" {
			w.Write([]byte(`{"tsd.rabbitmq.password": "hunter2","tsd.network.port": "4242"}`))
			return
		}
		w.Write([]byte("<html>front page</html>"))
	})
	db := filepath.Join(t.TempDir(), "w.db")
	out, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) })
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	all := out + errOut
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	set := buildFindings(g)
	raw, _ := json.Marshal(set)
	all += string(raw)
	if !strings.Contains(string(raw), `tsd.network.port`) {
		t.Fatalf("no finding holds the matched key: %s", raw)
	}
	for _, args := range [][]string{
		{"report", "-findings", "-db", db},
		{"export", "-format", "findings", "-db", db},
		{"export", "-format", "findings-md", "-db", db},
		{"hunt", "-db", db},
		{"hunt", "-db", db, "-json"},
		{"show", "-db", db},
	} {
		args := args
		o, e, _ := captureBoth(t, func() error { return run(args) })
		all += o + e
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	stored, _ := st.Observations()
	for _, o := range stored {
		all += string(o.Payload)
	}
	if strings.Contains(all, "hunter2") {
		i := strings.Index(all, "hunter2")
		t.Errorf("the password is printed or stored: ...%s...", all[max(0, i-120):min(len(all), i+60)])
	}
}

// An entry with no window keeps the start of the body, with every secret
// value masked: the same guarantee for the read of any product.
func TestVerifyUnauthReadWithoutAWindowNeverPrintsASecret(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "Zeppelin/0.10.0", func(n int, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/version" {
			w.Write([]byte(`{"status":"OK","body":{"version":"0.10.0","admin_token":"hunter2","apiKey":"hunter2"}}`))
			return
		}
		w.Write([]byte("<html>front page</html>"))
	})
	db := filepath.Join(t.TempDir(), "w.db")
	out, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) })
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(buildFindings(g))
	all := out + errOut + string(raw)
	if !strings.Contains(string(raw), `"version":"0.10.0"`) {
		t.Fatalf("the read found nothing: %s", raw)
	}
	if strings.Contains(all, "hunter2") {
		t.Errorf("a secret value is printed: %s", all)
	}
}

// A Nexus under -verify alone, end to end: one GET of the repository list,
// no credential, a stored finding that names the count and the formats, one
// request of the budget and one ledger line. A 401 and a sign-in page answered
// with a 200 are no result.
func TestVerifyNexusRepositoryListIsFoundOrNoResult(t *testing.T) {
	const list = `[{"name":"maven-central","format":"maven2","type":"proxy","url":"http://127.0.0.1:8081/repository/maven-central"},` +
		`{"name":"npm-hosted","format":"npm","type":"hosted","url":"http://127.0.0.1:8081/repository/npm-hosted"}]`
	for name, c := range map[string]struct {
		serve func(w http.ResponseWriter)
		want  bool
		note  string
	}{
		"the list":      {func(w http.ResponseWriter) { w.Write([]byte(list)) }, true, "plain reads: 1 answered, 1 observed, 0 not open (401 or 403)"},
		"a 401":         {func(w http.ResponseWriter) { w.WriteHeader(401); w.Write([]byte(`{"error":"Unauthorized"}`)) }, false, "plain reads: 1 answered, 0 observed, 1 not open (401 or 403)"},
		"a sign-in 200": {func(w http.ResponseWriter) { w.Write([]byte(`<html><title>Sign in</title>Sign in to Nexus</html>`)) }, false, "plain reads: 1 answered, 0 observed, 0 not open (401 or 403)"},
	} {
		egress.Reset()
		fx := newLoginFixture(t, "Nexus/3.21.1-01 (OSS)", func(n int, w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/service/rest/v1/repositories" {
				c.serve(w)
				return
			}
			w.Write([]byte("<html>front page</html>"))
		})
		db := filepath.Join(t.TempDir(), "w.db")
		out, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) })
		if err != nil {
			t.Fatalf("%s: run: %v\n%s", name, err, errOut)
		}
		asked := 0
		for _, r := range fx.requests() {
			if strings.Contains(r, "/service/rest/") || strings.Contains(r, "/repository/") {
				asked++
				if !strings.HasPrefix(r, "GET /service/rest/v1/repositories ") || !strings.HasSuffix(r, " auth=") {
					t.Errorf("%s: unexpected request %s", name, r)
				}
			}
		}
		if asked != 1 {
			t.Errorf("%s: %d requests of the list or a repository, want one", name, asked)
		}
		if !strings.Contains(out+errOut, c.note) {
			t.Errorf("%s: the summary does not say %q", name, c.note)
		}
		var read map[string]any
		for _, r := range verifyRowsOf(t, out) {
			if r["kind"] == "unauthenticated-read" {
				read = r
			}
		}
		if !c.want {
			if read != nil {
				t.Errorf("%s: reported %v", name, read)
			}
			egress.Reset()
			continue
		}
		if read == nil || read["label"] != "observed" || read["severity"] != "info" || !strings.Contains(fmt.Sprint(read["evidence"]), "2 repositories: maven2 1, npm 1") {
			t.Errorf("%s: row %v", name, read)
		}
		if strings.Contains(out+errOut, "/repository/maven-central") {
			t.Errorf("%s: a repository url is printed", name)
		}
		n := 0
		if err := ledger.Read(db+".ledger.jsonl", func(e ledger.Entry) error {
			if e.Collector == "azhaq-verify" && e.Kind == "http" {
				n++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%s: %d azhaq-verify ledger lines, want one", name, n)
		}
		egress.Reset()
	}
}

// A Nexus the scan names twice (the panel template's "Nexus" and the
// nexus-detect template's own title) is asked the repository list once.
func TestVerifyNexusNamedTwiceIsReadOnce(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "", func(n int, w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/service/rest/swagger.json":
			w.Write([]byte(`{"swagger":"2.0","info":{"title":"Nexus Repository Manager","version":"3.21.1-01"}}`))
		case "/service/rest/v1/repositories":
			w.Write([]byte(`[{"name":"raw-hosted","format":"raw","type":"hosted"}]`))
		default:
			w.Write([]byte(`<html><head><title>Sonatype Nexus Repository</title></head><body><script src="static/nexus-coreui-bundle.js?_v=3.21.1-01"></script></body></html>`))
		}
	})
	db := filepath.Join(t.TempDir(), "w.db")
	args := []string{"-url", fx.URL + "/", "-db", db, "-json", "-depth", "0", "-no-favicon", "-no-takeover", "-verify"}
	if _, errOut, err := captureBoth(t, func() error { return cmdRun(args) }); err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	stored, _ := st.Observations()
	names := map[string]bool{}
	for _, s := range loginWebServices(stored) {
		names[s.Product] = true
	}
	if len(names) < 2 {
		t.Fatalf("the scan named the Nexus %v: the test needs two names", names)
	}
	asked := 0
	for _, r := range fx.requests() {
		if strings.HasPrefix(r, "GET /service/rest/v1/repositories ") {
			asked++
		}
	}
	if asked != 1 {
		t.Errorf("%d reads of the list, want one", asked)
	}
}
