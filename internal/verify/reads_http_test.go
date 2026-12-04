package verify

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// showDoc stands in for the sign-in of a documentation app as its server's
// UserController::login answers it: no password is an error, a wrong pair is
// an error, the published pair gets a user_token and a cookie. Logout is the
// POST its logout takes. gated false makes it answer a token to anyone.
type showDoc struct {
	mu      sync.Mutex
	pass    string // the password it accepts for "showdoc"
	gated   bool
	logouts []string // cookie and body of each logout it was sent
}

func (s *showDoc) handler(n int, w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.RequestURI() == "/server/index.php?s=/api/user/login":
		_ = r.ParseForm()
		user, pass := r.PostForm.Get("username"), r.PostForm.Get("password")
		switch {
		case s.gated && pass == "":
			fmt.Fprint(w, `{"error_code":10206,"error_message":"no empty password"}`)
		case !s.gated || (user == "showdoc" && pass == s.pass):
			http.SetCookie(w, &http.Cookie{Name: "cookie_token", Value: "tok123"})
			fmt.Fprint(w, `{"error_code":0,"data":{"uid":"1","username":"showdoc","user_token":"tok123"}}`)
		default:
			fmt.Fprint(w, `{"error_code":10210,"error_message":"username or password incorrect"}`)
		}
	case r.Method == http.MethodPost && r.URL.RequestURI() == "/server/index.php?s=/api/user/logout":
		_ = r.ParseForm()
		s.mu.Lock()
		s.logouts = append(s.logouts, r.Header.Get("Cookie")+" "+r.PostForm.Get("confirm"))
		s.mu.Unlock()
		fmt.Fprint(w, `{"error_code":0}`)
	default:
		w.WriteHeader(404)
	}
}

// The published default account of the documentation app signs in, after
// the two controls (no credential, a random wrong one) were refused; the
// proof shows the three answers and a command that sends them without azhaq,
// the password written nowhere, and the session ended with the product's own
// logout.
func TestShowDocPublishedDefaultIsProvedAgainstItsControls(t *testing.T) {
	sd := &showDoc{pass: "123456", gated: true}
	origin, _ := newFixture(t, sd.handler)
	d, count := noFollowDoer()
	lg := catalogEntry(t, "showdoc-default-account")
	if lg.User != "showdoc" || lg.Pass != "123456" || !strings.Contains(lg.Source, "star7th/showdoc") || len(lg.Ports) != 1 || lg.Ports[0] != 4999 {
		t.Fatalf("the entry is not the published account of its source: %+v", lg)
	}
	if got := LoginsForProduct("ShowDoc"); len(got) != 1 || got[0].ID != lg.ID {
		t.Fatalf("catalog for ShowDoc: %+v", got)
	}
	_, out, tried, err := AttemptLogins(context.Background(), d, origin, []DefaultLogin{lg})
	if err != nil || !out.Success || tried != 1 {
		t.Fatalf("out %+v tried %d err %v", out, tried, err)
	}
	if count() != 3 {
		t.Errorf("%d requests, want the two controls and the pair", count())
	}
	const want = "no credential: 200, marker absent; wrong pair: 200, marker absent; the published pair (showdoc): 200 + marker"
	if out.Controls != want || !strings.Contains(out.Proof.Excerpt, want) {
		t.Errorf("controls %q / proof %q", out.Controls, out.Proof.Excerpt)
	}
	cmd := out.Proof.Reproduce
	if strings.Count(cmd, "curl ") != 3 || !strings.Contains(cmd, "read -rs PASS") || !strings.Contains(cmd, "username=showdoc") || !strings.Contains(cmd, `password=$PASS`) {
		t.Errorf("reproduce %q", cmd)
	}
	for _, s := range []string{out.Request, out.Excerpt, out.Proof.Excerpt, cmd} {
		if strings.Contains(s, "123456") {
			t.Errorf("the password is in %q", s)
		}
	}
	lg.Logout(context.Background(), d, origin, out.Cookie, out.Body)
	if len(sd.logouts) != 1 || sd.logouts[0] != "cookie_token=tok123 1" {
		t.Errorf("logout sent %q, want the session cookie and confirm=1", sd.logouts)
	}
}

// A changed password proves nothing, and a page that hands a token to anyone
// is not gated: no pair is sent to it and it is not proved.
func TestShowDocNotProvedWhenThePasswordChangedOrNothingIsGated(t *testing.T) {
	lg := catalogEntry(t, "showdoc-default-account")
	d, _ := noFollowDoer()
	changed := &showDoc{pass: "S3cr3t-changed", gated: true}
	origin, _ := newFixture(t, changed.handler)
	_, out, _, err := AttemptLogins(context.Background(), d, origin, []DefaultLogin{lg})
	if err != nil || out.Success || out.Proof != nil {
		t.Fatalf("a changed password was proved: %+v err %v", out, err)
	}
	open := &showDoc{gated: false}
	origin, h := newFixture(t, open.handler)
	_, out, _, err = AttemptLogins(context.Background(), d, origin, []DefaultLogin{lg})
	if err != nil || out.Success || out.Proof != nil || !strings.Contains(out.Note, "was not proved") {
		t.Fatalf("an ungated answer was proved: %+v err %v", out, err)
	}
	if h.count() != 1 {
		t.Errorf("%d requests, want only the no-credential control", h.count())
	}
	// A marker alone on another path proves nothing either.
	origin, _ = newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html>user_token</html>`)
	})
	_, out, _, err = AttemptLogins(context.Background(), d, origin, []DefaultLogin{lg})
	if err != nil || out.Success {
		t.Fatalf("a page that names user_token was proved: %+v err %v", out, err)
	}
}

// openTSDB serves the two reads of a time-series database. open false makes
// it answer what a gated one answers.
func openTSDB(open bool) func(n int, w http.ResponseWriter, r *http.Request) {
	return func(n int, w http.ResponseWriter, r *http.Request) {
		if !open {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":{"code":401,"message":"Authentication required"}}`)
			return
		}
		switch r.URL.Path {
		case "/api/config":
			fmt.Fprint(w, `{"tsd.network.port":"4242","tsd.network.bind":"0.0.0.0","tsd.core.auto_create_metrics":"true"}`)
		case "/api/stats":
			fmt.Fprint(w, `[{"metric":"tsd.connectionmgr.connections","timestamp":1369350222,"value":"1","tags":{"host":"tsdb-1"}}]`)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":{"code":404,"message":"Endpoint not found"}}`)
		}
	}
}

// The two read-only GETs of the time-series database find its configuration
// and statistics when its answer shows their keys, each read sent once, with
// no credential.
func TestOpenTSDBConfigAndStatsAreReadWithNoCredential(t *testing.T) {
	reads := ReadsForProduct("OpenTSDB")
	if len(reads) != 2 || reads[0].Path != "/api/config" || reads[1].Path != "/api/stats" {
		t.Fatalf("catalog for OpenTSDB: %+v", reads)
	}
	for _, u := range reads {
		if !strings.HasPrefix(u.Source, "https://opentsdb.net/docs/") || len(u.Ports) != 1 || u.Ports[0] != 4242 {
			t.Errorf("%s: source %q ports %v", u.ID, u.Source, u.Ports)
		}
	}
	var methods []string
	origin, h := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		openTSDB(true)(n, w, r)
	})
	want := map[string]string{"/api/config": `"tsd.network.port":"4242"`, "/api/stats": `"metric":"tsd.connectionmgr.connections"`}
	for _, u := range reads {
		found, req, ev, err := u.Check(context.Background(), testDoer(), origin)
		if err != nil || !found {
			t.Fatalf("%s: found %v err %v", u.ID, found, err)
		}
		if !strings.Contains(ev, want[u.Path]) || req != "GET "+u.Path+" with no credential" {
			t.Errorf("%s: request %q evidence %q", u.ID, req, ev)
		}
	}
	if h.count() != 2 {
		t.Errorf("%d requests, want one for each read", h.count())
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Errorf("a %s was sent: the reads are GETs", m)
		}
	}
}

// An answer that does not hold the keys proves nothing: a refusal, another
// body on the path, keys in a page that is not a 200, and a 404 of the API.
func TestOpenTSDBAnswerWithoutItsKeysIsNoFinding(t *testing.T) {
	for name, serve := range map[string]func(n int, w http.ResponseWriter, r *http.Request){
		"a refusal":    openTSDB(false),
		"a not found":  openTSDB(true),
		"another body": func(n int, w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `<html>Welcome</html>`) },
		"keys in a 403": func(n int, w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"tsd.network.port":"4242","metric":"tsd.connectionmgr.x"}`)
		},
		"text, not keys": func(n int, w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `tsd.network.port tsd.connectionmgr.connections`)
		},
	} {
		origin, _ := newFixture(t, serve)
		for _, u := range ReadsForProduct("OpenTSDB") {
			if name == "a not found" {
				u.Path = "/api/other" // a path the stand-in does not serve
			}
			if found, _, ev, err := u.Check(context.Background(), testDoer(), origin); err != nil || found {
				t.Errorf("%s: %s found %v err %v: %q", name, u.ID, found, err, ev)
			}
		}
	}
}

// The evidence of a read keeps the key it matched, never the secrets that sit
// beside it: a configuration body that names a password, a token or a key
// shows none of their values, wherever they fall, however the excerpt is cut.
func TestUnauthReadEvidenceNeverHoldsASecretValue(t *testing.T) {
	filler := strings.Repeat(`"tsd.core.padding.x":"y",`, 12)
	config := `{"tsd.rabbitmq.password":"hunter2",` + filler + `"tsd.network.port":"4242","tsd.http.api_key":"k-777","auth.token":12345,` +
		`"cred":{"credential":"c-888"},"tsd.rtpublisher.rabbitmq.pass":"guest","secret_note": "s-999"}`
	serve := func(n int, w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, config) }
	origin, _ := newFixture(t, serve)
	secrets := []string{"hunter2", "k-777", "12345", "c-888", "guest", "s-999"}
	for _, u := range ReadsForProduct("OpenTSDB") {
		_, _, ev, err := u.Check(context.Background(), testDoer(), origin)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range secrets {
			if strings.Contains(ev, s) {
				t.Errorf("%s: evidence holds %q: %s", u.ID, s, ev)
			}
		}
	}
	u := ReadsForProduct("OpenTSDB")[0]
	if _, _, ev, _ := u.Check(context.Background(), testDoer(), origin); !strings.Contains(ev, `unauthenticated: 200 "tsd.network.port":"4242"`) {
		t.Errorf("evidence is not the matched key and its value: %s", ev)
	}
	// An entry with no window keeps the start of the body, masked before the cut.
	plain := UnauthRead{ID: "p", Product: "x", Path: "/c", Shown: func(int, []byte) bool { return true }}
	long := `{"a":"` + strings.Repeat("z", 150) + `","db_password":"` + strings.Repeat("hunter2", 20) + `"}`
	origin, _ = newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, long) })
	if _, _, ev, _ := plain.Check(context.Background(), testDoer(), origin); strings.Contains(ev, "hunter") || !strings.Contains(ev, "[redacted]") {
		t.Errorf("a cut inside a secret value left it: %s", ev)
	}
	// A body cut inside a value (the read is bounded) is masked too.
	if got := redactSecrets(`{"x":1,"api_key":"abc def, ghi`); strings.Contains(got, "abc") || strings.Contains(got, "ghi") {
		t.Errorf("a cut value stays: %s", got)
	}
}

// A read shows its content or it is no finding, and each read is one GET that
// carries no credential header of any kind.
func TestUnauthReadIsOneGETWithNoCredential(t *testing.T) {
	shown := func(status int, body []byte) bool {
		return status == 200 && strings.Contains(string(body), "CLUSTER-DATA")
	}
	for name, c := range map[string]struct {
		status int
		body   string
		want   bool
	}{
		"content shown":      {200, "cluster status: CLUSTER-DATA", true},
		"a sign-in page":     {401, "please sign in", false},
		"content in a 403":   {403, "CLUSTER-DATA", false},
		"another page":       {200, "<html>Welcome</html>", false},
		"a redirect to home": {302, "", false},
	} {
		var seen []http.Header
		origin, h := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
			seen = append(seen, r.Header.Clone())
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.body)
		})
		u := UnauthRead{ID: "u1", Product: "x", Path: "/status", Shown: shown}
		found, req, _, err := u.Check(context.Background(), testDoer(), origin)
		if err != nil || found != c.want {
			t.Errorf("%s: found %v err %v, want %v", name, found, err, c.want)
		}
		if h.count() != 1 || req != "GET /status with no credential" {
			t.Errorf("%s: %d requests, request %q: want one GET", name, h.count(), req)
		}
		for _, hd := range seen {
			for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
				if hd.Get(k) != "" {
					t.Errorf("%s: the read carried %s", name, k)
				}
			}
		}
	}
}

// Every read of the catalog is a plain GET of a path with no sign-in in it:
// nothing in an entry can send a body, a credential or another method.
func TestEveryUnauthReadIsAPlainGET(t *testing.T) {
	if n := len(UnauthReads()); n != 17 {
		t.Fatalf("%d reads, want the 17 plain reads of the catalog", n)
	}
	for _, u := range UnauthReads() {
		var methods []string
		origin, _ := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
			methods = append(methods, r.Method)
			if _, _, ok := r.BasicAuth(); ok || r.ContentLength > 0 {
				t.Errorf("%s: the read carried a credential or a body", u.ID)
			}
		})
		if _, _, _, err := u.Check(context.Background(), testDoer(), origin); err != nil {
			t.Fatalf("%s: %v", u.ID, err)
		}
		if len(methods) != 1 || methods[0] != http.MethodGet {
			t.Errorf("%s: sent %v, want one GET", u.ID, methods)
		}
	}
}

// The kind the reads had under -verify-logins stays readable: a row an older
// run stored with it keeps its ranking, and the reads now stored rank info.
func TestSeverityOfAnOldBypassRowStaysHigh(t *testing.T) {
	if got := SeverityOf(Result{Kind: KindUnauthenticatedBypass, Label: Proved}); got != "high" {
		t.Errorf("an old unauthenticated-bypass row ranks %q, want high", got)
	}
	if got := SeverityOf(Result{Kind: KindUnauthenticatedRead, Label: Proved}); got != "info" {
		t.Errorf("a plain read ranks %q, want info", got)
	}
}

// Docker's daemon API answers GET /version with its version and API version
// on its unencrypted port; a TLS-only daemon, a refusal and another server do
// not show it.
func TestDockerEngineVersionIsReadWithOneGET(t *testing.T) {
	reads := ReadsForProduct("Docker Engine")
	if len(reads) != 1 || reads[0].Path != "/version" || len(reads[0].Ports) != 1 || reads[0].Ports[0] != 2375 {
		t.Fatalf("catalog for Docker Engine: %+v", reads)
	}
	const sample = `{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"24.0.7"}],` +
		`"Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12","GitCommit":"afdd53b","GoVersion":"go1.20.10","Os":"linux","Arch":"amd64","KernelVersion":"6.1.0"}`
	var methods []string
	origin, h := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		fmt.Fprint(w, sample)
	})
	found, req, ev, err := reads[0].Check(context.Background(), testDoer(), origin)
	if err != nil || !found || req != "GET /version with no credential" || !strings.Contains(ev, `"ApiVersion":"1.43"`) && !strings.Contains(ev, "Docker Engine") {
		t.Fatalf("found %v err %v request %q evidence %q", found, err, req, ev)
	}
	if h.count() != 1 || len(methods) != 1 || methods[0] != "GET /version" {
		t.Errorf("sent %v, want one GET /version", methods)
	}
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"a refusal":      {403, `{"message":"access denied"}`},
		"unauthorized":   {401, sample},
		"another server": {200, `{"version":"1.2.3"}`},
		"a sign-in page": {200, "<html>Sign in</html>"},
	} {
		origin, _ := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.body)
		})
		if found, _, _, err := reads[0].Check(context.Background(), testDoer(), origin); err != nil || found {
			t.Errorf("%s: found %v err %v", name, found, err)
		}
	}
}

// A Nexus that lists its repositories to anyone is one finding: one GET, no
// credential, and the evidence names the count and the formats, the names an
// anonymous visitor sees, and no url.
func TestNexusRepositoryListIsReadWithOneGET(t *testing.T) {
	reads := ReadsForProduct("Nexus")
	if len(reads) != 1 || reads[0].Path != "/service/rest/v1/repositories" || len(reads[0].Ports) != 1 || reads[0].Ports[0] != 8081 ||
		!strings.HasPrefix(reads[0].Source, "https://help.sonatype.com/") {
		t.Fatalf("catalog for Nexus: %+v", reads)
	}
	const list = `[{"name":"maven-central","format":"maven2","type":"proxy","url":"http://127.0.0.1:8081/repository/maven-central"},` +
		`{"name":"maven-releases","format":"maven2","type":"hosted","url":"http://127.0.0.1:8081/repository/maven-releases"},` +
		`{"name":"maven-snapshots","format":"maven2","type":"hosted","url":"http://127.0.0.1:8081/repository/maven-snapshots"},` +
		`{"name":"maven-public","format":"maven2","type":"group","url":"http://127.0.0.1:8081/repository/maven-public"},` +
		`{"name":"npm-hosted","format":"npm","type":"hosted","url":"http://127.0.0.1:8081/repository/npm-hosted"},` +
		`{"name":"npm-proxy","format":"npm","type":"proxy","url":"http://127.0.0.1:8081/repository/npm-proxy"},` +
		`{"name":"docker-hosted","format":"docker","type":"hosted","url":null}]`
	var mu sync.Mutex
	var methods, paths []string
	origin, h := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("the read carried a credential")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, list)
	})
	found, req, ev, err := reads[0].Check(context.Background(), testDoer(), origin)
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	if req != "GET /service/rest/v1/repositories with no credential" {
		t.Errorf("request %q", req)
	}
	if !strings.HasPrefix(ev, "unauthenticated: 200 7 repositories: maven2 4, npm 2, docker 1; names: maven-central, maven-releases") {
		t.Errorf("evidence %q", ev)
	}
	if strings.Contains(ev, "http") || strings.Contains(ev, "127.0.0.1") {
		t.Errorf("evidence holds a url: %q", ev)
	}
	mu.Lock()
	defer mu.Unlock()
	if h.count() != 1 || len(methods) != 1 || methods[0] != http.MethodGet || paths[0] != "/service/rest/v1/repositories" {
		t.Errorf("%d requests %v %v, want one GET of the list and nothing else", h.count(), methods, paths)
	}
}

// A refusal, a sign-in page, an empty list and a body that is not a list of
// repositories are no finding: the read is made once and nothing else is asked.
func TestNexusRepositoryListThatIsNotOpenIsNoFinding(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"401":                   {401, `{"error":"Unauthorized"}`},
		"403":                   {403, `{"error":"Forbidden"}`},
		"a list in a 403":       {403, `[{"name":"a","format":"npm","type":"hosted"}]`},
		"a sign-in page":        {200, `<!DOCTYPE html><html><head><title>Sign in</title></head><body>Sign in to Nexus Repository</body></html>`},
		"an empty list":         {200, `[]`},
		"another json array":    {200, `[{"id":1,"title":"x"}]`},
		"an entry without type": {200, `[{"name":"a","format":"npm","type":"hosted"},{"name":"b","format":"npm"}]`},
		"an object":             {200, `{"name":"a","format":"npm","type":"hosted"}`},
		"a redirect":            {302, ``},
	} {
		origin, h := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.body)
		})
		found, _, _, err := ReadsForProduct("Nexus")[0].Check(context.Background(), testDoer(), origin)
		if err != nil || found {
			t.Errorf("%s: found %v err %v", name, found, err)
		}
		if h.count() != 1 {
			t.Errorf("%s: %d requests, want one", name, h.count())
		}
	}
}

// One repository is the singular, and a long list keeps its count and its
// formats before any name, whatever the cut.
func TestNexusRepositorySummaryKeepsTheCountFirst(t *testing.T) {
	if got := nexusSummary([]byte(`[{"name":"only","format":"raw","type":"hosted"}]`)); got != "1 repository: raw 1; names: only" {
		t.Errorf("one repository: %q", got)
	}
	var sb strings.Builder
	sb.WriteString("[")
	for i := 0; i < 60; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"name":"repository-number-%d","format":"maven2","type":"hosted"}`, i)
	}
	sb.WriteString("]")
	origin, _ := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, sb.String()) })
	_, _, ev, err := ReadsForProduct("Nexus")[0].Check(context.Background(), testDoer(), origin)
	if err != nil || !strings.HasPrefix(ev, "unauthenticated: 200 60 repositories: maven2 60; names: repository-number-0, ") {
		t.Errorf("err %v evidence %q", err, ev)
	}
}

// Every name the scan or a page gives a Nexus 3 asks the one read, once: the
// Server token and the nexus-panel template ("Nexus"), a page title and the
// product's own names, and the nexus-detect template's title as the scan names
// it. NexusPHP and a bare vendor are not a Nexus.
func TestNexusEveryNameTheScanGivesAsksTheRead(t *testing.T) {
	for _, name := range []string{
		"Nexus", "nexus", "Nexus Repository Manager", "Nexus Repository", "Sonatype Nexus Repository",
		"Sonatype Nexus Repository Manager", "sonatype nexus repository manager",
		"Nexus Repository Manager (NRM) Instance Detection Template",
	} {
		if got := ReadsForProduct(name); len(got) != 1 || got[0].ID != "nexus-repositories" {
			t.Errorf("%q: reads %+v", name, got)
		}
	}
	for _, name := range []string{"NexusPHP", "Sonatype", "Nexus IQ Server", ""} {
		for _, u := range ReadsForProduct(name) {
			if u.ID == "nexus-repositories" {
				t.Errorf("%q asks the Nexus read", name)
			}
		}
	}
}

// Probe says the status of the answer: a refusal is told apart from a page
// that is not the product's.
func TestProbeSaysTheStatusOfTheAnswer(t *testing.T) {
	for _, status := range []int{200, 401, 403, 404} {
		origin, _ := newFixture(t, func(n int, w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) })
		got, found, _, _, err := ReadsForProduct("Nexus")[0].Probe(context.Background(), testDoer(), origin)
		if err != nil || got != status || found {
			t.Errorf("status %d: got %d found %v err %v", status, got, found, err)
		}
	}
}
