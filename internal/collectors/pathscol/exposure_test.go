package pathscol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/statechange"
	"github.com/lilsadfoqs/azhaq/types"
)

const (
	homePage  = `<html><head><title>Acme</title></head><body>welcome to acme</body></html>`
	otherPage = `<html><head><title>Welcome</title></head><body>Nothing to see on this page.</body></html>`
)

// packFile is one file of the pack as a server would serve it: the path of
// a template, what a real file of that kind holds, and what masking keeps
// out of the evidence.
type packFile struct {
	kind, template, path, ctype, body string
	secrets                           []string
}

var packFiles = []packFile{
	{"credentials", "credentials-json", "credentials.json", "application/json",
		`{"installed":{"client_id":"1234567890-abcdefg.apps.googleusercontent.com","project_id":"acme","client_secret":"Zk3vQ9pLm2Xr7TnB5wYc8HdE"}}`,
		[]string{"Zk3vQ9pLm2Xr7TnB5wYc8HdE"}},
	{"config", "mysql-config-exposure", ".my.cnf", "text/plain",
		"[client]\nuser=root\npassword=Sup3rS3cretPw\nhost=localhost\n",
		[]string{"Sup3rS3cretPw"}},
	{"backup", "kanboard-database-exposure", "data/db.sqlite", "application/octet-stream",
		"SQLite format 3\x00\x10\x00\x01\x01\x00@  CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT)",
		[]string{"AUTOINCREMENT"}},
	{"vcs", "git-credentials-disclosure", ".git-credentials", "text/plain",
		"https://octocat:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com\n",
		[]string{"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}},
	{"dev", "circleci-config", ".circleci/config.yml", "text/yaml",
		"version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/base:stable\n    environment:\n      DEPLOY_TOKEN: 9f8e7d6c5b4a39281706\n",
		[]string{"9f8e7d6c5b4a39281706"}},
	{"debug", "nginx-status", "nginx_status", "text/plain",
		"Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n",
		nil},
	{"logs", "laravel-log-file", "storage/logs/laravel.log", "text/plain",
		"[2026-11-02 10:14:09] local.ERROR: SQLSTATE[HY000] [1045] Access denied for user 'forge'@'localhost' (password: YES) {\"userId\":3}\nGET /api/user?api_token=9f8e7d6c5b4a39281706\n#0 /var/www/vendor/laravel/framework/src/Illuminate/Database/Connection.php(664)\n",
		[]string{"9f8e7d6c5b4a39281706"}},
	{"api", "prometheus-targets", "api/v1/targets", "application/json",
		`{"status": "success", "data": {"activeTargets": [{"labels": {"instance": "10.0.0.5:9100", "job": "node"}, "health": "up"}]}}`,
		nil},
	{"listing", "umbraco-directory-listing", "App_Data/", "text/html",
		"<html><head><title>127.0.0.1 - /App_Data/</title></head><body><H1>127.0.0.1 - /App_Data/</H1><hr>\n<pre><A HREF=\"/\">[To Parent Directory]</A><br><br> 2/11/2026 10:14 AM &lt;dir&gt; <A HREF=\"/App_Data/TEMP/\">TEMP</A><br> 2/11/2026 10:14 AM 1024 <A HREF=\"/App_Plugins/x\">/App_Plugins/</A><br></pre><hr></body></html>",
		nil},
}

type exposureRow struct {
	URL, Template, Name, Severity, Kind, Excerpt string
	Status                                       int
}

type packRun struct {
	hits   []exposureRow
	raw    []string       // every observation payload of the sweep
	urls   []string       // the "url" rows
	sweep  map[string]any // the sweep's own record
	guard  map[string]any
	denied map[string]any
}

// runPack sweeps the server with the pack on and nothing else but one
// built-in path.
func runPack(t *testing.T, base string) packRun {
	t.Helper()
	fetch.Reset()
	egress.Reset()
	t.Cleanup(fetch.Reset)
	t.Cleanup(egress.Reset)
	var r packRun
	col := &Collector{Client: http.DefaultClient, Wordlist: []string{"login"}, ExposureChecks: true}
	_, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": base + "/"}}, func(o types.Observation) error {
		r.raw = append(r.raw, string(o.Payload))
		var m map[string]any
		_ = json.Unmarshal(o.Payload, &m)
		switch o.Kind {
		case ExposureKind:
			var h struct {
				URL      string `json:"url"`
				Template string `json:"template"`
				Name     string `json:"name"`
				Severity string `json:"severity"`
				Kind     string `json:"exposure"`
				Excerpt  string `json:"excerpt"`
				Status   int    `json:"status"`
			}
			_ = json.Unmarshal(o.Payload, &h)
			r.hits = append(r.hits, exposureRow{h.URL, h.Template, h.Name, h.Severity, h.Kind, h.Excerpt, h.Status})
		case "url":
			r.urls = append(r.urls, m["url"].(string))
		case SweepKind:
			r.sweep = m
		case GuardKind:
			r.guard = m
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// site serves each of files at its path with answer, the home page at /, and a 404 for anything else.
func site(t *testing.T, serve func(w http.ResponseWriter, r *http.Request, f packFile)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(homePage))
			return
		}
		for _, f := range packFiles {
			if r.URL.Path == "/"+f.path {
				serve(w, r, f)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExposurePackServedFileIsAHitPerKind(t *testing.T) {
	srv := site(t, func(w http.ResponseWriter, _ *http.Request, f packFile) {
		w.Header().Set("Content-Type", f.ctype)
		_, _ = w.Write([]byte(f.body))
	})
	run := runPack(t, srv.URL)
	got := map[string]exposureRow{}
	for _, h := range run.hits {
		got[h.Template] = h
	}
	for _, f := range packFiles {
		t.Run(f.kind, func(t *testing.T) {
			h, ok := got[f.template]
			if !ok {
				t.Fatalf("%s at /%s is no hit; hits: %v", f.template, f.path, run.hits)
			}
			if h.URL != srv.URL+"/"+f.path || h.Status != 200 || h.Kind != f.kind || h.Name == "" || h.Severity == "" {
				t.Errorf("hit = %+v", h)
			}
			if h.Excerpt == "" {
				t.Error("no excerpt")
			}
		})
	}
	if len(run.hits) != len(packFiles) {
		t.Errorf("%d hits for %d files: %v", len(run.hits), len(packFiles), run.hits)
	}
	if len(run.urls) != 0 {
		t.Errorf("the pack's hits are not map rows (their bodies are never stored raw): %v", run.urls)
	}
	// No payload of the sweep holds a secret of the files.
	for _, f := range packFiles {
		for _, s := range f.secrets {
			for _, raw := range run.raw {
				if strings.Contains(raw, s) {
					t.Errorf("%s: a payload holds %q: %s", f.template, s, raw)
				}
			}
		}
	}
}

func TestExposurePackAnswerWithOtherTextIsNoHit(t *testing.T) {
	for name, serve := range map[string]func(w http.ResponseWriter, r *http.Request, f packFile){
		"a 200 page with other text": func(w http.ResponseWriter, _ *http.Request, f packFile) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(otherPage))
		},
		"a 200 text answer with other text": func(w http.ResponseWriter, _ *http.Request, f packFile) {
			w.Header().Set("Content-Type", f.ctype)
			_, _ = w.Write([]byte("nothing of the file is here, only prose about the weather"))
		},
		"the file's text with a 404": func(w http.ResponseWriter, _ *http.Request, f packFile) {
			w.Header().Set("Content-Type", f.ctype)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(f.body))
		},
		"a redirect whose page holds the file's text": func(w http.ResponseWriter, r *http.Request, f packFile) {
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte(f.body))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := site(t, serve)
			if run := runPack(t, srv.URL); len(run.hits) != 0 {
				t.Fatalf("hits: %v", run.hits)
			}
		})
	}
}

func TestExposurePackWildcardHostGivesNoHit(t *testing.T) {
	for _, f := range packFiles {
		t.Run(f.kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", f.ctype)
				_, _ = w.Write([]byte(f.body)) // every path, the root and the made-up ones too
			}))
			t.Cleanup(srv.Close)
			run := runPack(t, srv.URL)
			if len(run.hits) != 0 {
				t.Fatalf("a host that answers every path the same way gave hits: %v", run.hits)
			}
			if run.guard == nil || run.guard["dropped"] == nil {
				t.Fatalf("the guard dropped nothing: %v", run.guard)
			}
		})
	}
}

func TestExposurePackAsksEachPathOnceWithGET(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.RequestURI()]++
		methods = append(methods, r.Method)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	run := runPack(t, srv.URL)
	for p, n := range asked {
		if n != 1 {
			t.Errorf("%s asked %d times", p, n)
		}
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("a %s request", m)
		}
	}
	words := ExposureWords()
	for _, w := range words {
		if asked["/"+w] != 1 {
			t.Fatalf("/%s asked %d times", w, asked["/"+w])
		}
	}
	pack, _ := run.sweep["exposure_checks"].(map[string]any)
	if pack["listed"] != float64(len(words)) || pack["sent"] != float64(len(words)) {
		t.Errorf("the sweep's record of the pack: %v, want %d listed and sent", pack, len(words))
	}
}

func TestExposurePackStopsAtMaxRequests(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, strings.TrimPrefix(r.URL.RequestURI(), "/"))
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	fetch.Reset()
	egress.Reset()
	t.Cleanup(fetch.Reset)
	t.Cleanup(egress.Reset)
	egress.SetMaxRequests(40)
	var sweep map[string]any
	col := &Collector{Client: http.DefaultClient, Wordlist: []string{"login"}, ExposureChecks: true}
	if _, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(o types.Observation) error {
		if o.Kind == SweepKind {
			_ = json.Unmarshal(o.Payload, &sweep)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(seen) > 40 {
		t.Fatalf("%d requests reached the server under -max-requests 40", len(seen))
	}
	words := ExposureWords()
	// The first of the order are asked; the last are not.
	for _, w := range words[:5] {
		if !slices.Contains(seen, w) {
			t.Errorf("%s, among the first of the pack, was not asked", w)
		}
	}
	if slices.Contains(seen, words[len(words)-1]) {
		t.Error("the last path of the pack was asked within 40 requests")
	}
	pack, _ := sweep["exposure_checks"].(map[string]any)
	refused, _ := pack["refused"].(map[string]any)
	if len(refused) == 0 {
		t.Errorf("the sweep's record does not name the refusal: %v", pack)
	}
}

func TestExposurePackStopsAtTheKillFile(t *testing.T) {
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	fetch.Reset()
	egress.Reset()
	t.Cleanup(fetch.Reset)
	t.Cleanup(egress.Reset)
	path := filepath.Join(t.TempDir(), "run.stop")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(egress.SetKill(path))
	col := &Collector{Client: http.DefaultClient, Wordlist: []string{"login"}, ExposureChecks: true}
	if _, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(types.Observation) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d requests reached the server with the kill file there", n)
	}
}

func TestExposureWordsAreNotAskedElsewhere(t *testing.T) {
	words := ExposureWords()
	if len(words) < 300 {
		t.Fatalf("%d words", len(words))
	}
	product := ProductWords()
	seen := map[string]bool{}
	for _, w := range words {
		switch {
		case seen[w]:
			t.Errorf("%s twice", w)
		case slices.Contains(DefaultWordlist, w), slices.Contains(product, w):
			t.Errorf("%s is a path check or a product check already", w)
		case strings.HasPrefix(w, "/"):
			t.Errorf("%s has a leading slash", w)
		}
		seen[w] = true
	}
	// Every path of the pack that is left out holds a word that declares a state change.
	for _, p := range detect.ExposurePaths() {
		if w := strings.TrimPrefix(p, "/"); w != "" && !seen[w] && !slices.Contains(DefaultWordlist, w) && !slices.Contains(product, w) {
			if !strings.Contains(strings.ToLower(w), "setup") && !strings.Contains(strings.ToLower(w), "install") {
				t.Errorf("%s is left out for no state-changing word", w)
			}
		}
	}
}

func TestMaskedExcerpt(t *testing.T) {
	for name, c := range map[string]struct {
		body   string
		out    []string // what the excerpt must hold
		hidden []string // what it must not
	}{
		"env lines":  {"APP_ENV=prod\nDB_PASSWORD=hunter2hunter2\nAPI_KEY=abc123def456\n", []string{"APP_ENV=prod", "DB_PASSWORD=" + kept}, []string{"hunter2hunter2", "abc123def456"}},
		"crlf":       {"[client]\r\npassword=hunter2hunter2\r\n", []string{"[client]", "password=" + kept}, []string{"hunter2hunter2"}},
		"json":       {`{"db_user":"acme","db_password":"hunter2hunter2","port":5432}`, []string{`"db_user":"acme"`, `"db_password":"` + kept + `"`}, []string{"hunter2hunter2"}},
		"xml":        {"<settings><server><password>hunter2hunter2</password></server></settings>", []string{"<password>" + kept + "</password>"}, []string{"hunter2hunter2"}},
		"yaml":       {"production:\n  adapter: postgresql\n  password: \"hunter2hunter2\"\n", []string{"adapter: postgresql", "password: \"" + kept + "\""}, []string{"hunter2hunter2"}},
		"php define": {"<?php\ndefine('DB_NAME', 'acme');\ndefine('DB_PASSWORD', 'hunter2hunter2');\n$conf = array('api_key' => 'abcd1234efgh');\n$db_password = 'hunter2hunter2';\n?>", []string{"DB_NAME", "'DB_PASSWORD', '" + kept + "'"}, []string{"hunter2hunter2", "abcd1234efgh"}},
		"url":        {"url = https://octocat:hunter2hunter2@github.com/acme/app.git\n", []string{"https://octocat:" + kept + "@github.com"}, []string{"hunter2hunter2"}},
		"key":        {"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyzxyzxyz\nabcdefabcdef\n-----END RSA PRIVATE KEY-----\n", []string{"BEGIN RSA PRIVATE KEY", kept}, []string{"MIIEowIBAAKCAQEA", "abcdefabcdef"}},
		"htpasswd":   {"admin:$apr1$x7Kq9d$hV3s8Uo1mZk2Ol0pQ9rT./\n", []string{"admin:" + kept}, []string{"hV3s8Uo1mZk2Ol0pQ9rT"}},
		"sql":        {"CREATE TABLE users (id int);\nINSERT INTO users VALUES (1,'ada','ada@example.com');\n", []string{"CREATE TABLE users", "VALUES (" + kept + ")"}, []string{"ada@example.com"}},
		"token":      {"auth:\n  note: deploy\n  ref: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n", []string{"ghp_ab"}, []string{"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}},
		"log line":   {"[2026-11-02 10:14:09] local.ERROR: GET /api/user?api_token=9f8e7d6c5b4a39281706&page=2 by ada@acme.test\n", []string{"local.ERROR", "api_token=" + kept, "page=2", kept + "@acme.test"}, []string{"9f8e7d6c5b4a39281706", "ada@"}},
		"bearer":     {"request headers: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9abcdef\n", []string{"request headers", "Bearer " + kept}, []string{"eyJhbGciOiJIUzI1NiJ9abcdef"}},
		"debug cell": {`<tr><td class="e">DB_PASSWORD </td><td class="v">hunter2hunter2 </td></tr><tr><td class="e">APP_ENV </td><td class="v">prod </td></tr>`, []string{"APP_ENV", "prod", `<td class="v">` + kept + "</td>"}, []string{"hunter2hunter2"}},
		"binary":     {"SQLite format 3\x00\x10\x00 secret rows", []string{"binary, SQLite f"}, []string{"secret rows"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := maskedExcerpt([]byte(c.body))
			for _, s := range c.out {
				if !strings.Contains(got, s) {
					t.Errorf("excerpt %q lacks %q", got, s)
				}
			}
			for _, s := range c.hidden {
				if strings.Contains(got, s) {
					t.Errorf("excerpt %q holds %q", got, s)
				}
			}
		})
	}
}

func TestExposurePackHoldsThePaceAndDenyPath(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	fetch.Reset()
	egress.Reset()
	t.Cleanup(fetch.Reset)
	t.Cleanup(egress.Reset)
	words := ExposureWords()
	deny := "/" + words[3]
	egress.SetDenyPath(func(raw string) string {
		if strings.HasSuffix(raw, deny) {
			return "test"
		}
		return ""
	})
	egress.SetMaxRequests(25)
	egress.SetRate(20) // a burst of 4, then 20 a second
	start := time.Now()
	col := &Collector{Client: http.DefaultClient, Wordlist: []string{"login"}, ExposureChecks: true}
	if _, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(types.Observation) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 700*time.Millisecond {
		t.Errorf("%d requests at 20 a second took %v", len(seen), took)
	}
	if slices.Contains(seen, deny) {
		t.Errorf("%s was asked: a -deny-path rule keeps it out", deny)
	}
}

// The numbers docs/commands/run.md gives for the pack.
func TestExposurePackSize(t *testing.T) {
	paths := detect.ExposurePaths()
	held := 0
	for _, p := range paths {
		if w := strings.TrimPrefix(p, "/"); w != "" {
			if word, _ := statechange.OfTarget("/" + w); word != "" {
				held++
			}
		}
	}
	if got := len(ExposureWords()); got != 662 || held != 15 || len(paths) != 662+held+1 { // the +1 is the root, which is the page
		t.Errorf("%d words, %d held back for a state change, %d paths in all", got, held, len(paths))
	}
}

func TestExposurePackIsCountedAsGuessesOfTheHost(t *testing.T) {
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	fetch.Reset()
	egress.Reset()
	t.Cleanup(fetch.Reset)
	t.Cleanup(egress.Reset)
	egress.SetHostGuesses(30)
	t.Cleanup(func() { egress.SetHostGuesses(0) }) // egress.Reset leaves the cap
	var sweep map[string]any
	col := &Collector{Client: fetch.Client(http.DefaultClient), Wordlist: []string{"login"}, ExposureChecks: true}
	if _, err := col.Run(ledger.WithCollector(context.Background(), Name), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(o types.Observation) error {
		if o.Kind == SweepKind {
			_ = json.Unmarshal(o.Payload, &sweep)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 30 {
		t.Errorf("%d requests reached a host with -host-guesses 30", n)
	}
	pack, _ := sweep["exposure_checks"].(map[string]any)
	if refused, _ := pack["refused"].(map[string]any); refused["-host-guesses reached for this host"] == nil {
		t.Errorf("the refusal is not named: %v", pack)
	}
}

// With no limit on requests the guesses of an API description, asked one at
// a time, go on beside the pack: the sweep does not wait 26 round trips for
// them (#972). Under a limit they are asked first, as the rest of the map is.
func TestDescriptionGuessesGoOnBesideThePack(t *testing.T) {
	pack := map[string]bool{}
	for _, w := range ExposureWords() {
		if !slices.Contains(DefaultWordlist, w) && !isDescLoc(w) {
			pack[w] = true
		}
	}
	for _, limited := range []bool{false, true} {
		t.Run(fmt.Sprintf("limited=%v", limited), func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, strings.TrimPrefix(r.URL.RequestURI(), "/"))
				mu.Unlock()
				time.Sleep(3 * time.Millisecond)
				http.NotFound(w, r)
			}))
			t.Cleanup(srv.Close)
			fetch.Reset()
			egress.Reset()
			t.Cleanup(fetch.Reset)
			t.Cleanup(egress.Reset)
			if limited {
				egress.SetMaxRequests(100000)
			}
			col := &Collector{Client: http.DefaultClient, Wordlist: DefaultWordlist, ExposureChecks: true}
			if _, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(types.Observation) error { return nil }); err != nil {
				t.Fatal(err)
			}
			lastGuess, firstPack := -1, -1
			for i, p := range seen {
				switch {
				case isDescLoc(p):
					lastGuess = i
				case pack[p] && firstPack < 0:
					firstPack = i
				}
			}
			if lastGuess < 0 || firstPack < 0 {
				t.Fatalf("of %d requests, the last guess of a description is %d and the first of the pack %d", len(seen), lastGuess, firstPack)
			}
			if limited && firstPack < lastGuess {
				t.Errorf("under a limit the pack was asked (request %d) before the last guess of a description (%d)", firstPack, lastGuess)
			}
			if !limited && firstPack > lastGuess {
				t.Errorf("the pack waited (request %d) for the last guess of a description (%d)", firstPack, lastGuess)
			}
		})
	}
}
