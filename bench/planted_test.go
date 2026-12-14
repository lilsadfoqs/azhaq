package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

func plantedGet(t *testing.T, srv *httptest.Server, path string) (int, string) {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPlantedAppServesEachFileAndEachDecoyAndNothingElse(t *testing.T) {
	srv := httptest.NewServer(plantedApp())
	defer srv.Close()
	files := plantedFiles()
	if len(files) < 20 || len(files) > 30 {
		t.Errorf("%d planted files, want 20 to 30", len(files))
	}
	if len(plantedDecoys()) < 8 {
		t.Errorf("%d decoys, want at least 8", len(plantedDecoys()))
	}
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.Path] {
			t.Errorf("%s is planted twice", f.Path)
		}
		seen[f.Path] = true
		code, body := plantedGet(t, srv, f.Path)
		if code != 200 || len(body) < 20 || strings.Contains(body, "<title>Example Shop") {
			t.Errorf("%s: status %d, %d bytes", f.Path, code, len(body))
		}
	}
	for _, d := range plantedDecoys() {
		if seen[d.Path] {
			t.Errorf("%s is a decoy and a planted file", d.Path)
		}
		seen[d.Path] = true
		if code, body := plantedGet(t, srv, d.Path); code != 200 || body != d.Body {
			t.Errorf("decoy %s: status %d, body %q", d.Path, code, body)
		}
	}
	for _, p := range []string{"/robots.txt", "/.git/HEAD", "/.env", "/nope"} {
		if code, _ := plantedGet(t, srv, p); code != 404 {
			t.Errorf("%s answers %d, want 404", p, code)
		}
	}
	if code, body := plantedGet(t, srv, "/"); code != 200 || !strings.Contains(body, "Example Shop") {
		t.Errorf("front page: %d %q", code, body)
	}
}

// The decoys are paths the pack asks: a decoy the pack never asks tests nothing.
func TestPlantedDecoysAreAskedByThePackAndMostFilesAre(t *testing.T) {
	pack := detect.ExposurePaths()
	for _, d := range plantedDecoys() {
		if !slices.Contains(pack, d.Path) {
			t.Errorf("decoy %s is not a path of the exposure pack", d.Path)
		}
	}
	in := 0
	for _, f := range plantedFiles() {
		if slices.Contains(pack, f.Path) {
			in++
		}
	}
	if in < len(plantedFiles())-2 {
		t.Errorf("%d of %d planted files are on a path of the pack, want all but the API description the path checks ask", in, len(plantedFiles()))
	}
}

// No secret-shaped value is one literal in the tree: the private file and the
// tokens are put together when served, and carry no marker a scanner reads.
func TestPlantedValuesOfASecretsShapeAreBuiltWhenServed(t *testing.T) {
	var pem string
	for _, f := range plantedFiles() {
		if f.Path == "/storage/oauth-private.key" {
			pem = f.Body()
		}
	}
	if !strings.HasPrefix(pem, "-----BEGIN RSA PRIVATE KEY-----\n") || !strings.HasSuffix(pem, "-----END RSA PRIVATE KEY-----\n") {
		t.Errorf("the private PEM file is %.40q", pem)
	}
	if plantedPad("a", 128) == plantedPad("b", 128) || len(plantedPad("a", 128)) != 128 {
		t.Error("plantedPad gives the same value for two tags, or not the length asked")
	}
}

func TestNamedPathsCountsExposedFileFindingsByTheURLPath(t *testing.T) {
	out := []byte(`{"type":"finding","kind":"exposed-file","url":"http://127.0.0.1:9/.netrc?x=1"}
{"type":"finding","kind":"exposed-file","url":"http://127.0.0.1:9/jolokia"}
{"type":"finding","kind":"exposed-panel","url":"http://127.0.0.1:9/MAMP/phpinfo.php"}
{"type":"lead","kind":"exposed-file","url":"http://127.0.0.1:9/mysql.initial.sql"}
{"type":"identification","url":"http://127.0.0.1:9/"}
not json
`)
	files, other, n := namedPaths(out)
	if n != 3 || !files["/.netrc"] || !files["/jolokia"] || len(files) != 2 || other["/MAMP/phpinfo.php"] != "exposed-panel" || len(other) != 1 {
		t.Errorf("files %v, other %v, findings %d", files, other, n)
	}
	named, decoys, another, notNamed := tallyPlanted(files, other)
	if named != 1 || !slices.Equal(decoys, []string{"/jolokia"}) || !slices.Equal(another, []string{"/MAMP/phpinfo.php (exposed-panel)"}) {
		t.Errorf("named %d, decoys %v, another %v", named, decoys, another)
	}
	if len(notNamed) != len(plantedFiles())-1 || slices.Contains(notNamed, "/.netrc") || !slices.Contains(notNamed, "/MAMP/phpinfo.php") {
		t.Errorf("%d not named: %v", len(notNamed), notNamed)
	}
}

// The built azhaq maps the stand-in with its default flags: it sends the
// exposure paths, names planted files, and names no decoy.
func TestAzhaqRunOnThePlantedAppNamesFilesAndNoDecoy(t *testing.T) {
	srv := httptest.NewServer(plantedApp())
	defer srv.Close()
	t.Setenv("AZHAQ_DATA_DIR", t.TempDir())
	run, notNamed := measurePlanted(built(t), t.TempDir(), srv.URL+"/", "")
	t.Logf("requests %d, %.1fs, %d of %d named, decoys %v, other %v, not named %v", run.Requests, run.Seconds, run.Named, len(plantedFiles()), run.Decoy, run.Other, notNamed)
	if run.Requests < 600 {
		t.Errorf("%d requests: the exposure paths were not asked", run.Requests)
	}
	if run.Named == 0 || run.Findings == 0 {
		t.Errorf("no planted file named (%d findings)", run.Findings)
	}
	if len(run.Decoy) > 0 {
		t.Errorf("decoys named: %v", run.Decoy)
	}
}

// Files on disk are typed by extension as nginx's default mime.types does;
// pages a program writes keep their own type.
func TestPlantedFilesAreTypedByExtension(t *testing.T) {
	srv := httptest.NewServer(plantedApp())
	defer srv.Close()
	want := map[string]string{
		"/composer.json":            "application/json",
		"/.m2/settings.xml":         "text/xml",
		"/.travis.yml":              "application/octet-stream",
		"/access.log":               "application/octet-stream",
		"/.netrc":                   "application/octet-stream",
		"/nginx_status":             "text/plain",
		"/actuator/configprops":     "application/vnd.spring-boot.actuator.v3+json",
		"/MAMP/phpinfo.php":         "text/html; charset=UTF-8",
		"/storage/logs/laravel.log": "application/octet-stream",
	}
	for p, ct := range want {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("Content-Type"); got != ct {
			t.Errorf("%s is served as %q, want %q", p, got, ct)
		}
	}
}

func TestPrintPlantedListsWhatWasNotNamedAndWhatWasNamedByAnotherKind(t *testing.T) {
	var b strings.Builder
	printPlanted(&b, &plantedRow{Planted: 30, Decoys: 12, NotNamed: []string{"/a", "/b"}, Runs: []plantedRun{
		{Requests: 1971, Seconds: 0.6, Named: 21, Decoy: []string{"/jolokia"}, Other: []string{"/b (exposed-panel)"}},
		{Flags: "-no-paths", Requests: 4, Seconds: 0.5},
	}})
	for _, want := range []string{"30 planted files and 12 decoys", "azhaq run\t1971\t0.6s\t21 of 30\t1", "azhaq run -no-paths\t4\t0.5s\t0 of 30\t0", "planted, not named\t/a /b", "decoys named\t/jolokia", "another kind of finding\t/b (exposed-panel)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, b.String())
		}
	}
}
