package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
)

// The first lines of the README of Tiki Wiki releases, read from
// https://gitlab.com/tikiwiki/tiki (the file is at the root of a release).
// Two forms: releases up to 25 open with "Tiki! The wiki with a lot of
// features!", 26 and later with "Tiki Wiki CMS Groupware"; both state the
// release on the second line. The 30.x branch and master state none.

// Tag 21.1 (commit 14136998ace0e1e70d6b7571903a2d47da5dd3ba):
// https://gitlab.com/tikiwiki/tiki/-/raw/tags/21.1/README
const tikiReadme211 = `Tiki! The wiki with a lot of features!
Version 21.1


DOCUMENTATION

* The documentation for 21.1 version is ever evolving at http://doc.tiki.org.
  You're encouraged to contribute.

* It is highly recommended that you refer to the online documentation:
* http://doc.tiki.org/Installation for a setup guide

`

// Branch 25.x (commit 05590bc74e22d10e5c2d50537d340c97c360ee48):
// https://gitlab.com/tikiwiki/tiki/-/raw/25.x/README
const tikiReadme25 = `Tiki! The wiki with a lot of features!
Version 25.3


DOCUMENTATION

* The documentation for 25.3 version is ever evolving at http://doc.tiki.org.
  You're encouraged to contribute.

* It is highly recommended that you refer to the online documentation:
* http://doc.tiki.org/Installation for a setup guide

`

// Branch 26.x (commit 010e7f0d598215776bfe59f53b3885acad8c8c18):
// https://gitlab.com/tikiwiki/tiki/-/raw/26.x/README
const tikiReadme26 = `Tiki Wiki CMS Groupware
Version 26.3

Started in 2002, Tiki Wiki CMS Groupware is a web application combining
the features of a wiki, a content management system (CMS) and groupware.
It is the Free/Libre and Open Source (FLOSS) web application with the most built-in features, https://tiki.org/Features.

CONTRIBUTING

* Tiki is driven by the contributions of an active community of developers and
  translators who participate in its development.
  You can be the next contributor to the Tiki source code or documentation.
`

// Branch 28.x (commit a767b5e44a11c5c55f2928c47944754b9cbdb09e):
// https://gitlab.com/tikiwiki/tiki/-/raw/28.x/README
const tikiReadme28 = `Tiki Wiki CMS Groupware
Version 28.5

Started in 2002, Tiki Wiki CMS Groupware is a web application combining
the features of a wiki, a content management system (CMS) and groupware.
It is the Free/Libre and Open Source (FLOSS) web application with the most built-in features, https://tiki.org/Features.

CONTRIBUTING

* Tiki is driven by the contributions of an active community of developers and
  translators who participate in its development.
  You can be the next contributor to the Tiki source code or documentation.
`

// A README that is not Tiki's: a project's with a "Version 2.0" line, one that
// states Tiki's name further down, and the 30.x branch's, which names the
// product and states no version.
const genericReadme = `Example Library
Version 2.0

A small library for parsing things. See the manual for how to build it.
`

const readmeMentioningTiki = `Notes on wikis
Version 2.0

We compared several wikis. Tiki! The wiki with a lot of features! is one of them.
Version 21.1 of it was the oldest we ran.
`

// pageStandIn gives a front page that names no product, README (when not
// empty) as text/plain, and 404 elsewhere; it lists the paths asked.
type pageStandIn struct {
	mu    sync.Mutex
	asked []string
}

func (p *pageStandIn) paths() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asked...)
}

func runTiki(t *testing.T, readme string, args ...string) ([]hunt.Row, *pageStandIn) {
	t.Helper()
	return runTikiAs(t, readme, "text/plain", args...)
}

// runTikiAs is runTiki with README served under the Content-Type given.
func runTikiAs(t *testing.T, readme, ctype string, args ...string) ([]hunt.Row, *pageStandIn) {
	t.Helper()
	useBuiltinIndex(t)
	st := &pageStandIn{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.asked = append(st.asked, r.URL.Path)
		st.mu.Unlock()
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><head><title>Welcome</title></head><body><p>Welcome to our site.</p></body></html>"))
		case r.URL.Path == "/README" && readme != "":
			w.Header().Set("Content-Type", ctype)
			_, _ = w.Write([]byte(readme))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	egress.Reset()
	db := filepath.Join(t.TempDir(), "w.db")
	runArgs := append([]string{"-url", srv.URL + "/", "-db", db, "-no-favicon", "-sources", "none"}, args...)
	if _, errOut, err := captureBoth(t, func() error { return cmdRun(runArgs) }); err != nil && exitCode(err) != exitPartial {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	return tikiHuntRows(t, db), st
}

func tikiHuntRows(t *testing.T, db string) (rows []hunt.Row) {
	t.Helper()
	out, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json"}) })
	if err != nil {
		t.Fatalf("hunt: %v\n%s", err, errOut)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r hunt.Row
		if json.Unmarshal([]byte(line), &r) == nil && r.Ident != nil {
			rows = append(rows, r)
		}
	}
	return rows
}

func askedPath(st *pageStandIn, p string) bool {
	for _, a := range st.paths() {
		if a == p {
			return true
		}
	}
	return false
}

// A front page that names no product, and a /README the dirs sweep finds whose
// first lines are Tiki's: the product row is Tiki Wiki with that release.
func TestRunDirsNamesTikiFromItsReadme(t *testing.T) {
	for name, c := range map[string]struct{ readme, version string }{
		"21.1 tag":    {tikiReadme211, "21.1"},
		"25.x branch": {tikiReadme25, "25.3"},
		"26.x branch": {tikiReadme26, "26.3"},
		"28.x branch": {tikiReadme28, "28.5"},
	} {
		t.Run(name, func(t *testing.T) {
			rows, st := runTiki(t, c.readme, "-dirs", wlist(t, "README"))
			if !askedPath(st, "/README") {
				t.Fatalf("the sweep did not ask /README: %v", st.paths())
			}
			r := named(rows, "Tiki Wiki CMS Groupware")
			if r == nil {
				t.Fatalf("hunt does not name Tiki Wiki CMS Groupware: %+v", rows)
			}
			if r.Version != c.version {
				t.Errorf("Tiki Wiki is named with version %q, want %q", r.Version, c.version)
			}
		})
	}
}

// A README that is not Tiki's names nothing, even with a Version line.
func TestRunDirsDoesNotNameTikiFromOtherReadmes(t *testing.T) {
	for name, readme := range map[string]string{
		"generic project":          genericReadme,
		"Tiki's name further down": readmeMentioningTiki,
	} {
		t.Run(name, func(t *testing.T) {
			rows, st := runTiki(t, readme, "-dirs", wlist(t, "README"))
			if !askedPath(st, "/README") {
				t.Fatalf("the sweep did not ask /README: %v", st.paths())
			}
			for _, r := range rows {
				if strings.Contains(strings.ToLower(r.Product), "tiki") {
					t.Errorf("hunt names %s from another README: %+v", r.Product, r.Ident)
				}
			}
		})
	}
}

// A default run does not ask /README (its path list and the detection
// templates' paths hold only README.txt), so it names nothing from it.
func TestDefaultRunDoesNotAskReadme(t *testing.T) {
	rows, st := runTiki(t, tikiReadme211)
	if askedPath(st, "/README") {
		t.Errorf("a default run asked /README")
	}
	if named(rows, "Tiki Wiki CMS Groupware") != nil {
		t.Errorf("a default run names Tiki Wiki without the file: %+v", rows)
	}
}

// The name the README gives reaches the index's map line (tiki, tiki:tiki), and
// a lookup of the name and the version returns records.
func TestTikiWikiNameReachesAdvisoryIndex(t *testing.T) {
	useBuiltinIndex(t)
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ix.CPEs("Tiki Wiki CMS Groupware"), ","); got != "tiki:tiki" {
		t.Fatalf("the index maps Tiki Wiki CMS Groupware to %q, want tiki:tiki", got)
	}
	leads, err := advisory.MatchIndex([]advisory.Service{{Host: "example.com", Port: 80, Product: "Tiki Wiki CMS Groupware", Version: "21.1"}}, ix)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) == 0 {
		t.Fatal("no advisory matches Tiki Wiki CMS Groupware 21.1")
	}
}
