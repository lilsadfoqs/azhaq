package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// fetchUsers maps each collector package that imports internal/fetch to the
// collector names it declares (its string constants "azhaq-…" named Name or
// ending in Name, which the registry reads).
func fetchUsers(t *testing.T) map[string][]string {
	t.Helper()
	dirs, err := filepath.Glob("../../internal/collectors/*")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		uses := false
		var names []string
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range src.Imports {
				if p, _ := strconv.Unquote(imp.Path.Value); strings.HasSuffix(p, "/internal/fetch") {
					uses = true
				}
			}
			for _, d := range src.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST && gd.Tok != token.VAR {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, id := range vs.Names {
						if i >= len(vs.Values) || !strings.HasSuffix(id.Name, "Name") {
							continue
						}
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if s, _ := strconv.Unquote(lit.Value); strings.HasPrefix(s, "azhaq-") {
								names = append(names, s)
							}
						}
					}
				}
			}
		}
		if uses {
			sort.Strings(names)
			out[filepath.Base(dir)] = names
		}
	}
	return out
}

// Every collector that requests through fetch follows a redirect there, and
// the plan lists "redirects followed" from redirectFollowers: the list must
// name each such collector and nothing else. A package that imports fetch and
// follows no redirect through it is an exception, with its reason.
func TestRedirectFollowersAreEveryCollectorThatRequestsThroughFetch(t *testing.T) {
	notFollowers := map[string]string{
		"asncol":    "asks RIPEstat, a third party, and reads the rate and notes of fetch; no page of a target",
		"portcol":   "connects to ports and takes fetch's user agent and host rate; no HTTP request through it",
		"rdapcol":   "asks an RDAP service, a third party, not a target",
		"searchcol": "asks search engines, third parties, not a target",
		"shotcol":   "Chrome loads the page; fetch only resets state and carries notes",
		"subcol":    "asks subdomain sources, third parties, not a target",
		"urlcol":    "asks archives, third parties, not a target",
	}
	users := fetchUsers(t)
	if len(users) == 0 {
		t.Fatal("no collector package found: the test reads nothing")
	}
	var want []string
	for pkg, names := range users {
		if _, ok := notFollowers[pkg]; ok {
			for _, n := range names {
				if slices.Contains(redirectFollowers, n) {
					t.Errorf("%s is an exception (%s) and %s is in redirectFollowers", pkg, notFollowers[pkg], n)
				}
			}
			continue
		}
		if len(names) == 0 {
			t.Errorf("%s imports fetch and declares no collector name: name it, or list it as an exception", pkg)
		}
		for _, n := range names {
			want = append(want, n)
			if !slices.Contains(redirectFollowers, n) {
				t.Errorf("%s (%s) requests through fetch, which follows redirects, and redirectFollowers does not name it", n, pkg)
			}
		}
	}
	for pkg := range notFollowers {
		if _, ok := users[pkg]; !ok {
			t.Errorf("%s is listed as an exception and no longer imports fetch", pkg)
		}
	}
	for _, n := range redirectFollowers {
		if !slices.Contains(want, n) {
			t.Errorf("redirectFollowers names %s, which no collector that imports fetch declares", n)
		}
	}
}
