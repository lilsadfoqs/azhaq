package main

import (
	"os"
	"regexp"
	"testing"
)

// The pages that say which GETs are held back state one rule: held by the
// request's own name, and a URL given as a target sent whatever its name is.
// ARCHITECTURE.md went on saying that a name decides nothing (#989).
func TestDocsAgreeOnStateChangingGETs(t *testing.T) {
	target := regexp.MustCompile(`(?i)a URL you (give|gave) as a target is sent whatever its name is`)
	stale := regexp.MustCompile("(?i)a name decides nothing: azhaq|`/createdb` and `\\?action=delete` are requested like any other URL")
	for _, page := range []string{"README.md", "docs/CONCEPTS.md", "docs/ARCHITECTURE.md", "docs/TROUBLESHOOTING.md"} {
		b, err := os.ReadFile("../../" + page)
		if err != nil {
			t.Fatal(err)
		}
		if !target.Match(b) {
			t.Errorf("%s names the GETs held back and not the exception: a URL given as a target is sent", page)
		}
		if m := stale.Find(b); m != nil {
			t.Errorf("%s still says %q: a GET whose own name declares a state change is held back", page, m)
		}
	}
}
