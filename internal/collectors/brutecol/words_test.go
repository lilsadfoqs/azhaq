package brutecol

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// The built-in list is the public file, whole: its checksum is the one the
// notice states, so no word was picked, added or dropped.
func TestTheBuiltInWordsAreThePublicListUnchanged(t *testing.T) {
	words := DefaultWords()
	if len(words) != 110000 {
		t.Fatalf("%d words, want 110000", len(words))
	}
	sum := sha256.Sum256([]byte(strings.Join(words, "\n") + "\n"))
	if got, want := hex.EncodeToString(sum[:]), "7b8359732bdee838ecdb9ef2cd3bb9a792347dab0457fd9b33a9b152d8dc238d"; got != want {
		t.Errorf("the list's SHA-256 is %s, want %s (words/NOTICE)", got, want)
	}
	if words[0] != "www" {
		t.Errorf("the first word is %q: the list is asked most common first", words[0])
	}
}

// Words past the first 5,000 are guessed: the shorter list shipped before
// held neither of these.
func TestTheBuiltInWordsHoldNamesPastTheFirst5000(t *testing.T) {
	words := DefaultWords()
	for _, w := range []string{"gitlab2", "vault2"} {
		if i := slices.Index(words, w); i < 5000 {
			t.Errorf("%q is at %d, want past the first 5,000", w, i)
		}
	}
}

// Every word that can be a label is asked: the public list holds two that
// cannot (one ends in a hyphen, one holds escaped bytes).
func TestTheBuiltInWordsAskAllButTwoOfThem(t *testing.T) {
	if n := BruteCount(DefaultWords(), "example.com"); n != 109998 {
		t.Errorf("%d names asked under a domain, want 109998", n)
	}
}

// A caller that sorts or cuts its words leaves the next caller's whole.
func TestDefaultWordsGivesEachCallerItsOwnList(t *testing.T) {
	a := DefaultWords()
	a[0] = "changed"
	if b := DefaultWords(); b[0] != "www" {
		t.Errorf("a second call sees %q", b[0])
	}
}
