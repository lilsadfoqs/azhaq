package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The reference's time is taken on the names azhaq asked: every DNS name of
// the ledger under the domain, once, and nothing else it sent.
func TestAskedNamesAreTheLedgersDNSNamesUnderTheDomain(t *testing.T) {
	led := filepath.Join(t.TempDir(), "l.jsonl")
	lines := `{"seq":1,"kind":"http","class":"source","target":"https://api.example.net/?domain=example.com","host":"api.example.net"}
{"seq":2,"kind":"dns","class":"dns","method":"A","target":"1.1.1.1:53","host":"www.example.com"}
{"seq":3,"kind":"dns","class":"dns","method":"A","target":"8.8.8.8:53","host":"WWW.example.com."}
{"seq":4,"kind":"dns","class":"dns","method":"A","target":"1.1.1.1:53","host":"a.b.example.com"}
{"seq":5,"kind":"dns","class":"dns","method":"A","target":"1.1.1.1:53","host":"cdn.elsewhere.net"}
`
	if err := os.WriteFile(led, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	got := askedNames(led, "example.com")
	if want := []string{"a.b.example.com", "www.example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("asked %v, want %v", got, want)
	}
	if got := askedNames(filepath.Join(t.TempDir(), "none"), "example.com"); len(got) != 0 {
		t.Errorf("no ledger: %v", got)
	}
}

// Only a name every source of which answers at random is left out of the
// confirmed set azhaq must reach.
func TestFromRandomOnly(t *testing.T) {
	for _, c := range []struct {
		srcs []string
		want bool
	}{{[]string{"subdomaincenter"}, true}, {[]string{"subdomaincenter", "crtsh"}, false}, {[]string{"anubis"}, false}, {nil, false}} {
		if got := fromRandomOnly(c.srcs); got != c.want {
			t.Errorf("fromRandomOnly(%v) = %v, want %v", c.srcs, got, c.want)
		}
	}
}
