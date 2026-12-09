package webextract

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// lastAssignment is the last match of the pattern it stands for, the matches
// taken as FindAll takes them: on random code made of the pieces of the
// pattern and its near misses, for names that overlap each other and the
// text around them.
func TestLastAssignmentIsThePatternsOwn(t *testing.T) {
	pieces := []string{"this.", "this", ".", "host", "hos", "ost", "hh", "h", "a", "aa", "aaa", "$", "_", "=", "==", "=>", ">", " ", "\n", "\t", "\f", "\v", ";", ",", "(", ")", "{", "\"", "x", "1", "base", "this.host", "this.host=", "host =", "this.aaa=",
		"é", "\xff"}
	fields := []string{"host", "aaa", "a", "h", "base", "$", "ost"}
	r := rand.New(rand.NewSource(13))
	found := 0
	for n := 0; n < 40000; n++ {
		var b strings.Builder
		for i := r.Intn(14); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		field := fields[r.Intn(len(fields))]
		re := regexp.MustCompile(`(?:^|[^\w$.]|this\.)` + regexp.QuoteMeta(field) + `\s*=([^=>])`)
		locs := re.FindAllStringSubmatchIndex(s, -1)
		want, wok := 0, len(locs) > 0
		if wok {
			want = locs[len(locs)-1][2]
			found++
		}
		if got, ok := lastAssignment(s, field); ok != wok || ok && got != want {
			t.Fatalf("%q, %q: the pattern's last match is at %d (%v), lastAssignment says %d (%v)", s, field, want, wok, got, ok)
		}
	}
	if found < 2000 {
		t.Errorf("only %d of the random texts hold a match; the test says too little", found)
	}
}
