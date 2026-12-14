package wappalyzer

import (
	"sort"
	"strings"
	"testing"
)

func TestPrefilterKeepsTextsItsPatternMatches(t *testing.T) {
	for _, tc := range []struct{ pattern, text string }{
		{`(foo|ba[rz])qux`, "bazqux"},
		{`foo(bar)+baz`, "foobarbarbaz"},
		{`([0-9]+-[a-z0-9]+)\.apps\.googleusercontent\.com`, "123-abc.apps.googleusercontent.com"},
		{`(?i)powered by (wiki[a-z]*) engine`, "Powered by wikiX engine"},
		{`ab+c`, "abbc"},
		{`ab{2,}c`, "abbbc"},
		{`(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}`, "A3TX0123456789ABCDEF"},
		{`(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}`, "AKIA0123456789ABCDEF"},
		{`foo(ba[rz])qux`, "foobazqux"},
		{`foo(ba[rz])qux`, "foobarqux"},
	} {
		lits := patternLiterals(tc.pattern)
		if len(lits) > 0 && !literalsPresent(strings.ToLower(tc.text), lits) {
			t.Errorf("%s turns down %q: needs %v", tc.pattern, tc.text, lits)
		}
	}
}

func TestPrefilterStillGluesWholeLiterals(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    [][]string
	}{
		{`foobar`, [][]string{{"foobar"}}},
		{`(?:ab){2}c`, [][]string{{"ababc"}}},
		{`(foo|bar)baz`, [][]string{{"barbaz"}, {"foobaz"}}},
		{`(foo)(bar)`, [][]string{{"foobar"}}},
		{`[0-9]{12}-[a-z0-9]{32}\.apps\.googleusercontent\.com`, [][]string{{".apps.googleusercontent.com"}}},
		{`(?:foo[0-9])bar`, [][]string{{"bar", "foo"}}},
		{`(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}`, [][]string{{"a3t"}, {"akia"}, {"asia"}}},
		{`foo(ba[rz])qux`, [][]string{{"fooba", "qux"}}},
	} {
		got := patternLiterals(tc.pattern)
		sort.Slice(got, func(i, j int) bool { return got[i][0] < got[j][0] })
		if len(got) != len(tc.want) {
			t.Errorf("%s: %v, want %v", tc.pattern, got, tc.want)
			continue
		}
		for i := range got {
			if strings.Join(got[i], ",") != strings.Join(tc.want[i], ",") {
				t.Errorf("%s: %v, want %v", tc.pattern, got, tc.want)
				break
			}
		}
	}
}
