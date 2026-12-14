package detect

import (
	"hash/fnv"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
)

func holds(text string, groups [][]string) bool {
	low := strings.ToLower(text)
	for _, g := range groups {
		all := true
		for _, l := range g {
			if !strings.Contains(low, l) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func TestCoverKeepsTextsItsPatternMatches(t *testing.T) {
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
		{`(?:ab){2,3}c`, "ababc"},
	} {
		if !regexp.MustCompile(tc.pattern).MatchString(tc.text) {
			t.Fatalf("%s does not match %q", tc.pattern, tc.text)
		}
		if got := regexCover(tc.pattern); len(got) > 0 && !holds(tc.text, got) {
			t.Errorf("%s turns down %q: needs %v", tc.pattern, tc.text, got)
		}
	}
}

func TestCoverStillGluesWholeLiterals(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    string
	}{
		{`foobar`, "foobar"},
		{`(?:ab){2}c`, "ababc"},
		{`(foo|bar)baz`, "barbaz|foobaz"},
		{`(foo)(bar)`, "foobar"},
		{`foo(bar)+baz`, "baz,foobar"},
		{`(foo|ba[rz])qux`, "ba,qux|foo,qux"},
		{`[0-9]{12}-[a-z0-9]{32}\.apps\.googleusercontent\.com`, "-,.apps.googleusercontent.com"},
		{`(?:foo[0-9])bar`, "bar,foo"},
		{`(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}`, "a3t|akia|asia"},
		{`foo(ba[rz])qux`, "fooba,qux"},
	} {
		var groups []string
		for _, g := range regexCover(tc.pattern) {
			sort.Strings(g)
			groups = append(groups, strings.Join(g, ","))
		}
		sort.Strings(groups)
		if got := strings.Join(groups, "|"); got != tc.want {
			t.Errorf("%s: cover %q, want %q", tc.pattern, got, tc.want)
		}
	}
}

// drawText writes a text the regex may match. Unlike the root-page generator's
// drawer it repeats a plus and flips the case of a case-folded literal, which
// is how a cover that joins non-adjacent literals shows itself.
func drawText(re *syntax.Regexp, r *rand.Rand, sb *strings.Builder) bool {
	repeat := func(n int) bool {
		for ; n > 0; n-- {
			if !drawText(re.Sub[0], r, sb) {
				return false
			}
		}
		return true
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && r.Intn(2) == 0 {
				c = unicode.ToUpper(c)
			}
			sb.WriteRune(c)
		}
	case syntax.OpCharClass:
		var cs []rune
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= min(re.Rune[i+1], 126); c++ {
				if c >= 32 {
					cs = append(cs, c)
				}
			}
		}
		if len(cs) == 0 {
			return false
		}
		sb.WriteRune(cs[r.Intn(len(cs))])
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		sb.WriteByte('x')
	case syntax.OpCapture:
		return drawText(re.Sub[0], r, sb)
	case syntax.OpPlus:
		return repeat(1 + r.Intn(3))
	case syntax.OpStar:
		return repeat(r.Intn(3))
	case syntax.OpQuest:
		return repeat(r.Intn(2))
	case syntax.OpRepeat:
		n := re.Min
		if re.Max > re.Min {
			n += r.Intn(min(re.Max-re.Min, 3) + 1)
		} else if re.Max < 0 {
			n += r.Intn(3)
		}
		return repeat(n)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			if !drawText(s, r, sb) {
				return false
			}
		}
	case syntax.OpAlternate:
		return drawText(re.Sub[r.Intn(len(re.Sub))], r, sb)
	}
	return true
}

// turnedDown draws texts from src and returns one that src matches and the
// cover does not hold. ok says some text matched, so the pattern was tested.
func turnedDown(src string, cover [][]string) (text string, ok bool) {
	re, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return "", false
	}
	cre, err := regexp.Compile(src)
	if err != nil {
		return "", false
	}
	h := fnv.New64a()
	h.Write([]byte(src))
	r := rand.New(rand.NewSource(int64(h.Sum64())))
	kept := 0
	for try := 0; try < 300 && kept < 25; try++ {
		var sb strings.Builder
		if !drawText(re, r, &sb) || !cre.MatchString(sb.String()) {
			continue
		}
		kept++
		if !holds(sb.String(), cover) {
			return sb.String(), true
		}
	}
	return "", kept > 0
}

func TestDrawnTextsFindAnUnsoundCover(t *testing.T) {
	// The cover the walk once gave this pattern: it asks for text no match holds.
	if text, _ := turnedDown(`foo(bar)+baz`, [][]string{{"foobarbaz"}}); text == "" {
		t.Error("no counter-example found for a cover that joins non-adjacent literals")
	}
	if text, ok := turnedDown(`foo(bar)+baz`, regexCover(`foo(bar)+baz`)); text != "" || !ok {
		t.Errorf("the corrected cover: counter-example %q, drawn %v", text, ok)
	}
}

// Every regex of the shipped packs: the cover derived from it holds every
// text the regex matches, among the texts drawn from it.
func TestShippedPatternsAreNotTurnedDownByTheirCover(t *testing.T) {
	start := time.Now()
	seen := map[string]bool{}
	var drawn, skipped, noCover int
	for name, raw := range map[string][]byte{"detection": embedded, "exposure": exposureEmbedded, "root": rootEmbedded} {
		var d Data
		decodeData(raw, &d)
		if len(d.Units) == 0 {
			t.Fatalf("%s pack has no units", name)
		}
		for _, u := range d.Units {
			for _, m := range u.Matchers {
				if m.Type != "regex" {
					continue
				}
				for _, v := range m.Vals {
					src := regexSource(v, m.CI)
					if seen[src] {
						continue
					}
					seen[src] = true
					cover := finishCover(regexCover(src))
					if len(cover) == 0 {
						noCover++
						continue
					}
					text, ok := turnedDown(src, cover)
					switch {
					case text != "":
						t.Errorf("%s %s: %q matches %q, cover %v turns it down", name, u.ID, src, text, cover)
					case ok:
						drawn++
					default:
						skipped++
					}
				}
			}
		}
	}
	t.Logf("%d patterns drawn from, %d skipped (no text could be drawn that matches), %d with no cover, in %v",
		drawn, skipped, noCover, time.Since(start).Round(time.Millisecond))
	if drawn < 300 {
		t.Errorf("only %d patterns drawn from", drawn)
	}
}
