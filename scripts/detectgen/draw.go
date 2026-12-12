package main

import (
	"hash/fnv"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

// unsoundPrefilter looks for a string that a regex matcher's pattern matches
// and its literal prefilter does not hold: a prefilter that says "cannot
// match" for text the pattern matches would hide a hit. It draws strings from
// each pattern (seeded by the template's id, so a run repeats), keeps the ones
// the pattern itself accepts, and returns the first that the prefilter
// rejects. "" means none was found among the strings it could draw: the check
// is a search for a counter-example, not a proof.
func unsoundPrefilter(u *detect.Unit) string {
	h := fnv.New64a()
	h.Write([]byte(u.ID))
	r := rand.New(rand.NewSource(int64(h.Sum64())))
	for _, m := range u.Matchers {
		if m.Type != "regex" || m.Neg || len(m.Lits) == 0 || m.And && len(m.Vals) > 1 {
			continue
		}
		for _, v := range m.Vals {
			src := v
			if m.CI {
				src = "(?i)" + v
			}
			re, err := syntax.Parse(src, syntax.Perl)
			if err != nil {
				continue
			}
			cre, err := regexp.Compile(src)
			if err != nil {
				continue
			}
			for try, kept := 0, 0; try < 400 && kept < 30; try++ {
				var sb strings.Builder
				if !drawFrom(re, r, &sb) || !cre.MatchString(sb.String()) {
					continue
				}
				kept++
				if !holdsCover(strings.ToLower(sb.String()), m.Lits) {
					return sb.String()
				}
			}
		}
	}
	return ""
}

// holdsCover says the text holds every literal of some group.
func holdsCover(low string, groups [][]string) bool {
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

// drawFrom writes one string the regex may match: a literal as it is, a class
// by one of its printable ASCII members, a choice by one of its branches, a
// repeat at least its minimum. It reports false for a class it cannot draw from.
func drawFrom(re *syntax.Regexp, r *rand.Rand, sb *strings.Builder) bool {
	switch re.Op {
	case syntax.OpLiteral:
		sb.WriteString(string(re.Rune))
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
	case syntax.OpCapture, syntax.OpPlus:
		return drawFrom(re.Sub[0], r, sb)
	case syntax.OpQuest:
		if r.Intn(2) == 0 {
			return drawFrom(re.Sub[0], r, sb)
		}
	case syntax.OpStar:
		for i := r.Intn(3); i > 0; i-- {
			if !drawFrom(re.Sub[0], r, sb) {
				return false
			}
		}
	case syntax.OpRepeat:
		n := re.Min
		if re.Max > re.Min && r.Intn(2) == 0 {
			n += r.Intn(min(re.Max-re.Min, 3) + 1)
		}
		for i := 0; i < n; i++ {
			if !drawFrom(re.Sub[0], r, sb) {
				return false
			}
		}
	case syntax.OpConcat:
		for _, s := range re.Sub {
			if !drawFrom(s, r, sb) {
				return false
			}
		}
	case syntax.OpAlternate:
		return drawFrom(re.Sub[r.Intn(len(re.Sub))], r, sb)
	}
	return true
}
