package detect

import (
	"regexp/syntax"
	"sort"
	"strings"
)

// A cover is a necessary condition on a text, as a disjunction of groups:
// the text can match only if, for some group, every literal of the group
// occurs in it (compared lower-cased). A nil cover proves nothing.

const (
	minLiteral = 3  // shorter needles match too often to help
	maxGroups  = 32 // wider conditions cost more than they save
)

func lowerCover(s string) [][]string {
	if s == "" {
		return nil
	}
	return [][]string{{strings.ToLower(s)}}
}

// regexCover returns the cover of a Go regex source.
func regexCover(pattern string) [][]string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return cover(re)
}

// The regex cover walk follows internal/wappalyzer/patterns.go, which derives
// the same condition for its own fingerprints.
func cover(re *syntax.Regexp) [][]string {
	switch re.Op {
	case syntax.OpLiteral:
		return lowerCover(string(re.Rune))
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 0 {
			return nil
		}
		return cover(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min == 0 || len(re.Sub) == 0 {
			return nil
		}
		return coverConcat(flattenConcat(re, nil))
	case syntax.OpConcat:
		return coverConcat(flattenConcat(re, nil))
	case syntax.OpAlternate:
		return orCover(coverAll(re.Sub))
	}
	return nil
}

func coverAll(subs []*syntax.Regexp) [][][]string {
	out := make([][][]string, len(subs))
	for i, s := range subs {
		out[i] = cover(s)
	}
	return out
}

// optional stands for the tail of a bounded repeat: it proves nothing.
var optional = &syntax.Regexp{Op: syntax.OpQuest}

// flattenConcat lists the parts of a concatenation, writing out a repeat that
// must happen Min times.
func flattenConcat(re *syntax.Regexp, dst []*syntax.Regexp) []*syntax.Regexp {
	switch {
	case re.Op == syntax.OpConcat:
		for _, sub := range re.Sub {
			dst = flattenConcat(sub, dst)
		}
		return dst
	case re.Op == syntax.OpPlus && len(re.Sub) == 1:
		dst = flattenConcat(re.Sub[0], dst)
		return append(dst, optional)
	case re.Op == syntax.OpRepeat && re.Min > 0 && len(re.Sub) == 1:
		for i := 0; i < re.Min && i < 8; i++ {
			dst = flattenConcat(re.Sub[0], dst)
		}
		if re.Max != re.Min || re.Min > 8 {
			dst = append(dst, optional)
		}
		return dst
	}
	return append(dst, re)
}

// coverConcat ANDs the required pieces. A part that is exactly a literal (or a
// choice of them) is glued to a neighbour that is too: its cover is the whole
// text it matches. Any other part only has a necessary literal, so it is kept
// apart from its neighbours; what sits between it and them is not known.
func coverConcat(parts []*syntax.Regexp) [][]string {
	var acc [][]string
	var run []string // exact texts of the whole-text parts seen in a row
	flush := func() {
		if run != nil {
			acc = andCover(acc, textsCover(run))
			run = nil
		}
	}
	for _, part := range parts {
		if texts, ok := exactTexts(part); ok {
			if run == nil {
				run = texts
				continue
			}
			if len(run)*len(texts) <= maxGroups {
				run = crossTexts(run, texts)
				continue
			}
			flush()
			run = texts
			continue
		}
		if lead, ok := leadTexts(part); ok && run != nil && len(run)*len(lead) <= maxGroups {
			// The part's text starts with one of lead, right after the run.
			glued := textsCover(crossTexts(run, lead))
			run = nil
			acc = andCover(acc, glued)
			if c := cover(part); !implies(glued, c) {
				acc = andCover(acc, c)
			}
			continue
		}
		flush()
		acc = andCover(acc, cover(part))
	}
	flush()
	return acc
}

// implies says every group of a holds some group of b, so a alone is enough.
func implies(a, b [][]string) bool {
	for _, g := range a {
		found := false
		for _, c := range b {
			all := true
			for _, l := range c {
				in := false
				for _, x := range g {
					if strings.Contains(x, l) {
						in = true
						break
					}
				}
				if !in {
					all = false
					break
				}
			}
			if all {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// leadTexts lists the lower-cased texts that the text re matches must start
// with (one of them), when it is known: a literal's own, a choice's when every
// branch has them, a sequence's glued through its whole-text parts as far as
// they go. The go parser factors a common prefix out of a choice, so a part
// often is a literal followed by a choice of what comes next.
func leadTexts(re *syntax.Regexp) ([]string, bool) {
	if t, ok := exactTexts(re); ok {
		return t, true
	}
	switch re.Op {
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return leadTexts(re.Sub[0])
		}
	case syntax.OpPlus:
		if len(re.Sub) == 1 {
			return leadTexts(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min > 0 && len(re.Sub) == 1 {
			return leadTexts(re.Sub[0])
		}
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			t, ok := leadTexts(sub)
			if !ok {
				return nil, false
			}
			out = append(out, t...)
			if len(out) > maxGroups {
				return nil, false
			}
		}
		return out, true
	case syntax.OpConcat:
		acc := []string{""}
		for _, sub := range re.Sub {
			if t, ok := exactTexts(sub); ok && len(acc)*len(t) <= maxGroups {
				acc = crossTexts(acc, t)
				continue
			}
			if t, ok := leadTexts(sub); ok && len(acc)*len(t) <= maxGroups {
				acc = crossTexts(acc, t)
			}
			break
		}
		if len(acc) == 1 && acc[0] == "" {
			return nil, false
		}
		return acc, true
	}
	return nil, false
}

func textsCover(texts []string) [][]string {
	out := make([][]string, len(texts))
	for i, t := range texts {
		out[i] = []string{t}
	}
	return out
}

func crossTexts(left, right []string) []string {
	out := make([]string, 0, len(left)*len(right))
	for _, a := range left {
		for _, b := range right {
			out = append(out, a+b)
		}
	}
	return out
}

// exactTexts lists the lower-cased texts re matches when it is nothing but
// literals: a literal, a capture or a choice of such, a concatenation of such.
func exactTexts(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}, true
	case syntax.OpCapture:
		if len(re.Sub) == 0 {
			return nil, false
		}
		return exactTexts(re.Sub[0])
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			t, ok := exactTexts(sub)
			if !ok {
				return nil, false
			}
			out = append(out, t...)
			if len(out) > maxGroups {
				return nil, false
			}
		}
		return out, true
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			t, ok := exactTexts(sub)
			if !ok || len(out)*len(t) > maxGroups {
				return nil, false
			}
			out = crossTexts(out, t)
		}
		return out, true
	}
	return nil, false
}

// andCover is the cover of two conditions that must both hold. A nil side
// proves nothing, so the other side stands alone.
func andCover(left, right [][]string) [][]string {
	if len(left) == 0 {
		return right
	}
	if len(right) == 0 {
		return left
	}
	if len(left)*len(right) > maxGroups {
		if coverScore(left) >= coverScore(right) {
			return left
		}
		return right
	}
	out := make([][]string, 0, len(left)*len(right))
	for _, a := range left {
		for _, b := range right {
			g := make([]string, 0, len(a)+len(b))
			g = append(g, a...)
			g = append(g, b...)
			out = append(out, g)
		}
	}
	return out
}

// orCover is the cover of alternatives: nil if any alternative proves nothing.
func orCover(alts [][][]string) [][]string {
	var out [][]string
	for _, a := range alts {
		if len(a) == 0 {
			return nil
		}
		out = append(out, a...)
	}
	return out
}

// coverScore is the length of the weakest group's best needle.
func coverScore(groups [][]string) int {
	score := int(^uint(0) >> 1)
	for _, g := range groups {
		best := 0
		for _, l := range g {
			if len(l) > best {
				best = len(l)
			}
		}
		if best < score {
			score = best
		}
	}
	return score
}

// finishCover drops needles that are too short and normalises groups. A group
// left empty makes the whole cover useless.
func finishCover(groups [][]string) [][]string {
	if len(groups) == 0 || len(groups) > maxGroups {
		return nil
	}
	var out [][]string
	seenGroup := map[string]bool{}
	for _, g := range groups {
		var keep []string
		seen := map[string]bool{}
		for _, l := range g {
			if len(l) < minLiteral || seen[l] {
				continue
			}
			seen[l] = true
			keep = append(keep, l)
		}
		if len(keep) == 0 {
			return nil
		}
		sort.Strings(keep)
		key := strings.Join(keep, "\x00")
		if seenGroup[key] {
			continue
		}
		seenGroup[key] = true
		out = append(out, keep)
	}
	sort.Slice(out, func(i, j int) bool { return strings.Join(out[i], "\x00") < strings.Join(out[j], "\x00") })
	return out
}

// dslCover derives a cover of the response text from an expression. Only
// calls over body, header or all_headers (optionally lower-cased) count.
func dslCover(n *node) [][]string {
	switch n.kind {
	case nBinary:
		switch n.op {
		case "&&":
			return andCover(dslCover(n.args[0]), dslCover(n.args[1]))
		case "||":
			return orCover([][][]string{dslCover(n.args[0]), dslCover(n.args[1])})
		}
	case nCall:
		return callCover(n)
	}
	return nil
}

func callCover(n *node) [][]string {
	switch n.op {
	case "contains", "contains_any", "contains_all":
		if !isResponseText(n.args[0]) {
			return nil
		}
		var lits []string
		for _, a := range n.args[1:] {
			if a.kind != nStr {
				if n.op == "contains_all" {
					continue // an unknown needle only loosens an AND
				}
				return nil
			}
			lits = append(lits, strings.ToLower(a.str))
		}
		switch {
		case len(lits) == 0:
			return nil
		case n.op == "contains_all":
			return [][]string{lits}
		}
		groups := make([][]string, len(lits))
		for i, l := range lits {
			groups[i] = []string{l}
		}
		return groups
	case "regex":
		if n.args[0].kind != nStr || !isResponseText(n.args[1]) {
			return nil
		}
		return regexCover(n.args[0].str)
	}
	return nil
}

func isResponseText(n *node) bool {
	switch n.kind {
	case nIdent:
		return n.str == "body" || n.str == "header" || n.str == "all_headers"
	case nCall:
		return (n.op == "to_lower" || n.op == "to_upper") && isResponseText(n.args[0])
	}
	return false
}
