package wappalyzer

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
)

// ParsedPattern encapsulates a regular expression with
// additional metadata for confidence and version extraction.
type ParsedPattern struct {
	// expr compiles on first use, after the literal prefilter passes: a
	// pattern with "+" or "*" becomes bounded repetition below, which Go
	// unrolls, and compiling every pattern up front held about 60 MB.
	expr  string
	once  sync.Once
	regex *regexp.Regexp
	// literals is a disjunction of literal groups. A match is possible only
	// when every string in some group is present. Empty means no safe prefilter.
	literals [][]string

	Confidence int
	Version    string
	SkipRegex  bool
	// WidensVersion: the version capture also keeps a pre-release tail.
	WidensVersion bool
}

const (
	verCap1        = `(\d+(?:\.\d+)+)` // captures 1 set of digits '\d+' followed by one or more '\.\d+' patterns
	verCap1Fill    = "__verCap1__"
	verCap1Limited = `(\d{1,20}(?:\.\d{1,20}){1,20})`

	verCap2        = `((?:\d+\.)+\d+)` // captures 1 or more '\d+\.' patterns followed by 1 set of digits '\d+'
	verCap2Fill    = "__verCap2__"
	verCap2Limited = `((?:\d{1,20}\.){1,20}\d{1,20})`
)

// literalPrefilterMin is the shortest ASCII needle that is worth indexing.
// Shorter text is too common to skip a regexp, and a branch that has nothing
// this long disables the prefilter so the regexp still runs.
const literalPrefilterMin = 3

// expandRepeats turns the "+" and "*" of an upstream pattern into bounded
// repetition (see ParsedPattern.expr), leaving the version captures bounded too.
func expandRepeats(pattern string) string {
	// save version capture groups
	pattern = strings.ReplaceAll(pattern, verCap1, verCap1Fill)
	pattern = strings.ReplaceAll(pattern, verCap2, verCap2Fill)

	pattern = strings.ReplaceAll(pattern, "\\+", "__escapedPlus__")
	pattern = strings.ReplaceAll(pattern, "+", "{1,250}")
	pattern = strings.ReplaceAll(pattern, "*", "{0,250}")
	pattern = strings.ReplaceAll(pattern, "__escapedPlus__", "\\+")

	// restore version capture groups
	pattern = strings.ReplaceAll(pattern, verCap1Fill, verCap1Limited)
	return strings.ReplaceAll(pattern, verCap2Fill, verCap2Limited)
}

// preReleaseTail is what a version capture may take after its digits: a
// pre-release word with optional digits, as in 8.1.0-dev, 2.0-rc1, 1.2.3-beta.2
// or 8.1.0RC1. Any other tail (-ubuntu4, -1ubuntu) is no pre-release. No "+" or
// "*": expandRepeats has already run.
const preReleaseTail = `(?:-?(?:alpha|beta|dev|rc|snapshot)(?:\.?\d{1,9})?\b)?`

// versionGroups are the captures that read digits and dots only (upstream's
// spelling of them), in the form expandRepeats leaves them.
var versionGroups = func() []string {
	var out []string
	for _, g := range []string{
		`([\d.]+)`, `([\d\.]+)`, `([0-9.]+)`, `([0-9\.]+)`, `([.\d]+)`,
		`([\d.]+\d)`, `([\d.]*\d)`, `([\d.]*\d+)`, verCap1, verCap2,
	} {
		out = append(out, expandRepeats(g))
	}
	return out
}()

var (
	groupRef    = lazyre.New(`\\(\d)`)
	tailOfGroup = lazyre.New(`^[)?]*\$?[)?]*$`)
)

// widenVersionCapture gives the group a version template reads a pre-release
// tail, when the group ends the pattern (nothing but closing parentheses, "?"
// and "$" follow it). The tail is optional and nothing comes after it to
// compete, so it changes the text the capture takes, not what the pattern finds.
func widenVersionCapture(expr, template string) (string, bool) {
	used := map[int]bool{}
	for _, m := range groupRef.FindAllStringSubmatch(template, -1) {
		n, _ := strconv.Atoi(m[1])
		used[n] = true
	}
	if len(used) == 0 {
		return expr, false
	}
	widened := false
	for _, g := range versionGroups {
		for from := 0; ; {
			i := strings.Index(expr[from:], g)
			if i < 0 {
				break
			}
			i += from
			from = i + 1
			end := i + len(g)
			if escaped(expr, i) || !tailOfGroup.MatchString(expr[end:]) || !used[groupIndex(expr[:i])] {
				continue
			}
			expr = expr[:end-1] + preReleaseTail + expr[end-1:]
			from = end + len(preReleaseTail)
			widened = true
		}
	}
	return expr, widened
}

// escaped says the byte at i follows an odd run of backslashes.
func escaped(s string, i int) bool {
	n := 0
	for i-n > 0 && s[i-n-1] == '\\' {
		n++
	}
	return n%2 == 1
}

// groupIndex is the number the next capturing group of expr would get.
func groupIndex(before string) int {
	n, inClass := 1, false
	for i := 0; i < len(before); i++ {
		switch c := before[i]; {
		case c == '\\':
			i++
		case inClass:
			inClass = c != ']'
		case c == '[':
			inClass = true
			if strings.HasPrefix(before[i+1:], "^]") {
				i += 2
			} else if strings.HasPrefix(before[i+1:], "]") {
				i++
			}
		case c == '(':
			rest := before[i+1:]
			if !strings.HasPrefix(rest, "?") || strings.HasPrefix(rest, "?P<") || strings.HasPrefix(rest, "?<") && !strings.HasPrefix(rest, "?<=") && !strings.HasPrefix(rest, "?<!") {
				n++
			}
		}
	}
	return n
}

// ParsePattern extracts information from a pattern, supporting both regex and simple patterns
func ParsePattern(pattern string) (*ParsedPattern, error) {
	parts := strings.Split(pattern, "\\;")
	p := &ParsedPattern{Confidence: 100}

	if parts[0] == "" {
		p.SkipRegex = true
	}
	var base string
	for i, part := range parts {
		if i == 0 {
			if p.SkipRegex {
				continue
			}
			base = expandRepeats(part)
		} else {
			keyValue := strings.SplitN(part, ":", 2)
			if len(keyValue) < 2 {
				continue
			}

			switch keyValue[0] {
			case "confidence":
				conf, err := strconv.Atoi(keyValue[1])
				if err != nil {
					// If conversion fails, keep default confidence
					p.Confidence = 100
				} else {
					p.Confidence = conf
				}
			case "version":
				p.Version = keyValue[1]
			}
		}
	}
	if base != "" {
		// After the loop: the widening reads which group the version names.
		base, p.WidensVersion = widenVersionCapture(base, p.Version)
		p.expr = "(?i)" + base
		re, err := syntax.Parse(p.expr, syntax.Perl)
		if err != nil {
			return nil, err
		}
		p.literals = selectiveLiterals(cover(re))
	}
	return p, nil
}

func (p *ParsedPattern) Evaluate(target string) (bool, string) {
	return p.evaluate(target, "")
}

func (p *ParsedPattern) evaluate(target, folded string) (bool, string) {
	if p.SkipRegex {
		return true, ""
	}
	if p.expr == "" {
		return false, ""
	}
	if len(p.literals) > 0 {
		if folded == "" {
			folded = strings.ToLower(target)
		}
		if !literalsPresent(folded, p.literals) {
			return false, ""
		}
	}
	re := p.compiled()
	if re == nil {
		return false, ""
	}

	submatches := re.FindStringSubmatch(target)
	if len(submatches) == 0 {
		return false, ""
	}
	extractedVersion, _ := p.extractVersion(submatches)
	return true, extractedVersion
}

// compiled is the pattern's regexp, compiled on first use; nil if it does
// not compile (upstream dropped such patterns at load).
func (p *ParsedPattern) compiled() *regexp.Regexp {
	p.once.Do(func() { p.regex, _ = regexp.Compile(p.expr) })
	return p.regex
}

// patternLiterals returns the prefilter for a compiled pattern.
// Each group is a set of literals that must all occur. Any group is enough.
func patternLiterals(pattern string) [][]string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return selectiveLiterals(cover(re))
}

// literalsPresent reports whether folded contains every literal of some group.
func literalsPresent(folded string, groups [][]string) bool {
	for _, group := range groups {
		if groupPresent(folded, group) {
			return true
		}
	}
	return false
}

func groupPresent(folded string, group []string) bool {
	for _, lit := range group {
		if !strings.Contains(folded, lit) {
			return false
		}
	}
	return true
}

// cover returns a necessary literal condition for re.
// A nil cover means this node proves no required literal.
func cover(re *syntax.Regexp) [][]string {
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil
		}
		return asciiLiteralCover(string(re.Rune))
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
		parts := flattenConcat(re, nil)
		return coverConcat(parts)
	case syntax.OpAlternate:
		groups := make([][]string, 0, len(re.Sub))
		for _, sub := range re.Sub {
			branch := cover(sub)
			if len(branch) == 0 {
				return nil
			}
			groups = append(groups, branch...)
		}
		return groups
	default:
		return nil
	}
}

// optional stands for the tail of a bounded repeat: it proves nothing.
var optional = &syntax.Regexp{Op: syntax.OpQuest}

// flattenConcat lists the parts of a concatenation. A repeat that must
// happen is written out as Min copies (what regexp/syntax's Simplify does,
// without building the 250 copies of "x{1,250}" that cover never reads).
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
		for i := 0; i < re.Min; i++ {
			dst = flattenConcat(re.Sub[0], dst)
		}
		if re.Max != re.Min {
			dst = append(dst, optional)
		}
		return dst
	}
	return append(dst, re)
}

// coverConcat AND-combines required pieces. A part that is exactly a literal
// (or a choice of them) is glued to a neighbour that is too: its cover is the
// whole text it matches. Any other part only has a necessary literal, so it is
// kept apart from its neighbours; what sits between it and them is not known.
func coverConcat(parts []*syntax.Regexp) [][]string {
	var acc [][]string
	var run []string // exact texts of the whole-text parts seen in a row
	flush := func() {
		if run != nil {
			acc = andLiterals(acc, textsCover(run))
			run = nil
		}
	}
	for _, part := range parts {
		if texts, ok := exactTexts(part); ok {
			if run == nil {
				run = texts
				continue
			}
			if len(run)*len(texts) <= 32 {
				run = crossTexts(run, texts)
				continue
			}
			flush()
			run = texts
			continue
		}
		if lead, ok := leadTexts(part); ok && run != nil && len(run)*len(lead) <= 32 {
			// The part's text starts with one of lead, right after the run.
			glued := textsCover(crossTexts(run, lead))
			run = nil
			acc = andLiterals(acc, glued)
			if c := cover(part); !implies(glued, c) {
				acc = andLiterals(acc, c)
			}
			continue
		}
		flush()
		acc = andLiterals(acc, cover(part))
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
	case syntax.OpLiteral:
		text := string(re.Rune)
		end := 0
		for end < len(text) && text[end] <= unicodeASCIIMax {
			end++
		}
		if end == 0 {
			return nil, false
		}
		return []string{strings.ToLower(text[:end])}, true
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
			if len(out) > 32 {
				return nil, false
			}
		}
		return out, true
	case syntax.OpConcat:
		acc := []string{""}
		for _, sub := range re.Sub {
			if t, ok := exactTexts(sub); ok && len(acc)*len(t) <= 32 {
				acc = crossTexts(acc, t)
				continue
			}
			if t, ok := leadTexts(sub); ok && len(acc)*len(t) <= 32 {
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
// ASCII literals: a literal, a capture or a choice of such, a concatenation of
// such. A literal with a non-ASCII character only has its ASCII pieces
// as a cover, so it is not exact.
func exactTexts(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		text := string(re.Rune)
		if text == "" {
			return nil, false
		}
		for i := 0; i < len(text); i++ {
			if text[i] > unicodeASCIIMax {
				return nil, false
			}
		}
		return []string{strings.ToLower(text)}, true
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
			if len(out) > 32 {
				return nil, false
			}
		}
		return out, true
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			t, ok := exactTexts(sub)
			if !ok || len(out)*len(t) > 32 {
				return nil, false
			}
			out = crossTexts(out, t)
		}
		return out, true
	}
	return nil, false
}

func andLiterals(left, right [][]string) [][]string {
	if len(left) == 0 {
		return right
	}
	if len(right) == 0 {
		return left
	}
	if len(left)*len(right) > 32 {
		if literalScore(left) >= literalScore(right) {
			return left
		}
		return right
	}
	out := make([][]string, 0, len(left)*len(right))
	for _, a := range left {
		for _, b := range right {
			clause := make([]string, 0, len(a)+len(b))
			clause = append(clause, a...)
			clause = append(clause, b...)
			out = append(out, clause)
		}
	}
	return out
}

func literalScore(groups [][]string) int {
	if len(groups) == 0 {
		return -1
	}
	score := int(^uint(0) >> 1)
	for _, group := range groups {
		longest := 0
		for _, lit := range group {
			if len(lit) > longest {
				longest = len(lit)
			}
		}
		if longest < score {
			score = longest
		}
	}
	return score
}

// selectiveLiterals drops needles shorter than the minimum. A group that
// would have nothing left invalidates the whole prefilter.
func selectiveLiterals(groups [][]string) [][]string {
	if len(groups) == 0 {
		return nil
	}
	out := make([][]string, 0, len(groups))
	seenGroup := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		long := make([]string, 0, len(group))
		seen := make(map[string]struct{}, len(group))
		for _, lit := range group {
			if len(lit) < literalPrefilterMin {
				continue
			}
			if _, ok := seen[lit]; ok {
				continue
			}
			seen[lit] = struct{}{}
			long = append(long, lit)
		}
		if len(long) == 0 {
			return nil
		}
		sort.Strings(long)
		key := strings.Join(long, "\x00")
		if _, ok := seenGroup[key]; ok {
			continue
		}
		seenGroup[key] = struct{}{}
		out = append(out, long)
	}
	return out
}

// asciiLiteralCover keeps the ASCII pieces of a literal. A match must contain
// those pieces even when the literal also contains a non-ASCII character.
func asciiLiteralCover(text string) [][]string {
	var clause []string
	start := -1
	for i := 0; i < len(text); i++ {
		if text[i] > unicodeASCIIMax {
			if start >= 0 {
				clause = append(clause, strings.ToLower(text[start:i]))
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		clause = append(clause, strings.ToLower(text[start:]))
	}
	if len(clause) == 0 {
		return nil
	}
	return [][]string{clause}
}

const unicodeASCIIMax = 127

// extractVersion uses the provided pattern to extract version information from a target string.
func (p *ParsedPattern) extractVersion(submatches []string) (string, error) {
	if len(submatches) == 0 {
		return "", nil // No matches found
	}

	result := p.Version
	for i, match := range submatches[1:] { // Start from 1 to skip the entire match
		placeholder := fmt.Sprintf("\\%d", i+1)
		result = strings.ReplaceAll(result, placeholder, match)
	}

	// Evaluate any ternary expressions in the result
	result, err := evaluateVersionExpression(result, submatches[1:])
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(result), nil
}

// evaluateVersionExpression handles ternary expressions in version strings.
func evaluateVersionExpression(expression string, submatches []string) (string, error) {
	if strings.Contains(expression, "?") {
		parts := strings.Split(expression, "?")
		if len(parts) != 2 {
			return "", fmt.Errorf("invalid ternary expression: %s", expression)
		}

		trueFalseParts := strings.Split(parts[1], ":")
		if len(trueFalseParts) != 2 {
			return "", fmt.Errorf("invalid true/false parts in ternary expression: %s", expression)
		}

		if trueFalseParts[0] != "" { // Simple existence check
			if len(submatches) == 0 {
				return trueFalseParts[1], nil
			}
			return trueFalseParts[0], nil
		}
		if trueFalseParts[1] == "" {
			if len(submatches) == 0 {
				return "", nil
			}
			return trueFalseParts[0], nil
		}
		return trueFalseParts[1], nil
	}

	return expression, nil
}
