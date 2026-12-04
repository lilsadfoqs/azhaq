package detect

import (
	"slices"
	"strconv"
	"strings"
)

// MinBodyEvidence is how many bytes a body literal needs to name a product
// on its own, when nothing else (the path, an error status, a header, a
// second word) does. Measured over the compiled set (TestWeakChecksAreListed
// prints it): at 16 and below, every check that rests on one short literal
// names its product in the literal or in its path; above 16 the list starts
// to hold literals that are the product's own text (<title>BeyondInsight</title>),
// so a larger minimum would leave out real names.
const MinBodyEvidence = 16

// alt is one way a unit can match: the body literals it needs, and whether
// it also needs anything else (a header, a negation, a hash, an
// expression the analysis does not read), which is a second condition.
type alt struct {
	body  []string
	other bool
}

func (a alt) and(b alt) alt {
	return alt{body: append(append([]string(nil), a.body...), b.body...), other: a.other || b.other}
}

func cross(l, r []alt) []alt {
	var out []alt
	for _, a := range l {
		for _, b := range r {
			out = append(out, a.and(b))
		}
	}
	return dedupe(out)
}

// dedupe drops an alternative that another one repeats: a status that may
// be 200 or 203 is one way to match, not two.
func dedupe(alts []alt) []alt {
	var out []alt
	for _, a := range alts {
		if !slices.ContainsFunc(out, func(b alt) bool { return b.other == a.other && slices.Equal(a.body, b.body) }) {
			out = append(out, a)
		}
	}
	return out
}

// okStatus says the code is one a host that answers every path with one page gives.
func okStatus(n int) bool { return n >= 200 && n < 300 }

var neutral = []alt{{}}

// LoneBody is the body literal a unit matches on when it has one way to
// match and that rests on one literal shorter than min, nothing else (a
// status code is no evidence).
func LoneBody(u *Unit, min int) (lit string, ok bool) {
	var alts []alt
	if u.And {
		alts = neutral
		for i := range u.Matchers {
			alts = cross(alts, matcherAlts(&u.Matchers[i]))
		}
	} else {
		for i := range u.Matchers {
			alts = append(alts, matcherAlts(&u.Matchers[i])...)
		}
		alts = dedupe(alts)
	}
	if len(alts) != 1 || alts[0].other || len(alts[0].body) != 1 || len(alts[0].body[0]) >= min {
		return "", false
	}
	return alts[0].body[0], true
}

func matcherAlts(m *Matcher) []alt {
	if m.Neg {
		return []alt{{other: true}}
	}
	switch m.Type {
	case "status":
		if slices.ContainsFunc(m.Status, okStatus) {
			return neutral
		}
		return []alt{{other: true}} // an error code is a second condition
	case "dsl":
		var alts []alt
		for i, v := range m.Vals {
			n, err := parseDSL(v)
			var a []alt
			if err != nil {
				a = []alt{{other: true}}
			} else {
				a = nodeAlts(n)
			}
			switch {
			case i == 0:
				alts = a
			case m.And:
				alts = cross(alts, a)
			default:
				alts = append(alts, a...)
			}
		}
		return alts
	case "word", "regex":
		if m.Part != partBody && m.Part != partResponse {
			return []alt{{other: true}}
		}
		var alts []alt
		for i, v := range m.Vals {
			a := []alt{{body: evidenceTexts(m.Type, v, m.CI)}}
			switch {
			case i == 0:
				alts = a
			case m.And:
				alts = cross(alts, a)
			default:
				alts = append(alts, a...)
			}
		}
		return alts
	}
	return []alt{{other: true}}
}

// evidenceTexts are the texts a word or regex needs from the page: a word
// itself, and for a regex the literals it cannot match without (one text
// each, so a regex that needs two of them has a second condition).
func evidenceTexts(typ, v string, ci bool) []string {
	if typ == "word" {
		return []string{v}
	}
	var best []string
	first := true
	for _, g := range regexCover(regexSource(v, ci)) {
		if first || len(g) < len(best) {
			best, first = g, false
		}
	}
	if len(best) == 0 {
		return []string{""} // nothing is required of the page
	}
	return best
}

// nodeAlts reads a DSL expression for the ways it can be true. A comparison
// of the status code is neutral, a test of the body for a literal is body
// evidence, and anything else is another condition.
func nodeAlts(n *node) []alt {
	switch n.kind {
	case nBinary:
		switch n.op {
		case "&&":
			return cross(nodeAlts(n.args[0]), nodeAlts(n.args[1]))
		case "||":
			return append(nodeAlts(n.args[0]), nodeAlts(n.args[1])...)
		case "==", "!=", "<", "<=", ">", ">=":
			if isIdent(n.args[0], "status_code") && n.args[1].kind == nNum {
				return statusAlt(n.op, n.args[1].num)
			}
			if isIdent(n.args[1], "status_code") && n.args[0].kind == nNum {
				return statusAlt(n.op, n.args[0].num)
			}
		}
	case nCall:
		switch n.op {
		case "contains":
			if isBody(n.args[0]) && n.args[1].kind == nStr {
				return []alt{{body: []string{n.args[1].str}}}
			}
		case "contains_any", "contains_all":
			if !isBody(n.args[0]) {
				break
			}
			var alts []alt
			for i, a := range n.args[1:] {
				if a.kind != nStr {
					return []alt{{other: true}}
				}
				x := []alt{{body: []string{a.str}}}
				switch {
				case i == 0:
					alts = x
				case n.op == "contains_all":
					alts = cross(alts, x)
				default:
					alts = append(alts, x...)
				}
			}
			return alts
		case "regex":
			if len(n.args) == 2 && n.args[0].kind == nStr && isBody(n.args[1]) {
				return []alt{{body: evidenceTexts("regex", n.args[0].str, false)}}
			}
		}
	}
	return []alt{{other: true}}
}

// statusAlt reads a comparison of the status code: one that an ordinary
// answer passes is no evidence, anything else (== 500, != 200) is a condition.
func statusAlt(op string, n float64) []alt {
	if op == "==" && okStatus(int(n)) || op == "<" && n > 299 || op == "<=" && n >= 299 || op == ">" && n <= 200 || op == ">=" && n <= 200 {
		return neutral
	}
	return []alt{{other: true}}
}

func isIdent(n *node, name string) bool { return n.kind == nIdent && n.str == name }

// isBody is the response body, as is, lower-cased or upper-cased.
func isBody(n *node) bool {
	if n.kind == nCall && (n.op == "to_lower" || n.op == "to_upper") && len(n.args) == 1 {
		n = n.args[0]
	}
	return isIdent(n, "body")
}

// WeakReason is the reason the compiler records for a unit Weak names.
var WeakReason = "weak: one body literal shorter than " + strconv.Itoa(MinBodyEvidence) + " bytes that names no product, on a path that names none"

// genericName are words of a product's name that name a kind of product, not
// the product: a page or a path that holds only one of them says nothing of it.
var genericName = map[string]bool{
	"server": true, "panel": true, "login": true, "admin": true, "portal": true, "system": true,
	"manager": true, "console": true, "service": true, "services": true, "dashboard": true,
	"management": true, "interface": true, "version": true, "application": true, "detect": true,
	"exposed": true, "unified": true, "communications": true, "documentation": true, "platform": true,
}

// namesProduct says text holds a word of the product's name (three letters
// or more, not one of genericName), or a word of its own of four letters or
// more that the name starts with (Bolt, BoltCMS): a page that says it names
// the product.
func namesProduct(product, text string) bool {
	text = strings.ToLower(text)
	words := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
	}
	tw := words(text)
	for _, w := range words(strings.ToLower(product)) {
		if len(w) < 3 || genericName[w] {
			continue
		}
		if strings.Contains(text, w) {
			return true
		}
		for _, x := range tw {
			if len(x) >= 4 && !genericName[x] && strings.HasPrefix(w, x) {
				return true
			}
		}
	}
	return false
}

// Weak says the unit can name its product only on one short body literal
// (MinBodyEvidence) that holds no word of the product's name, from a path
// that holds none either, with no error status or header: what a host that
// answers every path with one page also holds.
func Weak(u *Unit) (lit string, weak bool) {
	lit, ok := LoneBody(u, MinBodyEvidence)
	if !ok || namesProduct(u.Product, lit) {
		return "", false
	}
	for _, p := range u.Paths {
		if p != "/" && !namesProduct(u.Product, p) {
			return lit, true
		}
	}
	return "", false
}
