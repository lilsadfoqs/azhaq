package detect

import (
	_ "embed"
	"strings"
	"sync"
	"unicode/utf8"
)

//go:embed exposures/root/templates.json.gz
var rootEmbedded []byte

var (
	rootOnce  sync.Once
	rootIndex *index
	rootUnits map[string]*cunit // template id → its unit
)

func loadRoot() {
	rootOnce.Do(func() {
		var d Data
		decodeData(rootEmbedded, &d)
		rootIndex = build(&d)
		release(&d)
		rootUnits = map[string]*cunit{}
		if g := rootIndex.groups["/"]; g != nil {
			for _, gu := range g.units {
				rootUnits[gu.u.spec.ID] = gu.u
			}
		}
	})
}

// RootHit is a template of the root pack whose pattern holds in an answer.
type RootHit struct {
	Template, Name, Severity, Kind string
	// Quote is what matched, cut to MaxQuote bytes: the value a pattern's
	// capture group holds, else the text the pattern matched, else the word of
	// the template that the answer holds. "" when the template reads the answer
	// with an expression that names no word.
	Quote string
	// Value says Quote is text a regular expression found, not a word the
	// template states: a token's value, which a reader shows cut.
	Value bool
}

// MaxQuote is the longest Quote, in bytes.
const MaxQuote = 200

// MatchRoot returns every template of the root pack (exposures/root: the
// templates whose only request is a plain GET of the base URL) whose own word
// or pattern holds in the answer to "/", in the order of the pack: by severity,
// then kind, then id. The answer is read once however many patterns there are:
// the pack's literal index says which can hold, and only those are run. A
// status alone is no match.
func MatchRoot(r Response) []RootHit {
	loadRoot()
	r.Path = "/"
	var out []RootHit
	var c *ctx
	seen := map[string]bool{}
	for _, h := range rootIndex.match(r) {
		u := rootUnits[h.Template]
		if u == nil || seen[h.Template] || !statusAllowed(u.spec, r.Status) {
			continue
		}
		seen[h.Template] = true
		if c == nil {
			c = newCtx(r)
		}
		q, value := u.quote(c)
		out = append(out, RootHit{Template: h.Template, Name: u.spec.Product, Severity: u.spec.Severity, Kind: u.spec.Kind, Quote: q, Value: value})
	}
	return out
}

// RootTemplates is how many templates the root pack holds.
func RootTemplates() int {
	loadRoot()
	return len(rootUnits)
}

// quote finds the text of the answer that the unit's pattern matched: the
// first extractor or regex matcher that holds gives its capture group, a word
// matcher the first of its words the answer has, an expression the first
// literal of its prefilter.
func (u *cunit) quote(c *ctx) (string, bool) {
	for _, x := range u.xs {
		x.once.Do(x.compile)
		if x.spec.Type != "regex" {
			continue
		}
		text := c.part(x.spec.Part)
		for _, re := range x.res {
			if re == nil {
				continue
			}
			if m := re.FindStringSubmatch(text); m != nil {
				return capture(m, x.spec.Group)
			}
		}
	}
	for _, m := range u.ms {
		m.once.Do(m.compile)
		s := m.spec
		if s.Neg || s.Type == "status" {
			continue
		}
		text := c.part(s.Part)
		switch s.Type {
		case "regex":
			for _, re := range m.res {
				if re == nil {
					continue
				}
				if sm := re.FindStringSubmatch(text); sm != nil {
					return capture(sm, 0)
				}
			}
		case "word":
			for _, w := range m.words {
				if q, ok := wordAt(text, w, s.CI); ok {
					return cut(q), false
				}
			}
		case "dsl":
			for _, v := range s.Vals {
				n, err := parseDSL(v)
				if err != nil {
					continue
				}
				for _, grp := range dslCover(n) {
					for _, lit := range grp {
						if q, ok := wordAt(text, lit, true); ok {
							return cut(q), false
						}
					}
				}
			}
		}
	}
	return "", false
}

// wordAt is w as the text spells it, when the text holds it.
func wordAt(text, w string, ci bool) (string, bool) {
	if !ci {
		if strings.Contains(text, w) {
			return w, true
		}
		return "", false
	}
	if i := strings.Index(strings.ToLower(text), strings.ToLower(w)); i >= 0 && i+len(w) <= len(text) {
		return text[i : i+len(w)], true
	}
	return "", false
}

// capture is the group a pattern names, else its first group that matched,
// else the whole match. It is always text a regular expression found.
func capture(m []string, group int) (string, bool) {
	if group > 0 && group < len(m) && m[group] != "" {
		return cut(m[group]), true
	}
	for _, g := range m[1:] {
		if g != "" {
			return cut(g), true
		}
	}
	return cut(m[0]), true
}

// cut keeps the start of s, at most MaxQuote bytes, whole characters.
func cut(s string) string {
	if len(s) <= MaxQuote {
		return s
	}
	s = s[:MaxQuote]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
