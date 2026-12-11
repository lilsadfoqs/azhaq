package fetch

import (
	"net/url"
	"slices"
	"strings"
)

// maxEchoVariants bounds the spellings made of one string: a path with many
// kinds of character that HTML escapes does not make the cross product grow.
const maxEchoVariants = 256

// stripEcho removes the requested path from a body or header, in the forms
// an application writes it (see echoForms), so that two unknown paths compare
// equal. Only the whole path is taken out, never a word of it.
func stripEcho(s, origin, target string) string {
	if !mayEcho(s, target) {
		return s
	}
	for _, f := range echoForms(origin, target) {
		s = strings.ReplaceAll(s, f, "\x00")
	}
	return s
}

// mayEcho says s can hold a form of target: every form keeps the characters
// no escaping changes, so a body without the path's longest run of them, as
// asked or decoded, echoes none. Most answers of a sweep end here, in one
// search and not one for each form.
func mayEcho(s, target string) bool {
	run := plainRun(target)
	if run == "" || strings.Contains(s, run) {
		return true
	}
	if dec, err := url.PathUnescape(target); err == nil && dec != target {
		run = plainRun(dec)
		return run == "" || strings.Contains(s, run)
	}
	return false
}

// plainRun is the longest run in s of characters that HTML, JSON and a URL
// all write as they are: letters, digits, '-', '.', '_' and '~'.
func plainRun(s string) string {
	best, start := "", -1
	for i := 0; i <= len(s); i++ {
		plain := i < len(s) && (s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9' || strings.IndexByte("-._~", s[i]) >= 0)
		switch {
		case plain && start < 0:
			start = i
		case !plain && start >= 0:
			if i-start > len(best) {
				best = s[start:i]
			}
			start = -1
		}
	}
	return best
}

// echoForms are the spellings of a request's path an error page may carry:
// with the origin or without, as asked or decoded, and each of those as it
// came, HTML-escaped, URL-encoded (either case of the hex digits) or
// JSON-escaped. The longest comes first, so that a form that holds another
// (\/api holds /api) is taken out whole.
func echoForms(origin, target string) []string {
	bases := []string{origin + target, target}
	if dec, err := url.PathUnescape(target); err == nil && dec != target {
		bases = append(bases, origin+dec, dec)
	}
	seen := map[string]bool{}
	var forms []string
	add := func(f string) {
		if len(f) > 1 && !seen[f] {
			seen[f] = true
			forms = append(forms, f)
		}
	}
	for _, b := range bases {
		add(b)
		for _, f := range htmlForms(b) {
			add(f)
		}
		q := url.QueryEscape(b)
		for _, f := range []string{q, strings.ReplaceAll(q, "+", "%20")} {
			add(f)
			add(lowerPercent(f))
		}
		for _, f := range jsonForms(b) {
			add(f)
		}
	}
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	return forms
}

// spellings are the ways a character is written in HTML, JSON or a URL; the
// character itself, left as it is, is always one of them.
type spellings struct {
	c  string
	to []string
}

var htmlSpellings = []spellings{
	{"&", []string{"&amp;", "&#38;", "&#x26;"}}, // first: the others hold an &
	{"/", []string{"&#x2F;", "&#x2f;", "&#47;", "&sol;"}},
	{`"`, []string{"&quot;", "&#34;", "&#x22;"}},
	{"'", []string{"&#39;", "&#x27;", "&#039;"}},
	{"<", []string{"&lt;", "&#60;"}},
	{">", []string{"&gt;", "&#62;"}},
}

// htmlForms are the spellings of s with each character that HTML escapes
// written the same way throughout, in each of the ways frameworks do.
func htmlForms(s string) []string { return variants(s, htmlSpellings) }

var jsonSlash = []spellings{{"/", []string{`\/`, `/`, `/`}}}

var jsonOthers = []spellings{
	{`\`, []string{`\\`}},
	{`"`, []string{`\"`, `"`}},
	{"&", []string{`&`}},
	{"<", []string{`<`, `<`}},
	{">", []string{`>`, `>`}},
}

// jsonForms are the spellings of s as a JSON string holds it: with its
// slashes escaped or not, and its other special characters escaped or not.
func jsonForms(s string) []string {
	var out []string
	for _, f := range variants(s, jsonOthers) { // before the slash: its backslash is not escaped
		out = append(out, variants(f, jsonSlash)...)
	}
	return out
}

// variants are s with each character of sp that it holds replaced, all its
// occurrences alike, by one of its spellings (s itself comes first).
func variants(s string, sp []spellings) []string {
	out := []string{s}
	for _, x := range sp {
		if !strings.Contains(s, x.c) {
			continue
		}
		n := len(out)
		for _, to := range x.to {
			for _, o := range out[:n] {
				if len(out) < maxEchoVariants {
					out = append(out, strings.ReplaceAll(o, x.c, to))
				}
			}
		}
	}
	return out
}

// lowerPercent writes the hex digits of every %XX escape in lower case.
func lowerPercent(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			for j := i + 1; j <= i+2; j++ {
				if b[j] >= 'A' && b[j] <= 'F' {
					b[j] += 'a' - 'A'
				}
			}
			i += 2
		}
	}
	return string(b)
}
