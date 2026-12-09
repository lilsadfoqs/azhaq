package webextract

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
)

var (
	absURL = lazyRE(`https?://[A-Za-z0-9._~:/?#\[\]@!$&*+,;=%-]+`)
	// relURL is a path in a string; [id] and [...slug] are a file-system
	// router's parameters (/admin/users/[userId]).
	relURL = lazyRE(`['"\x60](/[A-Za-z0-9._~/?#&=+\[\]-]{1,256})['"\x60]`).runs(
		`abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~/?#&=+[]-'"`+"`", quotedSlash)
	// dotURL is a link written relative to the page: "./redirect?to=".
	dotURL = lazyRE(`['"\x60](\./[A-Za-z][A-Za-z0-9._~/-]{0,200})(?:\?[A-Za-z0-9._~&=+-]*)?['"\x60?]`)
	// numericPath is "/160" or "/2/3": sizes and ratios, not routes.
	numericPath = lazyRE(`^[/0-9.]+$`)
	jsonPath    = lazyRE(`"(?:url|href|path|route|page|api|endpoint)"\s*:\s*"(/[A-Za-z0-9._~/?#&=+-]{1,256})"`)
	// scriptRef matches module imports and chunk names: "./chunk-AB12.js",
	// "../lib/x.mjs", "/static/js/42.3f9c.chunk.js", "chunk-AB12.js".
	scriptRef = lazyRE(`['"\x60]((?:\.{1,2}/|/)?[A-Za-z0-9_~@/-][A-Za-z0-9._~@/\[\]-]{0,200}\.m?js)['"\x60]`).runs(
		`abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~@/[]-'"`+"`", quotedJS)
	// brackets is a path segment with a file-system router's parameter.
	brackets = lazyRE(`\[\[?(?:\.\.\.)?[A-Za-z_$][\w$]*\]\]?`)
	// nameTemplate is a bundler's file name template: a placeholder next
	// to a dot ([name].[contenthash].js, [id].js). A page's chunk has a
	// hash after a dash ([userId]-9f8e.js).
	nameTemplate = lazyRE(`\][.]|[.]\[`)
)

// bracketPath maps a file-system router's parameters to the map's:
// /admin/users/[userId] → /admin/users/{userId}, [...slug] → {slug}.
// ok is false for brackets that are not one (/[a-z]).
func bracketPath(p string) (string, bool) {
	if !strings.Contains(p, "[") && !strings.Contains(p, "]") {
		return p, true
	}
	out := brackets.ReplaceAllStringFunc(p, dynamicSegment)
	return out, !strings.ContainsAny(out, "[]")
}

// JSURLs returns the URLs and paths a script names in its strings,
// resolved against base, each once.
func JSURLs(script string, base *url.URL) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range JSURLRefs(script, base) {
		if !seen[r.URL] && !r.Key && !r.Fragment {
			seen[r.URL] = true
			out = append(out, r.URL)
		}
	}
	return out
}

// Ref is a URL a script names, and where: Start and End are the byte
// offsets of what names it. Joined says the string is the right operand
// of a +: what it is joined to (this.host+`/orders`) is its base, and the
// path is a tail of a route, not one of the root's. Head says it is the
// left operand of a join that goes on ("/rest/user/"+id): the start of a
// path, not a route.
type Ref struct {
	URL        string
	Start, End int
	Joined     bool
	Head       bool
	// Key says the string is a key of an object or a case label
	// ({"./Filter":2}, case "./Filter":), or a key whose value is a function
	// ({"/21U":function(t,e,n){…}}): a module id of the bundler, not a path of
	// the app. It is not in JSURLs.
	Key bool
	// Fragment says the string is the end of a route built at run time
	// ("/y/"+id+"/z.php"): no route of its own. It is not in JSURLs.
	Fragment bool
}

// JSURLRefs is JSURLs with every place each URL is named, in the order
// JSURLs lists them.
func JSURLRefs(script string, base *url.URL) []Ref {
	if base == nil {
		return nil
	}
	var out []Ref
	add := func(raw string, start, end int, key bool) {
		if u, ok := resolve(base, raw); ok && !StringNoise(u) {
			ls, le := start, end // the literal with its quotes: a bare URL match is inside them
			if le < len(script) && ls > 0 && strings.ContainsRune("\"'`", rune(script[le])) && script[ls-1] == script[le] {
				ls, le = ls-1, le+1
			}
			out = append(out, Ref{URL: u, Start: start, End: end, Joined: joined(script, start), Head: HeadAt(script, ls, le), Key: key || FuncKeyAt(script, ls, le), Fragment: strings.ContainsRune("\"'`", rune(script[ls])) && partOfRoute(script, ls)})
		}
	}
	for _, m := range absURL.FindAllStringIndex(script, -1) {
		add(trimURLJunk(script[m[0]:m[1]]), m[0], m[1], false)
	}
	for _, m := range relURL.FindAllStringSubmatchIndex(script, -1) {
		if p, ok := bracketPath(script[m[2]:m[3]]); ok && !numericPath.MatchString(p) {
			add(p, m[0], m[1], false)
		}
	}
	for _, m := range dotURL.FindAllStringSubmatchIndex(script, -1) {
		if p := script[m[2]:m[3]]; !strings.HasSuffix(p, ".js") && !strings.HasSuffix(p, ".mjs") && !strings.HasSuffix(p, ".css") {
			// Relative to the app's root, where a single-page app runs.
			add("/"+strings.TrimPrefix(p, "./"), m[0], m[1], mapKeyAt(script, m[0], m[1]))
		}
	}
	for _, m := range jsonPath.FindAllStringSubmatchIndex(script, -1) {
		add(script[m[2]:m[3]], m[0], m[1], false)
	}
	return out
}

// mapKeyAt says whether the string literal script[start:end] is a key of
// an object literal or a case label: it follows "{", "," or "case" and is
// followed by ":". A ternary branch (a?"./x":"./y") follows "?" or ":".
func mapKeyAt(script string, start, end int) bool {
	if end > len(script) || end-start < 2 || !strings.ContainsRune("\"'`", rune(script[end-1])) {
		return false // the match ended on a "?" of a query, not on the closing quote
	}
	if i := skipSpace(script, end); i >= len(script) || script[i] != ':' {
		return false
	}
	i := start
	for i > 0 && strings.ContainsRune(" \t\r\n", rune(script[i-1])) {
		i--
	}
	return i > 0 && (script[i-1] == '{' || script[i-1] == ',' || (strings.HasSuffix(script[:i], "case") && (i == 4 || !isIdentByte(script[i-5]))))
}

// FuncKeyAt says whether the string literal script[start:end] (quotes
// included) is the key of an object literal whose value is a function
// expression: the module table of a bundle ({"21U":function(t,e,n){…},
// "KAi":(t,e)=>{…}, "x"(t){…}}). It names a module, not a route.
func FuncKeyAt(script string, start, end int) bool {
	if start <= 0 || end > len(script) || end-start < 2 || !strings.ContainsRune("\"'`", rune(script[end-1])) {
		return false
	}
	i := skipSpaceBack(script, start)
	if i < 0 || script[i] != '{' && script[i] != ',' {
		return false
	}
	j := skipSpace(script, end)
	if j >= len(script) {
		return false
	}
	switch script[j] {
	case '(': // "x"(t){…}: a method
		k := closeParen(script, j)
		m := skipSpace(script, k+1)
		return k >= 0 && m < len(script) && script[m] == '{'
	case ':':
		j = skipSpace(script, j+1)
	default:
		return false
	}
	v := script[j:]
	if rest, ok := strings.CutPrefix(v, "async"); ok && rest != "" && !isIdentByte(rest[0]) {
		v = strings.TrimLeft(rest, " \t\r\n")
	}
	switch {
	case strings.HasPrefix(v, "function") && len(v) > 8 && !isIdentByte(v[8]):
		return true
	case strings.HasPrefix(v, "("):
		k := closeParen(script, len(script)-len(v))
		return k >= 0 && strings.HasPrefix(strings.TrimLeft(script[k+1:], " \t\r\n"), "=>")
	}
	id, n := identAt(v, 0)
	return id != "" && strings.HasPrefix(strings.TrimLeft(v[n:], " \t\r\n"), "=>")
}

// HeadAt says whether the string literal script[start:end] (quotes
// included) is the left operand of a join that goes on: "/rest/user/"+id,
// "/api/x".concat(y). Such a string is where a path starts, and the path
// is built at run time. A string with a query ("/s?q="+q) names its
// route, and one joined to a suffix ("/a"+".json") or a query ("/a"+"?x=")
// is whole.
func HeadAt(script string, start, end int) bool {
	if start < 0 || end > len(script) || end-start < 2 || strings.ContainsAny(script[start:end], "?#") {
		return false
	}
	i := skipSpace(script, end)
	switch {
	case strings.HasPrefix(script[i:], ".concat("):
		return true
	case i+1 < len(script) && script[i] == '+' && script[i+1] != '+' && script[i+1] != '=':
		j := skipSpace(script, i+1)
		if j+1 < len(script) && strings.ContainsRune("\"'`", rune(script[j])) && strings.ContainsRune("?#.&", rune(script[j+1])) {
			return false
		}
		return true
	}
	return false
}

// partOfRoute says whether the string literal whose opening quote is at i
// is the right operand of a + chain that holds, further left, a string that
// is a path: "/y/"+id+"/z.php". It is the end of a route built at run time,
// not a route of its own. A chain with no path in it (base+"/health") is
// not: its base may be a host.
func partOfRoute(script string, i int) bool {
	for n := 0; n < 8; n++ {
		j := skipSpaceBack(script, i)
		if j < 0 || script[j] != '+' || j > 0 && script[j-1] == '+' {
			return false
		}
		k := skipSpaceBack(script, j) // the last byte of the left operand
		if k < 0 {
			return false
		}
		if strings.ContainsRune("\"'`", rune(script[k])) {
			open := strings.LastIndexByte(script[:k], script[k])
			if open < 0 {
				return false
			}
			if lit := script[open+1 : k]; strings.HasPrefix(lit, "/") && !strings.Contains(lit, "${") {
				return true
			}
			i = open
			continue
		}
		// An identifier, a member path or a call: id, this.id, enc(x).
		depth := 0
		m := k
		for ; m >= 0; m-- {
			c := script[m]
			switch {
			case c == ')' || c == ']':
				depth++
			case c == '(' || c == '[':
				depth--
			case depth == 0 && !isIdentByte(c) && c != '.':
				goto operand
			}
			if depth < 0 {
				return false
			}
		}
	operand:
		if m == k {
			return false
		}
		i = m + 1
	}
	return false
}

// joined says whether the string at i is the right operand of a +.
func joined(script string, i int) bool {
	for i--; i >= 0 && (script[i] == ' ' || script[i] == '\t' || script[i] == '\n' || script[i] == '\r'); i-- {
	}
	return i >= 0 && script[i] == '+'
}

// EmbeddedSpec finds an API description written into a script, as Swagger
// UI's swagger-ui-init.js does with "swaggerDoc": {...}, or into an HTML
// page: the JSON object's byte offsets, or -1. The paths it names are the
// description's, under its servers, not the script's.
func EmbeddedSpec(src string) (start, end int) {
	for _, key := range []string{`"swaggerDoc"`, `swaggerDoc`, `"spec"`, `spec`} {
		for from := 0; ; {
			i := strings.Index(src[from:], key)
			if i < 0 {
				break
			}
			i += from + len(key)
			from = i
			for i < len(src) && strings.ContainsRune(" \t\r\n", rune(src[i])) {
				i++
			}
			if i >= len(src) || src[i] != ':' {
				continue
			}
			for i++; i < len(src) && strings.ContainsRune(" \t\r\n", rune(src[i])); i++ {
			}
			if n := jsonObject(src[i:]); n > 0 && (strings.Contains(src[i:i+n], `"openapi"`) || strings.Contains(src[i:i+n], `"swagger"`)) {
				return i, i + n
			}
		}
	}
	return -1, -1
}

// jsonObject is the length of the balanced {...} that s starts with, or 0.
func jsonObject(s string) int {
	if !strings.HasPrefix(s, "{") {
		return 0
	}
	depth, inStr, esc := 0, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case esc:
			esc = false
		case inStr && ch == '\\':
			esc = true
		case ch == '"':
			inStr = !inStr
		case inStr:
		case ch == '{':
			depth++
		case ch == '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}

// ScriptRefs returns the scripts a script imports or loads as chunks,
// resolved against the script's own URL as a browser would.
func ScriptRefs(script string, scriptURL *url.URL) []string {
	if scriptURL == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	// Next.js names chunks from its asset root (static/chunks/…), not
	// from the folder of the manifest that lists them.
	nextRoot := scriptURL
	if i := strings.Index(scriptURL.Path, "/_next/"); i >= 0 {
		r := *scriptURL
		r.Path, r.RawPath, r.RawQuery = scriptURL.Path[:i+len("/_next/")], "", ""
		nextRoot = &r
	}
	for _, m := range scriptRef.FindAllStringSubmatch(script, -1) {
		ref := m[1]
		if strings.Contains(ref, "//") || strings.HasPrefix(ref, "@") {
			continue
		}
		if strings.ContainsAny(ref, "[]") && (strings.ContainsAny(brackets.ReplaceAllString(ref, ""), "[]") || nameTemplate.MatchString(ref)) {
			continue // a name template ([name].[contenthash].js), not a file
		}
		base := scriptURL
		if strings.HasPrefix(ref, "static/") {
			base = nextRoot
		}
		if u, ok := resolve(base, ref); ok && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

// JSONLinks returns links in a JSON document: href/src attributes inside
// HTML string values, and string values that are a URL or an absolute path.
func JSONLinks(body []byte, base *url.URL) []string {
	if base == nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil
	}
	var markup strings.Builder
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		case string:
			switch {
			case strings.Contains(t, "<"):
				markup.WriteString(t)
				markup.WriteByte('\n')
			case len(t) < 512 && !strings.ContainsAny(t, " \t\n") &&
				(strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") ||
					(strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "//"))):
				if u, ok := resolve(base, t); ok && !StringNoise(t) {
					add(u)
				}
			case strings.Contains(t, "]("):
				for _, u := range MarkdownLinks(t, base) {
					add(u) // text a page renders as Markdown
				}
			}
		}
	}
	walk(doc)
	for _, u := range Links([]byte(markup.String()), base) {
		add(u)
	}
	return out
}

func trimURLJunk(s string) string {
	return strings.TrimRight(s, ".,);'\"")
}

var sourceMapRE = lazyRE(`//[#@]\s*sourceMappingURL=(\S+)\s*$`)

// SourceMapURL is the map a script names in its last line, resolved
// against the script, or "" (inline data: maps included as given).
func SourceMapURL(script string, scriptURL *url.URL) string {
	tail := script
	if len(tail) > 2048 {
		tail = tail[len(tail)-2048:]
	}
	m := sourceMapRE.FindStringSubmatch(strings.TrimRight(tail, " \t\r\n;"))
	if m == nil || scriptURL == nil {
		return ""
	}
	if strings.HasPrefix(m[1], "data:") {
		return m[1]
	}
	u, err := scriptURL.Parse(m[1])
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.String()
}

var (
	gqlDocument = lazyRE(`\b(query|mutation|subscription)\s+([A-Za-z_]\w*)\s*[({]`)
	gqlAST      = lazyRE(`"?operation"?\s*:\s*"(query|mutation|subscription)"\s*,\s*"?name"?\s*:\s*\{\s*"?kind"?\s*:\s*"Name"\s*,\s*"?value"?\s*:\s*"(\w+)"`)
)

// GraphQLOps lists the GraphQL operations a script carries, as
// "query GetUser", from query documents or from the parsed form bundlers
// emit for gql tags.
func GraphQLOps(script string) []string {
	seen := map[string]bool{}
	var out []string
	for _, re := range []*lazyRegexp{gqlDocument, gqlAST} {
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			op := m[1] + " " + m[2]
			if !seen[op] && len(out) < 500 {
				seen[op] = true
				out = append(out, op)
			}
		}
	}
	return out
}

// graphqlStart matches the head of a query, mutation or subscription
// document up to its opening brace; the name and the arguments, when
// given, are optional ("query GetUser($id: ID!) {" or a bare "query {").
var graphqlStart = lazyRE(`\b(?:query|mutation|subscription)\b\s*(?:[A-Za-z_]\w*)?\s*(?:\([^(){}]{0,300}\))?\s*\{`)

// gqlWord is one identifier inside a GraphQL document: a field, an
// argument or a type name.
var gqlWord = lazyRE(`[A-Za-z_]\w*`)

// graphqlKeyword is a word a GraphQL document carries that is not a
// field, argument or type name of the schema.
var graphqlKeyword = map[string]bool{
	"query": true, "mutation": true, "subscription": true, "fragment": true, "on": true,
	"true": true, "false": true, "null": true, "__typename": true,
}

// maxGraphQLBody bounds how far GraphQLWords scans for one document's
// closing brace, so an unmatched "{" in a huge bundle does not read the
// rest of it.
const maxGraphQLBody = 8000

// GraphQLWords lists the identifiers inside the GraphQL operations a
// script or a page carries: field names, their arguments and the types
// named after a colon, wherever the operation sits (a query document, a
// gql`…` tag, or a {"query":"…"} string a request builds). Azhaq probes
// these against an endpoint whose introspection is off: a name the
// client already asks for is more likely one the server has than a guess.
func GraphQLWords(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(body string) {
		for _, w := range gqlWord.FindAllString(body, -1) {
			if graphqlKeyword[w] || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
			if len(out) >= 300 {
				return
			}
		}
	}
	for _, loc := range graphqlStart.FindAllStringIndex(text, 64) {
		if body, ok := braceBody(text, loc[1]-1); ok {
			add(body)
		}
		if len(out) >= 300 {
			break
		}
	}
	return out
}

// braceBody is the text between the brace at open (inclusive) and its
// match, scanning at most maxGraphQLBody bytes; ok is false when no match
// falls in that span (an unterminated or too-large document).
func braceBody(s string, open int) (body string, ok bool) {
	depth := 0
	end := min(len(s), open+maxGraphQLBody)
	for i := open; i < end; i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[open+1 : i], true
			}
		}
	}
	return "", false
}

// PartOfRoute is partOfRoute for the tests of the packages that read scripts.
func PartOfRoute(script string, i int) bool { return partOfRoute(script, i) }
