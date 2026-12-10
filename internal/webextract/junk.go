package webextract

import (
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"
)

// payloadMarks are what scanners send and archives keep: path traversal,
// command and template injection, SQL, script, and the callback domains
// of out-of-band testing. A URL holding one in its path or query is never
// stored, so it can never be requested. Each mark sits on a boundary, so
// curlang=en, onload=init or next=../home stay.
var payloadMarks = lazyRE(`(?i)` + strings.Join([]string{
	`(\.\./){2,}|(\.\.\\){2,}|/etc/(passwd|shadow|hosts|issue)\b|\bwin\.ini\b|\bboot\.ini\b|/proc/self/`,
	`[;|&]\s*(curl|wget|nslookup|ping|id|whoami|cat|sleep|uname)\b\s`,
	`\$\(\s*(curl|wget|id|whoami|cat|sleep|nslookup|ping|echo|uname)\b|` + "`" + `\s*(id|whoami|curl|wget|cat|sleep|uname)\b`,
	`\$\{|#\{|\{\{|<%`,
	`(?:\b|\d)union(\s|/\*.*?\*/)+(all\s+)?select\b|\bfrom\s+information_schema\.|'\s*(or|and)\s+['"\d]|\bsleep\(\s*\d|\bbenchmark\(\s*\d|\bwaitfor\s+delay\b|\bxp_cmdshell\b`,
	`(?:^|[^a-z0-9_])\d+(?:[\s)]|/\*.*?\*/)*(?:and|or)(?:[\s(]|/\*.*?\*/)*\d+\s*=\s*\d+`,
	`<\s*(script|svg|img|iframe)\b|\bjavascript:|[\s"'/]on(error|load|mouseover|focus)\s*=|\balert\(|\bprompt\(|document\.cookie`,
	`\b(?:pg_sleep|extractvalue|updatexml)\s*\(|[\d'")]\s*;\s*select\b|\b(?:and|or)\s*\(+\s*select\s+(?:null\b|\d|\w+\(|[^)]*\bfrom\b)`,
	`\b(?:shell_exec|passthru|proc_open|popen)\s*\(|\b(?:system|exec|eval)\(\s*['"$]`,
	`\b(oast\.(live|fun|pro|me|site|online)|interact\.sh|interactsh|burpcollaborator\.net|oastify\.com|dnslog\.cn|ceye\.io|requestbin\.|pipedream\.net|canarytokens\.|xss\.ht)\b`,
}, "|")).gated(maybePayload)

// payloadTokens: each alternative of payloadMarks holds one of these, in
// lower case, or one of the cases maybePayload reads below them.
var payloadTokens = []string{"../", "..\\", "/etc/", "win.ini", "boot.ini", "/proc/self/", "pg_sleep", "extractvalue", "updatexml", "shell_exec", "passthru", "proc_open", "popen", "system(", "exec(", "eval(", "$(", "`", "${", "#{", "{{", "<",
	"union", "information_schema", "'", "sleep(", "benchmark(", "waitfor", "xp_cmdshell", "javascript:",
	"onerror", "onload", "onmouseover", "onfocus", "alert(", "prompt(", "document.cookie",
	"oast.", "interact.sh", "interactsh", "burpcollaborator.net", "oastify.com", "dnslog.cn", "ceye.io", "requestbin.", "pipedream.net", "canarytokens.", "xss.ht"}

// maybePayload says a URL may hold a payload mark: a text with none of what
// the marks are made of (most URLs) is not matched against them all. A
// letter that lower-cases to another (the Kelvin sign) is not ASCII, and
// such a text is matched.
func maybePayload(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	low := strings.ToLower(s)
	for _, t := range payloadTokens {
		if strings.Contains(low, t) {
			return true
		}
	}
	// A shell command after ; | or &, and 1 or 1=1: the words are common.
	for i := 0; i < len(low); i++ {
		if c := low[i]; c == ';' || c == '|' || c == '&' {
			if j := skipReSpace(low, i+1); j < len(low) && strings.IndexByte("cwnpisu", low[j]) >= 0 {
				return true
			}
		}
	}
	if strings.Contains(low, "select") && strings.Contains(low, "(") {
		return true // and (select ...
	}
	return strings.Contains(low, "=") && (strings.Contains(low, "and") || strings.Contains(low, "or"))
}

// scannerMarks are the names scanners leave in a target's archive: the
// files they ask for to prove an inclusion (acunetix_xsl_inclusion_test,
// netsparker(0).txt), the parameters they tag their requests with
// (?invicti=1), the hosts of their blind tests (bxss.me, xss.rocks) and
// the probes of those whose name a product page could carry
// (/products/nessus is a page; nessus_test, appscan_fingerprint and
// qualystest are not). A word searched for (?q=netsparker) is the
// user's.
var scannerMarks = lazyRE(`(?i)` + strings.Join([]string{
	`(?:^|/)(?:acunetix|acumonitor|netsparker|invicti|bxss|burpcollaborator)`,
	`[?&](?:acunetix|netsparker|invicti|bxss)[\w-]*=`,
	`(?:^|[/?&=.])(?:bxss\.me|xss\.rocks|interactsh|oastify|burpcollaborator)`,
	`(?:appscan|nessus|qualys|webinspect)(?:[_(]|test\b|\.txt)`,
}, "|"))

// scannerValue is a query value that is a scanner's name and nothing else, or
// that name led into a version or a test file (acunetix, sqlmap/1.4,
// acunetix_wvs_test): the tag a scanner puts in a field to see it come back.
// The list is the scanners no page of a site is about; Nessus and Qualys sell
// products a page can name. A value that is a word searched for is the user's
// (see searchNames).
var scannerValue = lazyRE(`(?i)^(?:acunetix|netsparker|invicti|sqlmap|nikto|w3af|wapiti|arachni|skipfish|havij|burpsuite)(?:[-_./\d]\S*)?$`)

// searchNames are the query names a person's search goes in: a scanner's name
// there is a word looked for.
var searchNames = map[string]bool{"q": true, "query": true, "search": true, "s": true, "keyword": true, "keywords": true, "term": true, "text": true, "find": true, "k": true}

// quoteValue is a value that is digits and one quote (id=1'), what a scanner
// sends to see whether the page breaks.
var quoteValue = lazyRE(`^(?:\d+['"]|['"]\d+)$`)

// commaURL is a second absolute URL after a comma.
var commaURL = lazyRE(`(?i),\s*https?://`)

// queryValues calls f with each name and decoded value of a raw query.
func queryValues(rawQuery string, f func(name, value string) bool) bool {
	for _, kv := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == ';' || r == '&' }) {
		k, v, hasV := strings.Cut(kv, "=")
		if !hasV {
			continue
		}
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}
		if d, err := url.QueryUnescape(v); err == nil {
			v = d
		}
		if f(strings.ToLower(k), strings.TrimSpace(v)) {
			return true
		}
	}
	return false
}

// valueKind says which kind of payload a query value is: a bare quote after
// digits (JunkPayload) or a scanner's name (JunkScanner); "" for neither.
func valueKind(rawQuery string) string {
	kind := ""
	queryValues(rawQuery, func(name, v string) bool {
		switch {
		case quoteValue.MatchString(v):
			kind = JunkPayload
		case scannerValue.MatchString(v) && !searchNames[name]:
			kind = JunkScanner
		}
		return kind != ""
	})
	return kind
}

// commaGlued reports a query value that is not a URL and holds a second
// absolute URL after a comma (y=2,http://h/p.php): two archive records run
// together. A value that is itself a URL list (urls=http://a/,http://b/) stays.
func commaGlued(rawQuery string) bool {
	return queryValues(rawQuery, func(_, v string) bool {
		return commaURL.MatchString(v) && !strings.HasPrefix(strings.ToLower(v), "http")
	})
}

// dotProbe is a query that is a file extension and nothing else: ?.tst,
// ?.bak, the variants a scanner asks to see whether the server ignores
// the query.
var dotProbe = lazyRE(`^\.[A-Za-z0-9]{1,10}$`)

// probeQuery reports a query no page was given: only punctuation (?.) or
// only a dot and an extension (?.tst), and no name or value. ?v=1.2 and
// ?1.2 are not.
func probeQuery(raw string) bool {
	if raw == "" {
		return false
	}
	q := raw
	if d, err := url.QueryUnescape(raw); err == nil {
		q = d
	}
	return dotProbe.MatchString(q) || strings.IndexFunc(q, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) < 0
}

// traversalInName reports a query name that holds /../: a traversal probe
// sent as a query (?.tst5-Name/../Gen). A value may hold ../ (next=../home).
func traversalInName(rawQuery string) bool {
	for _, kv := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == ';' || r == '&' }) {
		name, _, _ := strings.Cut(kv, "=")
		if d, err := url.QueryUnescape(name); err == nil {
			name = d
		}
		if strings.Contains(name, "/../") || strings.HasSuffix(name, "/..") {
			return true
		}
	}
	return false
}

// randomExe is an executable at the root named by a scanner's random
// token: /7zSo1DIz.exe. Letters and digits, 6 to 10 of them, and nothing
// else in the path.
var randomExe = lazyRE(`^/([A-Za-z0-9]{6,10})\.(?:exe|dll|scr)$`)

// Payload reports a URL that carries a scanner's payload in its path or
// query (see payloadMarks), or a scanner's own name or random file
// (scannerMarks, randomExe), a NUL byte (%00) in its path or query, or a
// query that is only punctuation or a dot and an extension (probeQuery).
func Payload(raw string) bool { return payloadKind(raw) != "" }

// decodeForMarks reads a path and query the way a scanner's payload sits in
// it: twice, as archives keep payloads encoded twice, and past a stray %
// (a bad escape leaves only itself as it is, not the text around it).
func decodeForMarks(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	for i := 0; i < 2 && strings.IndexByte(s, '%') >= 0; i++ {
		s = unescapeLoose(s)
	}
	return s
}

func unescapeLoose(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if h, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b.WriteByte(h[0])
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// payloadKind is JunkPayload, JunkScanner or "".
func payloadKind(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	low := u.EscapedPath()
	if u.RawQuery != "" {
		low += "?" + u.RawQuery
	}
	low = decodeForMarks(low)
	if payloadMarks.MatchString(low) || traversalInName(u.RawQuery) {
		return JunkPayload
	}
	if k := valueKind(u.RawQuery); k != "" {
		return k
	}
	if scannerMarks.MatchString(low) || strings.Contains(low, "\x00") || strings.Contains(low, "%00") || probeQuery(u.RawQuery) {
		return JunkScanner
	}
	if m := randomExe.FindStringSubmatch(u.Path); m != nil && randomToken(m[1]) {
		return JunkScanner
	}
	return ""
}

// randomToken: a digit among the letters, and the case changing at least
// twice (7zSo1DIz, NhYzAp8A), which no name a person gave a file does
// (Setup64, winrar).
func randomToken(s string) bool {
	digit, changes := false, 0
	var last rune
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			if last != 0 && (last <= 'Z') != (r <= 'Z') {
				changes++
			}
			last = r
		}
	}
	return digit && changes >= 2
}

// JunkURL reports a URL that is not one: a script that ran without its
// data (/rest/basket/NaN), a link cut short in an archive (login.ph…,
// login.php).), a scanner's payload kept by an archive
// (/1234567890*~1*/, <script>, ;curl …oast.live, /etc/passwd), or a
// directory listing sorted another way (see ListingSort).
func JunkURL(raw string) bool { return JunkReason(raw) != "" }

// The reasons JunkReason gives.
const (
	JunkPayload     = "scanner payload"
	JunkScanner     = "scanner probe"
	JunkListing     = "directory listing sort link"
	JunkPlaceholder = "script placeholder (NaN, undefined, null)"
	JunkDot         = "dot segment"
	JunkMalformed   = "malformed link (wildcard, quote, bracket, ellipsis)"
	JunkSentence    = "link cut at the end of its sentence"
	JunkNotURL      = "not a URL"
	JunkTemplate    = "fuzzing placeholder or request-line fragment"
	JunkGlued       = "another URL glued into the path or query"
)

var embeddedURL = lazyRE(`(?i)https?://`)

// gluedSep are the bytes an embedded URL may follow: a path segment
// boundary, a query name or value, a list (?urls=http://a,http://b) or
// a space. Anything else (sqlA01http://…) is a second URL an archive
// ran into the first. In a query + is a space too.
const gluedSep = "/=?&;,| \t"

// pathGluedSep are the gluedSep bytes after which a URL in a path is glued
// all the same (/%20,%20http://h/b): a path has no list or free text.
const pathGluedSep = ", \t"

// GluedURL returns the URL an archive record had glued after a character
// that is no separator (/admin/create.sqlA01http://h/artists.php gives
// http://h/artists.php); "" when there is none. The authority and the
// fragment are not looked at, and an encoded separator (%2F) counts.
func GluedURL(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	tail := raw[i+3:]
	j := strings.IndexAny(tail, "/?#")
	if j < 0 || tail[j] == '#' {
		return ""
	}
	tail = tail[j:]
	if k := strings.IndexByte(tail, '#'); k >= 0 {
		tail = tail[:k]
	}
	q := strings.IndexByte(tail, '?')
	for _, m := range embeddedURL.FindAllStringIndex(tail, -1) {
		at := m[0]
		prev := tail[at-1] // tail starts with / or ?, so at > 0
		if at >= 3 && tail[at-3] == '%' {
			if b, err := hex.DecodeString(tail[at-2 : at]); err == nil {
				prev = b[0]
			}
		}
		inQuery := q >= 0 && at > q
		sep := strings.IndexByte(gluedSep, prev) >= 0 || (prev == '+' && inQuery)
		if !inQuery && strings.IndexByte(pathGluedSep, prev) >= 0 {
			sep = false // in a path a comma or a space is a second record run in
		}
		if sep {
			continue
		}
		return tail[at:]
	}
	return ""
}

// fuzzSegment is a path segment a fuzzer's wordlist keyword left in an
// archive: ffuf's FUZZ and FUZ2Z (capitals; /fuzz in lower case is a
// word), and the {payload} and {FUZZ} slots of a scan template. The
// keyword may follow stray symbols (a mis-decoded arrow, "˓→FUZZ"), and
// carry what a fuzzer's log line adds: its number and result
// (FUZZ000003:C=200) or a capitalised word (FUZZMultiple). A word that
// only begins like the keyword (FUZZY, FUZZ-list) is a word. Stray
// symbols after it (a bullet, a run of stars) or a bracket fragment
// (FUZZ[url) leave it junk, encoded or not. An OpenAPI slot such as {id}
// is a route and stays.
var fuzzSegment = lazyRE(`^[^\p{L}\p{N}]*(?:FUZ\d*Z(?:\d+(?::\S*)?|[A-Z][a-z]\w*)?|\{(?:payloads?|FUZ\d*Z|fuzz)\})` + fuzzTail + `(?:\.\w{1,5})?` + fuzzTail + `$`)

// fuzzTail is what may follow a fuzzer keyword and still leave it junk:
// symbols that are no letter or digit, and a bracket fragment.
const fuzzTail = `(?:\[\w*\]?|[^\p{L}\p{N}])*`

// requestLine is the protocol a request line ends with, read as a path:
// /HTTP/1.1, or /index.php HTTP/1.1 (the space is kept as %20).
var requestLine = lazyRE(`(?:^|/|\s)HTTP/1\.[01]$`)

// fuzzValue is a query name or value that is only fuzzer keywords:
// FUZZ, FUZ2Z, both run together (FUZZFUZ2Z) and {payload}, with an
// extension and stray symbols at most. A value in lower case (fuzz) is a
// word.
var fuzzValue = lazyRE(`^[^\p{L}\p{N}]*(?:FUZ\d*Z|\{(?:payloads?|FUZ\d*Z|fuzz)\})+(?:\d+(?::\S*)?|[A-Z][a-z]\w*)?` + fuzzTail + `(?:\.\w{1,5})?` + fuzzTail + `$`)

// queryRequestLine is a request line pasted after a value, its space
// kept or lost (artist=1 HTTP/1.1, artist=1HTTP/1.1). A value that is
// only HTTP/1.1 is a value.
var queryRequestLine = lazyRE(`(?:/|\s|\d)HTTP/1\.[01]$`)

// queryTemplate reports a query whose names or values are a fuzzing
// keyword or end in a pasted request line.
func queryTemplate(rawQuery string) bool {
	for _, kv := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == ';' || r == '&' }) {
		k, v, hasV := strings.Cut(kv, "=")
		for _, part := range []string{k, v} {
			if d, err := url.QueryUnescape(part); err == nil {
				part = d
			}
			if fuzzValue.MatchString(part) {
				return true
			}
		}
		if d, err := url.QueryUnescape(v); hasV && err == nil && queryRequestLine.MatchString(d) {
			return true
		}
	}
	return false
}

// templateJunk reports a path that is a fuzzing keyword or a pasted
// request line, not a page.
func templateJunk(escaped string) bool {
	p := escaped
	if d, err := url.PathUnescape(escaped); err == nil {
		p = d
	}
	if requestLine.MatchString(p) {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if fuzzSegment.MatchString(seg) {
			return true
		}
	}
	return false
}

// JunkReason says why JunkURL takes raw for junk, one of the Junk
// constants; "" when it is not.
func JunkReason(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return JunkNotURL
	}
	if k := payloadKind(raw); k != "" {
		return k
	}
	if ListingSort(raw) {
		return JunkListing
	}
	p := u.EscapedPath()
	if templateJunk(p) || queryTemplate(u.RawQuery) {
		return JunkTemplate
	}
	if GluedURL(raw) != "" || commaGlued(u.RawQuery) {
		return JunkGlued
	}
	lp := strings.ToLower(p)
	for _, seg := range strings.Split(lp, "/") {
		switch seg {
		case "nan", "undefined", "null", "[object%20object]", "%5bobject%20object%5d":
			return JunkPlaceholder
		case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
			// http://site/.. in an archive: no browser asks for a dot
			// segment, it resolves it first.
			return JunkDot
		}
		if len(seg) > 2 && strings.Trim(seg, ".") == "" {
			return JunkMalformed
		}
	}
	for _, bad := range []string{"%e2%80%a6", "\u2026", "*", "%2a", "%3c", "%3e", "<", ">", "\\", "%5c", "%22", "%27"} {
		if strings.Contains(lp, bad) {
			return JunkMalformed
		}
	}
	if strings.HasSuffix(lp, "...") {
		return JunkMalformed // a link shortened to "..." where it was shown
	}
	last := strings.NewReplacer("%28", "(", "%29", ")", "%5b", "[", "%5d", "]").Replace(lp[strings.LastIndex(lp, "/")+1:])
	if strings.Count(last, ")") > strings.Count(last, "(") || strings.Count(last, "]") > strings.Count(last, "[") {
		return JunkSentence // the end of the sentence the link sat in
	}
	if strings.HasSuffix(u.RawQuery, ".") {
		return JunkSentence
	}
	for _, tail := range []string{".", ").", "),", ".[", "[", "'", ",", ";"} {
		if strings.HasSuffix(last, tail) {
			return JunkSentence
		}
	}
	return ""
}

// ListingSort reports the sort links of an Apache or nginx directory
// listing: ?C=N;O=D, ?C=M&O=A, with Apache's F, V and P options. They
// are the same listing in another order, eight of them under every
// column of every directory.
func ListingSort(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return false
	}
	var c, o bool
	for _, kv := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == ';' || r == '&' }) {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "C":
			c = len(v) == 1 && strings.Contains("NMSD", v)
		case "O":
			o = v == "A" || v == "D"
		case "F":
			if v != "0" && v != "1" && v != "2" {
				return false
			}
		case "V":
			if v != "0" && v != "1" {
				return false
			}
		case "P":
		default:
			return false
		}
	}
	return c && o
}

// StringNoise reports a path read out of a string in a script or a JSON
// document that names no route: a parser table or a minified name cut
// out of a longer string (/pQ, /SQ: one segment of one or two letters
// with a capital), or a package named after its owner
// (/juice-shop/juice-shop: a slug with a hyphen or a dot, twice). Short
// routes in lower case (/v1, /me, /id) are kept, and so are a locale
// (/en/US), words repeated (/admin/admin, /api/api), and anything a page
// links to: this is for strings.
func StringNoise(p string) bool {
	if u, err := url.Parse(p); err == nil && u.Host != "" {
		p = u.Path
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) == 2 && segs[0] == segs[1] && len(segs[0]) >= 3 && pkgName.MatchString(segs[0]) && strings.ContainsAny(segs[0], "-.") {
		return true
	}
	s := segs[0]
	return len(segs) == 1 && len(s) <= 2 && letters.MatchString(s) && strings.ToLower(s) != s
}

var (
	pkgName = lazyRE(`^[a-z0-9][a-z0-9._-]*$`)
	letters = lazyRE(`^[A-Za-z]+$`)
	// versionOnly is an API version prefix and nothing under it: /v3,
	// /api/v2.
	versionOnly = lazyRE(`^/(?:api/)?v\d{1,2}(?:\.\d{1,2})?/?$`)
)

// VersionPrefix reports a URL whose path is an API version prefix alone
// (/v3, /api/v2): scripts build routes under it, and it is a route of
// its own only when something answers there.
func VersionPrefix(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && versionOnly.MatchString(strings.ToLower(u.Path))
}
