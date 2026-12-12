package webextract

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
)

// The patterns below are those of projectdiscovery/katana
// (pkg/utils/regex.go, MIT), which reads every quoted or spaced string of
// a script that looks like a path or a file. azhaq reads such strings
// itself; these find the ones it did not take as a URL, each of which is
// then either a URL the app may serve (a bare page name) or a rejected
// candidate that crawl -rejected lists with its reason.
var (
	katanaScript = lazyRE(`(?:"|'|\s)(` +
		`((https?://[A-Za-z0-9_\-.]+(?:\:\d{1,5})?)+([\.]{1,2})?/[A-Za-z0-9/\-_\\.%]+(?:[\?|#][^"']+)?)` +
		`|((\.{1,2}/)?[a-zA-Z0-9\-_/\\%]+\.(aspx?|js(?:on|p)?|html|php5?|action|do)(?:[\?|#][^"']+)?)` +
		`|((\.{0,2}/)[a-zA-Z0-9\-_/\\%]+(?:/|\\)[a-zA-Z0-9\-_]{3,}(?:[\?|#][^"']+)?)` +
		`|((\.{0,2})[a-zA-Z0-9\-_/\\%]{3,}/)` +
		`)(?:"|'|\s)`)
	katanaBody = lazyRE(`(?:(`+
		`(?:[\.]{1,2}/[A-Za-z0-9\-_/\\?&@\.?=%]+)`+
		`|(https?://[A-Za-z0-9_\-\.]+([\.]{0,2})?\/[A-Za-z0-9\-_/\\?&@\.?=%]+)`+
		`|(/[A-Za-z0-9\-_/\\?&@\.%]+\.(aspx?|action|cfm|cgi|do|pl|css|x?html?|js(p|on)?|pdf|php5?|py|rss))`+
		`|([A-Za-z0-9\-_?&@\.%]+/[A-Za-z0-9/\\\-_?&@\.%]+\.(aspx?|action|cfm|cgi|do|pl|css|x?html?|js(p|on)?|pdf|php5?|py|rss))`+
		`))`).runs(`abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./\\?&@=%:`, hasSlash)
)

// Str is a string a script or a page names, and where.
type Str struct {
	Text       string
	Start, End int
}

// ScriptStrings are the strings katana's script regex takes from a script.
func ScriptStrings(script string) []Str { return strsOf(scriptMatches(script), script) }

// BodyStrings are the strings katana's body regex takes from any text.
func BodyStrings(body string) []Str { return strsOf(katanaBody.findAll(body, -1), body) }

// scriptBytes are the bytes of the part of a katanaScript match that is not
// a query tail: what a URL, a file name or a path is made of.
var scriptBytes = func() (t [256]bool) {
	for _, c := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./\\%:" {
		t[c] = true
	}
	return
}()

var (
	scriptAnchored     *regexp.Regexp
	scriptAnchoredOnce sync.Once
	// scriptExts end a match that has no slash in it (a bare file name).
	scriptExts = []string{".asp", ".aspx", ".js", ".json", ".jsp", ".html", ".php", ".php5", ".action", ".do"}
)

func quoteByte(c byte) bool { return c == '"' || c == '\'' }

// scriptMatches is katanaScript's FindAllStringSubmatchIndex. A match is a
// delimiter (a quote or a space), a run of scriptBytes that a query tail
// may follow, and a delimiter again; it begins where such a run does, and the
// run holds a slash or ends in a file extension. So the pattern is tried
// only at the runs that can begin one, on the text up to the delimiter that
// closes it (up to the next quote, after a tail), with the matches in order
// and none starting inside another.
func scriptMatches(s string) [][]int {
	anchored := func() *regexp.Regexp {
		scriptAnchoredOnce.Do(func() { scriptAnchored = regexp.MustCompile(`^(?:` + katanaScript.src + `)`) })
		return scriptAnchored
	}
	katanaScript.get()
	if katanaScript.absent(s) {
		return nil
	}
	var out [][]int
	cursor := 0 // the first byte a match may start at
	for i := 1; i < len(s); {
		if !scriptBytes[s[i]] {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && scriptBytes[s[j]] {
			j++
		}
		run, open := s[i:j], i-1
		i = j
		if open < cursor || (!quoteByte(s[open]) && !reSpace(s[open])) || j >= len(s) {
			continue
		}
		if strings.IndexByte(run, '/') < 0 && strings.IndexByte(run, '\\') < 0 && !endsWithAny(run, scriptExts) {
			continue
		}
		end := j + 1 // the delimiter after the run
		switch c := s[j]; {
		case c == '?' || c == '|' || c == '#':
			// A tail runs to the next quote, which closes the match.
			q := strings.IndexAny(s[j:], `"'`)
			if q < 0 {
				return katanaScript.get().FindAllStringSubmatchIndex(s, -1) // no quote left: the pattern, on the whole text
			}
			end = j + q + 1
		case !quoteByte(c) && !reSpace(c):
			continue
		}
		m := anchored().FindStringSubmatchIndex(s[open:end])
		if m == nil {
			continue
		}
		for k := range m {
			if m[k] >= 0 {
				m[k] += open
			}
		}
		out = append(out, m)
		cursor = m[1]
	}
	return out
}

func endsWithAny(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func strsOf(matches [][]int, s string) []Str {
	var out []Str
	seen := map[string]bool{}
	for _, m := range matches {
		if m[2] < 0 || seen[s[m[2]:m[3]]] {
			continue
		}
		seen[s[m[2]:m[3]]] = true
		out = append(out, Str{Text: s[m[2]:m[3]], Start: m[2], End: m[3]})
	}
	return out
}

var (
	mimePrefix = lazyRE(`(?i)^(application|text|image|audio|video|font|multipart|message|model|chemical|x-[a-z]+)/`)
	pageExt    = map[string]bool{".php": true, ".php5": true, ".asp": true, ".aspx": true, ".jsp": true, ".jspx": true,
		".action": true, ".do": true, ".html": true, ".htm": true, ".xhtml": true, ".cgi": true, ".cfm": true, ".pl": true, ".py": true}
	plainPath = lazyre.New(`^[A-Za-z0-9._~/?#&=+@%:-]+$`)
	dirWord   = lazyre.New(`^[A-Za-z][A-Za-z0-9_-]{2,}(/[A-Za-z0-9_.-]+)*/$`)
)

// BareString decides what a string katana's patterns took from a script is.
// page is the URL of the page that runs it: a browser resolves a relative
// fetch or link against the page. When the string names a page of the
// application (users.php, admin/) link is its URL and reason is empty;
// otherwise reason says why it is no URL to request.
func BareString(s string, page *url.URL) (link, reason string) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", ReasonNotPath
	case mimePrefix.get().MatchString(s):
		return "", ReasonNotPath + " (a media type)"
	case strings.ContainsAny(s, `\`) || strings.Contains(s, "${") || strings.Contains(s, "{{"):
		return "", ReasonExpression
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := page.Parse(s)
		if err != nil {
			return "", ReasonNotPath
		}
		n, ok := resolve(page, u.String())
		if !ok {
			return "", ReasonNotPath
		}
		if JunkURL(n) || StringNoise(n) {
			return "", ReasonJunk
		}
		return n, ""
	}
	if !plainPath.MatchString(s) {
		return "", ReasonExpression
	}
	bare := !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../")
	p := s
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	ext := strings.ToLower(path.Ext(p))
	switch {
	case numericPath.MatchString(p):
		return "", ReasonNotPath
	case ext == "" && len(path.Base(strings.TrimSuffix(p, "/"))) < 3:
		return "", ReasonNotPath // a regex flag (/x./i), a one-letter variable
	case ext != "" && !pageExt[ext]:
		return "", ReasonAsset
	}
	n, ok := resolve(page, s)
	if !ok {
		return "", ReasonNotPath
	}
	if JunkURL(n) || StringNoise(n) {
		return "", ReasonJunk
	}
	if bare && !pageExt[ext] && !dirWord.MatchString(p) {
		return "", ReasonNotPath
	}
	return n, ""
}

// ReasonScriptRel is why the URL a script-relative reading gives is not
// asked: a browser resolves a path a script fetches against the page.
const ReasonScriptRel = "relative to the script's own file; a browser resolves it against the page, where it is asked"

// Cand is a string read from a text, what it is as a URL on the page, and
// why it is not one.
type Cand struct {
	Str
	Link     string // the application's page it names, "" when Reason says why not
	Reason   string
	Resolved string // the URL it makes against the page, whatever Reason says
	Alt      string // the URL against the script's own address, when it differs from Link
}

// Candidates reads katana's patterns over text, a script (script true:
// its string regex too) or any page, and judges each string. page is the
// page that runs or holds it; src the text's own URL.
func Candidates(text string, page, src *url.URL, script bool) []Cand {
	var strs []Str
	if script {
		strs = ScriptStrings(text)
	}
	seen := map[string]bool{}
	for _, s := range strs {
		seen[s.Text] = true
	}
	nScript := len(strs)
	for _, s := range BodyStrings(text) {
		if !seen[s.Text] {
			strs = append(strs, s)
		}
	}
	out := make([]Cand, 0, len(strs))
	for i, s := range strs {
		c := Cand{Str: s}
		key := false
		c.Link, c.Reason = BareString(s.Text, page)
		if script && c.Link != "" {
			if i >= nScript && !anchored(s.Text) {
				// Taken by the body pattern from unquoted code
				// (a.number/t.doc), not from a string.
				c.Link, c.Reason = "", ReasonCode
			} else if s.Start > 0 && s.End < len(text) && text[s.Start-1] == text[s.End] && (strings.HasPrefix(s.Text, "./") && mapKeyAt(text, s.Start-1, s.End+1) || onlyFuncKey(text, s)) {
				c.Link, c.Reason, key = "", ReasonModuleKey, true
			} else if searchedFor(text, s.Start) {
				c.Link, c.Reason = "", ReasonSearched
			} else if i < nScript && s.Start > 0 && s.End < len(text) && text[s.Start-1] == text[s.End] && HeadAt(text, s.Start-1, s.End+1) {
				c.Link, c.Reason = "", ReasonPrefix
			} else if endOfRoute(text, s, i < nScript) {
				c.Link, c.Reason = "", ReasonFragment
			}
		}
		c.Resolved = c.Link
		if c.Resolved == "" {
			if n, ok := resolve(page, strings.TrimSpace(s.Text)); ok {
				c.Resolved = n
			}
		}
		if src != nil && !key && src.String() != page.String() {
			if alt, ok := resolve(src, strings.TrimSpace(s.Text)); ok && alt != c.Resolved {
				c.Alt = alt
			}
		}
		out = append(out, c)
	}
	return out
}

// onlyFuncKey says whether the quoted string s of a script is a key of an
// object whose value is a function everywhere it is written: a string that is
// also a call argument, a link or part of a URL somewhere else is kept.
func onlyFuncKey(text string, s Str) bool {
	if !FuncKeyAt(text, s.Start-1, s.End+1) {
		return false
	}
	lit := string(text[s.Start-1]) + s.Text + string(text[s.Start-1])
	for from := 0; ; {
		i := strings.Index(text[from:], lit)
		if i < 0 {
			return true
		}
		i += from
		from = i + len(lit)
		if i != s.Start-1 && !FuncKeyAt(text, i, from) {
			return false
		}
	}
}

// endOfRoute says whether the string s of a script is the end of a route with
// a placeholder: a quoted string joined to a path ("/y/"+id+"/z.php"), or
// one the body pattern took from after a placeholder of a longer string
// ("/y/${id}/z.php", "/y/{id}/z.php", "/y/[id]/z.php").
func endOfRoute(text string, s Str, quoted bool) bool {
	if s.Start == 0 {
		return false
	}
	if quoted {
		return s.End < len(text) && text[s.Start-1] == text[s.End] && partOfRoute(text, s.Start-1)
	}
	return text[s.Start-1] == '}' || text[s.Start-1] == ']'
}

// anchored says whether a string is a path a script could only mean as one:
// absolute, relative with ./ or ../, or a whole URL.
func anchored(s string) bool {
	for _, p := range []string{"/", "./", "../", "http://", "https://"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

var searchCall = lazyre.New(`\.(?:indexOf|lastIndexOf|includes|startsWith|endsWith|search|match|split|replace|replaceAll)\(\s*$`)

// searchedFor says whether the string at start is the first argument of a
// string search (ua.indexOf("Trident/"), url.replace("/v3/", …)): text a
// script looks for, not a URL it requests.
func searchedFor(text string, start int) bool {
	i := start - 1 // the quote
	if i < 0 || !strings.ContainsRune(`"'`+"`", rune(text[i])) {
		return false
	}
	return searchCall.MatchString(text[max(0, i-24):i])
}
