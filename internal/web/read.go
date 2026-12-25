package web

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"gopkg.in/yaml.v3"
)

// A Lead is an address an answer names, and the rule that read it there.
type Lead struct {
	Ref    string
	Rule   string
	Method string
	Params []string
	In     string   // where they go when not in the query or a form: json
	base   *url.URL // what Ref is relative to; nil: the page
}

var (
	reWhole   = regexp.MustCompile(`(?:\w+:)?//[^\s<>"'` + "`" + `]+`) // an address with its host: after a port "8080/a" is no path
	reMention = regexp.MustCompile(`[\w./~%-]*[\w~%-]/[\w./~%-]*[\w/]|[\w~%-]+\.\w{2,5}\b`)
	reURL     = regexp.MustCompile(`https?://[^\s"'<>()\\` + "`" + `]+`)
	reAttr    = regexp.MustCompile(`(?i)\b(?:href|src|action)\s*=\s*["']?([^"'\s>]+)`)
	reCSS     = regexp.MustCompile(`(?i)url\(\s*["']?([^"')]+)`)
	reRobots  = regexp.MustCompile(`(?im)^\s*(?:dis)?allow\s*:\s*(\S+)`)
	reSitemap = regexp.MustCompile(`(?im)^\s*sitemap\s*:\s*(\S+)`)
	reLoc     = regexp.MustCompile(`(?is)<loc>\s*(.*?)\s*</loc>`)
	rePage    = regexp.MustCompile(`(?i)^[\w./~%-]+\.(?:php\d?|phtml|aspx?|ashx|asmx|jspx?|jsf|do|action|cgi|pl|py|rb|cfm|html?|xml|json|txt|ya?ml|js|pdf|zip|sql|bak)(?:[?#].*)?$`)
	rePath    = regexp.MustCompile(`^(?:\.{0,2}/)?[\w~%@:.{}$*-]+(?:/[\w~%@:.,;{}$*+!=-]*)+(?:\?[^\s]*)?$`)
	reMIME    = regexp.MustCompile(`^(?:application|audio|font|image|message|model|multipart|text|video)/[\w.+*-]+$`)
	reHole    = regexp.MustCompile(`\$?\{[^}/]*\}|/:\w+|\*`)
	reConst   = regexp.MustCompile("([\\w$]+)\\s*[:=]\\s*(?:(?:[\\w$]+\\.)*([\\w$]+)\\s*\\+\\s*)?[\"'`](?:\\$\\{(?:[\\w$]+\\.)*([\\w$]+)\\})?(/[\\w./~-]*|https?://[\\w.:/~-]+)[\"'`]")
	reBefore  = regexp.MustCompile(`(?:[\w$]+\.)*([\w$]+)\s*\+\s*$`)
	reAfter   = regexp.MustCompile("^[\"'`]?\\s*\\+\\s*(?:((?:[\\w$]+\\.)*[\\w$]+)|[\"'`]([\\w./~%?&=:@-]*)[\"'`])")
	reLeading = regexp.MustCompile(`^\$\{(?:[\w$]+\.)*([\w$]+)\}`)
	reYAML    = regexp.MustCompile(`(?m)^(?:openapi|swagger):\s*["']?\d`)
	reSession = regexp.MustCompile(`(?i);[\w-]*(?:sess|sid)[\w-]*=[^/;?#"']*`) // /a;jsessionid=5F2C is /a
	reRefresh = regexp.MustCompile(`(?i)url\s*=\s*['"]?([^'"\s;]+)`)
)

// read lists every address an answer names. It looks at what the answer holds,
// not at what it claims to be: a wrong Content-Type hides nothing.
func read(a *Answer) (leads []Lead, title string) {
	add := func(rule, ref string) {
		if ref = strings.TrimSpace(ref); ref != "" {
			leads = append(leads, Lead{Ref: ref, Rule: rule})
		}
	}
	add("redirect", a.Location)
	for _, h := range []string{"Link", "Content-Location", "Refresh", "SourceMap", "X-SourceMap"} {
		for _, v := range a.Header.Values(h) {
			switch h {
			case "Link":
				for _, p := range strings.Split(v, ",") {
					if i, j := strings.IndexByte(p, '<'), strings.IndexByte(p, '>'); i >= 0 && j > i {
						add("header", p[i+1:j])
					}
				}
			case "Refresh":
				if m := reRefresh.FindStringSubmatch(v); m != nil {
					add("header", m[1])
				}
			default:
				add("header", v)
			}
		}
	}
	for _, c := range a.Header.Values("Set-Cookie") {
		for _, p := range strings.Split(c, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(p), "="); strings.EqualFold(k, "path") && v != "/" {
				add("header", v)
			}
		}
	}
	b := a.Body
	if len(b) == 0 || bytes.IndexByte(b[:min(len(b), 512)], 0) >= 0 {
		return leads, ""
	}
	file := path.Base(a.URL.Path)
	head := bytes.TrimSpace(b)
	head = bytes.ToLower(head[:min(len(head), 2048)])
	switch {
	case file == "robots.txt" && !bytes.HasPrefix(head, []byte("<")):
		for _, m := range reRobots.FindAllSubmatch(b, -1) {
			add("robots", strings.TrimSuffix(string(m[1]), "$"))
		}
		for _, m := range reSitemap.FindAllSubmatch(b, -1) {
			add("robots", string(m[1]))
		}
	case bytes.HasPrefix(head, []byte("{")) || bytes.HasPrefix(head, []byte("[")):
		leads = append(leads, readJSON(b)...)
	case reYAML.Match(head):
		var doc any
		if yaml.Unmarshal(b, &doc) == nil {
			leads = append(leads, readDoc(doc)...)
		}
	case bytes.Contains(head, []byte("<urlset")) || bytes.Contains(head, []byte("<sitemapindex")):
		for _, m := range reLoc.FindAllSubmatch(b, -1) {
			add("sitemap", html.UnescapeString(string(m[1])))
		}
	case strings.Contains(a.Type, "javascript") || strings.HasSuffix(file, ".js"):
		leads = append(leads, readScript(b)...)
	case strings.Contains(a.Type, "css"):
		for _, m := range reCSS.FindAllSubmatch(b, -1) {
			add("link", string(m[1]))
		}
	case bytes.IndexByte(head, '<') >= 0:
		var l []Lead
		l, title = readHTML(b)
		leads = append(leads, l...)
	}
	if strings.HasPrefix(a.Type, "text/") && !strings.Contains(a.Type, "css") && !strings.Contains(a.Type, "javascript") && bytes.IndexByte(head, '<') != 0 {
		leads = append(leads, mentions(string(b))...)
	}
	for _, m := range reURL.FindAll(b, -1) {
		add("text", strings.TrimRight(html.UnescapeString(string(m)), ".,;:!"))
	}
	for i := range leads {
		leads[i].Ref = reSession.ReplaceAllString(leads[i].Ref, "")
	}
	return leads, title
}

// readScript reads the strings of a script. Which quote opens a string and
// which closes one is not worked out (a pattern or a comment may hold one), so
// each is taken as an opening one: the text between two strings is no address.
func readScript(b []byte) (leads []Lead) {
	const longest = 300
	named := constants(b)
	for i, q := range b {
		if q != '"' && q != '\'' && q != '`' {
			continue
		}
		rest := b[i+1 : min(len(b), i+1+longest)]
		n := bytes.IndexByte(rest, q)
		if n < 1 || bytes.ContainsAny(rest[:n], " \t\r\n<>\"'`") {
			continue
		}
		s := strings.ReplaceAll(string(rest[:n]), `\/`, "/")
		if strings.ContainsRune(s, '\\') {
			continue
		}
		// What comes first may be a host that is set elsewhere, or nothing. So
		// a path after a name without a value is read as it stands, as it is
		// after a plus.
		for m := reLeading.FindStringSubmatch(s); m != nil; m = reLeading.FindStringSubmatch(s) {
			v := named.at(m[1], i, 3)
			if s = strings.TrimSuffix(v, "/") + s[len(m[0]):]; v != "" {
				break
			}
			if !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "${") {
				s = ""
			}
		}
		if reMIME.MatchString(s) || strings.Contains(s, "//") && !strings.Contains(s, "://") {
			continue
		}
		is := func(s string) bool {
			return strings.HasPrefix(s, "/") && len(s) > 1 && s[1] != '/' || rePage.MatchString(s) || rePath.MatchString(s)
		}
		alone := is(s)
		if alone {
			leads = append(leads, Lead{Ref: s, Rule: "script"})
		}
		if whole := named.sum(b, i, i+1+n, s); whole != s && (alone || strings.HasPrefix(whole, "/") || strings.HasPrefix(whole, "http")) && is(whole) {
			leads = append(leads, Lead{Ref: whole, Rule: "script"})
		}
	}
	return leads
}

// constants are the paths that a script gives a name: k = "/a", k: "/a",
// k = this.base + "/a". Two parts of a script may use one name for two paths.
type constants_ map[string][]constant

type constant struct {
	at      int
	base, v string
}

func constants(b []byte) constants_ {
	out := constants_{}
	for _, m := range reConst.FindAllSubmatchIndex(b, -1) {
		c := constant{at: m[0], v: string(b[m[8]:m[9]])}
		for _, i := range []int{4, 6} { // before a plus, or in the braces of a template
			if m[i] >= 0 {
				c.base = string(b[m[i]:m[i+1]])
			}
		}
		k := string(b[m[2]:m[3]])
		out[k] = append(out[k], c)
	}
	return out
}

// at is what a name stands for at some place: what it was given last before
// that, or the only path it is ever given.
func (c constants_) at(name string, i, deep int) string {
	all := c[name]
	n := sort.Search(len(all), func(k int) bool { return all[k].at >= i })
	switch {
	case deep == 0 || len(all) == 0:
		return ""
	case n > 0:
		n--
	case len(all) > 1:
		return ""
	}
	d := all[n]
	if d.base == "" || d.base == name {
		return d.v
	}
	return strings.TrimSuffix(c.at(d.base, d.at, deep-1), "/") + d.v
}

// sum is the address that a string is a part of: base + "/a/" + id + "/b". What
// is not known is left open, as in a template.
func (c constants_) sum(b []byte, from, to int, s string) string {
	if before := bytes.TrimRight(b[max(0, from-80):from], " \n\t"); strings.HasPrefix(s, "/") && bytes.HasSuffix(before, []byte("+")) {
		if m := reBefore.FindSubmatch(before); m != nil {
			if v := c.at(string(m[1]), from, 3); v != "" {
				s = strings.TrimSuffix(v, "/") + s
			}
		}
	}
	for range 6 {
		if !bytes.HasPrefix(bytes.TrimLeft(b[to:min(len(b), to+20)], "\"'` \n\t"), []byte("+")) {
			break
		}
		m := reAfter.FindSubmatch(b[to:min(len(b), to+200)])
		if m == nil {
			break
		}
		switch {
		case len(m[2]) > 0 || len(m[1]) == 0:
			s += string(m[2])
		case strings.HasSuffix(s, "/") || strings.HasSuffix(s, "="):
			s += "${" + string(m[1]) + "}"
		default:
			return s
		}
		to += len(m[0])
	}
	return s
}

// mentions reads the paths that plain words name, as a manual does. A name
// without a directory counts only with the ending of a page.
func mentions(s string) (leads []Lead) {
	for _, m := range reMention.FindAllString(reWhole.ReplaceAllString(s, " "), -1) {
		if strings.Contains(m, "//") || reMIME.MatchString(m) || !strings.Contains(m, "/") && !rePage.MatchString(m) {
			continue
		}
		leads = append(leads, Lead{Ref: m, Rule: "mention"})
	}
	return leads
}

func readHTML(b []byte) (leads []Lead, title string) {
	add := func(rule, ref string) {
		if ref = strings.TrimSpace(ref); ref != "" {
			leads = append(leads, Lead{Ref: ref, Rule: rule})
		}
	}
	var form *Lead
	var inTitle, inScript bool
	base := ""
	z := html.NewTokenizer(bytes.NewReader(b))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		t := z.Token()
		switch tt {
		case html.TextToken:
			if inTitle && title == "" {
				title = strings.Join(strings.Fields(t.Data), " ")
			}
			if inScript {
				leads = append(leads, readScript([]byte(t.Data))...)
			} else {
				leads = append(leads, mentions(t.Data)...)
			}
		case html.CommentToken:
			for _, m := range reAttr.FindAllStringSubmatch(t.Data, -1) {
				add("comment", m[1])
			}
			for _, w := range strings.Fields(t.Data) {
				if strings.HasPrefix(w, "/") && rePath.MatchString(w) || rePage.MatchString(w) {
					add("comment", w)
				}
			}
		case html.EndTagToken:
			switch t.Data {
			case "title":
				inTitle = false
			case "script":
				inScript = false
			case "form":
				if form != nil {
					leads = append(leads, *form)
				}
				form = nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			at := map[string]string{}
			for _, x := range t.Attr {
				at[x.Key] = x.Val
			}
			switch t.Data {
			case "title":
				inTitle = tt == html.StartTagToken
			case "script":
				inScript = tt == html.StartTagToken
			case "base":
				base = at["href"]
				continue
			case "form":
				m := strings.ToUpper(at["method"])
				if m == "" {
					m = "GET"
				}
				form = &Lead{Ref: at["action"], Rule: "form", Method: m}
				if strings.TrimSpace(form.Ref) == "" {
					form.Ref = "?"
				}
			case "input", "select", "textarea", "button":
				if form != nil && at["name"] != "" {
					form.Params = append(form.Params, at["name"])
				}
			case "meta":
				if m := reRefresh.FindStringSubmatch(at["content"]); m != nil && strings.EqualFold(at["http-equiv"], "refresh") {
					add("link", m[1])
				}
			}
			for _, x := range t.Attr {
				switch k := x.Key; {
				case k == "href" || k == "src" || k == "formaction" || k == "data" || k == "poster" || k == "background" || k == "cite" || k == "longdesc" || k == "manifest" || k == "ping" || k == "codebase" || k == "archive" || k == "classid":
					add("link", x.Val)
				case k == "srcset" || k == "imagesrcset":
					for _, p := range strings.Split(x.Val, ",") {
						if f := strings.Fields(p); len(f) > 0 {
							add("link", f[0])
						}
					}
				case k == "style":
					for _, m := range reCSS.FindAllStringSubmatch(x.Val, -1) {
						add("link", m[1])
					}
				case strings.HasPrefix(k, "on"):
					leads = append(leads, readScript([]byte(x.Val))...)
				case strings.HasPrefix(k, "data-") || k == "content" || k == "value":
					if strings.HasPrefix(x.Val, "/") && rePath.MatchString(x.Val) || rePage.MatchString(x.Val) {
						add("attribute", x.Val)
					}
				}
			}
		}
	}
	if form != nil {
		leads = append(leads, *form)
	}
	if u, err := url.Parse(base); base != "" && err == nil {
		for i := range leads {
			leads[i].base = u
		}
	}
	return leads, title
}

// readJSON reads an API description as one, and any other JSON for the paths
// in its strings.
func readJSON(b []byte) []Lead {
	var doc any
	if json.Unmarshal(b, &doc) != nil {
		return readScript(b)
	}
	return readDoc(doc)
}

// readDoc reads a description of an API, or any other data for its addresses.
func readDoc(doc any) (leads []Lead) {
	if o, ok := doc.(map[string]any); ok {
		if paths, ok := o["paths"].(map[string]any); ok && (o["openapi"] != nil || o["swagger"] != nil) {
			for _, pre := range apiPrefixes(o) {
				for p, x := range paths {
					ops, _ := deref(doc, x).(map[string]any)
					n := 0
					for verb, op := range ops {
						v := strings.ToUpper(verb)
						if v != "GET" && v != "POST" && v != "PUT" && v != "PATCH" && v != "DELETE" {
							continue
						}
						n++
						m, _ := op.(map[string]any)
						in := apiParams(doc, ops["parameters"], m)
						leads = append(leads, Lead{Ref: pre + p, Rule: "api", Method: v, Params: in["query"]})
						for _, k := range []string{"form", "json"} {
							if len(in[k]) > 0 {
								leads = append(leads, Lead{Ref: pre + p, Rule: "api", Method: v, Params: in[k], In: map[string]string{"json": "json"}[k]})
							}
						}
					}
					if n == 0 {
						leads = append(leads, Lead{Ref: pre + p, Rule: "api"})
					}
				}
			}
			return leads
		}
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, y := range x {
				if strings.HasPrefix(k, "/") && rePath.MatchString(k) {
					leads = append(leads, Lead{Ref: k, Rule: "json"})
				}
				walk(y)
			}
		case []any:
			for _, y := range x {
				walk(y)
			}
		case string:
			if strings.HasPrefix(x, "/") && rePath.MatchString(x) || strings.HasPrefix(x, "http") || rePage.MatchString(x) {
				leads = append(leads, Lead{Ref: x, Rule: "json"})
			}
		}
	}
	walk(doc)
	return leads
}

// apiPrefixes are what comes before the paths of an API description. A server
// it names is often the one it was written on, so its path counts here too.
func apiPrefixes(o map[string]any) (out []string) {
	add := func(s string) {
		if s = strings.TrimSuffix(s, "/"); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if s, ok := o["basePath"].(string); ok {
		add(s)
	}
	l, _ := o["servers"].([]any)
	for _, x := range l {
		m, _ := x.(map[string]any)
		s, _ := m["url"].(string)
		if u, err := url.Parse(s); s != "" && err == nil && !strings.Contains(s, "{") {
			if add(u.Path); u.Host != "" {
				add(s)
			}
		}
	}
	if len(out) == 0 {
		add("")
	}
	return out
}

// deref follows the references of an API description.
func deref(doc, x any) any {
	for range 8 {
		m, _ := x.(map[string]any)
		ref, ok := m["$ref"].(string)
		if !ok || !strings.HasPrefix(ref, "#/") {
			return x
		}
		x = doc
		for _, k := range strings.Split(ref[2:], "/") {
			at, _ := x.(map[string]any)
			x = at[strings.NewReplacer("~1", "/", "~0", "~").Replace(k)]
		}
	}
	return x
}

// apiParams are the names an operation takes: in the query, in a form, or as
// the fields of a JSON object.
func apiParams(doc, shared any, op map[string]any) map[string][]string {
	out := map[string][]string{}
	add := func(in, n string) {
		if n != "" && !slices.Contains(out[in], n) {
			out[in] = append(out[in], n)
		}
	}
	var fields func(in string, schema any, deep int)
	fields = func(in string, schema any, deep int) {
		m, _ := deref(doc, schema).(map[string]any)
		props, _ := m["properties"].(map[string]any)
		for n := range props {
			add(in, n)
		}
		if deep > 4 {
			return
		}
		if m["items"] != nil {
			fields(in, m["items"], deep+1)
		}
		for _, k := range []string{"allOf", "oneOf", "anyOf"} {
			l, _ := m[k].([]any)
			for _, x := range l {
				fields(in, x, deep+1)
			}
		}
	}
	for _, x := range []any{shared, op["parameters"]} {
		l, _ := x.([]any)
		for _, y := range l {
			p, _ := deref(doc, y).(map[string]any)
			n, _ := p["name"].(string)
			switch p["in"] {
			case "query":
				add("query", n)
			case "formData":
				add("form", n)
			case "body":
				fields("json", p["schema"], 0)
			}
		}
	}
	body, _ := deref(doc, op["requestBody"]).(map[string]any)
	content, _ := body["content"].(map[string]any)
	for kind, x := range content {
		m, _ := x.(map[string]any)
		if strings.Contains(kind, "json") {
			fields("json", m["schema"], 0)
		} else if strings.Contains(kind, "form") {
			fields("form", m["schema"], 0)
		}
	}
	for _, l := range out {
		sort.Strings(l)
	}
	return out
}

// resolve turns a lead into an address to ask. A part that the script fills in
// at run time is cut there, or takes the value 1 when more follows it.
func resolve(page *url.URL, l Lead) *url.URL {
	ref := l.Ref
	if i := strings.IndexByte(ref, ':'); i > 0 && !strings.HasPrefix(ref, "http") && !strings.ContainsAny(ref[:i], "/?#.") {
		return nil // mailto:, javascript:, data: and the like
	}
	ref = reHole.ReplaceAllStringFunc(ref, func(s string) string {
		if strings.HasPrefix(s, "/") {
			return "/1"
		}
		return "1"
	})
	u, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	if l.base != nil {
		page = page.ResolveReference(l.base)
	}
	u = page.ResolveReference(u)
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil
	}
	u.Fragment, u.RawFragment, u.User, u.ForceQuery, u.RawQuery = "", "", nil, false, asSent(u.RawQuery)
	if u.Path == "" {
		u.Path = "/"
	}
	return u
}
