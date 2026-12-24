// Package prints tells products and versions by what a web server answers.
// The data are other people's (see gen.py); this reads them.
package prints

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed prints.json.gz
var data []byte

// Answer is one answer of a web server.
type Answer struct {
	Path   string // "*": a name that is not there
	Status int
	Header http.Header
	Body   []byte
	Vars   map[string]string // what earlier answers held, by name
}

// Found is a product an answer tells, with its version when it says one.
type Found struct {
	Product string
	Version string
	By      string
}

type matcher struct {
	T    string            `json:"t"`
	V    []json.RawMessage `json:"v"`
	And  bool              `json:"and"`
	Not  bool              `json:"not"`
	Fold bool              `json:"i"`
	Part string            `json:"p"`
	Name string            `json:"n"`

	words  []string
	res    []*regexp.Regexp
	status []int
	exprs  []node
}

type extractor struct {
	Name  string   `json:"n"`
	Re    []string `json:"re"`
	Group int      `json:"g"`
	Part  string   `json:"p"`
	res   []*regexp.Regexp
}

type template struct {
	Severity string      `json:"sev"`
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	Product  string      `json:"product"`
	Get      []string    `json:"get"`
	And      bool        `json:"and"`
	M        []*matcher  `json:"m"`
	X        []extractor `json:"x"`
	once     sync.Once
	bad      bool
}

type pattern struct {
	re      *regexp.Regexp
	version string
}

type tech struct {
	name                 string
	implies              []string
	headers, cookies     map[string]pattern
	meta                 map[string][]pattern
	html, scripts, links []pattern
}

// Set holds the data, ready for use.
type Set struct {
	at     map[string][]*template
	opens  map[string][]*template
	copies []string
	techs  []*tech
	voices map[string][]*voice
	cpes   map[string][]string // the identifiers a name goes by
}

// A voice is what a service says of itself, and the products that tells.
type voice struct {
	Re    string  `json:"re"`
	Fold  bool    `json:"i"`
	Lines bool    `json:"s"`
	Tells [][]any `json:"t"` // name, or its group; version, or its group
	once  sync.Once
	re    *regexp.Regexp
}

// Open is what stands open at an address and should not.
type Open struct{ ID, Name, Severity string }

// Opens reads one answer. An application may live in any directory, so the
// address is looked up by each of its ends as well.
func (s *Set) Opens(a Answer) (out []Open) {
	head, seen := header(a.Header), map[string]bool{}
	for p := a.Path; p != ""; {
		for _, t := range s.opens[p] {
			if !seen[t.ID] && t.ready() && t.fits(&a, head) {
				out = append(out, Open{t.ID, t.Name, t.Severity})
			}
			seen[t.ID] = true
		}
		if p == "*" || len(p) < 2 {
			break
		}
		i := strings.IndexByte(p[1:], '/')
		if i < 0 || i+2 == len(p) {
			break
		}
		p = p[i+1:]
	}
	return out
}

func (t *template) fits(a *Answer, head string) bool {
	hits := 0
	for _, m := range t.M {
		if m.match(a, head) {
			hits++
		}
	}
	return hits > 0 && (!t.And || hits == len(t.M))
}

// OpenPaths are the addresses at which something may stand open, without
// those only a browser tells apart and those that climb out of a directory.
func (s *Set) OpenPaths() []string {
	out := make([]string, 0, len(s.opens))
	for p := range s.opens {
		if p != "*" && p != "/" && !strings.Contains(p, "#") && !strings.Contains(p, "..") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Copies are the addresses where copies of a site, of its database and of its
// settings are left. Some are named after the host.
func (s *Set) Copies(host string) []string {
	host = strings.ToLower(host)
	sub, rest, ok := strings.Cut(host, ".")
	named := !strings.Contains(host, ":") && !reNumbers.MatchString(host)
	domain := host
	if ok && strings.Contains(rest, ".") {
		domain = rest
	}
	name, _, _ := strings.Cut(domain, ".")
	fill := strings.NewReplacer("{{FQDN}}", host, "{{Hostname}}", host, "{{RDN}}", domain, "{{DN}}", name, "{{SD}}", sub, "{{year}}", strconv.Itoa(time.Now().Year()))
	seen, out := map[string]bool{}, make([]string, 0, len(s.copies))
	for _, c := range s.copies {
		if !named && strings.Contains(strings.ReplaceAll(c, "{{year}}", ""), "{{") {
			continue
		}
		if c = fill.Replace(c); !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// versionOf are the parts that carry the version of what they are part of, as
// Nmap has them.
var versionOf = map[string]string{"MiniServ": "Webmin"}

var reNumbers = regexp.MustCompile(`^[\d.]+$`)

// Voice reads what a service of a kind (ssh, ftp, mysql, server, title...)
// says of itself. The first that fits is the one: they are in that order.
func (s *Set) Voice(kind, text string) (out []Found) {
	for _, v := range s.voices[kind] {
		v.once.Do(func() {
			x := v.Re
			if v.Fold {
				x = "(?i)" + x
			}
			if v.Lines {
				x = "(?s)" + x
			}
			v.re, _ = regexp.Compile(x)
		})
		if v.re == nil {
			continue
		}
		m := v.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		pick := func(value, pos any) string {
			if n := int(pos.(float64)); n > 0 && n < len(m) {
				return strings.TrimSpace(m[n])
			}
			return value.(string)
		}
		for _, t := range v.Tells {
			if name := pick(t[0], t[1]); name != "" {
				out = append(out, Found{name, pick(t[2], t[3]), kind})
			}
		}
		return out
	}
	return nil
}

// Load reads the data once.
var Load = sync.OnceValue(func() *Set {
	var j struct {
		Templates []*template `json:"templates"`
		Opens     []*template `json:"opens"`
		Copies    []string    `json:"copies"`
		Techs     map[string]struct {
			Headers   map[string]string   `json:"headers"`
			Cookies   map[string]string   `json:"cookies"`
			HTML      []string            `json:"html"`
			Scripts   []string            `json:"scripts"`
			ScriptSrc []string            `json:"scriptSrc"`
			Meta      map[string][]string `json:"meta"`
			Implies   []string            `json:"implies"`
		} `json:"techs"`
		Recog map[string][]*voice `json:"recog"`
		CPEs  map[string][]string `json:"cpes"`
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	if err := json.NewDecoder(z).Decode(&j); err != nil {
		panic(err)
	}
	s := &Set{at: map[string][]*template{}, opens: map[string][]*template{}, voices: j.Recog, cpes: j.CPEs}
	s.copies = j.Copies
	for _, t := range j.Opens {
		for _, p := range t.Get {
			s.opens[p] = append(s.opens[p], t)
		}
	}
	for _, t := range j.Templates {
		for _, p := range t.Get {
			s.at[p] = append(s.at[p], t)
		}
	}
	names := make([]string, 0, len(j.Techs))
	for n := range j.Techs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v, t := j.Techs[n], &tech{name: n, headers: map[string]pattern{}, cookies: map[string]pattern{}, meta: map[string][]pattern{}}
		one := func(m map[string]pattern, k, x string) {
			if p, ok := compile(x); ok {
				m[strings.ToLower(k)] = p
			}
		}
		for k, x := range v.Headers {
			one(t.headers, k, x)
		}
		for k, x := range v.Cookies {
			one(t.cookies, k, x)
		}
		many := func(xs []string) (out []pattern) {
			for _, x := range xs {
				if p, ok := compile(x); ok {
					out = append(out, p)
				}
			}
			return out
		}
		for k, x := range v.Meta {
			t.meta[strings.ToLower(k)] = many(x)
		}
		for _, x := range v.Implies { // "PHP", "Perl;confidence:50"
			if x, sure, ok := strings.Cut(x, `\;`); !ok || !strings.HasPrefix(sure, "confidence:") {
				t.implies = append(t.implies, x)
			}
		}
		t.html, t.scripts, t.links = many(v.HTML), many(v.Scripts), many(v.ScriptSrc)
		s.techs = append(s.techs, t)
	}
	return s
})

// compile reads a pattern with its tags: the expression, then what gives the
// version. Those that Go's expressions cannot say are left out.
func compile(x string) (pattern, bool) {
	parts := strings.Split(x, `\;`)
	re, err := regexp.Compile("(?i)" + parts[0])
	if err != nil {
		return pattern{}, false
	}
	p := pattern{re: re}
	for _, t := range parts[1:] {
		if v, ok := strings.CutPrefix(t, "version:"); ok {
			p.version = v
		}
	}
	return p, true
}

var reGroup = regexp.MustCompile(`\\(\d)`)

func (p pattern) match(s string) (version string, ok bool) {
	m := p.re.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	v := p.version
	if at := strings.IndexByte(v, '?'); at > 0 { // \1?this:that
		yes, no, _ := strings.Cut(v[at+1:], ":")
		if g := reGroup.FindStringSubmatch(v[:at]); g != nil && int(g[1][0]-'0') < len(m) && m[g[1][0]-'0'] != "" {
			v = yes
		} else {
			v = no
		}
	}
	return strings.TrimSpace(reGroup.ReplaceAllStringFunc(v, func(g string) string {
		if n := int(g[1] - '0'); n < len(m) {
			return m[n]
		}
		return ""
	})), true
}

// Paths are the addresses some product shows itself at.
func (s *Set) Paths() []string {
	var out []string
	for p := range s.at {
		if p != "*" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func header(h http.Header) string {
	var b strings.Builder
	h.Write(&b)
	return b.String()
}

func part(name string, a *Answer, head string) string {
	if v, ok := a.Vars[name]; ok {
		return v
	}
	switch name {
	case "", "body", "body_1":
		return string(a.Body)
	case "header", "all_headers", "header_1":
		return head
	case "response", "all":
		return head + "\n" + string(a.Body)
	}
	return strings.Join(a.Header.Values(strings.ReplaceAll(name, "_", "-")), "\n")
}

func (t *template) ready() bool {
	t.once.Do(func() {
		for _, m := range t.M {
			for _, raw := range m.V {
				var err error
				switch m.T {
				case "status":
					var n int
					err = json.Unmarshal(raw, &n)
					m.status = append(m.status, n)
				default:
					var x string
					err = json.Unmarshal(raw, &x)
					switch m.T {
					case "word":
						if m.Fold {
							x = strings.ToLower(x)
						}
						m.words = append(m.words, x)
					case "regex":
						var re *regexp.Regexp
						if m.Fold {
							x = "(?i)" + x
						}
						if re, err = regexp.Compile(x); err == nil {
							m.res = append(m.res, re)
						}
					case "dsl":
						var n node
						if n, err = parseExpr(x); err == nil {
							m.exprs = append(m.exprs, n)
						}
					}
				}
				if err != nil {
					t.bad = true
				}
			}
		}
		for i := range t.X {
			for _, x := range t.X[i].Re {
				if re, err := regexp.Compile(x); err == nil {
					t.X[i].res = append(t.X[i].res, re)
				}
			}
		}
	})
	return !t.bad
}

func (m *matcher) match(a *Answer, head string) bool {
	hits, all := 0, 0
	switch m.T {
	case "status":
		all = len(m.status)
		for _, n := range m.status {
			if n == a.Status {
				hits++
			}
		}
	case "word":
		s := part(m.Part, a, head)
		if m.Fold {
			s = strings.ToLower(s)
		}
		all = len(m.words)
		for _, w := range m.words {
			if strings.Contains(s, w) {
				hits++
			}
		}
	case "regex":
		s := part(m.Part, a, head)
		all = len(m.res)
		for _, re := range m.res {
			if re.MatchString(s) {
				hits++
			}
		}
	case "dsl":
		all = len(m.exprs)
		for _, n := range m.exprs {
			if truth(n.eval(a, head)) {
				hits++
			}
		}
	}
	return (hits > 0 && (!m.And || hits == all)) != m.Not
}

var (
	reMeta   = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	reAttr   = regexp.MustCompile(`(?is)([a-z-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reScript = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
	reOwn    = regexp.MustCompile(`^(?:X-)?([A-Za-z][\w-]*?)-?Version$`)
	reWhole  = regexp.MustCompile(`^v?\d+(?:\.\d+){1,3}(?:[-_.+]?[A-Za-z]+[\w.-]*)?$`)
	reTitled = regexp.MustCompile(`^\s*([A-Za-z][\w.+&'-]*(?: [A-Za-z][\w.+&'-]*){0,4}?)(?: -)?[ /]+(?:[Vv]ersion |[Vv]\.? ?)?(\d+(?:\.\d+)+[\w.-]*)\s*(?:$|[-|–—:(\[])`)
	// Headers that say what a message is, and words that name no product.
	reOfAll   = regexp.MustCompile(`(?i)^(?:x-)?(?:version|mime|http|api|app|application|build|release|protocol|content|request|response|runtime|schema|client|min|max|latest|current|service|site|web|ua|sec|tls|ssl|cache|asset|frontend|backend|server|real|forwarded|remote|frame|xss|total|page|per)(?:-.*)?$|^(?:accept|access|content|cache|date|etag|expires|last|link|location|vary|set|strict|alt|report|nel|p3p|age|connection|keep|permissions|referrer|feature|cross|origin|retry|allow|dav|public|timing|cf|cdn|pragma|refresh|transfer|upgrade|trailer|warning|digest|www|proxy)(?:-.*)?$`)
	reSpaced  = regexp.MustCompile(`([A-Z][\w+&]*(?: [A-Z][\w+&]*){0,5})(?: {1,2}[vV]?|-)(\d+(?:\.\d+)+[\w.+-]*)`) // Some Server  4.1, JBoss-4.0.3SP1
	rePlugin  = regexp.MustCompile(`/wp-content/plugins/([\w.-]+)/readme\.txt$`)
	reStable  = regexp.MustCompile(`(?im)^\s*Stable tag:\s*v?(\d[\w.-]*)`)
	reEdition = regexp.MustCompile(`(?i)(?: server)?(?: (?:open source|community|enterprise|standard))? edition$`)
	reNamed   = regexp.MustCompile(`([A-Za-z][\w.+-]*)[/(](\d[\w.+-]*)`)
	reMaker   = regexp.MustCompile(`([A-Za-z][\w.+-]*)/[A-Z][\w ]*/(\d)`) // Java/Oracle Corporation/1.8
	reNumber  = regexp.MustCompile(`\d+(?:\.\d+)+[\w.+-]*`)
)

// Read tells the products one answer shows.
func (s *Set) Read(a Answer) []Found {
	head, got := header(a.Header), map[string]Found{}
	add := func(name, version, by string) {
		if old, ok := got[name]; !ok || old.Version == "" && version != "" {
			got[name] = Found{name, version, by}
		}
	}
	for _, t := range s.at[a.Path] {
		if !t.ready() {
			continue
		}
		hits, name := 0, t.Name
		for _, m := range t.M {
			if m.match(&a, head) {
				hits++
				if m.Name != "" && !t.And {
					name = m.Name
				}
			}
		}
		if hits == 0 || t.And && hits < len(t.M) {
			continue
		}
		version := ""
		for _, x := range t.X {
			for _, re := range x.res {
				if m := re.FindStringSubmatch(part(x.Part, &a, head)); m != nil && x.Group < len(m) && version == "" {
					version = reNumber.FindString(m[x.Group])
				}
			}
		}
		add(name, version, t.ID)
	}
	cookies := map[string]string{}
	for _, c := range (&http.Response{Header: a.Header}).Cookies() {
		cookies[strings.ToLower(c.Name)] = c.Value
	}
	body, html := string(a.Body[:min(len(a.Body), 1<<18)]), strings.Contains(strings.ToLower(a.Header.Get("Content-Type")), "html")
	meta := map[string][]string{}
	var links, scripts []string
	if html {
		for _, m := range reMeta.FindAllString(body, -1) {
			k, v := "", ""
			for _, x := range reAttr.FindAllStringSubmatch(m, -1) {
				switch val := strings.Trim(x[2], `"'`); strings.ToLower(x[1]) {
				case "name", "property":
					k = strings.ToLower(val)
				case "content":
					v = val
				}
			}
			meta[k] = append(meta[k], v)
		}
		for _, m := range reScript.FindAllStringSubmatch(body, -1) {
			for _, x := range reAttr.FindAllStringSubmatch(m[1], -1) {
				if strings.EqualFold(x[1], "src") {
					links = append(links, strings.Trim(x[2], `"'`))
				}
			}
			if strings.TrimSpace(m[2]) != "" {
				scripts = append(scripts, m[2])
			}
		}
	}
	for _, t := range s.techs {
		for k, p := range t.headers {
			for _, x := range a.Header.Values(k) {
				if v, ok := p.match(x); ok {
					add(t.name, v, "header "+k)
				}
			}
		}
		for k, p := range t.cookies {
			if x, there := cookies[k]; there {
				if v, ok := p.match(x); ok {
					add(t.name, v, "cookie "+k)
				}
			}
		}
		if !html {
			continue
		}
		for k, ps := range t.meta {
			for _, x := range meta[k] {
				for _, p := range ps {
					if v, ok := p.match(x); ok {
						add(t.name, v, "meta "+k)
					}
				}
			}
		}
		for _, in := range []struct {
			by   string
			ps   []pattern
			text []string
		}{{"page", t.html, []string{body}}, {"script", t.scripts, scripts}, {"script address", t.links, links}} {
			for _, x := range in.text {
				for _, p := range in.ps {
					if v, ok := p.match(x); ok {
						add(t.name, v, in.by)
					}
				}
			}
		}
	}
	for more := true; more; { // what is there because another is
		more = false
		for _, t := range s.techs {
			if _, ok := got[t.name]; !ok {
				continue
			}
			for _, x := range t.implies {
				if _, ok := got[x]; !ok {
					add(x, "", "comes with "+t.name)
					more = true
				}
			}
		}
	}
	for part, whole := range versionOf {
		if p, ok := got[part]; ok && p.Version != "" && got[whole].Version == "" {
			got[whole] = Found{whole, p.Version, "version of " + part}
		}
	}
	near := func(name string) bool { // Apache HTTP Server, Apache HTTPD: one product
		for k := range got {
			a, _, _ := strings.Cut(strings.ToLower(k), " ")
			b, _, _ := strings.Cut(strings.ToLower(name), " ")
			if a == b {
				return true
			}
		}
		return false
	}
	voices := func(kind, text string) {
		for _, f := range s.Voice(kind, text) {
			if f.Version != "" || !near(f.Product) {
				add(f.Product, f.Version, f.By)
			}
		}
	}
	for _, k := range []string{"server", "www-authenticate", "x-powered-by", "set-cookie"} {
		for _, x := range a.Header.Values(k) {
			voices(k, x)
		}
	}
	if html {
		if t := title(a.Body); t != "" {
			voices("title", t)
		}
	}
	if strings.HasPrefix(a.Header.Get("Content-Type"), "image/") {
		sum := md5.Sum(a.Body)
		voices("icon", hex.EncodeToString(sum[:]))
	}
	keys := make([]string, 0, len(a.Header))
	for k := range a.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	named := []string{"Server", "X-Powered-By", "X-Generator", "Via"}
	for _, k := range keys {
		x := strings.TrimSpace(a.Header.Get(k))
		if len(x) > 200 || reOfAll.MatchString(k) || net.ParseIP(x) != nil {
			continue
		}
		if m := reOwn.FindStringSubmatch(k); m != nil && reNumber.MatchString(x) { // X-Influxdb-Version: 1.6.6
			add(m[1], reNumber.FindString(x), "header "+strings.ToLower(k))
		} else if name, own := strings.CutPrefix(k, "X-"); own && reWhole.MatchString(x) { // X-Jenkins: 2.441
			add(name, strings.TrimPrefix(x, "v"), "header "+strings.ToLower(k))
		} else if !slices.Contains(named, k) {
			named = append(named, k)
		}
	}
	if m := rePlugin.FindStringSubmatch(a.Path); m != nil && a.Status == 200 && !html {
		if v := reStable.FindSubmatch(a.Body); v != nil {
			add(m[1]+Plugin, string(v[1]), "readme")
		}
	}
	if m := reTitled.FindStringSubmatch(title(a.Body)); html && m != nil {
		add(m[1], m[2], "title")
	}
	if strings.Contains(a.Header.Get("Content-Type"), "json") && len(a.Body) < 1<<16 { // {"name": "x", "version": "1.2.3"}
		var j map[string]any
		if json.Unmarshal(a.Body, &j) == nil {
			v, _ := j["version"].(string)
			for _, k := range []string{"name", "product", "productName", "app", "application", "service", "serviceName"} {
				if n, _ := j[k].(string); n != "" && len(n) < 60 && reWhole.MatchString(v) {
					add(n, strings.TrimPrefix(v, "v"), "page")
					break
				}
			}
		}
	}
	// What a server says of itself as Name/1.2, when nothing above knows it;
	// of one that is known, the longer version stays.
	for _, k := range named {
		for _, x := range a.Header.Values(k) {
			x = reMaker.ReplaceAllString(x, "$1/$2")
			for _, m := range append(reNamed.FindAllStringSubmatch(x, -1), reSpaced.FindAllStringSubmatch(x, -1)...) {
				known := false
				for name, f := range got {
					if f.Version != "" && (strings.HasPrefix(m[2], f.Version) || strings.HasPrefix(f.Version, m[2])) {
						known = true
						if len(m[2]) > len(f.Version) && strings.HasPrefix(f.By, "header") {
							f.Version = m[2]
							got[name] = f
						}
					}
				}
				if !known && !strings.EqualFold(m[1], "HTTP") {
					add(reEdition.ReplaceAllString(m[1], ""), m[2], "header "+strings.ToLower(k))
				}
			}
		}
	}
	out := make([]Found, 0, len(got))
	for _, f := range got {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Product < out[j].Product })
	return out
}
