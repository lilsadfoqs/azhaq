package web

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

// severities, the worst first: a run that ends early has asked those.
var severities = []string{"critical", "high", "medium", "low", "info", "unknown"}

// probes queues what shows known holes, at the root and where the run starts.
func (r *Run) probes(start []*url.URL) {
	all := make([]*prints.Probe, 0, len(r.Probes))
	for _, p := range r.Probes {
		if !r.Post {
			p = p.Quiet()
		}
		if p != nil && (r.Back != nil || !p.Calls()) {
			all = append(all, p)
		}
	}
	slices.SortStableFunc(all, func(a, b *prints.Probe) int {
		return cmp.Compare(slices.Index(severities, a.Severity), slices.Index(severities, b.Severity))
	})
	for _, u := range start {
		for _, at := range []string{"/", path.Dir(u.Path + "x")} {
			g := r.group("probe", u.Scheme+"://"+u.Host+at)
			if len(g.asks) > 0 || at == "." {
				continue
			}
			base := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: at}
			for _, p := range all {
				g.asks = append(g.asks, ask{u: base, rule: "probe", probe: p})
			}
		}
	}
}

// probe asks what shows one known hole. It has to show twice, and not at an
// address nobody has heard of: there it is no hole of that product. One that
// makes the target call is sent without waiting, and again if a call comes.
func (r *Run) probe(ctx context.Context, base *url.URL, p *prints.Probe, called bool) bool {
	port := map[string]string{"http": "80", "https": "443"}[base.Scheme]
	dir := strings.TrimSuffix(base.Path, "/")
	root := base.Scheme + "://" + base.Host
	known := map[string]string{"BaseURL": root + dir, "RootURL": root, "Hostname": base.Host, "Host": base.Hostname(), "Port": cmp.Or(base.Port(), port), "Scheme": base.Scheme, "Path": dir}
	calls, by := p.Calls(), ""
	if calls && !called {
		c, err := r.Back.wait(ctx, 2*time.Minute) // until a slow target has it
		if err != nil {
			return false
		}
		known["back"] = c.at
		r.mu.Lock()
		r.calls++
		r.mu.Unlock()
		defer func() {
			go func() {
				came := c.called(ctx)
				c.close()
				r.mu.Lock()
				defer r.mu.Unlock()
				if r.calls--; came {
					g := r.group("probe called", "")
					g.asks = append(g.asks, ask{u: base, rule: "probe called", probe: p})
					r.stale = 0
				}
				r.cond.Broadcast()
			}()
		}()
	}
	try := func(p *prints.Probe, back *strings.Replacer) (prints.Step, *Answer, bool) {
		jar, _ := cookiejar.New(nil)
		var last *Answer
		var c *call
		given := false
		if calls && called {
			var err error
			if c, err = r.Back.wait(ctx, time.Minute); err != nil {
				return prints.Step{}, nil, false
			}
			defer c.close()
			known["back"] = c.at
		}
		s, ok := p.Fits(known, func(s prints.Step) *prints.Answer {
			s.Path = dir + s.Path
			a := r.Client.Step(ctx, base, s, jar)
			took := map[string]string{"duration": strconv.Itoa(int(a.took.Seconds()))}
			if c != nil {
				given = given || strings.Contains(fmt.Sprint(s), c.at)
				if given && c.called(ctx) {
					by, took["interactsh_protocol"], took["interactsh_request"] = c.from, "called", string(c.said)
				}
			}
			for n := 0; n < s.Follow && a.Status/100 == 3 && a.Location != ""; n++ {
				to, err := base.Parse(a.Location)
				if err != nil || r.In != nil && !r.In(to) {
					break
				}
				a = r.Client.Get(ctx, to)
			}
			if last = a; a.Status == 0 {
				return nil
			}
			if back == nil {
				return &prints.Answer{Path: s.Path, Status: a.Status, Header: a.Header, Body: a.Body, Vars: took}
			}
			h := http.Header{}
			for k, v := range a.Header {
				for _, x := range v {
					h.Add(k, back.Replace(x))
				}
			}
			return &prints.Answer{Path: s.Path, Status: a.Status, Header: h, Body: []byte(back.Replace(string(a.Body))), Vars: took}
		})
		return s, last, ok
	}
	s, a, ok := try(p, nil)
	if !ok {
		return false
	}
	other, back := p.Elsewhere(letters)
	own := !other.Same(p)
	if own { // what any address says without being asked for more shows nothing
		usual := r.first.a
		if _, ok := p.Fits(known, func(s prints.Step) *prints.Answer {
			return &prints.Answer{Path: s.Path, Status: usual.Status, Header: usual.Header, Body: usual.Body}
		}); ok {
			return false
		}
	}
	if none := p.Control(); none != nil {
		if _, _, ok = try(none, nil); ok {
			return false // it lets anybody in, or is slow by itself
		}
	}
	if _, _, ok = try(p, nil); !ok {
		return false
	}
	f := Fact{Kind: "hole", URL: root + dir + s.Path, Method: s.Method, Status: a.Status, Name: p.Name, Severity: p.Severity, CVE: p.CVE, Rule: p.ID, Caller: by, Check: curl(root+dir, s)}
	if port := strings.LastIndexByte(known["back"], ':'); by != "" && port >= 0 {
		f.Check = "nc -lvk " + known["back"][port+1:] + " & " + f.Check
	}
	key := p.ID + " " + root + dir
	if own {
		if _, _, ok = try(other, back); ok {
			f.Anywhere, key = true, "anywhere "+root+dir+p.Sign()
			if !strings.Contains(fmt.Sprint(s), "${jndi:") { // only one library calls for that, wherever it is logged
				f.CVE = nil
			}
		}
	}
	return r.Sink.Add(key, f)
}

// curl is a step as a command.
func curl(base string, s prints.Step) string {
	q := func(x string) string { return " '" + strings.ReplaceAll(x, "'", `'\''`) + "'" }
	out := "curl -ski --path-as-is -g"
	if s.Method != "GET" {
		out += " -X " + s.Method
	}
	keys := make([]string, 0, len(s.Header))
	for k := range s.Header {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out += " -H" + q(k+": "+s.Header[k])
	}
	if s.Body != "" {
		out += " --data-raw" + q(s.Body)
	}
	return out + q(base+asSent(s.Path))
}

// asSent writes what may not stand in a request line as a browser does, and
// leaves the rest as it is: a probe may need a path that is badly written.
func asSent(p string) string {
	p, _, _ = strings.Cut(p, "#")
	var b strings.Builder
	for i := range len(p) {
		if c := p[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}", c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// exact is an address that is sent as it is written.
func exact(base *url.URL, p string) *url.URL {
	route, query, _ := strings.Cut(asSent(p), "?")
	u := &url.URL{Scheme: base.Scheme, Host: base.Host, RawQuery: query}
	if x, err := url.PathUnescape(route); err == nil {
		if u.Path, u.RawPath = x, route; u.EscapedPath() == route && !strings.HasPrefix(route, "//") {
			return u
		}
	}
	u.Path, u.RawPath, u.Opaque = "", "", route
	if strings.HasPrefix(route, "//") {
		u.Opaque = "//" + base.Host + route
	}
	return u
}
