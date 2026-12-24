package names

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A page is one question to a source; next gives the question after it, from
// its answer, or "".
type source struct {
	name, url string
	next      func(url string, n int, body []byte) string
	body      func(domain, state string) string // a POST
	draws     bool                              // each answer is a list drawn at random from a longer one
}

var (
	pages  = regexp.MustCompile(`page=(\d+)`)
	onward = regexp.MustCompile(`href="(/parentdomain/[^"]+)"[^>]*><b>Show next`)
)

// Sources that answer without a key. %s is the domain.
var sources = []source{
	{name: "thc", url: "https://ip.thc.org/api/v1/lookup/subdomains", body: func(d, state string) string {
		b, _ := json.Marshal(map[string]any{"domain": d, "page_state": state, "limit": 1000})
		return string(b)
	}, next: func(_ string, _ int, b []byte) string {
		var j struct {
			Next string `json:"next_page_state"`
		}
		json.Unmarshal(b, &j)
		return j.Next
	}},
	{name: "crtname", url: "https://crt.name/v1/search?apex=%s"},
	{name: "scanmalware", url: "https://scanmalware.com/api/v1/ct/dns/%s?subdomain_limit=5000"},
	{name: "scanmalware hosts", url: "https://scanmalware.com/api/v1/hosts/%s?subdomains_only=true"},
	{name: "shodanct", url: "https://ctl.shodan.io/api/v1/domain/%s/hostnames"},
	{name: "anubis", url: "https://anubisdb.com/anubis/subdomains/%s"},
	{name: "subdomaincenter", url: "https://api.subdomain.center/?domain=%s", draws: true},
	{name: "certspotter", url: "https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", next: func(u string, _ int, b []byte) string {
		var j []struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(b, &j); len(j) == 0 {
			return ""
		}
		u, _, _ = strings.Cut(u, "&after=")
		return u + "&after=" + j[len(j)-1].ID
	}},
	{name: "rapiddns", url: "https://rapiddns.io/subdomain/%s?full=1&page=1", next: func(u string, n int, b []byte) string {
		last := 1
		for _, m := range pages.FindAllSubmatch(b, -1) {
			var k int
			fmt.Sscan(string(m[1]), &k)
			last = max(last, k)
		}
		if n >= last {
			return ""
		}
		return pages.ReplaceAllString(u, fmt.Sprintf("page=%d", n+1))
	}},
	{name: "hackertarget", url: "https://api.hackertarget.com/hostsearch/?q=%s"},
	{name: "hudsonrock", url: "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=%s"},
	{name: "sitedossier", url: "http://www.sitedossier.com/parentdomain/%s", next: func(_ string, _ int, b []byte) string {
		if m := onward.FindSubmatch(b); m != nil {
			return "http://www.sitedossier.com" + string(m[1])
		}
		return ""
	}},
	{name: "myssl", url: "https://myssl.com/api/v1/discover_sub_domain?domain=%s"},
	{name: "urlscan", url: "https://urlscan.io/api/v1/search/?q=domain:%s&size=10000"},
	{name: "wayback", url: "http://web.archive.org/cdx/search/cdx?url=*.%s/*&output=txt&fl=original&collapse=urlkey&limit=100000"},
}

// Asker reads the sources.
type Asker struct {
	HTTP  *http.Client
	Agent string
	List  []source
	CRT   string // the database of crt.sh; "" leaves it out
	Wait  time.Duration
}

func NewAsker() *Asker {
	return &Asker{HTTP: &http.Client{}, Agent: "azhaq", List: sources, CRT: "crt.sh:5432", Wait: time.Second}
}

// All asks every source at the same time and says which did not finish, and why.
func (a *Asker) All(ctx context.Context, domain string, got func(source, text string)) map[string]string {
	var wg sync.WaitGroup
	var mu sync.Mutex
	bad := map[string]string{}
	run := func(name string, f func() error) {
		wg.Go(func() {
			if err := f(); err != nil {
				mu.Lock()
				bad[name] = strings.ReplaceAll(err.Error(), "\n", " ")
				mu.Unlock()
			}
		})
	}
	for _, s := range a.List {
		run(s.name, func() error { return a.one(ctx, s, domain, func(t string) { got(s.name, t) }) })
	}
	if a.CRT != "" {
		run("crtsh", func() (err error) {
			for try := range 4 {
				if err = crtsh(ctx, a.CRT, domain, func(t string) { got("crtsh", t) }); err == nil || !a.rest(ctx, try) {
					break
				}
			}
			return err
		})
	}
	wg.Wait()
	return bad
}

func (a *Asker) one(ctx context.Context, s source, domain string, got func(string)) error {
	u, state := strings.ReplaceAll(s.url, "%s", domain), ""
	drawn := map[string]bool{}
	for n := 1; ; n++ {
		method, body := "GET", ""
		if s.body != nil {
			method, body = "POST", s.body(domain, state)
		}
		b, err := a.fetch(ctx, method, u, body)
		if err != nil {
			return err
		}
		got(string(b))
		if s.draws {
			var list []string
			if err := json.Unmarshal(b, &list); err != nil {
				return err
			}
			before := len(drawn)
			for _, x := range list {
				drawn[x] = true
			}
			// Asked one after the other until an answer holds almost nothing
			// new: under one in twenty, a choice.
			if (len(drawn)-before)*20 <= len(list) {
				return nil
			}
			continue
		}
		if s.next == nil {
			return nil
		}
		to := s.next(u, n, b)
		if to == "" {
			return nil
		}
		if s.body != nil {
			state = to
		} else {
			u = to
		}
	}
}

// fetch asks up to four times while the source is busy.
func (a *Asker) fetch(ctx context.Context, method, u, body string) (b []byte, err error) {
	for try := 0; ; try++ {
		var q *http.Request
		if q, err = http.NewRequestWithContext(ctx, method, u, bytes.NewReader([]byte(body))); err != nil {
			return nil, err
		}
		q.Header.Set("User-Agent", a.Agent)
		if body != "" {
			q.Header.Set("Content-Type", "application/json")
		}
		var r *http.Response
		if r, err = a.HTTP.Do(q); err == nil {
			b, err = io.ReadAll(io.LimitReader(r.Body, 256<<20))
			r.Body.Close()
			if err == nil && (r.StatusCode == 200 || r.StatusCode == 404) {
				return b, nil
			}
			if err == nil {
				err = fmt.Errorf("status %d", r.StatusCode)
			}
			if r.StatusCode >= 400 && r.StatusCode < 500 && r.StatusCode != 429 {
				return nil, err
			}
		}
		if try == 3 || !a.rest(ctx, try) {
			return nil, err
		}
	}
}

func (a *Asker) rest(ctx context.Context, try int) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(a.Wait << (2 * try)):
		return true
	}
}
