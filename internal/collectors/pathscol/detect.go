package pathscol

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/collectors/httpcol"
	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/internal/statechange"
)

// DetectedKind is the observation that names the products a path's answer
// matched in the detection templates (internal/detect), or that its title,
// generator, realm, headers or technologies named (the rules of azhaq-http).
const DetectedKind = "detected"

var (
	detectOnce  sync.Once
	detectWords []string
)

// ProductWords are the paths the detection templates ask, as the sweep
// words them (no leading slash), less the built-in checks: the product
// checks a root sweep asks besides its path checks. Left out: a path whose
// name or query declares a state change (install, start, logout), which a
// run never sends unasked, and the root with a query, which is the page.
func ProductWords() []string {
	detectOnce.Do(func() {
		for _, p := range detect.Paths() {
			w := strings.TrimPrefix(p, "/")
			if w == "" || slices.Contains(DefaultWordlist, w) {
				continue
			}
			if path, _, _ := strings.Cut(w, "?"); path == "" || strings.HasPrefix(strings.ToLower(path), "%3f") {
				continue
			}
			if word, _ := statechange.OfTarget("/" + w); word != "" {
				continue
			}
			detectWords = append(detectWords, w)
		}
	})
	return detectWords
}

// answer is what a template sees of a fetch: the last hop's status and headers, and the body.
func answer(path string, res fetch.Result) detect.Response {
	status, header := res.Status, res.Header
	if n := len(res.Hops); n > 1 {
		status = res.Hops[n-1].Status
	}
	if res.FinalHeader != nil {
		header = res.FinalHeader
	}
	if header == nil {
		header = http.Header{}
	}
	return detect.Response{Path: path, Status: status, Header: header, Body: res.Body}
}

// namedBy is the payload of a detected row for a path check's answer that a
// page of azhaq-http would name a product from: the title, generator, realm,
// X-Powered-By header or a technology, and where it came from. It is nil when
// nothing names one, and for a page asked with a query. The caller calls it
// only for an answer the origin's guard kept, so a catch-all echo names none.
func (c *Collector) namedBy(reqURL string, own fetch.Result) map[string]any {
	if !c.ProductChecks {
		return nil
	}
	n, err := normalize.URL(reqURL)
	if err != nil {
		return nil
	}
	u, err := url.Parse(n)
	if err != nil || u.RawQuery != "" || u.Path == "" || u.Path == "/" {
		return nil
	}
	f := httpcol.NameFields(own)
	if !namesProduct(f) {
		return nil
	}
	f["url"] = u.Scheme + "://" + u.Host + "/"
	f["path"] = u.EscapedPath()
	f["status"] = own.Status
	return f
}

// namesProduct says the fields hold something a product is named from, so a
// page that names none stores nothing more.
func namesProduct(f map[string]any) bool {
	if t, _ := f["tech"].([]string); len(t) > 0 {
		return true
	}
	if t, _ := f["title"].(string); t != "" {
		if p, _ := portscan.RuleTitleProduct(t); p != "" {
			return true
		}
	}
	if g, _ := f["generator"].(string); g != "" {
		if p, _ := portscan.GeneratorProduct(g); p != "" {
			return true
		}
	}
	if r, _ := f["realm"].(string); r != "" && portscan.RealmProduct(r) != "" {
		return true
	}
	if h, _ := f["headers"].(map[string]string); h["x-powered-by"] != "" {
		p, _ := portscan.HeaderProduct(h["x-powered-by"])
		return p != ""
	}
	return false
}
