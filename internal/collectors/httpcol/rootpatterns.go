package httpcol

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
)

const (
	// maxRootPatterns bounds the patterns kept from one answer: the pack lists
	// the strongest templates first, so the rest are the weakest.
	maxRootPatterns = 32
	// matchChars is the longest match a row keeps, in characters.
	matchChars = 80
)

// rootPatterns matches the root answer the run already holds against the
// root pack, once, with the pack's literal index: no request is made and the
// body is read as far as the fingerprints read it. It reads the answer of the
// URL itself, not the page a redirect ends at.
func rootPatterns(reqURL string, res fetch.Result) []httprow.RootPattern {
	u, err := url.Parse(reqURL)
	if err != nil || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return nil
	}
	own := res.Own()
	body := own.Body[:min(len(own.Body), maxTechBody)]
	if len(body) == 0 || bytes.IndexByte(body[:min(len(body), 512)], 0) >= 0 {
		return nil // nothing to read, or not text
	}
	h := own.Header
	if h == nil {
		h = http.Header{}
	}
	var out []httprow.RootPattern
	for _, hit := range detect.MatchRoot(detect.Response{Path: "/", Status: own.Status, Header: h, Body: body}) {
		p := httprow.RootPattern{Template: hit.Template, Name: hit.Name, Severity: hit.Severity, Kind: hit.Kind}
		switch {
		case hit.Value && (hit.Kind == "token" || hit.Kind == "credentials"):
			p.Secret = true
			p.Match = proof.Printable([]byte(webextract.Redact(hit.Quote)), matchChars)
		case hit.Quote != "":
			p.Match = proof.Printable([]byte(ownHostOnly(hit.Quote, u.Host)), matchChars)
		}
		out = append(out, p)
		if len(out) == maxRootPatterns {
			break
		}
	}
	return out
}

var quotedOrigin = lazyre.New(`(?i)\b(?:https?|wss?|ftp)://[^/\s"'<>?#]+`)

// ownHostOnly leaves out the host of each URL in a quote that is not host,
// the page's own: a row names no address the scope may not hold.
func ownHostOnly(quote, host string) string {
	return quotedOrigin.ReplaceAllStringFunc(quote, func(m string) string {
		i := strings.Index(m, "://") + 3
		if strings.EqualFold(m[i:], host) {
			return m
		}
		return m[:i] + "(another host)"
	})
}
