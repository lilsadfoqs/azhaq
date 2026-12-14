package httpcol

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

// A made-up token built from a template's pattern with filler: not a credential.
var rootToken = "xoxb-0000000000-" + strings.Repeat("A", 20)

const rootTokenPage = `<html><head><title>Home</title></head><body><script>var t = "%s";</script></body></html>`

func rootStandIn(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(strings.Replace(rootTokenPage, "%s", rootToken, 1)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func rootRow(t *testing.T, srv *httptest.Server, path string, noTech bool) map[string]any {
	t.Helper()
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	c := New(srv.Client())
	c.NoFavicon, c.NoTech = true, noTech
	return payloadOf(t, c, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + path}})
}

// The patterns read the root answer the run already holds: the stand-in is asked
// the same number of times with them as without, and the row carries a lead
// for the token, cut.
func TestRootPatternsAskNothing(t *testing.T) {
	var hits atomic.Int64
	srv := rootStandIn(t, &hits)
	on := rootRow(t, srv, "/", false)
	withPatterns := hits.Swap(0)
	off := rootRow(t, srv, "/", true)
	without := hits.Load()
	if withPatterns == 0 || withPatterns != without {
		t.Errorf("the stand-in was asked %d times with the patterns and %d without", withPatterns, without)
	}
	pats, _ := on["root_patterns"].([]any)
	if len(pats) == 0 {
		t.Fatalf("no root_patterns in %v", on)
	}
	found := false
	for _, p := range pats {
		m := p.(map[string]any)
		if m["template"] == "slack-legacy-bot-token" {
			found = true
			if m["name"] != "Slack Legacy Bot Token" || m["kind"] != "token" || m["secret"] != true {
				t.Errorf("pattern %v", m)
			}
			if s, _ := m["match"].(string); s == "" || strings.Contains(s, rootToken) {
				t.Errorf("the match %q is the token whole or empty", s)
			}
		}
	}
	if !found {
		t.Errorf("patterns %v", pats)
	}
	if off["root_patterns"] != nil {
		t.Errorf("-no-tech: %v", off["root_patterns"])
	}
}

// Only the answer to a site's root is read: the same page at another path, or
// the root with a query, gives no pattern.
func TestRootPatternsReadTheRootOnly(t *testing.T) {
	var hits atomic.Int64
	srv := rootStandIn(t, &hits)
	for _, path := range []string{"/other", "/?q=1", "/a/b"} {
		if p := rootRow(t, srv, path, false); p["root_patterns"] != nil {
			t.Errorf("%s: %v", path, p["root_patterns"])
		}
	}
}

// After a redirect the root's own answer is read, not the page it ends at.
func TestRootPatternsReadTheRootsOwnAnswer(t *testing.T) {
	page := strings.Replace(rootTokenPage, "%s", rootToken, 1)
	hdr := http.Header{"Content-Type": {"text/html"}}
	own := fetch.Result{Status: 200, Header: hdr, Body: []byte(page)}
	if got := rootPatterns("https://a.example.com/", own); len(got) == 0 {
		t.Error("the root's page gave none")
	}
	end := fetch.Result{Status: 200, Header: hdr, Body: []byte("<html>nothing</html>"), Hops: []fetch.Hop{
		{URL: "https://a.example.com/", Status: 200, Body: []byte(page)}, {URL: "https://a.example.com/home", Status: 200, Body: []byte("<html>nothing</html>")}}}
	if got := rootPatterns("https://a.example.com/", end); len(got) == 0 {
		t.Error("the root's own answer gave none after a redirect")
	}
	end.Body = []byte(page)
	end.Hops[0].Body = []byte("<html>nothing</html>")
	if got := rootPatterns("https://a.example.com/", end); len(got) != 0 {
		t.Errorf("the page the redirect ends at gave %v", got)
	}
}

// A value that a token pattern captures is cut as a secret row cuts it, a text
// of a debug page is quoted, and a page that is not text is not read.
func TestRootPatternsCutASecretAndQuoteTheRest(t *testing.T) {
	hdr := http.Header{"Content-Type": {"text/html"}}
	res := fetch.Result{Status: 200, Header: hdr, Body: []byte(`<h1>Event Debug Server Status</h1> ` + rootToken)}
	byID := map[string]httprow.RootPattern{}
	for _, p := range rootPatterns("https://a.example.com", res) {
		byID[p.Template] = p
	}
	if p := byID["slack-legacy-bot-token"]; !p.Secret || p.Match != rootToken[:6]+"…"+rootToken[len(rootToken)-4:] {
		t.Errorf("token %+v", p)
	}
	if p := byID["event-debug-server-status"]; p.Secret || p.Match != "<h1>Event Debug Server Status</h1>" || p.Severity != "low" || p.Kind != "debug" {
		t.Errorf("debug page %+v", p)
	}
	bin := fetch.Result{Status: 200, Header: hdr, Body: append([]byte{0, 1, 2}, res.Body...)}
	if got := rootPatterns("https://a.example.com/", bin); len(got) != 0 {
		t.Errorf("a body that is not text gave %v", got)
	}
}

// A token that a secret row of the scripts names too is cut the same way, so
// that hunt can tell the two are one match.
func TestRootPatternSecretIsCutLikeASecretRow(t *testing.T) {
	page := `<script>var t = "` + rootToken + `";</script>`
	secrets := webextract.Secrets(page)
	if len(secrets) == 0 {
		t.Fatal("the secret rules do not know the token")
	}
	res := fetch.Result{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(page)}
	for _, p := range rootPatterns("https://a.example.com/", res) {
		if p.Template == "slack-legacy-bot-token" && p.Match != webextract.Redact(secrets[0].Value) {
			t.Errorf("pattern cut %q, secret row %q", p.Match, webextract.Redact(secrets[0].Value))
			return
		}
	}
}

// Answers read at once share the one index (run with -race).
func TestRootPatternsAreSafeToShare(t *testing.T) {
	var hits atomic.Int64
	srv := rootStandIn(t, &hits)
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	res := fetch.Result{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(strings.Replace(rootTokenPage, "%s", rootToken, 1))}
	done := make(chan int, 8)
	for i := 0; i < 8; i++ {
		go func() { done <- len(rootPatterns(srv.URL+"/", res)) }()
	}
	for i := 0; i < 8; i++ {
		if n := <-done; n == 0 {
			t.Error("a concurrent read gave none")
		}
	}
}

func benchPage(size int) []byte {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><title>Welcome</title></head><body>")
	for i := 0; b.Len() < size; i++ {
		b.WriteString(`<div class="row"><a href="/news/item-`)
		b.WriteString(strings.Repeat("x", i%7+1))
		b.WriteString(`.html">Latest headlines and weekly reports from the editorial desk</a><p>Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor.</p></div>`)
	}
	b.WriteString("</body></html>")
	return []byte(b.String())
}

// BenchmarkDetectedAt is what a root answer already costs: the detection
// templates read it; BenchmarkRootPatterns is what the root pack adds.
func BenchmarkDetectedAt(b *testing.B) {
	for name, size := range map[string]int{"20KiB": 20 << 10, "1MiB": 1 << 20} {
		res := fetch.Result{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: benchPage(size)}
		b.Run(name, func(b *testing.B) {
			detectedAt("https://a.example.com/", "", res, res.Header)
			b.SetBytes(int64(len(res.Body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				detectedAt("https://a.example.com/", "", res, res.Header)
			}
		})
	}
}

func BenchmarkRootPatterns(b *testing.B) {
	for name, size := range map[string]int{"20KiB": 20 << 10, "1MiB": 1 << 20} {
		res := fetch.Result{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: benchPage(size)}
		b.Run(name, func(b *testing.B) {
			rootPatterns("https://a.example.com/", res)
			b.SetBytes(int64(len(res.Body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rootPatterns("https://a.example.com/", res)
			}
		})
	}
}

// A row with root patterns fits httprow.Row key for key.
func TestRootPatternsFitTheRowType(t *testing.T) {
	var hits atomic.Int64
	srv := rootStandIn(t, &hits)
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	c := New(srv.Client())
	c.NoFavicon = true
	payloads, _ := runFor(t, c, srv.URL+"/")
	rows := fitRows(t, "root with a token", payloads)
	if len(rows) == 0 || len(rows[0].RootPatterns) == 0 || rows[0].RootPatterns[0].Template == "" {
		t.Errorf("rows %+v", rows)
	}
}

// A match that quotes a URL of another host keeps the path and leaves the
// host out: a row names no address the scope may not hold. The page's own
// host stays.
func TestRootPatternMatchNamesNoOtherHost(t *testing.T) {
	hdr := http.Header{"Content-Type": {"text/html"}}
	page := func(src string) fetch.Result {
		return fetch.Result{Status: 200, Header: hdr, Body: []byte(`<html><title>in</title><img src="` + src + `"></html>`)}
	}
	match := func(res fetch.Result) string {
		for _, p := range rootPatterns("https://a.example.com/", res) {
			if p.Template == "mixed-passive-content" {
				return p.Match
			}
		}
		t.Fatalf("no mixed-passive-content match on %s", res.Body)
		return ""
	}
	if got := match(page("http://127.0.0.1:8081/i.png")); got != "http://(another host)/i.png" {
		t.Errorf("another host: %q", got)
	}
	if got := match(page("http://a.example.com/i.png")); got != "http://a.example.com/i.png" {
		t.Errorf("the page's own host: %q", got)
	}
}
