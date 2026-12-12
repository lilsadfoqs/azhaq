package detect

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

func rootPage(status int, contentType, body string) Response {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return Response{Status: status, Header: h, Body: []byte(body)}
}

func rootHit(hits []RootHit, id string) *RootHit {
	for i := range hits {
		if hits[i].Template == id {
			return &hits[i]
		}
	}
	return nil
}

// A page that holds the pattern of a template of each kind the pack has gives
// a lead with the template's name and the text it matched; a similar string
// that is not a match gives none. The strings are built from the patterns with
// filler (A and 0), never a live credential.
func TestRootPackOneTestPerKind(t *testing.T) {
	for _, c := range []struct {
		kind, id, name string
		html           string
		ct             string
		quote          string
		not            string // a similar page that is no match
		notCT          string
	}{
		{"token", "slack-legacy-bot-token", "Slack Legacy Bot Token",
			`<meta name="t" content="xoxb-` + strings.Repeat("0", 10) + `-` + strings.Repeat("A", 20) + `">`, "text/html", "xoxb-" + strings.Repeat("0", 10) + "-" + strings.Repeat("A", 20),
			`<!-- <meta name="t" content="xoxb-` + strings.Repeat("0", 10) + `-` + strings.Repeat("A", 17) + `"> -->`, "text/html"}, // a comment holds it three characters short
		{"token", "slack-legacy-bot-token", "Slack Legacy Bot Token",
			`<script>var t = "xoxb-` + strings.Repeat("0", 12) + `-` + strings.Repeat("B", 24) + `";</script>`, "text/html", "xoxb-" + strings.Repeat("0", 12) + "-" + strings.Repeat("B", 24),
			`<!-- <meta name="t" content="xoxb-your-bot-token-here"> -->`, "text/html"}, // a comment holds the documented placeholder
		{"config", "system-properties-exposure", "System Properties Exposure",
			`<pre>System Properties: java.version=17 Environment Variables: HOME=/root</pre>`, "text/html", "System Properties:",
			`<pre>System Properties: java.version=17</pre>`, "text/html"}, // one of its two words
		{"debug", "event-debug-server-status", "Event Debug Server Status",
			`<h1>Event Debug Server Status</h1>`, "text/html", "<h1>Event Debug Server Status</h1>",
			`<h2>Event Debug Server Status</h2>`, "text/html"},
		{"logs", "mongodb-exception-page", "MongoDB Exception - Page",
			`<h1>MongoDB Exception</h1>`, "text/html", "MongoDB Exception",
			`<h1>Mongo Exception</h1>`, "text/html"},
		{"listing", "tomcat-directory-listing", "Apache Tomcat - Directory Listing Enabled",
			`<h1>Directory Listing For /</h1><a href="a.txt">a.txt</a>`, "text/html;charset=utf-8", "Directory Listing For",
			`<h1>Index of /</h1><a href="a.txt">a.txt</a>`, "text/html"},
		{"api", "graphql-playground", "GraphQL Playground",
			`<title>GraphQL playground</title>`, "text/html", "<title>GraphQL playground</title>",
			`<title>GraphQL playground</title>`, "application/json"}, // not served as a page
		{"other", "seaweedfs-unauth", "SeaweedFS Filer - Unauthenticated Access",
			`<title>SeaweedFS Filer</title><span>x</span> </span> New Folder </span> Upload`, "text/html", "SeaweedFS Filer",
			`<title>SeaweedFS Filer</title></span> Upload`, "text/html"},
	} {
		t.Run(c.kind+"/"+c.id, func(t *testing.T) {
			h := rootHit(MatchRoot(rootPage(200, c.ct, c.html)), c.id)
			if h == nil {
				t.Fatalf("%s: no lead", c.id)
			}
			if h.Name != c.name || h.Kind != c.kind || !strings.Contains(h.Quote, c.quote) {
				t.Errorf("hit %+v, want name %q kind %q quote %q", h, c.name, c.kind, c.quote)
			}
			if n := rootHit(MatchRoot(rootPage(200, c.notCT, c.not)), c.id); n != nil {
				t.Errorf("a similar page that is no match gave %+v", n)
			}
		})
	}
}

// A token in a comment is still on the page: the lead stands, as the template's
// own pattern reads the bytes of the answer.
func TestRootPackReadsACommentToo(t *testing.T) {
	tok := "xoxb-0000000000-" + strings.Repeat("A", 20)
	body := `<!-- <script>var t = "` + tok + `";</script> -->`
	if h := rootHit(MatchRoot(rootPage(200, "text/html", body)), "slack-legacy-bot-token"); h == nil || h.Quote != tok {
		t.Errorf("hit %+v", h)
	}
}

// A template that names a status is read at that status only; another gives
// nothing, and the answer to no page at all is no match.
func TestRootPackReadsTheStatusTheTemplateNames(t *testing.T) {
	page := "Werkzeug powered traceback interpreter"
	if h := rootHit(MatchRoot(rootPage(500, "text/html", page)), "flask-werkzeug-debug"); h == nil {
		t.Error("the 500 page gave no lead")
	}
	if h := rootHit(MatchRoot(rootPage(200, "text/html", page)), "flask-werkzeug-debug"); h != nil {
		t.Errorf("the same words at 200 gave %+v", h)
	}
	if hits := MatchRoot(rootPage(200, "text/html", "")); len(hits) != 0 {
		t.Errorf("an empty page gave %+v", hits)
	}
}

// A token twice on a page is one lead of its template, with the first value.
func TestRootPackAnswersOnceForATokenThatRepeats(t *testing.T) {
	a, b := "xoxb-0000000000-"+strings.Repeat("A", 20), "xoxb-1111111111-"+strings.Repeat("B", 20)
	body := `<script>var a = "` + a + `"; var b = "` + a + `"; var c = "` + b + `"</script>`
	n := 0
	for _, h := range MatchRoot(rootPage(200, "text/html", body)) {
		if h.Template == "slack-legacy-bot-token" {
			n++
			if h.Quote != a {
				t.Errorf("quote %q", h.Quote)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d leads of one template", n)
	}
}

// The pack is what its ids.tsv lists, in its order of severity, then kind.
func TestRootPackHoldsWhatItsIDsList(t *testing.T) {
	raw, err := os.ReadFile("exposures/root/ids.tsv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if n := RootTemplates(); n != len(lines) || n < 300 {
		t.Errorf("pack holds %d templates, ids.tsv lists %d", n, len(lines))
	}
	for _, l := range lines {
		id, kind, _ := strings.Cut(l, "\t")
		if u := rootUnits[id]; u == nil || u.spec.Kind != kind || u.spec.Severity == "" {
			t.Errorf("%s: %+v", id, u)
		}
	}
}

// The compiled patterns hold no lead on any HTML page this repository keeps as
// a fixture (the hosting services' pages for an unclaimed name, the report page,
// a demo page): a template that fired on one would be a false match.
func TestRootPackGivesNoLeadOnTheFixturePages(t *testing.T) {
	var files []string
	for _, dir := range []string{"../takeover/testdata/pages", "../../fixtures", "../../bench/truth/deploy/v1", "../../bench/truth/deploy/v2", "../gallery/ui", "../../cmd/azhaq/uiweb"} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".html") {
				files = append(files, dir+"/"+e.Name())
			}
		}
	}
	if len(files) < 50 {
		t.Fatalf("%d fixture pages: the walk no longer matches the tree", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range MatchRoot(Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: b}) {
			t.Errorf("%s: %s (%s) %q", f, h.Template, h.Kind, h.Quote)
		}
	}
}

// The literal index reads most patterns only when the answer holds a literal of
// them: the few with none are read on every answer, and are counted.
func TestRootPackLiteralIndexCoversMostPatterns(t *testing.T) {
	loadRoot()
	g := rootIndex.groups["/"]
	free := 0
	for _, gu := range g.units {
		for mi := range gu.u.ms {
			if gu.cand[mi] < 0 && gu.u.ms[mi].spec.Type != "status" && !gu.u.ms[mi].spec.Neg {
				free++
			}
		}
	}
	// A pattern with no literal of three characters is read whole on every answer.
	if free > 12 {
		t.Errorf("%d matchers are read on every answer: the prefilter covers too little", free)
	}
	t.Logf("%d matchers with no literal prefilter, of %d units", free, len(g.units))
}

func BenchmarkMatchRootPack(b *testing.B) {
	for _, size := range []int{20 << 10, 1 << 20} {
		r := rootPage(200, "text/html", string(page(size)))
		b.Run(sizeName(size), func(b *testing.B) {
			MatchRoot(r)
			b.SetBytes(int64(len(r.Body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				MatchRoot(r)
			}
		})
	}
}

func sizeName(n int) string {
	if n >= 1<<20 {
		return "1MiB"
	}
	return "20KiB"
}
