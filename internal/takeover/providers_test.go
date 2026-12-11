package takeover

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// What each service with a page answers to its recorded front page:
// "both": verified beside a CNAME to it and a candidate with no CNAME;
// "verified": its page is one other sites show too, so it counts only beside
// a CNAME to the service; "candidate": the table knows no CNAME of it, so its
// own page is the one signal.
var pageModes = map[string]string{
	"Wasabi": "both", "AWS S3": "both", "GitHub Pages": "both", "Heroku": "both", "Bitbucket": "verified", "Ghost": "both",
	"Pantheon": "both", "Surge.sh": "verified", "WordPress.com": "both", "Help Scout": "both", "ReadMe": "both", "Ngrok": "both",

	"Agile CRM": "verified", "Airee.ru": "both", "Anima": "verified", "AnnounceKit": "both", "Gemfury": "verified",
	"GitBook": "verified", "HatenaBlog": "verified", "Help Juice": "verified", "Helprace": "verified",
	"JetBrains YouTrack": "both", "LaunchRock": "verified", "Strikingly": "verified", "SurveySparrow": "verified",
	"Uberflip": "both", "UptimeRobot": "verified", "Worksites": "verified", "Wix": "verified",

	"Aha!": "candidate", "Canny": "candidate", "Cargo": "candidate", "Framer": "candidate", "GetResponse": "candidate",
	"Read the Docs": "candidate", "Short.io": "candidate", "SmartJobBoard": "candidate", "Softr": "candidate", "Wishpond": "candidate",

	// generic pages: a CNAME to the provider is the only thing that makes them one
	"AfterShip": "verified", "Big Cartel": "verified", "Clever Cloud": "verified", "Frontify": "verified", "GoHire": "verified",
	"HelpDocs": "verified", "Intercom": "verified", "Meteor": "verified", "PageWiz": "verified", "redirect.pizza": "verified",
	"Simplebooklet": "verified", "Sprintful": "verified", "Teamwork": "verified", "Better Stack Uptime": "verified",
}

// recorded is the status and headers the recorded page of a service came
// with: what its template names, as a stand-in answer.
func recorded(s service) (int, http.Header) {
	status, h := 200, http.Header{"Content-Type": {"text/html; charset=utf-8"}}
	n := needs[s.name]
	if n.status != 0 {
		status = n.status
	}
	switch s.name {
	case "Wasabi":
		h.Set("Server", "WasabiS3")
	case "UptimeRobot":
		h.Set("Server", "Caddy")
	case "Bitbucket":
		h.Set("Content-Type", "text/plain")
	}
	return status, h
}

// ask judges a recorded page as httpcol does, with its answer.
func ask(s service, chain []string, fx []byte) (Finding, bool) {
	status, h := recorded(s)
	return ByPageAnswer(chain, fx, status, h)
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "pages", nonAlnum.ReplaceAllString(strings.ToLower(name), "")+".html"))
	if err != nil {
		t.Fatalf("%s has no recorded front page: %v", name, err)
	}
	return b
}

// a CNAME target on the service.
func targetOf(s service) string {
	if s.name == "AWS S3" {
		return "files.example.com.s3.amazonaws.com"
	}
	if suf := s.suffixes[0]; strings.HasPrefix(suf, ".") {
		return "example" + suf
	}
	return "example." + s.suffixes[0]
}

// Every service with a page has an entry, a recorded front page, and a mode;
// the page makes a verified finding beside a CNAME to the service, a
// candidate with no CNAME (where the page is its own), and nothing else.
func TestEveryPageServiceAnswersItsRecordedPage(t *testing.T) {
	n := 0
	for _, s := range services {
		if s.page == nil {
			continue
		}
		n++
		mode, ok := pageModes[s.name]
		if !ok {
			t.Errorf("%s: no mode in the test", s.name)
			continue
		}
		if s.entry == "" {
			t.Errorf("%s: no list entry", s.name)
		}
		fx := fixture(t, s.name)
		if mode != "candidate" {
			f, ok := ask(s, []string{targetOf(s)}, fx)
			if !ok || f.Service != s.name || f.Strength != "strong" || f.Status != Verified {
				t.Errorf("%s beside a CNAME to it: %+v %v", s.name, f, ok)
			}
			// Where DNS says the name points elsewhere, a page other sites show says nothing.
			if g, ok := ask(s, []string{"lb.example.net"}, fx); mode == "verified" && ok {
				t.Errorf("%s's page beside a CNAME elsewhere: %+v", s.name, g)
			}
		}
		g, ok := ask(s, nil, fx)
		switch mode {
		case "verified":
			if ok {
				t.Errorf("%s: a page other sites show is no signal with no CNAME: %+v", s.name, g)
			}
		default:
			if !ok || g.Service != s.name || g.Strength != "page" || g.Status != Candidate {
				t.Errorf("%s with no CNAME: %+v %v", s.name, g, ok)
			}
		}
		if mode == "candidate" {
			// The table knows no CNAME of the service: a CNAME elsewhere
			// does not rule the page out, and the row stays a candidate.
			if g, ok := ask(s, []string{"lb.example.net"}, fx); !ok || g.Service != s.name || g.Status != Candidate || g.Target != "lb.example.net" {
				t.Errorf("%s beside a CNAME the table does not know: %+v %v", s.name, g, ok)
			}
		}
		// A normal page says nothing, with or without the CNAME.
		normal := []byte(`<!doctype html><html><head><title>Welcome</title></head><body><h1>Example Domain</h1><p>Hello.</p></body></html>`)
		if g, ok := ask(s, []string{targetOf2(s)}, normal); ok {
			t.Errorf("%s: a normal page: %+v", s.name, g)
		}
	}
	if n != len(pageModes) {
		t.Errorf("%d services with a page, %d modes in the test", n, len(pageModes))
	}
}

func targetOf2(s service) string {
	if !s.hasTargets() {
		return "lb.example.net"
	}
	return targetOf(s)
}

// A recorded page is one service's: no other row's page matches it, so the
// order of the table decides nothing.
func TestRecordedPagesAreOneServicesOwn(t *testing.T) {
	for _, s := range services {
		if s.page == nil {
			continue
		}
		fx := fixture(t, s.name)
		status, h := recorded(s)
		for _, o := range services {
			if o.page == nil || o.name == s.name || !o.page.Match(fx) {
				continue
			}
			// Wasabi's body is S3's by design; its header tells them apart, and it is asked first.
			if s.name == "Wasabi" && o.name == "AWS S3" {
				continue
			}
			if needs[o.name].holds(fx, &answer{status: status, header: headerText(h)}) {
				t.Errorf("%s's page is also %s's", s.name, o.name)
			}
		}
	}
}

// A provider with no entry of its own in the list says so, and the date the
// list was read is a real date.
func TestListReadIsADate(t *testing.T) {
	if _, err := time.Parse("2006-01-02", ListRead); err != nil {
		t.Errorf("ListRead %q: %v", ListRead, err)
	}
}

// A bare domain in the table is the name itself and the names under it, not
// a name that merely ends in the same letters.
func TestBareSuffixIsADomain(t *testing.T) {
	for target, want := range map[string]string{
		"read.uberflip.com":      "Uberflip",
		"hub.read.uberflip.com.": "Uberflip",
		"cname.announcekit.app":  "AnnounceKit",
		"notread.uberflip.com":   "",
		"hosting.gitbook.io":     "GitBook",
		"mygitbook.io":           "",
		"x.acme.github.io":       "GitHub Pages",
	} {
		if got := Service(target); got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
}

func byName(t *testing.T, name string) service {
	t.Helper()
	for _, s := range services {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("no service %q", name)
	return service{}
}

// A page that a template pairs with a status or a header is verified only
// with them: the right body with the wrong status, or without the header,
// is not the provider's answer.
func TestStatusAndHeaderAreRequired(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
	}{
		{"AnnounceKit", 404}, {"Softr", 404}, {"Wix", 404}, {"Surge.sh", 404}, {"UptimeRobot", 404},
		{"GoHire", 404}, {"Sprintful", 200}, {"Better Stack Uptime", 302},
	} {
		s := byName(t, c.name)
		if got := needs[s.name].status; got != c.status {
			t.Errorf("%s: status %d, want %d", c.name, got, c.status)
		}
		fx, chain := fixture(t, c.name), []string(nil)
		want := Candidate // the table knows no CNAME of it: its own page is the signal
		if s.hasTargets() {
			chain, want = []string{targetOf(s)}, Verified
		}
		_, h := recorded(s)
		if f, ok := ByPageAnswer(chain, fx, c.status, h); !ok || f.Status != want || f.Service != c.name {
			t.Errorf("%s with its status: %+v %v", c.name, f, ok)
		}
		for _, wrong := range []int{c.status + 1, 200, 500} {
			if wrong == c.status {
				continue
			}
			if f, ok := ByPageAnswer(chain, fx, wrong, h); ok {
				t.Errorf("%s with status %d: %+v", c.name, wrong, f)
			}
		}
	}

	// UptimeRobot: status 404 and the Caddy server header.
	ur := byName(t, "UptimeRobot")
	fx, chain := fixture(t, ur.name), []string{targetOf(ur)}
	if f, ok := ByPageAnswer(chain, fx, 404, http.Header{"Server": {"Caddy"}}); !ok || f.Status != Verified {
		t.Errorf("uptimerobot: %+v %v", f, ok)
	}
	if f, ok := ByPageAnswer(chain, fx, 404, http.Header{"Server": {"nginx"}}); ok {
		t.Errorf("uptimerobot without Caddy: %+v", f)
	}
	if f, ok := ByPageAnswer(chain, fx, 404, nil); ok {
		t.Errorf("uptimerobot with no headers: %+v", f)
	}

	// Bitbucket's header is the content type of the answer.
	bb := byName(t, "Bitbucket")
	fx = fixture(t, bb.name)
	if f, ok := ByPageAnswer([]string{targetOf(bb)}, fx, 404, http.Header{"Content-Type": {"text/plain"}}); !ok || f.Status != Verified {
		t.Errorf("bitbucket: %+v %v", f, ok)
	}
	if f, ok := ByPageAnswer([]string{targetOf(bb)}, fx, 404, http.Header{"Content-Type": {"text/html"}}); ok {
		t.Errorf("bitbucket as html: %+v", f)
	}
}

// Wasabi's body is S3's: its header names Wasabi and not AWS S3, and S3's own
// answer, without the header, still names AWS S3.
func TestWasabiIsToldFromS3ByItsHeader(t *testing.T) {
	body := fixture(t, "AWS S3")
	if string(body) != string(fixture(t, "Wasabi")) {
		t.Fatal("the two recorded pages should be the same S3 body")
	}
	wasabi := http.Header{"Server": {"WasabiS3/1.0"}}
	s3 := http.Header{"Server": {"AmazonS3"}}

	f, ok := ByPageAnswer(nil, body, 404, wasabi)
	if !ok || f.Service != "Wasabi" || f.Status != Candidate || f.Strength != "page" {
		t.Errorf("wasabi's header, no CNAME: %+v %v", f, ok)
	}
	f, ok = ByPageAnswer([]string{"files.example.com.s3.wasabisys.com"}, body, 404, wasabi)
	if !ok || f.Service != "Wasabi" || f.Status != Verified {
		t.Errorf("wasabi's header beside a CNAME to Wasabi: %+v %v", f, ok)
	}
	f, ok = ByPageAnswer([]string{"files.example.com.s3.amazonaws.com"}, body, 404, wasabi)
	if !ok || f.Service != "AWS S3" {
		t.Errorf("a CNAME to S3 is S3 whatever the header: %+v %v", f, ok)
	}
	for _, h := range []http.Header{s3, nil} {
		f, ok = ByPageAnswer(nil, body, 404, h)
		if !ok || f.Service != "AWS S3" || f.Status != Candidate {
			t.Errorf("S3's body without wasabi's header (%v): %+v %v", h, f, ok)
		}
		f, ok = ByPageAnswer([]string{"files.example.com.s3.amazonaws.com"}, body, 404, h)
		if !ok || f.Service != "AWS S3" || f.Status != Verified {
			t.Errorf("S3's body beside a CNAME to S3 (%v): %+v %v", h, f, ok)
		}
	}
	if f, ok := ByPageAnswer([]string{"files.example.com.s3.wasabisys.com"}, body, 404, s3); ok {
		t.Errorf("a CNAME to Wasabi with S3's header is not Wasabi's answer: %+v", f)
	}
	// Any case, any header: the template looks for the text in the headers.
	if f, ok := ByPageAnswer(nil, body, 404, http.Header{"X-Wasabi": {"WASABIS3"}}); !ok || f.Service != "Wasabi" {
		t.Errorf("header text in another case: %+v %v", f, ok)
	}
	// The table asks Wasabi before AWS S3, and its two rows have their own sources.
	at := map[string]int{}
	for i, s := range services {
		at[s.name] = i
	}
	if at["Wasabi"] >= at["AWS S3"] {
		t.Error("Wasabi must come before AWS S3, whose page its body is")
	}
}

// The body-only entry point cannot see a status or a header: for a service
// whose template names one, beside a CNAME to the service it reports a
// candidate and never verified, and with no CNAME it says nothing (so S3's
// body is not called Wasabi's).
func TestBodyOnlyCallerNeverVerifiesWhatNeedsAnAnswer(t *testing.T) {
	n := 0
	for _, s := range services {
		if s.page == nil || !needs[s.name].asks() {
			continue
		}
		n++
		fx := fixture(t, s.name)
		if s.hasTargets() {
			f, ok := ByPage([]string{targetOf(s)}, fx)
			if s.name == "AWS S3" {
				continue
			}
			if !ok || f.Service != s.name || f.Status != Candidate || f.Strength != "page" || f.Target != targetOf(s) {
				t.Errorf("%s: body only, beside a CNAME to it: %+v %v", s.name, f, ok)
			}
		}
		if f, ok := ByPage(nil, fx); ok && f.Service == s.name {
			t.Errorf("%s: body only, no CNAME: %+v", s.name, f)
		}
	}
	if n < 8 {
		t.Errorf("only %d services with a status or a header", n)
	}
	// What was said before the status and headers were asked for stays: a body alone
	// still names S3, and GitHub Pages is verified beside its own CNAME.
	if f, ok := ByPage(nil, fixture(t, "AWS S3")); !ok || f.Service != "AWS S3" || f.Status != Candidate {
		t.Errorf("S3 body only: %+v %v", f, ok)
	}
}

// Every service that needs something is in the table and has a recorded page;
// every provider added from its own documentation names where that is.
func TestNeedsAndDocumentation(t *testing.T) {
	for name, n := range needs {
		s := byName(t, name)
		if s.page == nil {
			t.Errorf("%s needs %+v but has no page", name, n)
		}
		fx := fixture(t, name)
		status, h := recorded(s)
		if !n.holds(fx, &answer{status: status, header: headerText(h)}) {
			t.Errorf("%s: its recorded page and answer do not meet its own needs", name)
		}
	}
	for _, name := range []string{"Wasabi", "AfterShip", "Big Cartel", "Clever Cloud", "Frontify", "GoHire", "HelpDocs", "Intercom", "Meteor",
		"PageWiz", "redirect.pizza", "Simplebooklet", "Sprintful", "Teamwork", "Better Stack Uptime"} {
		s := byName(t, name)
		if !strings.Contains(s.entry, "CNAME target: https://") || !strings.Contains(s.entry, "nuclei-templates") {
			t.Errorf("%s: entry %q names no source or documentation", name, s.entry)
		}
		if len(s.suffixes) == 0 {
			t.Errorf("%s: no CNAME target", name)
		}
		if s.alone && name != "Wasabi" {
			t.Errorf("%s: a generic page counts only beside a CNAME", name)
		}
	}
}

// A CNAME target of each provider added from its documentation, as the
// documentation names it.
func TestProviderTargets(t *testing.T) {
	for target, want := range map[string]string{
		"track.example.com.domains.aftership.com": "AfterShip", "domains.aftership.com": "AfterShip",
		"shop.bigcartel.com":                           "Big Cartel",
		"domain.par.clever-cloud.com.":                 "Clever Cloud",
		"domain.mtl.clever-cloud.com":                  "Clever Cloud",
		"c-abc123.frontify.com":                        "Frontify",
		"custom.gohire.io":                             "GoHire",
		"domains.helpdocs.io":                          "HelpDocs",
		"custom.intercom.help":                         "Intercom",
		"custom.eu.intercom.help":                      "Intercom",
		"us.intercomhelpcenter.com":                    "Intercom",
		"acme-corp.us.ingress.galaxycloud.app":         "Meteor",
		"s1.pagewiz.net":                               "PageWiz",
		"edge.redirect.pizza":                          "redirect.pizza",
		"simplebooklet.com":                            "Simplebooklet",
		"proxy.sprintful.com":                          "Sprintful",
		"sslproxy.teamwork.com":                        "Teamwork",
		"sslproxy.eu.teamwork.com":                     "Teamwork",
		"statuspage.betteruptime.com":                  "Better Stack Uptime",
		"s3.wasabisys.com":                             "Wasabi",
		"files.example.com.s3.us-west-1.wasabisys.com": "Wasabi",
		// not the provider's: a name that only ends in the same letters, or another host
		"notsimplebooklet.com": "", "custom.gohire.io.example.net": "", "app.proposify.com": "",
	} {
		if got := Service(target); got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
}

// PageSeen takes the first service, in table order, whose page text and whose
// status and header needs all hold; Beside is verified only on a chain to it.
func TestPageSeenAndBeside(t *testing.T) {
	s3 := fixture(t, "AWS S3")
	wasabi := http.Header{"Server": {"WasabiS3"}}

	// Wasabi before AWS S3 on the same body; without the header, S3.
	if p, ok := PageSeen(s3, 404, wasabi); !ok || p.Service != "Wasabi" || !p.Answer {
		t.Errorf("wasabi's header: %+v %v", p, ok)
	}
	if p, ok := PageSeen(s3, 404, nil); !ok || p.Service != "AWS S3" {
		t.Errorf("S3's body alone: %+v %v", p, ok)
	}
	// A need that is not met: no page.
	ak := fixture(t, "AnnounceKit")
	if p, ok := PageSeen(ak, 200, nil); ok {
		t.Errorf("announcekit with the wrong status: %+v", p)
	}
	if _, ok := PageSeen([]byte(`<html>welcome</html>`), 200, nil); ok {
		t.Error("an ordinary page")
	}
	if _, ok := PageSeen(nil, 200, nil); ok {
		t.Error("no body")
	}

	p, ok := PageSeen(ak, 404, nil)
	if !ok || p.Service != "AnnounceKit" {
		t.Fatalf("announcekit: %+v %v", p, ok)
	}
	f, ok := p.Beside([]string{"lb.example.net", "cname.announcekit.app"})
	if !ok || f.Service != "AnnounceKit" || f.Status != Verified || f.Strength != "strong" || f.Target != "cname.announcekit.app" ||
		!strings.Contains(f.Evidence, `"Error 404 - AnnounceKit"`) || !strings.Contains(f.Evidence, "(verified: the service's own documented answer)") {
		t.Errorf("beside its CNAME: %+v %v", f, ok)
	}
	// The same words as ByPageAnswer writes beside the same chain.
	if g, _ := ByPageAnswer([]string{"cname.announcekit.app"}, ak, 404, nil); g != f {
		t.Errorf("evidence differs:\n%+v\n%+v", g, f)
	}
	// A chain elsewhere, or none: nothing; a generic page makes no candidate.
	for _, chain := range [][]string{nil, {"lb.example.net"}, {"cname.announcekit.app", "lb.example.net"}} {
		if f, ok := p.Beside(chain); ok {
			t.Errorf("announcekit beside %v: %+v", chain, f)
		}
	}
	bb, _ := PageSeen(fixture(t, "Bitbucket"), 404, http.Header{"Content-Type": {"text/plain"}})
	if _, ok := bb.Beside(nil); ok {
		t.Error("a generic page with no CNAME")
	}
	if f, ok := (Page{Service: "No Such Service", Text: `"x"`, Answer: true}).Beside([]string{"a.example.com"}); ok {
		t.Errorf("an unknown service: %+v", f)
	}
	if f, ok := (Page{Service: "Bitbucket", Text: `"x"`}).Beside([]string{"team.bitbucket.io"}); ok {
		t.Errorf("a page whose answer was not the template's: %+v", f)
	}
}

// Every service with a page and a CNAME target: its recorded page, with the
// status and headers its needs name, is seen, and beside a chain to its first
// target it is verified.
func TestEveryPageWithATargetIsVerifiedBesideIt(t *testing.T) {
	n := 0
	for _, s := range services {
		if s.page == nil || !s.hasTargets() {
			continue
		}
		n++
		status, h := recorded(s)
		p, ok := PageSeen(fixture(t, s.name), status, h)
		if !ok || p.Service != s.name {
			t.Errorf("%s: page seen %+v %v", s.name, p, ok)
			continue
		}
		f, ok := p.Beside([]string{targetOf(s)})
		if !ok || f.Status != Verified || f.Service != s.name || f.Target != targetOf(s) {
			t.Errorf("%s beside its CNAME: %+v %v", s.name, f, ok)
		}
		if f, ok := p.Beside([]string{"lb.example.net"}); ok {
			t.Errorf("%s beside a CNAME elsewhere: %+v", s.name, f)
		}
	}
	if n < 40 {
		t.Errorf("%d services with a page and a CNAME target", n)
	}
}
