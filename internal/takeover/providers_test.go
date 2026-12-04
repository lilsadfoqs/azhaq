package takeover

import (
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
	"AWS S3": "both", "GitHub Pages": "both", "Heroku": "both", "Bitbucket": "verified", "Ghost": "both",
	"Pantheon": "both", "Surge.sh": "verified", "WordPress.com": "both", "Help Scout": "both", "ReadMe": "both", "Ngrok": "both",

	"Agile CRM": "verified", "Airee.ru": "both", "Anima": "verified", "AnnounceKit": "both", "Gemfury": "verified",
	"GitBook": "verified", "HatenaBlog": "verified", "Help Juice": "verified", "Helprace": "verified",
	"JetBrains YouTrack": "both", "LaunchRock": "verified", "Strikingly": "verified", "SurveySparrow": "verified",
	"Uberflip": "both", "UptimeRobot": "verified", "Worksites": "verified", "Wix": "verified",

	"Aha!": "candidate", "Canny": "candidate", "Cargo": "candidate", "Framer": "candidate", "GetResponse": "candidate",
	"Read the Docs": "candidate", "Short.io": "candidate", "SmartJobBoard": "candidate", "Softr": "candidate", "Wishpond": "candidate",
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
			f, ok := ByPage([]string{targetOf(s)}, fx)
			if !ok || f.Service != s.name || f.Strength != "strong" || f.Status != Verified {
				t.Errorf("%s beside a CNAME to it: %+v %v", s.name, f, ok)
			}
			// Where DNS says the name points elsewhere, a page other sites show says nothing.
			if g, ok := ByPage([]string{"lb.example.net"}, fx); mode == "verified" && ok {
				t.Errorf("%s's page beside a CNAME elsewhere: %+v", s.name, g)
			}
		}
		g, ok := ByPage(nil, fx)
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
			if g, ok := ByPage([]string{"lb.example.net"}, fx); !ok || g.Service != s.name || g.Status != Candidate || g.Target != "lb.example.net" {
				t.Errorf("%s beside a CNAME the table does not know: %+v %v", s.name, g, ok)
			}
		}
		// A normal page says nothing, with or without the CNAME.
		normal := []byte(`<!doctype html><html><head><title>Welcome</title></head><body><h1>Example Domain</h1><p>Hello.</p></body></html>`)
		if g, ok := ByPage([]string{targetOf2(s)}, normal); ok {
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
		for _, o := range services {
			if o.page != nil && o.name != s.name && o.page.Match(fx) {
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
