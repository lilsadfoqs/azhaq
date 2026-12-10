package wappalyzer

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// A Server header that says Werkzeug says Werkzeug and Python, not Flask:
// no Flask at all, and a Python version only where a Python/x token states it (#631).
func TestWerkzeugServerHeaderNamesPythonNotFlask(t *testing.T) {
	w, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for header, want := range map[string]string{
		"Werkzeug/2.2.3 Python/3.10.12": "Python:3.10.12",
		"Werkzeug/2.2.3":                "Python",
		"Werkzeug":                      "Python",
	} {
		got := w.Fingerprint(map[string][]string{"Server": {header}}, nil)
		if _, ok := got[want]; !ok {
			t.Errorf("%q: %q is not named: %v", header, want, got)
		}
		for name := range got {
			if strings.HasPrefix(name, "Flask") || strings.HasPrefix(name, "Python") && name != want {
				t.Errorf("%q names %q, want only %q", header, name, want)
			}
		}
	}
}

// versionHeaders are the generic headers a product writes its own name and
// version in. A pattern of one that takes a version must name the app it
// gives it to; a header of its own (X-Jenkins) names the app by its name.
var versionHeaders = map[string]bool{"server": true, "x-powered-by": true, "via": true, "x-generator": true}

// namedByAbbreviation are the apps whose pattern spells the product in
// another way (the program's name, an acronym): reviewed, each says its own
// version. A new app here is a review, not a formality: a pattern that names
// another product (werkzeug for Flask) gives that product's version away.
var namedByAbbreviation = map[string]string{
	"Apache Traffic Server":       "ats/1.2",
	"Application Request Routing": "arr/2.5",
	"JavaServer Faces":            "jsf/1.2",
	"JavaServer Pages":            "jsp/2.1",
	"Subversion":                  " svn/1.9.7 ",
	"cPanel":                      "cpsrvd/11.5",
	"lighttpd":                    "lighty/1.4.4",
}

var genericWords = map[string]bool{"server": true, "http": true, "web": true, "cms": true, "application": true, "cloud": true, "platform": true, "the": true, "for": true, "and": true}

// A version a generic header gives goes to the app the pattern names.
func TestHeaderVersionGoesToTheAppItNames(t *testing.T) {
	var data struct {
		Apps map[string]struct {
			Headers map[string]string `json:"headers"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(fingerprints), &data); err != nil {
		t.Fatal(err)
	}
	words := regexp.MustCompile(`[a-z0-9]+`)
	flat := regexp.MustCompile(`[^a-z0-9]`)
	checked := 0
	for app, f := range data.Apps {
		for header, pattern := range f.Headers {
			if !versionHeaders[header] || !strings.Contains(pattern, ";version:") {
				continue
			}
			checked++
			lit := flat.ReplaceAllString(strings.ToLower(pattern[:strings.Index(pattern, `\;`)]), "")
			named := strings.Contains(lit, flat.ReplaceAllString(strings.ToLower(app), ""))
			for _, w := range words.FindAllString(strings.ToLower(app), -1) {
				named = named || len(w) >= 3 && !genericWords[w] && strings.Contains(lit, w)
			}
			if _, ok := namedByAbbreviation[app]; ok {
				if named {
					t.Errorf("%s names itself in its pattern now: drop it from namedByAbbreviation", app)
				}
				continue
			}
			if !named {
				t.Errorf("%s: the %s pattern %q names another product, whose version it gives to %s", app, header, pattern, app)
			}
		}
	}
	if checked < 50 {
		t.Errorf("only %d generic header patterns with a version were read", checked)
	}
	w, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for app, header := range namedByAbbreviation {
		got := w.Fingerprint(map[string][]string{"Server": {header}, "X-Powered-By": {header}, "Via": {header}}, nil)
		found := false
		for name := range got {
			found = found || name == app || strings.HasPrefix(name, app+":")
		}
		if !found {
			t.Errorf("%s: %q is not named by the header that is its recorded example: %v", app, header, got)
		}
	}
}
