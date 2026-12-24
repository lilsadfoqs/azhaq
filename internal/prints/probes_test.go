package prints

import (
	"net/http"
	"strings"
	"testing"
)

func TestProbeData(t *testing.T) {
	bad, all := 0, Probes()
	for _, p := range all {
		if !p.ready() {
			bad++
			if bad < 5 {
				t.Logf("%s is not read", p.ID)
			}
		}
		if p.ID == "" || p.Name == "" || len(p.Blocks) == 0 {
			t.Errorf("%q has no name or nothing to ask", p.ID)
		}
	}
	if len(all) < 3000 || bad > len(all)/100 {
		t.Errorf("%d probes, %d not read", len(all), bad)
	}
	quiet := 0
	for _, p := range all {
		if q := p.Quiet(); q != nil {
			quiet++
			for _, b := range q.Blocks {
				for _, s := range b.Steps {
					if s.Method != "GET" && s.Method != "HEAD" && s.Method != "OPTIONS" {
						t.Fatalf("%s sends %s", p.ID, s.Method)
					}
				}
			}
		}
	}
	t.Logf("%d probes, %d not read, %d that only ask", len(all), bad, quiet)
}

func ready(m *matcher, more ...*matcher) template {
	return template{And: true, M: append([]*matcher{m}, more...)}
}

func words(part string, w ...string) *matcher { return &matcher{T: "word", Part: part, words: w} }

func TestProbe(t *testing.T) {
	two := &Probe{All: true, Blocks: []*block{
		{Steps: []Step{{Method: "GET", Path: "/shop/readme.txt"}}, template: template{X: []extractor{{Name: "version", Re: []string{`Stable tag: ([0-9.]+)`}, Group: 1}}}},
		{Steps: []Step{{Method: "GET", Path: "/shop/x?v={{version}}"}}, template: ready(words("", "root:"))},
	}}
	asked := []string{}
	say := func(readme string) func(Step) *Answer {
		return func(s Step) *Answer {
			asked = append(asked, s.Path)
			if strings.HasSuffix(s.Path, ".txt") {
				return &Answer{Status: 200, Header: http.Header{}, Body: []byte(readme)}
			}
			return &Answer{Status: 200, Header: http.Header{}, Body: []byte("root:x:0:0")}
		}
	}
	if s, ok := two.Fits(nil, say("Stable tag: 1.2")); !ok || s.Path != "/shop/x?v=1.2" {
		t.Errorf("%v %v after %v", s, ok, asked)
	}
	if asked = nil; true {
		if _, ok := two.Fits(nil, say("nothing")); ok || len(asked) != 1 {
			t.Errorf("fits without a version, after %v", asked)
		}
	}
	made := func(n int) string { return strings.Repeat("q", n) }
	for from, want := range map[string]string{
		"/shop/x.php?id=1'":             "/qqqqqq/x.php?id=1'",
		"/?id=1'&page_id=2":             "/?qqqqqq=1'&qqqqqqq=2",
		"/..%2f..%2fetc/passwd":         "/..%2f..%2fetc/passwd",
		"/cgi-bin/.%2e/.%2e/etc/passwd": "/qqqqqqq/.%2e/.%2e/etc/passwd",
	} {
		p := &Probe{Blocks: []*block{{Steps: []Step{{Path: from}}}}}
		q, back := p.Elsewhere(made)
		if got := q.Blocks[0].Steps[0].Path; got != want || strings.Count(got, "q") < 12 && back.Replace(got) != from {
			t.Errorf("%s became %s, not %s, and %s again", from, got, want, back.Replace(got))
		}
	}
	for v, want := range map[string]bool{"1.2.3": true, "1.0": true, "2.0": false, "0.9": false, "": false, "trunk": false, "1.9.9-beta1": true} {
		if within(v, []string{">= 1.0, < 2.0"}) != want {
			t.Errorf("%q is not %v", v, want)
		}
	}
}

func TestExprSums(t *testing.T) {
	a := &Answer{Status: 200, Header: http.Header{"X-Two": {"12"}}, Vars: map[string]string{"major": "6.2", "patch": "3"}}
	for x, want := range map[string]bool{
		`to_number(x_two) == to_number("3") * to_number("4")`: true,
		`to_number(x_two) == 5 + 6`:                           false,
		`status_code + 1 == 201 && x_two == "12"`:             true,
		`compare_versions(major + "." + patch, ">= 6.2.3")`:   true,
		`compare_versions(major + "." + patch, "< 6.2.3")`:    false,
	} {
		n, err := parseExpr(x)
		if err != nil {
			t.Errorf("%s: %v", x, err)
		} else if got := truth(n.eval(a, "")); got != want {
			t.Errorf("%s is %v", x, got)
		}
	}
}

func TestProbeOfSeveralAnswers(t *testing.T) {
	n, err := parseExpr(`status_code_1 == 200 && contains(body_1, "one") && contains(body_2, "two") && compare_versions(version, "<= 3.1")`)
	if err != nil {
		t.Fatal(err)
	}
	p := &Probe{Blocks: []*block{{Whole: true, Steps: []Step{{Path: "/1"}, {Path: "/2"}},
		template: template{M: []*matcher{{T: "dsl", exprs: []node{n}}}, X: []extractor{{Name: "version", Re: []string{`v([0-9.]+)`}, Group: 1}}}}}}
	for body, want := range map[string]bool{"one v3.1": true, "one v3.2": false, "none": false} {
		_, ok := p.Fits(nil, func(s Step) *Answer {
			b := body
			if s.Path == "/2" {
				b = "two"
			}
			return &Answer{Status: 200, Header: http.Header{}, Body: []byte(b)}
		})
		if ok != want {
			t.Errorf("%s: %v", body, ok)
		}
	}
}

// One and (two or three): of a group one is enough, and each group has to fit.
func TestProbeGroups(t *testing.T) {
	one := func(path string, or bool) *block {
		return &block{Or: or, Steps: []Step{{Method: "GET", Path: path}}, template: ready(words("", "yes"))}
	}
	p := &Probe{All: true, Blocks: []*block{one("/1", false), one("/2", false), one("/3", true), one("/4", false)}}
	for yes, want := range map[string]bool{"/1 /3 /4": true, "/1 /2 /4": true, "/1 /4": false, "/1 /2 /3": false, "/2 /3 /4": false} {
		if _, ok := p.Fits(nil, func(s Step) *Answer {
			body := "no"
			if strings.Contains(yes, s.Path) {
				body = "yes"
			}
			return &Answer{Status: 200, Header: http.Header{}, Body: []byte(body)}
		}); ok != want {
			t.Errorf("%s: %v", yes, ok)
		}
	}
}
