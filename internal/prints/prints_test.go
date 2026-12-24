package prints

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func has(got []Found, product, version string) bool {
	for _, f := range got {
		if f.Product == product && f.Version == version {
			return true
		}
	}
	return false
}

func TestRead(t *testing.T) {
	s := Load()
	page := Answer{Path: "/", Status: 200, Header: http.Header{"Content-Type": {"text/html"}, "Server": {"Apache/2.4.10 (Debian)"}, "X-Powered-By": {"PHP/5.6.23"}, "Set-Cookie": {"JSESSIONID=1; Path=/"}},
		Body: []byte(`<html><head><meta name="generator" content="WordPress 4.6" /><script src="/js/jquery-1.12.4.min.js"></script></head></html>`)}
	got := s.Read(page)
	for p, v := range map[string]string{"Apache HTTP Server": "2.4.10", "PHP": "5.6.23", "WordPress": "4.6", "jQuery": "1.12.4", "Java": ""} {
		if !has(got, p, v) {
			t.Errorf("%s %s is not in %v", p, v, got)
		}
	}
	got = s.Read(Answer{Path: "/x", Status: 200, Header: http.Header{"Server": {"WSGIServer/0.2 CPython/3.7.3"}}})
	if !has(got, "WSGIServer", "0.2") || !has(got, "CPython", "3.7.3") {
		t.Errorf("%v", got)
	}
	got = s.Read(Answer{Path: "/x", Status: 200, Header: http.Header{"Server": {"Jetty(9.4.28.v20200408)"}, "X-Influxdb-Version": {"1.6.6"}}})
	if !has(got, "Jetty", "9.4.28.v20200408") || !has(got, "Influxdb", "1.6.6") {
		t.Errorf("%v", got)
	}
	got = s.Read(Answer{Path: "/x", Status: 200, Header: http.Header{"Server": {"MiniServ/1.910"}}})
	if !has(got, "MiniServ", "1.910") || !has(got, "Webmin", "1.910") || has(got, "HTTP", "1.910") {
		t.Errorf("%v", got)
	}
	got = s.Read(Answer{Path: "*", Status: 404, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(`<h1>HTTP Status 404</h1><h3>Apache Tomcat/8.0.43</h3>`)})
	if !has(got, "Tomcat", "8.0.43") {
		t.Errorf("%v", got)
	}
	if got := s.Read(Answer{Path: "/", Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<html><body>hello</body></html>")}); len(got) != 0 {
		t.Errorf("a plain page is taken for %v", got)
	}
}

// Every rule in the data can be read, and none panics.
func TestData(t *testing.T) {
	s, n, bad := Load(), 0, 0
	seen := map[*template]bool{}
	for _, ts := range s.at {
		for _, x := range ts {
			if !seen[x] {
				seen[x] = true
				n++
				if !x.ready() {
					bad++
				}
			}
		}
	}
	if n < 2000 || bad > n/50 || len(s.techs) < 5000 {
		t.Errorf("%d templates, %d cannot be read, %d technologies", n, bad, len(s.techs))
	}
	begin := time.Now()
	for _, p := range s.Paths() {
		s.Read(Answer{Path: p, Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<title>x</title>")})
	}
	t.Logf("%d templates, %d not read, %d addresses, %s an answer", n, bad, len(s.Paths()), time.Since(begin)/time.Duration(len(s.Paths())))
}

func TestExpr(t *testing.T) {
	a := &Answer{Path: "/", Status: 200, Header: http.Header{"Server": {"Kestrel"}}, Body: []byte("<title>Hello You</title> it's")}
	for x, want := range map[string]bool{
		`status_code == 200 && contains(tolower(body), "hello")`:                true,
		`!contains(body, "Hello") || contains_all(header, "Server", "Kestrel")`: true,
		`contains_any(body, "a1", "b2")`:                                        false,
		`contains(body, 'it\'s') && title == "Hello You"`:                       true,
		`regex("(?i)hello\\s+you", body)`:                                       true,
		`(len(body) > 1000 || status_code != 200)`:                              false,
		`mmh3("hello") == "613153351" && base64_py("a") == "YQ==\n"`:            true,
		`md5("a") == "0cc175b9c0f1b6a831c399e269772661" && server == "Kestrel"`: true,
	} {
		n, err := parseExpr(x)
		if err != nil || truth(n.eval(a, header(a.Header))) != want {
			t.Errorf("%s: %v, %v", x, truth(n.eval(a, header(a.Header))), err)
		}
	}
	for _, x := range []string{`contains(body, "a"`, `== 3`, `body &&`, `a $ b`} {
		if _, err := parseExpr(x); err == nil {
			t.Errorf("%s was read", x)
		}
	}
}

func TestVoice(t *testing.T) {
	s, bad, all := Load(), 0, 0
	for _, c := range [][4]string{
		{"ssh", "OpenSSH_7.9p1 Debian-10+deb10u2", "OpenSSH", "7.9p1"},
		{"ftp", "ProFTPD 1.3.5 Server (Debian) [::ffff:192.0.2.1]", "ProFTPD", "1.3.5"},
		{"mysql", "5.7.44", "MySQL", "5.7.44"},
		{"dns", "9.10.3-P4-Debian", "BIND", "9.10.3-P4"},
	} {
		if got := s.Voice(c[0], c[1]); !has(got, c[2], c[3]) {
			t.Errorf("%v: %v", c, got)
		}
	}
	for k, vs := range s.voices {
		s.Voice(k, "\x00")
		for _, v := range vs {
			if all++; v.re == nil {
				bad++
			}
		}
	}
	if all < 2000 || bad > all/50 {
		t.Errorf("%d of %d cannot be read", bad, all)
	}
	t.Logf("%d voices, %d cannot be read", all, bad)
}

// What an answer says of itself is read without knowing the product.
func TestOwnWords(t *testing.T) {
	for _, c := range []struct{ header, value, body, product, version string }{
		{"X-Shelfwise", "2.4.1", "", "Shelfwise", "2.4.1"},
		{"X-Shelfwise-Version", "2.4", "", "Shelfwise", "2.4"},
		{"Shelfwise-Version", "v2.4.0", "", "Shelfwise", "2.4.0"},
		{"X-Made-With", "Shelfwise/3.1.2", "", "Shelfwise", "3.1.2"},
		{"Content-Type", "text/html", "<title>Shelfwise 3.1.2 - Sign in</title>", "Shelfwise", "3.1.2"},
		{"Content-Type", "text/html", "<title>Shelfwise Server v3.1</title>", "Shelfwise Server", "3.1"},
		{"Content-Type", "application/json", `{"name":"shelfwise","version":"3.1.2-rc1"}`, "shelfwise", "3.1.2-rc1"},
		{"Content-Type", "text/html", "<title>Section 1.10.32 of a long text</title>", "", ""},
		{"Content-Type", "text/html", "<title>Files in /lib/boots-4.1/</title>", "", ""},
		{"X-Powered-By", "Shelfwise/Some Maker Corporation/1.8", "", "Shelfwise", "1.8"},
		{"X-Powered-By", "Servlet/3.0 (Shelfwise Server Open Source Edition  4.1  Java/1.8)", "", "Shelfwise", "4.1"},
		{"X-Powered-By", "Servlet 2.4; Shelfwise-4.0.3SP1 (build: date=200510231054)", "", "Shelfwise", "4.0.3SP1"},
		{"Server", "Shelfwise 3.1.2", "", "Shelfwise", "3.1.2"},
		{"X-Version", "1.2.3", "", "", ""},
		{"X-Runtime", "0.012", "", "", ""},
		{"X-Backend-Server", "10.1.2.3", "", "", ""},
		{"X-Node", "10.1.2.3", "", "", ""},
		{"X-Request-Id", "1.2.3", "", "", ""},
		{"Access-Control-Allow-Origin", "Shelfwise/3.1.2", "", "", ""},
	} {
		got := Load().Read(Answer{Path: "/", Status: 200, Header: http.Header{c.header: {c.value}}, Body: []byte(c.body)})
		if c.product == "" && len(got) > 0 || c.product != "" && !has(got, c.product, c.version) {
			t.Errorf("%s: %s %s: %+v", c.header, c.value, c.body, got)
		}
	}
}

func TestCopies(t *testing.T) {
	s := Load()
	for host, want := range map[string]map[string]bool{
		"www.example.com": {"example.com.zip": true, "www.example.com.tar.gz": true, "example.sql.gz": true, "wp-config.php.bak": true},
		"example.com":     {"example.com.zip": true, "example.zip": true},
		"127.0.0.1":       {"127.0.0.1.zip": false, "127.zip": false, "backup.zip": true},
	} {
		got := s.Copies(host)
		for name, in := range want {
			if slices.Contains(got, name) != in {
				t.Errorf("%s: %s is in: %v, want %v", host, name, !in, in)
			}
		}
		for _, c := range got {
			if c == "" || strings.Contains(c, "{{") {
				t.Errorf("%s: %q", host, c)
			}
		}
	}
	if p := s.OpenPaths(); !slices.Contains(p, "/v2/api-docs") || !slices.Contains(p, "/swagger/v1/swagger.json") {
		t.Error("the usual places of a description of an API are not asked for")
	}
}
