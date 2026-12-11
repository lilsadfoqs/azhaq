package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A provider's page is reported when DNS says the name is on that provider: the
// run asks the name's front page and its CNAME, and a page that counts only
// beside a CNAME (or only with a status or a header) is judged with both.
func TestRunReportsAProviderPageBesideItsCNAME(t *testing.T) {
	t.Chdir(t.TempDir())
	type page struct {
		status int
		ctype  string
		body   string
	}
	const (
		bitbucket   = `Repository not found`
		gohire      = `<p>You may have followed an invalid link or the job you are looking for has been archived.</p>`
		announcekit = `<h1>Error 404 - AnnounceKit</h1>`
	)
	pages := map[string]page{
		"bb":        {404, "text/plain", bitbucket},
		"bbhtml":    {404, "text/html", bitbucket},
		"hire":      {404, "text/html", gohire},
		"hire200":   {200, "text/html", gohire},
		"ak":        {404, "text/html", announcekit},
		"nocname":   {404, "text/plain", bitbucket}, // the page, and no CNAME at all
		"elsewhere": {404, "text/plain", bitbucket}, // the page, and a CNAME to a host that is not Bitbucket's
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		p, ok := pages[strings.TrimSuffix(host, ".lab.zz")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", p.ctype)
		w.WriteHeader(p.status)
		_, _ = w.Write([]byte(p.body))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	lab := startLab(t)
	addLabNames(t, map[string][]string{
		"bb.lab.zz.":             {"CNAME team.bitbucket.io."},
		"bbhtml.lab.zz.":         {"CNAME team.bitbucket.io."},
		"hire.lab.zz.":           {"CNAME custom.gohire.io."},
		"hire200.lab.zz.":        {"CNAME custom.gohire.io."},
		"ak.lab.zz.":             {"CNAME cname.announcekit.app."},
		"nocname.lab.zz.":        {"A 127.0.0.1"},
		"elsewhere.lab.zz.":      {"CNAME lb.example.net."},
		"team.bitbucket.io.":     {"A 127.0.0.1"},
		"custom.gohire.io.":      {"A 127.0.0.1"},
		"cname.announcekit.app.": {"A 127.0.0.1"},
		"lb.example.net.":        {"A 127.0.0.1"},
	})
	words := writeList(t, "bb", "bbhtml", "hire", "hire200", "ak", "nocname", "elsewhere")
	_, rep, code := runContract(t, "run", "-domain", "lab.zz", "-dns-brute", words, "-sources", "none", "-resolvers", lab.addr,
		"-allow", "lab.zz", "-allow", "127.0.0.1/32", "-ports", port, "-web-ports", port, "-no-paths", "-no-favicon", "-no-tech", "-db", "b.db")
	if code != exitOK && code != exitPartial {
		t.Fatalf("exit %d", code)
	}
	got := map[string]string{}
	for _, tk := range rep.Takeover {
		got[strings.TrimSuffix(tk.Host, ".lab.zz")] = tk.Service + " " + tk.Status
	}
	want := map[string]string{
		"bb":   "Bitbucket verified",   // text/plain: the header its template names
		"hire": "GoHire verified",      // 404: the status its template names
		"ak":   "AnnounceKit verified", // alone, and needs 404: was verified before the status was asked for
	}
	for host, w := range want {
		if got[host] != w {
			t.Errorf("%s: %q, want %q", host, got[host], w)
		}
	}
	for host, g := range got {
		if _, ok := want[host]; !ok {
			t.Errorf("%s: %q reported, want nothing (bbhtml: wrong header; hire200: wrong status; nocname, elsewhere: no CNAME to the provider)", host, g)
		}
	}
	if rep.TakeoverVerified != 3 {
		t.Errorf("summary: %d verified, want 3", rep.TakeoverVerified)
	}
}
