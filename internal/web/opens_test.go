package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

func TestOpens(t *testing.T) {
	html, text := "text/html", "text/plain"
	for _, c := range []struct{ at, kind, body, want string }{
		{"/files/", html, "<html><head><title>Index of /files</title></head>", "directory-listing"},
		{"/files/", html, "<title>Directory: /files/</title>", "directory-listing"},
		{"/files/", html, "<title>Directory Listing For [/files/]</title>", "directory-listing"},
		{"/files/", html, "<title>listing directory /files</title>", "directory-listing"},
		{"/files/", html, `<pre><A HREF="/">[To Parent Directory]</A><br>`, "directory-listing"},
		{"/blog/", html, "<title>Index of our articles</title>", ""},
		{"/id_rsa", text, "-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "private-key"},
		{"/docs/keys", html, "<html><pre>-----BEGIN RSA PRIVATE KEY-----", ""},
		{"/x/.env", text, "# app\nAPP_NAME=shop\nDB_PASSWORD=hunter22\n", "environment-file"},
		{"/note.txt", text, "a=b\nand so on\n", ""},
		{"/x.sql", text, "-- MySQL dump 10.13\n--\n", "database-dump"},
		{"/app/config.yml", text, "db:\n  user: shop\n  password: hunter22\n", "password-in-file"},
		{"/i18n/en.json", "application/json", "{\n \"password\": \"Password\",\n \"secret\": \"Tell us your secret\"\n}", ""},
		{"/i18n/en.js", "text/javascript", "password: 'hunter22'\n", ""},
		{"/api/spec", "application/json", `{"info":{"title":"x"},"openapi":"3.0.1"}`, "api-description"},
		{"/app/health", "application/json", `{"status":"UP"}`, "actuator"},
		{"/order", html, "<b>Fatal error</b>: Uncaught Error in /srv/x.php on line <b>12</b>", "stack-trace"},
		{"/order", html, "at com.shop.A.b(A.java:12)\n\tat com.shop.C.d(C.java:3)", "stack-trace"},
		{"/order", html, "look at com.shop.A.b(A.java:12)", ""},
		{"/logs/app", text, strings.Repeat("2026-01-02 03:04:05 INFO started\n", 3), "log-file"},
		{"/items", "application/json", "{\n\"created\": \"2026-01-02T03:04:05Z\",\n\"changed\": \"2026-01-02T03:04:05Z\",\n\"sold\": \"2026-01-02T03:04:05Z\"\n}\n", ""},
		{"/site-backup.zip", "application/zip", "PK\x03\x04abc", "backup-archive"},
		{"/manual.zip", "application/zip", "PK\x03\x04abc", ""},
	} {
		var b bytes.Buffer
		r := &Run{Sink: NewSink(&b), Prints: prints.Load()}
		u, _ := url.Parse("http://example.com" + c.at)
		r.opens(&Answer{URL: u, Status: 200, Header: http.Header{"Content-Type": {c.kind}}, Type: c.kind, Body: []byte(c.body)})
		got := ""
		for d := json.NewDecoder(&b); ; {
			var f Fact
			if d.Decode(&f) != nil {
				break
			}
			got = strings.TrimSpace(got + " " + f.Rule)
		}
		if got != c.want {
			t.Errorf("%s %q: %q, not %q", c.at, c.body, got, c.want)
		}
	}
}

// Nothing leads to the description of the API nor to the copy.
func TestOpensWithoutALink(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if strings.ContainsAny(q.URL.Path, "\n;") || strings.Contains(strings.ToLower(q.URL.RawQuery), "%3c") { // whatever is asked for with it
			http.Error(w, "Bad Request", 400)
			return
		}
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, "<html>hello")
		case "/swagger/v1/swagger.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"openapi":"3.0.1","paths":{"/orders/{id}/lines":{"get":{"parameters":[{"name":"page","in":"query"}]}}}}`)
		case "/orders/1/lines":
			fmt.Fprint(w, "[]")
		case "/backup.sql.gz":
			w.Header().Set("Content-Type", "application/gzip")
			w.Write([]byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03abc"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Prints: prints.Load(), Guesses: ByPrints(), In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	for _, want := range []string{`/orders/1/lines"`, `"rule":"backup-archive"`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %s", want)
		}
	}
	if i := strings.Index(b.String(), `"status":400`); i >= 0 {
		t.Errorf("a refusal of the query is a route: %s", b.String()[max(0, i-200):i+20])
	}
}
