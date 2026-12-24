package web

import (
	"bytes"
	"encoding/json"
	"net/http"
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
