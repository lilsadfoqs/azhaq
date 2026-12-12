package portscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

func TestGreetingProduct(t *testing.T) {
	mysql := func(v string) []byte {
		body := append([]byte{10}, v...)
		body = append(body, 0, 1, 0, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 0)
		return append([]byte{byte(len(body)), 0, 0, 0}, body...)
	}
	tests := []struct {
		raw                       string
		service, product, version string
	}{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n", "ssh", "OpenSSH", "9.6p1"},
		{"SSH-2.0-dropbear_2022.83\r\n", "ssh", "dropbear", "2022.83"},
		{"SSH-2.0-libssh-0.9.6\r\n", "ssh", "libssh", "0.9.6"},
		{"SSH-2.0-Go\r\n", "ssh", "Go", ""},
		{"220 (vsFTPd 3.0.5)\r\n", "", "vsftpd", "3.0.5"},
		{"220 ProFTPD 1.3.8 Server (Debian) [::ffff:10.0.0.1]\r\n", "", "ProFTPD", "1.3.8"},
		{"220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n", "", "Pure-FTPd", ""},
		{"220-FileZilla Server 1.8.0\r\n", "", "FileZilla Server", "1.8.0"},
		{"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", "", "Postfix", ""},
		{"220 mx.example.com ESMTP Exim 4.96 Tue, 28 Oct 2026 10:00:00 +0000\r\n", "", "Exim", "4.96"},
		{"220 host ESMTP Sendmail 8.15.2/8.15.2; Tue, 28 Oct 2026\r\n", "", "Sendmail", "8.15.2"},
		{"+OK Dovecot (Ubuntu) ready.\r\n", "", "Dovecot", ""},
		{"+OK Dovecot 2.3.21 ready.\r\n", "", "Dovecot", "2.3.21"},
		{"* OK [CAPABILITY IMAP4rev1 LITERAL+] Dovecot (Debian) ready.\r\n", "", "Dovecot", ""},
		{"* OK mail Cyrus IMAP 3.4.1 server ready\r\n", "", "Cyrus", "3.4.1"},
		{string(mysql("8.0.35-0ubuntu0.22.04.1")), "mysql", "MySQL", "8.0.35"},
		{string(mysql("5.5.5-10.11.6-MariaDB-0+deb12u1")), "mysql", "MariaDB", "10.11.6"},
		// MailEnable states "Version: " and then a number cut by dashes: "0-3.13-" (exploit-db.com/raw/5235,
		// MailEnable 3.13), "3.13- ready", "1.54-- ready" and "0--6.83 ready" are the shapes of
		// nmap-service-probes (nmap/nmap, lines for MailEnable smtpd, read 2026-12-12).
		{"220 test.local ESMTP MailEnable Service, Version: 0-3.13- ready at 03/12/08 10:00:00\r\n", "", "MailEnable smtpd", "3.13"},
		{"220 host ESMTP MailEnable Service, Version: 3.13- ready at 03/12/08 10:00:00\r\n", "", "MailEnable smtpd", "3.13"},
		{"220 host ESMTP Mail Enable SMTP Service, Version: 1.54-- ready at 03/12/08 10:00:00\r\n", "", "MailEnable smtpd", "1.54"},
		{"220 host ESMTP MailEnable Service, Version: 0--6.83 ready at 03/12/08 10:00:00\r\n", "", "MailEnable smtpd", "6.83"},
		// Greetings of mapped products that state no release; the map's header says so for each.
		// Cerberus: nmap-service-probes (Home Edition, edition and no number). NcFTPd: the
		// greeting of banner_parity_test.go. Mailpit: its smtpd.go writes
		// "220 %s %s ESMTP Service ready" with the host name and "Mailpit"
		// (github.com/axllent/mailpit, internal/smtpd/smtpd.go). Courier: the greeting names the
		// copyright years of the package (nmap-service-probes).
		{"220-Cerberus FTP Server - Home Edition\r\n220-This is the UNLICENSED Home Edition and may be used for home, personal use only\r\n220-Welcome to Cerberus FTP Server\r\n220 Created by Cerberus, LLC\r\n", "", "Cerberus ftpd", ""},
		{"220 mypc NcFTPd Server (licensed copy) ready.\r\n", "", "NcFTPd", ""},
		{"220 mail.example.com Mailpit ESMTP Service ready\r\n", "", "Mailpit", ""},
		{"* OK [CAPABILITY IMAP4rev1 UIDPLUS CHILDREN NAMESPACE THREAD=ORDEREDSUBJECT THREAD=REFERENCES SORT QUOTA IDLE ACL ACL2=UNION] Courier-IMAP ready. Copyright 1998-2008 Double Precision, Inc.  See COPYING for distribution information.\r\n", "", "Courier", ""},
		{"220 smtp.example.com ESMTP ready\r\n", "", "", ""},
		{"hello\r\n", "", "", ""},
	}
	for _, tt := range tests {
		service, product, version := greetingProduct([]byte(tt.raw), printable([]byte(tt.raw)))
		if service != tt.service || product != tt.product || version != tt.version {
			t.Errorf("%q: got %q %q %q, want %q %q %q", tt.raw, service, product, version, tt.service, tt.product, tt.version)
		}
	}
}

func TestHeadProduct(t *testing.T) {
	head := func(lines ...string) []byte {
		return []byte("HTTP/1.1 200 OK\r\n" + strings.Join(lines, "\r\n") + "\r\n\r\n")
	}
	tests := []struct {
		name             string
		head             []byte
		product, version string
	}{
		{"werkzeug", head("Server: Werkzeug/2.2.3 Python/3.11.15"), "Werkzeug", "2.2.3"},
		{"apache", head("Server: Apache/2.4.25 (Debian)"), "Apache httpd", "2.4.25"},
		{"nginx", head("Server: nginx/1.25.3"), "nginx", "1.25.3"},
		{"nginx bare", head("Server: nginx"), "nginx", ""},
		{"iis", head("Server: Microsoft-IIS/10.0"), "Microsoft IIS httpd", "10.0"},
		{"jetty", head("Server: Jetty(9.4.51.v20230217)"), "Jetty", "9.4.51.v20230217"},
		{"cups", head("Server: CUPS/2.4 IPP/2.1"), "CUPS", "2.4"},
		{"express", head("X-Powered-By: Express", "Content-Type: text/html"), "Express", ""},
		{"php behind a server", head("Server: Apache/2.4.57", "X-Powered-By: PHP/8.2.12"), "Apache httpd", "2.4.57"},
		{"php alone", head("X-Powered-By: PHP/8.2.12"), "PHP", "8.2.12"},
		{"elasticsearch", head("X-Elastic-Product: Elasticsearch"), "Elasticsearch", ""},
		{"not a product", head("Server: (none)"), "", ""},
		{"no header", head("Content-Type: text/html"), "", ""},
	}
	for _, tt := range tests {
		h, ok := parseHead(tt.head)
		if !ok {
			t.Fatalf("%s: not an HTTP head", tt.name)
		}
		if p, v := headProduct(h); p != tt.product || v != tt.version {
			t.Errorf("%s: got %q %q, want %q %q", tt.name, p, v, tt.product, tt.version)
		}
	}
	if _, ok := parseHead([]byte("-ERR unknown")); ok {
		t.Error("a RESP error parsed as HTTP")
	}
}

func TestBodyProduct(t *testing.T) {
	tests := []struct {
		body             string
		product, version string
	}{
		{"Ollama is running", "Ollama", ""},
		{"Ollama is running\n", "Ollama", ""},
		{`{"name":"n1","cluster_name":"docker-cluster","version":{"number":"8.11.1","build_flavor":"default","lucene_version":"9.8.0"},"tagline":"You Know, for Search"}`, "Elasticsearch", "8.11.1"},
		{`{"name":"n","version":{"distribution":"opensearch","number":"2.11.0","lucene_version":"9.7.0"},"tagline":"The OpenSearch Project: https://opensearch.org/"}`, "OpenSearch", "2.11.0"},
		{`{"version":{"number":"1.2.3"}}`, "", ""}, // someone's API, not Elasticsearch
		{"<html></html>", "", ""},
	}
	for _, tt := range tests {
		if p, v := bodyProduct([]byte(tt.body)); p != tt.product || v != tt.version {
			t.Errorf("%.40q: got %q %q, want %q %q", tt.body, p, v, tt.product, tt.version)
		}
	}
}

func TestMongoHello(t *testing.T) {
	// {ismaster: true, maxWireVersion: 21, ok: 1.0} in an OP_MSG.
	doc := []byte{0, 0, 0, 0}
	doc = append(doc, 0x08)
	doc = append(doc, "ismaster\x00"...)
	doc = append(doc, 1, 0x10)
	doc = append(doc, "maxWireVersion\x00"...)
	doc = append(doc, 21, 0, 0, 0, 0x01)
	doc = append(doc, "ok\x00"...)
	doc = append(doc, make([]byte, 8)...)
	doc = append(doc, 0)
	binary.LittleEndian.PutUint32(doc, uint32(len(doc)))
	msg := make([]byte, 16)
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(append(msg, 0, 0, 0, 0, 0), doc...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))

	if v, ok := mongoHello(msg); !ok || v != "7.0" {
		t.Fatalf("got %q %v", v, ok)
	}
	if _, ok := mongoHello([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")); ok {
		t.Fatal("an HTTP answer taken for MongoDB's")
	}
	req := mongoIsMaster()
	if len(req) != 55 || binary.LittleEndian.Uint32(req) != 55 {
		t.Fatalf("isMaster message is %d bytes", len(req))
	}
}

// listen serves each connection with fn, on a free port of 127.0.0.1.
func listen(t *testing.T, fn func(c net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); fn(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func scanOne(t *testing.T, port int) Open {
	t.Helper()
	s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second}
	r, err := s.ScanEach(context.Background(), "localhost", "127.0.0.1", []int{port})
	if err != nil || len(r.Open) != 1 {
		t.Fatalf("scan: %v %+v", err, r)
	}
	return r.Open[0]
}

func TestScanNamesProducts(t *testing.T) {
	ssh := listen(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n")) })
	my := listen(t, func(c net.Conn) {
		body := append([]byte{10}, "8.0.35\x00"...)
		body = append(body, 1, 0, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 0)
		c.Write(append([]byte{byte(len(body)), 0, 0, 0}, body...))
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Werkzeug/2.2.3 Python/3.11")
		w.Write([]byte("hi"))
	}))
	defer srv.Close()
	express := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		w.Write([]byte("hi"))
	}))
	defer express.Close()
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }

	if o := scanOne(t, ssh); o.Service != "ssh" || o.Product != "OpenSSH" || o.Version != "9.6p1" || o.Extra != "Ubuntu-3ubuntu13.20; protocol 2.0" {
		t.Errorf("ssh: %+v", o)
	}
	if o := scanOne(t, my); o.Service != "mysql" || o.Product != "MySQL" || o.Version != "8.0.35" || o.Banner != "8.0.35" {
		t.Errorf("mysql: %+v", o)
	}
	if o := scanOne(t, port(srv)); o.Service != "http" || o.Product != "Werkzeug" || o.Version != "2.2.3" || o.Extra != "Python/3.11" || o.Banner != "Werkzeug/2.2.3 Python/3.11" {
		t.Errorf("werkzeug: %+v", o)
	}
	if o := scanOne(t, port(express)); o.Service != "http" || o.Product != "Express" || o.Version != "" {
		t.Errorf("express: %+v", o)
	}
}

// A Server header says more than its product and version: the rest is kept
// as extrainfo, and the raw header stays the banner. Nothing is said that
// the header did not.
func TestServerHeaderExtra(t *testing.T) {
	for _, tt := range []struct{ server, extra string }{
		{"Werkzeug/2.2.3 Python/3.11.15", "Python/3.11.15"},
		{"Apache/2.4.7 (Ubuntu)", "(Ubuntu)"},
		{"nginx/1.25.3", ""},
		{"nginx", ""},
	} {
		h := httpHead{server: tt.server}
		if got := headExtra(h); got != tt.extra {
			t.Errorf("%q: extra %q, want %q", tt.server, got, tt.extra)
		}
	}
	if got := headExtra(httpHead{server: "(none)", powered: "PHP/8.2.12 (cli)"}); got != "(cli)" {
		t.Errorf("X-Powered-By: extra %q", got)
	}
	if got := headExtra(httpHead{elastic: "Elasticsearch", server: "x/1 y"}); got != "" {
		t.Errorf("elasticsearch header: extra %q", got)
	}
}

// The Nping echo server speaks first with a binary handshake; it is named
// from it on any port, and the first bytes stay as the banner.
func TestNpingEchoGreeting(t *testing.T) {
	raw := fixture(t, "nping")
	port := listen(t, func(c net.Conn) { c.Write(raw) })
	o := scanOne(t, port)
	if o.Service != "nping-echo" || o.Product != "Nping echo" || o.Version != "" || !strings.HasPrefix(o.Banner, "(binary) 01010018") {
		t.Errorf("nping: %+v", o)
	}
}

// Elasticsearch and Ollama say what they are in the body of GET /: a
// second request, counted and recorded like a connect.
func TestScanReadsTheBodyWhenTheHeadsSayNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(l)
	defer ledger.Use(nil)

	es := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.Write([]byte(`{"version":{"number":"8.11.1","lucene_version":"9.8.0"},"tagline":"You Know, for Search"}`))
	}))
	defer es.Close()
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("Ollama is running"))
	}))
	defer ollama.Close()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>"))
	}))
	defer page.Close()
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }

	var takes atomic.Int32
	s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second, Take: func() error { takes.Add(1); return nil }}
	r, err := s.ScanEach(context.Background(), "localhost", "127.0.0.1", []int{port(es), port(ollama), port(page)})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]Open{}
	for _, o := range r.Open {
		got[o.Port] = o
	}
	if o := got[port(es)]; o.Service != "http" || o.Product != "Elasticsearch" || o.Version != "8.11.1" {
		t.Errorf("elasticsearch: %+v", o)
	}
	if o := got[port(ollama)]; o.Service != "http" || o.Product != "Ollama" {
		t.Errorf("ollama: %+v", o)
	}
	if o := got[port(page)]; o.Product != "" || o.Title != "" {
		t.Errorf("a page named a product or a title: %+v", o)
	}
	l.Close()
	n, probes := 0, 0
	ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == ledger.KindProbe {
			probes++ // bytes written on a connection that has its own line
		} else {
			n++
		}
		return nil
	})
	// Three connects and a GET for each of the JSON, plain-text and HTML
	// answers; the three HEADs and the three GETs are probe lines.
	if want := 3 + 3; n != want || int(takes.Load()) != want || probes != 6 {
		t.Errorf("%d ledger entries, %d takes, %d probes, want %d, %d, 6", n, takes.Load(), probes, want, want)
	}
}

// An HTML page whose head names no product is asked for its title (and
// generator); one whose head names a product is not asked at all.
func TestScanReadsTheTitleOfAnUnnamedPage(t *testing.T) {
	var gets atomic.Int32
	count := func(r *http.Request) {
		if r.Method == http.MethodGet {
			gets.Add(1)
		}
	}
	juice := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<html><head><TITLE> OWASP &amp; Juice  \n Shop </TITLE><meta content=\"WordPress 6.4.2\" name=\"generator\"></head><body></body></html>"))
	}))
	defer juice.Close()
	named := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r)
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<title>Welcome</title>"))
	}))
	defer named.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r)
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><head><title>Flask app</title><meta name='generator' content='Hugo'></head>"))
	}))
	defer plain.Close()
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }

	if o := scanOne(t, port(juice)); o.Service != "http" || o.Title != "OWASP & Juice Shop" || o.Product != "WordPress" || o.Version != "6.4.2" {
		t.Errorf("unnamed page: %+v", o)
	}
	if gets.Load() != 1 {
		t.Errorf("%d GETs for the unnamed page, want 1", gets.Load())
	}
	gets.Store(0)
	if o := scanOne(t, port(named)); o.Product != "nginx" || o.Version != "1.25.3" || o.Title != "" || gets.Load() != 0 {
		t.Errorf("named page: %+v, %d GETs", o, gets.Load())
	}
	if o := scanOne(t, port(plain)); o.Title != "Flask app" || o.Product != "Hugo" || o.Version != "" {
		t.Errorf("single-quoted generator: %+v", o)
	}
}

func TestPageTitleAndGenerator(t *testing.T) {
	long := strings.Repeat("é", 200)
	if got := pageTitle([]byte("<title>" + long + "</title>")); len([]rune(got)) != 120 {
		t.Errorf("long title: %d runes", len([]rune(got)))
	}
	if got := pageTitle([]byte("<p>no title</p>")); got != "" {
		t.Errorf("no title: %q", got)
	}
	for in, want := range map[string][2]string{
		`<meta name="Generator" content="Drupal 10 (https://www.drupal.org)">`: {"Drupal", "10"},
		`<meta content="Jekyll v4.3.2" name=generator>`:                        {"Jekyll", "4.3.2"},
		`<meta name="generator" content="Next.js">`:                            {"Next.js", ""},
		`<meta name="description" content="WordPress 1.0">`:                    {"", ""},
		`<meta name="generator" content="<script>alert(1)</script>">`:          {"", ""},
	} {
		if p, v := generatorProduct([]byte(in)); p != want[0] || v != want[1] {
			t.Errorf("%s: %q %q, want %q", in, p, v, want)
		}
	}
}

// Redis answers the HTTP HEAD with an error of its own, PostgreSQL with a
// complaint about the protocol: neither needs another request.
func TestScanFindsRedisAndPostgresOnOtherPorts(t *testing.T) {
	redis := listen(t, func(c net.Conn) {
		c.Read(make([]byte, 512))
		c.Write([]byte("-ERR unknown command `HEAD`, with args beginning with: `/`, `HTTP/1.0`,\r\n"))
	})
	pg := listen(t, func(c net.Conn) {
		buf := make([]byte, 512)
		c.Read(buf)
		msg := "Munsupported frontend protocol 18245.12079: server supports 3.0 to 3.0\x00"
		c.Write(append([]byte("E\x00\x00\x00\x50SFATAL\x00"), msg...))
	})
	if o := scanOne(t, redis); o.Service != "redis" || o.Product != "Redis" {
		t.Errorf("redis: %+v", o)
	}
	if o := scanOne(t, pg); o.Service != "postgresql" || o.Product != "PostgreSQL" {
		t.Errorf("postgres: %+v", o)
	}
}

// A node of Elasticsearch 7.x or later answers the transport ping, "ES" and
// a length of -1, with itself; a port that only echoes what it is sent, or
// answers with anything else, is not the transport.
func TestScanFindsElasticsearchTransport(t *testing.T) {
	node := listen(t, func(c net.Conn) {
		buf := make([]byte, 6)
		if _, err := io.ReadFull(c, buf); err == nil && bytes.Equal(buf, []byte("ES\xff\xff\xff\xff")) {
			c.Write(buf)
		}
	})
	if o := scanOne(t, node); o.Service != "elasticsearch-transport" || o.Product != "Elasticsearch" {
		t.Errorf("transport: %+v", o)
	}
	other := listen(t, func(c net.Conn) {
		buf := make([]byte, 6)
		if n, _ := io.ReadFull(c, buf); n == 6 {
			c.Write([]byte("ES\x00\x00\x00\x10"))
		}
	})
	if o := scanOne(t, other); o.Service == "elasticsearch-transport" {
		t.Errorf("another answer taken for the transport: %+v", o)
	}
	var o Open
	if esRead([]byte("ES\xff\xff\xff"), &o) || esRead([]byte("HTTP/1.1 400"), &o) {
		t.Error("a short or foreign answer read as the transport")
	}
	if g := guess(9300, ""); g != "elasticsearch-transport?" {
		t.Errorf("a silent 9300 is guessed %q", g)
	}
}

func TestRealmProduct(t *testing.T) {
	for realm, want := range map[string]string{
		"ActiveMQRealm":       "ActiveMQ",
		"RabbitMQ Management": "RabbitMQ",
		"Artifactory Realm":   "Artifactory",
		"Grafana":             "Grafana", // a title rule read as a realm
		"Restricted":          "",
		"Please log in":       "",
		"admin area ActiveMQ": "", // whole string, as a title is matched
	} {
		if got := RealmProduct(realm); got != want {
			t.Errorf("%q: %q, want %q", realm, got, want)
		}
	}
}

// A Server token with words in its name is that product, not its first word
// (#518): "Apache Traffic Server" is not the HTTP server.
func TestServerProductKeepsTheWholeName(t *testing.T) {
	for in, want := range map[string][2]string{
		"Apache/2.4.49 (Unix)":           {"Apache httpd", "2.4.49"},
		"Apache httpd 2.4.1":             {"Apache httpd", "2.4.1"},
		"Apache-Coyote/1.1":              {"Apache Tomcat/Coyote JSP engine", "1.1"},
		"Apache Tomcat/9.0.50":           {"Apache Tomcat", "9.0.50"},
		"Apache Traffic Server/9.1.0":    {"Apache Traffic Server", "9.1.0"},
		"Apache Traffic Server":          {"Apache Traffic Server", ""},
		"Jetty(9.4.51.v20230217)":        {"Jetty", "9.4.51.v20230217"},
		"Werkzeug/2.2.3 Python/3.11":     {"Werkzeug", "2.2.3"},
		"Sun Java System Web Server 7.0": {"Sun", ""},
	} {
		if p, v := serverProduct(in); [2]string{p, v} != want {
			t.Errorf("serverProduct(%q) = %q, %q; want %q", in, p, v, want)
		}
	}
}
