package httpcol

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

// plainAndTLS listens on one port: a ClientHello gets the handshake (when
// tlsAnswers) and a login page, any other first byte gets plain. It returns
// the address, a client that trusts the certificate and the handshakes begun.
func plainAndTLS(t *testing.T, plain string, tlsAnswers bool) (string, *http.Client, *atomic.Int32) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	client := srv.Client()
	srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	hellos := &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				if first[0] != 0x16 {
					_, _ = br.ReadString('\n')
					_, _ = c.Write([]byte(plain))
					return
				}
				hellos.Add(1)
				if !tlsAnswers {
					return
				}
				tc := tls.Server(&peeked{c, br}, &tls.Config{Certificates: srv.TLS.Certificates})
				if tc.Handshake() != nil {
					return
				}
				_, _ = bufio.NewReader(tc).ReadString('\n')
				body := "<title>Login to Webmin</title>"
				_, _ = fmt.Fprintf(tc, "HTTP/1.0 200 OK\r\nServer: MiniServ/2.105\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return ln.Addr().String(), client, hellos
}

func plainPage(status, headers, body string) string {
	return fmt.Sprintf("HTTP/1.0 %s\r\nServer: MiniServ/2.105\r\nContent-Type: text/html\r\n%sContent-Length: %d\r\n\r\n%s", status, headers, len(body), body)
}

// A plain answer that asks for TLS is not the service's page: the port is
// asked once over TLS, by the port scan's rule, and that answer is the row.
// Webmin answers plain HTTP on 10000 with a 200 page that says so (#993).
func TestPlainAnswerThatAsksForTLSIsAskedOverTLS(t *testing.T) {
	sslMode := "<h1>Error - Document follows</h1><pre>This web server is running in SSL mode. Try the URL https://127.0.0.1:10000/ instead.</pre>"
	for _, tc := range []struct {
		name, plain string
		tlsAnswers  bool
		url, title  string
		asked       bool // over TLS; the page it gives is then described with requests of its own
	}{
		{"a page that says so", plainPage("200 Document follows", "", sslMode), true, "https", "Login to Webmin", true},
		{"a 426 that upgrades to TLS", plainPage("426 Upgrade Required", "Upgrade: TLS/1.2, HTTP/1.1\r\n", "upgrade"), true, "https", "Login to Webmin", true},
		{"TLS does not answer: the plain page stays", plainPage("200 Document follows", "", sslMode), false, "http", "", true},
		{"an ordinary page stands", plainPage("200 OK", "", "<title>plain</title>"), true, "http", "plain", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetch.Reset()
			addr, client, hellos := plainAndTLS(t, tc.plain, tc.tlsAnswers)
			o := runSeed(New(client), "http://"+addr+"/", "https")
			if o.err != nil || len(o.kinds) == 0 {
				t.Fatalf("err %v observations %v", o.err, o.kinds)
			}
			var row struct {
				URL    string `json:"url"`
				Status int    `json:"status"`
				Title  string `json:"title"`
			}
			_ = json.Unmarshal(o.last.Payload, &row)
			if want := tc.url + "://" + addr + "/"; row.URL != want || row.Title != tc.title {
				t.Errorf("row %+v, want url %s title %q", row, want, tc.title)
			}
			if n := hellos.Load(); (n > 0) != tc.asked {
				t.Errorf("%d TLS handshakes begun, asked over TLS should be %v", n, tc.asked)
			}
		})
	}
}
