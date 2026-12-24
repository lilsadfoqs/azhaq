package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestSites(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		switch {
		case q.Host == "www.example.com" && q.TLS == nil:
			http.Redirect(w, q, "https://www.example.com/", 301)
		case q.Host == "app.example.com" && q.URL.Path == "/":
			http.Redirect(w, q, "/login", 302)
		default:
			fmt.Fprintf(w, "<title>%s %s</title>", q.Host, q.URL.Path)
		}
	})
	open, closed := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer open.Close()
	defer closed.Close()
	c := NewClient(4, 0, http.Header{})
	c.HTTP.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, to string) (net.Conn, error) {
		name, port, _ := net.SplitHostPort(to)
		switch {
		case name == "none.example.com", name == "app.example.com" && port == "443":
			return nil, errors.New("refused")
		case port == "443":
			return (&net.Dialer{}).DialContext(ctx, network, closed.Listener.Addr().String())
		}
		return (&net.Dialer{}).DialContext(ctx, network, open.Listener.Addr().String())
	}
	var b bytes.Buffer
	all := Sites(context.Background(), c, []string{"www.example.com", "app.example.com", "none.example.com"}, 1, &b)
	if len(all) != 2 || all[0].URL.String() != "https://www.example.com/" || all[1].URL.String() != "http://app.example.com/" || all[0].Face == all[1].Face {
		t.Errorf("%v", all)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		var f Fact
		if err := json.Unmarshal([]byte(l), &f); err != nil {
			t.Fatal(err)
		}
		got = append(got, f.Kind+" "+f.URL+" "+f.Title+f.Product+" "+f.Version)
	}
	for _, want := range []string{"site https://www.example.com/ www.example.com / ", "site http://app.example.com/  ", "site http://app.example.com/login app.example.com /login "} {
		if !slices.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if i := slices.IndexFunc(got, func(x string) bool {
		return strings.HasPrefix(x, "product https://www.example.com/") && strings.HasSuffix(x, "1.25.3")
	}); i < 0 || strings.Contains(strings.Join(got, " "), "http://www.") {
		t.Errorf("%q", got)
	}
}
