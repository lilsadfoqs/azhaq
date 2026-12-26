package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

func TestNewBack(t *testing.T) {
	for s, ok := range map[string]bool{"192.0.2.1": true, "a.example.com": true, "192.0.2.1:4000-4999": true, "192.0.2.1:4000": false, "": false, "a:9-3": false, "http://a": false, "a:0-7": false, "a:1-70000": false} {
		if _, err := NewBack(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// A page that fetches what it is told to is a hole; one that only names it, or
// fetches one time and no more, is not.
func TestCalledBack(t *testing.T) {
	var probes []*prints.Probe
	for _, p := range prints.Probes() {
		if p.ID == "CVE-2023-48023" || p.ID == "CVE-2018-1000600" {
			probes = append(probes, p)
		}
	}
	if len(probes) != 2 {
		t.Fatal(len(probes), "probes")
	}
	find := func(back bool, fetch func(string, http.ResponseWriter)) (out []Fact, asked int64) {
		var n atomic.Int64
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if to := q.URL.Query().Get("url"); q.URL.Path == "/log_proxy" && to != "" {
				n.Add(1)
				fetch(to, w)
				return
			}
			w.WriteHeader(404)
		}))
		defer s.Close()
		u, _ := url.Parse(s.URL + "/")
		var b bytes.Buffer
		r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Probes: probes, In: func(x *url.URL) bool { return x.Host == u.Host }}
		if back {
			r.Back, _ = NewBack("127.0.0.1")
		}
		r.Do(context.Background(), u)
		for d := json.NewDecoder(&b); ; {
			var f Fact
			if d.Decode(&f) != nil {
				return out, n.Load()
			}
			if f.Kind == "hole" {
				out = append(out, f)
			}
		}
	}
	get := func(to string, w io.Writer) {
		c := http.Client{Timeout: 3 * time.Second}
		if a, err := c.Get(to); err == nil {
			io.Copy(w, a.Body)
			a.Body.Close()
		}
	}
	var got []Fact
	for range 3 { // a machine that is busy may call too late
		if got, _ = find(true, func(to string, w http.ResponseWriter) { get(to, w) }); len(got) > 0 {
			break
		}
	}
	if len(got) != 1 || got[0].Rule != "CVE-2023-48023" || got[0].Caller != "127.0.0.1" || !strings.HasPrefix(got[0].Check, "nc -lvk ") {
		t.Errorf("%+v", got)
	}
	got, _ = find(true, func(to string, w http.ResponseWriter) { io.WriteString(w, "<h1> Interactsh Server </h1> "+to) })
	if len(got) > 0 {
		t.Errorf("nobody called: %+v", got)
	}
	var once atomic.Bool
	got, _ = find(true, func(to string, w http.ResponseWriter) {
		if once.CompareAndSwap(false, true) {
			get(to, w)
		}
	})
	if len(got) > 0 {
		t.Errorf("called one time: %+v", got)
	}
	if got, n := find(false, func(to string, w http.ResponseWriter) { get(to, w) }); len(got) > 0 || n > 0 {
		t.Errorf("sent %d without an address to call, %+v", n, got)
	}
}
