package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

// A blog in a directory uses one plugin openly and has another that no page
// shows.
func TestPlugins(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/blog/">blog</a>`)
		case "/blog/":
			fmt.Fprint(w, `<html><meta name="generator" content="WordPress 6.1"><link rel="stylesheet" href="/blog/wp-content/plugins/shelf-wise/a.css?ver=1"><script src="/blog/wp-includes/js/x.js"></script>`)
		case "/blog/wp-content/plugins/shelf-wise/readme.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "=== Shelf Wise ===\nStable tag: 2.3.1\n")
		case "/blog/wp-content/plugins/contact-form-7/readme.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "=== Contact Form 7 ===\nStable tag: 5.3.1\n")
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Prints: prints.Load(), In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	var got []string
	hole := false
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			break
		}
		if f.Kind == "product" {
			got = append(got, f.Product+" "+f.Version)
		}
		hole = hole || f.Kind == "hole" && f.Product == "contact-form-7"+prints.Plugin && slices.Contains(f.CVE, "CVE-2020-35489")
	}
	for _, want := range []string{"shelf-wise" + prints.Plugin + " 2.3.1", "contact-form-7" + prints.Plugin + " 5.3.1"} {
		if !slices.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if !hole {
		t.Error("the known hole of the plugin is not told")
	}
}
