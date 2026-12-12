package httpcol

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/types"
)

// The takeover judge is given the answer's status and response headers, not
// the body alone: the right text with the wrong status is not reported, and S3's
// body names Wasabi only with Wasabi's header.
func TestTakeoverReadsTheAnswersStatusAndHeaders(t *testing.T) {
	const announcekit = `<html><body><h1>Error 404 - AnnounceKit</h1></body></html>`
	const bitbucket = `Repository not found`
	const s3 = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>example</BucketName></Error>`
	for _, tt := range []struct {
		name    string
		status  int
		headers map[string]string
		body    string
		want    string // the service reported, "" for none
		page    string // the service of the page kept to be judged beside the CNAME, "" for none
	}{
		{"right text, right status", 404, nil, announcekit, "AnnounceKit", "AnnounceKit"},
		{"right text, wrong status", 200, nil, announcekit, "", ""},
		{"right text, another wrong status", 500, nil, announcekit, "", ""},
		{"S3's body with wasabi's header", 404, map[string]string{"Server": "WasabiS3"}, s3, "Wasabi", "Wasabi"},
		{"S3's body without it", 404, map[string]string{"Server": "AmazonS3"}, s3, "AWS S3", "AWS S3"},
		{"an ordinary page", 404, nil, `<html><body>welcome</body></html>`, "", ""},
		// not alone: no finding without a CNAME, but the page is kept for the one that has it
		{"bitbucket's page as text/plain", 404, map[string]string{"Content-Type": "text/plain"}, bitbucket, "", "Bitbucket"},
		{"bitbucket's page as html", 404, map[string]string{"Content-Type": "text/html"}, bitbucket, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fetch.Reset()
			t.Cleanup(fetch.Reset)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tt.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			c := New(srv.Client())
			c.NoFavicon = true
			p := payloadOf(t, c, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}})
			if pg, _ := p["takeover_page"].(map[string]any); tt.page == "" && pg != nil || tt.page != "" && (pg == nil || pg["service"] != tt.page || pg["answer"] != true) {
				t.Errorf("takeover_page %v, want %q", pg, tt.page)
			}
			got, _ := p["takeover"].(map[string]any)
			if tt.want == "" {
				if got != nil {
					t.Errorf("reported %v, want nothing", got)
				}
				return
			}
			if got["service"] != tt.want || got["status"] != "candidate" {
				t.Errorf("reported %v, want a candidate on %s", got, tt.want)
			}
		})
	}
}
