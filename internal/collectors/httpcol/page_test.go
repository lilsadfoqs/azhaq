package httpcol

import (
	"net/http"
	"strings"
	"testing"
)

// Which bodies the product rules read: a document by its type, and by its
// bytes when the type says nothing of them.
func TestPageReadsADocumentByTypeAndAnUnknownTypeByItsBytes(t *testing.T) {
	text := []byte("Tiki Wiki CMS Groupware\nVersion 25.3\n")
	zip := append([]byte("PK\x03\x04\x14\x00\x00\x00\x00\x00"), text...)
	long := []byte(strings.Repeat("a line of a change log\n", 100))
	for _, c := range []struct {
		name, ctype string
		body        []byte
		want        bool
	}{
		{"no type", "", text, true},
		{"html", "text/html; charset=utf-8", text, true},
		{"plain text", "text/plain", text, true},
		{"markdown", "text/markdown; charset=utf-8", text, true},
		{"markdown, old name", "text/x-markdown", text, true},
		{"octet-stream holding text", "application/octet-stream", text, true},
		{"octet-stream holding text, upper case", "Application/Octet-Stream", text, true},
		{"octet-stream holding a long text", "application/octet-stream", long, true},
		{"octet-stream holding html", "application/octet-stream", []byte("<!DOCTYPE html><html><head><title>x</title></head></html>"), true},
		{"the type S3 gives, holding text", "binary/octet-stream", text, true},
		{"octet-stream holding an archive", "application/octet-stream", zip, false},
		{"octet-stream holding a NUL byte", "application/octet-stream", append([]byte{0, 0, 1, 2}, text...), false},
		{"octet-stream holding a PNG", "application/octet-stream", []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), false},
		{"octet-stream with no body", "application/octet-stream", nil, false},
		{"script", "application/javascript", text, false},
		{"JSON", "application/json", text, false},
		{"style sheet", "text/css", text, false},
		{"image", "image/png", text, false},
	} {
		h := http.Header{}
		if c.ctype != "" {
			h.Set("Content-Type", c.ctype)
		}
		if got := page(h, c.body); got != c.want {
			t.Errorf("%s (%q): read as a page %v, want %v", c.name, c.ctype, got, c.want)
		}
	}
}
