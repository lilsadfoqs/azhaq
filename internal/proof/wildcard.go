package proof

import (
	"bytes"
	"html"
	"net/url"
	"strings"
)

// Why EchoPage drops an answer.
const (
	EchoError = "a not-found page that names the path asked"
	EchoLogin = "a login page that names the path asked"
)

// EchoPage says a 2xx answer is a page a host gives any path: a soft 404 or
// a login page whose body repeats the path asked. It returns why, or "".
// A path that itself names a login is not judged a login page. body is what
// the answer's body held, however much of it was kept.
func EchoPage(path, title string, login bool, body []byte) string {
	kind := ""
	switch {
	case softPage.MatchString(title):
		kind = EchoError
	case (login || loginTitle(title)) && !loginPath(path):
		kind = EchoLogin
	}
	if kind == "" || !names(body, path) {
		return ""
	}
	return kind
}

// names says body holds path as it was asked, escaped for HTML, or decoded.
func names(body []byte, path string) bool {
	path = strings.TrimSuffix(path, "/")
	if len(path) < 2 {
		return false
	}
	forms := []string{path, html.EscapeString(path)}
	if dec, err := url.PathUnescape(path); err == nil {
		forms = append(forms, dec)
	}
	for _, f := range forms {
		if bytes.Contains(body, []byte(f)) {
			return true
		}
	}
	return false
}
