package web

import (
	"net/url"
	"regexp"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

var (
	rePlugin = regexp.MustCompile(`^(.*/wp-content/(?:plugins|themes)/[\w.-]+/)`)
	reBlog   = regexp.MustCompile(`["'(=](?:https?:)?(?://[^/"'\s]+)?((?:/[\w.~-]+)*)/wp-(?:content|includes)/`)
)

// plugin asks for the notes of a plugin of WordPress that a page uses: they
// say its version. The lock is held.
func (r *Run) plugin(u *url.URL, from string) {
	if r.Prints == nil {
		return
	}
	if m := rePlugin.FindStringSubmatch(u.Path); m != nil {
		r.push(ask{u: &url.URL{Scheme: u.Scheme, Host: u.Host, Path: m[1] + "readme.txt"}, rule: "plugin", from: from})
	}
}

// plugins asks a WordPress for the plugins that most sites have.
func (r *Run) plugins(a *Answer) {
	base := ""
	if m := reBlog.FindSubmatch(a.Body); m != nil {
		base = string(m[1])
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range prints.Plugins() {
		r.push(ask{u: &url.URL{Scheme: a.URL.Scheme, Host: a.URL.Host, Path: base + "/wp-content/plugins/" + n + "/readme.txt"}, rule: "plugin", from: a.URL.String()})
	}
}
