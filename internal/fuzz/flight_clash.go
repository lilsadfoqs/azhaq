package fuzz

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// A flight variable's name stands for its value wherever the name occurs in
// a later request's URL, body or header values, so a parameter, field or
// cookie named like the variable has its own name replaced too, and the
// server sees a field that is not there. NameClashes finds those places so
// the run says so before it sends. Header names are never replaced, so they
// are not a clash.

// view is the text of one request a variable's value is put into.
type view struct {
	label   string // "the request" or the request file
	url     string
	headers [][2]string
	body    string
}

func mainView(t Template) view {
	v := view{label: "the request", url: t.URL, body: t.Data}
	for _, h := range t.Headers {
		v.headers = append(v.headers, [2]string{h.Name, h.Value})
	}
	return v
}

func fileView(st FlightStep) view {
	v := view{label: st.File, url: st.req.path, body: string(st.req.body)}
	names := make([]string, 0, len(st.req.headers))
	for k := range st.req.headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v.headers = append(v.headers, [2]string{k, st.req.headers[k]})
	}
	return v
}

// NameClashes says, for each variable whose name occurs at a place that is
// not a value in a request it is put into, where, and what to call it
// instead. Load has read the request files.
func (f *Flights) NameClashes(main Template, keywords []string) []string {
	mv := mainView(main)
	var pre, post []view
	texts, names := []string{}, append([]string{}, keywords...) // what a new placeholder must not be in, nor be part of
	add := func(v view) {
		texts = append(texts, v.url, v.body)
		for _, h := range v.headers {
			texts = append(texts, h[0], h[1])
		}
	}
	add(mv)
	for _, st := range f.Pre {
		pre = append(pre, fileView(st))
		add(pre[len(pre)-1])
		for _, v := range st.Vars {
			names = append(names, v.Name)
		}
	}
	for _, st := range f.Post {
		post = append(post, fileView(st))
		add(post[len(post)-1])
		for _, v := range st.Vars {
			names = append(names, v.Name)
		}
	}
	var notes []string
	one := func(v FlightVar, stage string, targets []view) {
		var places []string
		for _, t := range targets {
			for _, p := range t.nameClashes(v.Name, keywords) {
				places = append(places, p+" of "+t.label)
			}
		}
		if len(places) == 0 {
			return
		}
		use := placeholder(texts, names)
		flag := "-" + stage + "flight-var"
		if v.Regex == nil {
			flag += "-auto"
		}
		notes = append(notes, fmt.Sprintf("the %sflight variable %s is also %s: every %s in the request is replaced by the value read from the answer, names included, "+
			"so the server does not see that name. If %s was meant as a placeholder, call it something that is not in the request, "+
			"e.g. %s %s with %s where the value goes (if the value is meant to be the name, ignore this)",
			stage, v.Name, strings.Join(places, ", "), v.Name, v.Name, flag, v.spec(use), use))
	}
	for i, st := range f.Pre {
		for _, v := range st.Vars {
			targets := append([]view{mv}, pre[i+1:]...)
			one(v, "pre", append(targets, post...))
		}
	}
	for i, st := range f.Post {
		for _, v := range st.Vars {
			one(v, "post", post[i+1:])
		}
	}
	return notes
}

// spec is the variable as its flag reads it, under another name.
func (v FlightVar) spec(name string) string {
	if v.Regex != nil {
		return name + ":" + v.Regex.String()
	}
	if v.Source == "auto" {
		return name + ":" + v.Key
	}
	return name + ":" + v.Source + ":" + v.Key
}

// placeholder is TOKEN, or TOKEN2, TOKEN3 ... the first that no text holds
// and that no variable or keyword name holds.
func placeholder(texts, names []string) string {
	for i := 1; ; i++ {
		c := "TOKEN"
		if i > 1 {
			c += strconv.Itoa(i)
		}
		ok := true
		for _, s := range texts {
			ok = ok && !strings.Contains(s, c)
		}
		for _, n := range names {
			ok = ok && !strings.Contains(n, c)
		}
		if ok {
			return c
		}
	}
}

// nameClashes are the places in the request where name stands in a name: a
// query or form parameter, a JSON key, a cookie, a path segment that is more
// than the name. The name as a value, or as a whole path segment, is the
// placeholder the user wrote.
func (v view) nameClashes(name string, keywords []string) []string {
	var out []string
	rest := v.url
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[j:]
		} else {
			rest = ""
		}
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	path, query, _ := strings.Cut(rest, "?")
	for _, seg := range strings.Split(path, "/") {
		if seg != name && strings.Contains(seg, name) {
			out = append(out, fmt.Sprintf("the path segment %q in the URL", seg))
		}
	}
	for _, k := range formKeys(query) {
		if strings.Contains(k, name) {
			out = append(out, fmt.Sprintf("the query parameter %q in the URL", k))
		}
	}
	ctype := ""
	for _, h := range v.headers {
		switch {
		case strings.EqualFold(h[0], "Cookie"):
			for _, c := range strings.Split(h[1], ";") {
				if k, _, ok := strings.Cut(strings.TrimSpace(c), "="); ok && strings.Contains(k, name) {
					out = append(out, fmt.Sprintf("the cookie %q in the Cookie header", k))
				}
			}
		case strings.EqualFold(h[0], "Content-Type"):
			ctype = strings.ToLower(h[1])
		}
	}
	body := strings.TrimSpace(v.body)
	switch {
	case body == "" || strings.Contains(ctype, "multipart"):
	case isJSON(body, keywords):
		for _, k := range jsonKeys(jsonText(body, keywords)) {
			if strings.Contains(k, name) {
				out = append(out, fmt.Sprintf("the JSON key %q in the body", k))
			}
		}
	case strings.HasPrefix(body, "<"):
	default:
		for _, k := range formKeys(body) {
			if strings.Contains(k, name) {
				out = append(out, fmt.Sprintf("the form field %q in the body", k))
			}
		}
	}
	return out
}

// formKeys are the names of a k=v&k=v string; a part with no = is a bare
// value, not a name.
func formKeys(s string) []string {
	var out []string
	for _, p := range strings.Split(s, "&") {
		if k, _, ok := strings.Cut(p, "="); ok {
			out = append(out, k)
		}
	}
	return out
}

// jsonText is the body with each keyword, which stands for any value, made
// one.
func jsonText(b string, keywords []string) string {
	for _, k := range keywords {
		b = strings.ReplaceAll(b, k, "0")
	}
	return b
}

func isJSON(b string, keywords []string) bool {
	return (strings.HasPrefix(b, "{") || strings.HasPrefix(b, "[")) && json.Valid([]byte(jsonText(b, keywords)))
}

func jsonKeys(b string) []string {
	var keys []string
	dec := json.NewDecoder(strings.NewReader(b))
	var inObj, wantKey []bool
	for {
		tok, err := dec.Token()
		if err != nil {
			return keys
		}
		n := len(inObj)
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				inObj, wantKey = append(inObj, d == '{'), append(wantKey, d == '{')
			default:
				inObj, wantKey = inObj[:n-1], wantKey[:n-1]
				if n > 1 && inObj[n-2] {
					wantKey[n-2] = true
				}
			}
			continue
		}
		if n > 0 && inObj[n-1] {
			if wantKey[n-1] {
				if s, ok := tok.(string); ok {
					keys = append(keys, s)
				}
			}
			wantKey[n-1] = !wantKey[n-1]
		}
	}
}
