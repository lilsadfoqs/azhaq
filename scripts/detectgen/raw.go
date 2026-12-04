package main

import (
	"fmt"
	"strings"
)

// rawHeaders are the request headers a plain raw GET may carry besides Host:
// they do not change what the server answers.
var rawHeaders = map[string]bool{"user-agent": true, "accept": true, "accept-language": true, "connection": true}

// rawGet rewrites a raw block of plain GET requests into the path block it
// stands for. A raw request that sends a body, a method other than GET, a
// header outside rawHeaders, a host other than the target or a variable in
// its path is refused with its reason, and the block is not compiled.
func rawGet(t *template, b map[string]any) string {
	reqs, ok := b["raw"].([]any)
	if !ok || len(reqs) == 0 {
		return ""
	}
	if _, has := b["payloads"]; has || t.Flow != nil || t.Self || t.Vars != nil {
		return "" // compileBlock names it
	}
	paths := make([]any, 0, len(reqs))
	for _, r := range reqs {
		p, reason := rawGetPath(fmt.Sprint(r))
		if reason != "" {
			return reason
		}
		paths = append(paths, p)
	}
	delete(b, "raw")
	b["path"] = paths
	return ""
}

func rawGetPath(req string) (path, reason string) {
	text := strings.TrimLeft(strings.ReplaceAll(req, "\r\n", "\n"), " \n")
	head, body, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(strings.TrimSpace(head), "\n")
	f := strings.Fields(lines[0])
	if len(f) != 3 || f[2] != "HTTP/1.1" && f[2] != "HTTP/1.0" {
		return "", "raw request is not a plain request line"
	}
	if f[0] != "GET" {
		return "", "raw request method " + f[0]
	}
	rest := f[1]
	switch {
	case strings.HasPrefix(rest, "{{BaseURL}}"):
		rest = strings.TrimPrefix(rest, "{{BaseURL}}")
	case strings.HasPrefix(rest, "{{RootURL}}"):
		rest = strings.TrimPrefix(rest, "{{RootURL}}")
	}
	if strings.Contains(rest, "{{") {
		return "", "raw request path uses variables"
	}
	if !strings.HasPrefix(rest, "/") {
		return "", "raw request path is not relative to the base URL"
	}
	for _, l := range lines[1:] {
		name, val, ok := strings.Cut(l, ":")
		name, val = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(val)
		switch {
		case !ok:
			return "", "raw request is not a plain request line"
		case name == "host":
			if val != "{{Hostname}}" {
				return "", "raw request host is not the target"
			}
		case !rawHeaders[name] || strings.Contains(val, "{{"):
			return "", "raw request custom headers"
		}
	}
	if strings.TrimSpace(body) != "" {
		return "", "raw request with a body"
	}
	return "{{BaseURL}}" + rest, ""
}
