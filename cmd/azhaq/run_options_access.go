package main

import (
	"flag"
)

type runAccessOptions struct {
	proxyFlag                                                           *string
	crawlScope                                                          *string
	crawlAny                                                            *bool
	cookies, headers, allow, deny, denyPath, domains, crawlIn, crawlOut stringsFlag
}

func (o *runAccessOptions) register(fs *flag.FlagSet) {
	o.proxyFlag = fs.String("proxy", "", "send requests to targets through this proxy (http://, https:// or socks5://); Chrome too (default: $HTTP_PROXY, $HTTPS_PROXY, except for loopback targets, which stay direct)")
	o.crawlScope = fs.String("crawl-scope", "", "the hosts a crawl follows links to: rdn (the start host's registrable domain and its subdomains), fqdn (the host only), dn (hosts that name its domain keyword) or a regex on the host (default: rdn for a name, the origin itself for an address)")
	o.crawlAny = fs.Bool("crawl-any-host", false, "follow links to any host, within -allow and -deny (katana's -ns)")
	fs.Var(&o.crawlIn, "crawl-in", "follow only URLs that match this regex (repeatable)")
	fs.Var(&o.crawlOut, "crawl-out", "never follow URLs that match this regex (repeatable)")
	fs.Var(&o.domains, "domain", "seed Domain, for subdomain discovery (repeatable)")
	fs.Var(&o.cookies, "cookie", "Cookie name=value (repeatable; sent as one Cookie header)")
	fs.Var(&o.headers, "header", "extra request header K: V (repeatable)")
	fs.Var(&o.headers, "H", "same as -header")
	fs.Var(&o.allow, "allow", "a domain, host or address range the run may touch; HOST:PORT allows that host on that port only; with any -allow, nothing else is requested (repeatable)")
	fs.Var(&o.deny, "deny", "a domain, host or address range the run must not touch, even when given as a target (repeatable)")
	fs.Var(&o.denyPath, "deny-path", "a regular expression on a URL's path and query: a URL it matches is never requested, by any collector or Chrome, and is listed as not requested (repeatable; azhaq decides nothing by itself)")
}
