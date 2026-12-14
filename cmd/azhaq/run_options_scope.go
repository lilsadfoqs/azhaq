package main

import (
	"flag"
)

type runScopeOptions struct {
	maxIPs     *int
	sweep      *bool
	scopeSpec  *string
	program    *string
	probe      *bool
	noTakeover *bool
	noTech     *bool
	noFavicon  *bool
}

func (o *runScopeOptions) register(fs *flag.FlagSet) {
	o.maxIPs = fs.Int("max-ips", 4096, "addresses expanded from ASN and CIDR prefixes, for the whole run")
	o.sweep = fs.Bool("sweep", false, "cover the whole scope: the IPv4 ranges and addresses -allow and -scope hold are targets too, not only the ones named (without it a note says how much of a range the targets leave); -deny, -deny-path, -rate, -max-requests and the kill file hold as for any target, and a range is expanded up to run's -max-ips unless run's -ports scans it")
	o.scopeSpec = fs.String("scope", "", "a program's scope: a file (HackerOne CSV, bounty-targets JSON, Burp options, lines) or hackerone, bugcrowd, intigriti, yeswehack")
	o.program = fs.String("program", "", "the program to take from a -scope list (handle, name or URL)")
	o.probe = fs.Bool("probe", false, "resolve and fetch each target once, print one line per web service and per path -dirs found: no crawl, scripts, path checks, TLS, subdomain or archive sources, and depth 1; a flag that asks for a collector (-dirs, -params, -ports, -ports-udp, -screenshots, -browser, -dns-brute, -permute, -graphql) still runs it, and a flag for what -probe turns off (-fill-forms, -submit-forms, -path-climb, -known-files) is a usage error")
	o.noTakeover = fs.Bool("no-takeover", false, "do not check CNAMEs for a takeover: no question is asked about the domain of a CNAME target (without it, a domain outside the scope is not asked either, and the summary says so); a CNAME to a name that does not exist is still reported as dangling-dns")
	o.noTech = fs.Bool("no-tech", false, "skip technology fingerprints (saves about 30 MB of memory)")
	o.noFavicon = fs.Bool("no-favicon", false, "do not hash the favicon of front pages (one or two requests less per web service)")
}
