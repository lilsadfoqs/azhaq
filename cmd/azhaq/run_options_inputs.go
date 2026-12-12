package main

import (
	"flag"
)

type runInputsOptions struct {
	urls        urlsFlag
	org         *string
	in          *string
	list        *string
	asns, cidrs stringsFlag
}

func (o *runInputsOptions) register(fs *flag.FlagSet) {
	fs.Var(&o.urls, "url", "seed URL (repeatable, or comma-separated)")
	o.org = onceString(fs, "org", "seed Organization name")
	o.in = onceString(fs, "in", "JSONL seeds")
	o.list = onceString(fs, "list", "targets, one per line: URL, host, host:port or IP (- for stdin)")
	fs.Var(&o.asns, "asn", "seed an autonomous system: its announced prefixes (repeatable)")
	fs.Var(&o.cidrs, "cidr", "seed an address range such as 192.0.2.0/24 (repeatable)")
}
