package main

import (
	"flag"
)

type runWebOptions struct {
	webPorts *string
}

func (o *runWebOptions) register(fs *flag.FlagSet) {
	o.webPorts = fs.String("web-ports", "", "ports to probe on each hostname or address of the list, comma-separated (default: 443, falling back to 80; a target given with no port and nothing there is a note, not a failure)")
}
