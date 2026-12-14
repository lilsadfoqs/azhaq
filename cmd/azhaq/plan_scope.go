package main

import (
	"fmt"
	"io"
	"os"

	"github.com/lilsadfoqs/azhaq/scope"
)

// fenceListMax is how many rules of each kind the text lists; -json lists
// them all. A program's scope can hold thousands.
const fenceListMax = 30

// planScope is what a run may touch, read from its -allow, -deny and
// -deny-path rules. Printing it sends nothing.
type planScope struct {
	Allow    []scope.Entry `json:"allow"`
	Deny     []scope.Entry `json:"deny"`
	DenyPath []string      `json:"deny_path"`
	// TargetsAreScope: no -allow was given, so the targets given are the scope.
	TargetsAreScope bool `json:"targets_are_scope"`
}

// fenceOf reads the rules the user gave (a program's -scope included), before
// a run adds the targets as its scope.
func fenceOf(allow, deny, denyPath []string) *planScope {
	f := &planScope{Allow: []scope.Entry{}, Deny: []scope.Entry{}, DenyPath: append([]string{}, denyPath...), TargetsAreScope: len(allow) == 0}
	for _, r := range allow {
		f.Allow = append(f.Allow, scope.Describe(r, false))
	}
	for _, r := range deny {
		f.Deny = append(f.Deny, scope.Describe(r, true))
	}
	return f
}

// lines are the fence in words, one rule to a line.
func (f *planScope) lines() []string {
	var out []string
	if f.TargetsAreScope {
		out = append(out, "no -allow: the targets given are the scope")
	}
	list := func(flag, tail string, es []scope.Entry) {
		for i, e := range es {
			if i == fenceListMax {
				out = append(out, fmt.Sprintf("... and %d more %s rules (-json lists them all)", len(es)-i, flag))
				return
			}
			out = append(out, fmt.Sprintf("%s %s: %s%s", flag, e.Rule, tail, e.Opens))
		}
	}
	list("-allow", "", f.Allow)
	list("-deny", "kept out: ", f.Deny)
	for i, r := range f.DenyPath {
		if i == fenceListMax {
			out = append(out, fmt.Sprintf("... and %d more -deny-path rules (-json lists them all)", len(f.DenyPath)-i))
			break
		}
		out = append(out, fmt.Sprintf("-deny-path %s: no URL whose path or query matches is requested", r))
	}
	return out
}

func (f *planScope) printText(w io.Writer) {
	cliOutput.wrote(fmt.Fprintln(w, "scope (what the run may touch; printing it sends nothing)"))
	for _, l := range f.lines() {
		cliOutput.wrote(fmt.Fprintf(w, "  %s\n", l))
	}
}

// announce prints the fence on stderr, the first lines of a run. They do not
// start with "azhaq run:", which is the summary's.
func (f *planScope) announce() {
	for _, l := range f.lines() {
		fmt.Fprintf(os.Stderr, "scope: %s\n", l)
	}
}
