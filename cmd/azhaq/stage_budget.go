package main

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/types"
)

// The names of the stages that share -max-requests, in the order the web map
// asks them.
const (
	stageLinks       = "pages and links"
	stageDescription = "API description guesses"
	stagePathChecks  = "path checks"
	stageChecks      = "exposure and product checks"
)

// shareStage is one stage's part of -max-requests: Share is what the stage
// may send, AtMost what it would send with room for all (per service, times
// the services).
type shareStage struct {
	Stage  string `json:"stage"`
	Share  int64  `json:"share"`
	AtMost int64  `json:"at_most,omitempty"`
	What   string `json:"what"`
}

// budgetSplit is how -max-requests is shared among the stages of the web map.
// A quarter of the cap, and at least the page and the favicon of each web
// service, is held for the pages and links; the built-in sweep (the guesses of
// an API description, then the other path checks, then the exposure and
// product checks) shares the rest, in that order.
type budgetSplit struct {
	Cap      int64        `json:"cap"`
	Services int          `json:"web_services"`
	by       string       // the flag that sets the cap, for the lines
	Need     int64        `json:"sweep_requests"` // what the pages and the whole sweep of every service send
	Binds    bool         `json:"binds"`          // the cap is smaller than Need: only then is it shared
	Sweep    int64        `json:"sweep"`          // the most the sweep sends: the cap less the pages and links
	Stages   []shareStage `json:"stages"`
}

// splitBudget shares cap among the stages for services web services, given
// how many checks of the sweep guess a description, how many built-in paths
// there are and how many exposure and product checks. A cap of 0 is no cap.
func splitBudget(cap int64, services int, favicon bool, descs, paths, checks int) budgetSplit {
	services = max(services, 1)
	pages := int64(services)
	if favicon {
		pages *= 2
	}
	links := max((cap+3)/4, pages)
	// Two controls for each service check the sweep's answers.
	need := int64(services) * int64(2+(paths)+checks+2)
	if !favicon {
		need -= int64(services)
	}
	sh := budgetSplit{Cap: cap, Services: services, Need: need, Binds: cap < need, Sweep: max(cap-links, 0)}
	if !sh.Binds {
		sh.Sweep = cap // the cap holds the whole sweep: nothing is held back
	}
	left := sh.Sweep
	take := func(stage string, want int64, what string) {
		n := min(want, left)
		left -= n
		sh.Stages = append(sh.Stages, shareStage{Stage: stage, Share: n, AtMost: want, What: what})
	}
	take(stageDescription, int64(descs*services), "asked before the other checks (a description guess stops at the first found)")
	take(stagePathChecks, int64(max(paths-descs, 0)*services), "the other built-in paths")
	take(stageChecks, int64(checks*services), "the files and pages published detection templates ask, in the order of the severity of their template")
	// The controls the sweep sends to check its answers draw on its share too.
	sh.Stages = slices.Insert(sh.Stages, 0, shareStage{Stage: stageLinks, Share: cap - (sh.Sweep - left), What: "held first: the page and the favicon of each web service, then what the answers lead to"})
	return sh
}

// zero lists the stages that would send something and are left nothing.
func (b budgetSplit) zero() []string {
	var out []string
	if !b.Binds {
		return nil
	}
	for _, st := range b.Stages {
		if st.Share == 0 && st.AtMost > 0 {
			out = append(out, st.Stage)
		}
	}
	return out
}

// sweepChecks is how many exposure and product checks the sweep asks besides
// paths, as the collector of the run is set to ask them.
func sweepChecks(cat *catalog.Catalog, paths []string) int {
	col, ok := cat.Get(pathscol.Name)
	if !ok {
		return 0
	}
	pc, ok := col.(*pathscol.Collector)
	if !ok {
		return 0
	}
	n := 0
	for _, list := range []struct {
		on    bool
		words []string
	}{{pc.ProductChecks, pathscol.ProductWords()}, {pc.ExposureChecks, pathscol.ExposureWords()}} {
		for _, w := range list.words {
			if list.on && !slices.Contains(paths, w) {
				n++
			}
		}
	}
	return n
}

// webServices is how many web services the seeds name: each URL's origin, and
// each host or address (its ports 80 and 443 are asked as one).
func webServices(targets []types.Seed) int {
	seen := map[string]bool{}
	for _, s := range targets {
		switch s.Type {
		case types.TypeURL:
			if u, err := url.Parse(s.Key()); err == nil && u.Host != "" {
				seen[u.Scheme+"://"+u.Host] = true
			}
		case types.TypeHostname, types.TypeIPAddress:
			seen[s.Key()] = true
		}
	}
	return max(len(seen), 1)
}

// stageOfPurpose is the stage a purpose of the sweep's requests belongs to.
func stageOfPurpose(p string) string {
	switch p {
	case ledger.PurposeDescriptions:
		return stageDescription
	case ledger.PurposePathChecks:
		return stagePathChecks
	case ledger.PurposeProductChecks, ledger.PurposeExposure:
		return stageChecks
	}
	return "controls"
}

// lines say the shared budget and each stage's share, for plan and the
// estimate: the one place the budget is described.
func (b budgetSplit) lines() []string {
	if !b.Binds {
		return []string{fmt.Sprintf("  shared budget: %d across stages (%s): it holds the pages and the whole sweep of %s (%d requests), so each stage gets what it asks and nothing is held back. Stage ceilings are not reservations.", b.Cap, b.by, plural(b.Services, "web service"), b.Need)}
	}
	out := []string{fmt.Sprintf("  shared budget: %d across stages (%s), shared by stage as below. A stage ceiling not listed is not a reservation.", b.Cap, b.by)}
	for _, st := range b.Stages {
		if st.Stage == stageLinks {
			out = append(out, fmt.Sprintf("    %s: %d %s", st.Stage, st.Share, st.What))
			continue
		}
		out = append(out, fmt.Sprintf("    %s: %d of at most %d, %s", st.Stage, st.Share, st.AtMost, st.What))
	}
	if z := b.zero(); len(z) > 0 {
		out = append(out, fmt.Sprintf("    %s %d leaves 0 for %s if no API description is found early: a stage that sends nothing ends the run with exit 4 and is named", b.by, b.Cap, stageList(z)))
	}
	return out
}

// spentNote says, in the summary, how each stage spent its share of the
// request budget; "" when the sweep sent nothing.
func (b budgetSplit) spentNote(sent int64) string {
	limit, spent, by, refused, on := egress.SweepShare()
	if !on || spent == 0 && len(refused) == 0 {
		return ""
	}
	byStage := map[string]int64{}
	for p, n := range by {
		byStage[stageOfPurpose(p)] += n
	}
	var parts []string
	for _, st := range b.Stages {
		if st.Stage != stageLinks {
			parts = append(parts, fmt.Sprintf("%s %d", st.Stage, byStage[st.Stage]))
		}
	}
	if n := byStage["controls"]; n > 0 {
		parts = append(parts, fmt.Sprintf("controls %d", n))
	}
	note := fmt.Sprintf("shared by stage: sweep %d of %d (%s); %s %d of the %d held for them",
		spent, limit, strings.Join(parts, ", "), stageLinks, max(sent-spent, 0), b.Cap-limit)
	return note
}

// leavesNothing names the stages the cap left nothing for and that sent
// nothing (sent is the requests by purpose), for the stopped line; "" when
// every stage sent.
func (b budgetSplit) leavesNothing(by string, sent map[string]int) string {
	n := map[string]int{}
	for p, c := range sent {
		n[stageOfPurpose(p)] += c
	}
	var z []string
	for _, st := range b.zero() {
		if n[st] == 0 {
			z = append(z, st)
		}
	}
	if len(z) == 0 {
		return ""
	}
	return fmt.Sprintf("%s %d leaves 0 for %s", by, b.Cap, stageList(z))
}

// stageList names stages for a sentence: "the stage X", "the stages X and Y".
func stageList(z []string) string {
	if len(z) == 1 {
		return "the stage " + z[0]
	}
	return "the stages " + strings.Join(z[:len(z)-1], ", ") + " and " + z[len(z)-1]
}

// refusedIn is the first stage, in the order of the sweep, whose checks the
// sweep's share refused, and how many checks it did not send in all.
func (b budgetSplit) refusedIn() (stage string, total int64) {
	_, _, _, refused, on := egress.SweepShare()
	if !on {
		return "", 0
	}
	byStage := map[string]int64{}
	for p, n := range refused {
		byStage[stageOfPurpose(p)] += n
		total += n
	}
	for _, st := range b.Stages {
		if byStage[st.Stage] > 0 {
			return st.Stage, total
		}
	}
	if total > 0 {
		return "controls", total
	}
	return "", 0
}
