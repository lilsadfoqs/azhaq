package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/collectors/urlcol"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

// listOpts narrows and shapes the exports: -coverage and -json for the urls and
// names lists, -run for any format.
type listOpts struct {
	coverage string         // as query -coverage: only rows of these coverages
	all      bool           // -coverage all: the URLs with no live answer too (the default lists the live ones)
	json     bool           // one {url|name, coverage, status, source} object per line
	run      string         // the run to read, by its run_id: the newest when empty
	roles    []hunt.RoleRow // findings: the roles verdicts given with -roles
}

var coverages = []string{"visited", "catchall", "error", "gone", "hint", "skipped", "capped"}

// coverageAll is the -coverage value that lists every URL, as the lists did
// before they gave the live ones by default.
const coverageAll = "all"

// takesAll reports whether a -coverage list asks for everything.
func takesAll(list string) bool {
	for _, c := range splitList(list) {
		if strings.EqualFold(c, coverageAll) {
			return true
		}
	}
	return false
}

// checkCoverage refuses a coverage no row can have: a typo would write an
// empty list that reads as "nothing found".
func checkCoverage(list string) error {
	for _, c := range splitList(list) {
		ok := strings.EqualFold(c, coverageAll)
		for _, k := range coverages {
			ok = ok || strings.EqualFold(c, k)
		}
		if !ok {
			return usagef("-coverage %q: use %s or %s", c, strings.Join(coverages, ", "), coverageAll)
		}
	}
	return nil
}

// listLine writes one entry: the bare key, or its JSON object.
func (o listOpts) line(w io.Writer, field, key, cov string, status int, source string) {
	if o.json {
		b, _ := json.Marshal(map[string]any{field: key, "coverage": cov, "status": status, "source": source})
		cliOutput.wrote(fmt.Fprintf(w, "%s\n", b))
		return
	}
	cliOutput.wrote(fmt.Fprintln(w, key))
}

// answeredLive says the run got an answer for the URL that was not gone: its
// coverage is visited (asked, answered, neither 404 or 410 nor the origin's
// any-path page). A row with no coverage label, as an older version stored
// it, counts by the status it holds: an answer other than 404 and 410.
func answeredLive(r engine.MapEntry) bool {
	if r.Coverage == "" {
		return r.Status != 0 && !goneStatus(r.Status)
	}
	return r.Coverage == "visited"
}

func urlGone(r engine.MapEntry) bool {
	return r.Coverage == "gone" || (r.Coverage == "" && goneStatus(r.Status))
}

func goneStatus(s int) bool { return s == 404 || s == 410 }

// debrisDate is what an archive keeps of a log line read as a path: an ISO
// date or timestamp and nothing else (/2019-03-04, /2019-03-04T10:22:11Z).
// /2019/03/04 is a blog's archive page, and /2019-03-04-notes a post.
var debrisDate = lazyre.New(`^(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?)?$`)

const reasonDate = "a date as the whole path"

// archiveDebris says why an archive's URL is no route: the junk rules the urls
// command applies (an encoded payload, a URL glued into another, a fuzzing
// slot, a cut link), and a path that is only a date. "" when it may be one.
func archiveDebris(u string) string {
	if why := webextract.JunkReason(u); why != "" {
		return why
	}
	p, err := url.Parse(u)
	if err != nil || p.RawQuery != "" {
		return ""
	}
	seg := strings.Trim(p.Path, "/")
	if strings.Contains(seg, "/") {
		return ""
	}
	if debrisDate.MatchString(seg) {
		return reasonDate
	}
	return ""
}

// skippedURLs counts the URLs a list leaves out and why, for the one line
// that says so on stderr.
type skippedURLs struct {
	archived, gone, unanswered int
	debris                     map[string]int
}

func (s *skippedURLs) drop(why string) {
	if s.debris == nil {
		s.debris = map[string]int{}
	}
	s.debris[why]++
}

// note is the line: what has no live answer and where to get it, and the
// debris dropped with its reasons. "" when nothing was left out.
func (s *skippedURLs) note() string {
	var parts []string
	if left := s.archived + s.gone + s.unanswered; left > 0 {
		var why []string
		if s.archived > 0 {
			why = append(why, fmt.Sprintf("%d only archives name", s.archived))
		}
		if s.gone > 0 {
			why = append(why, fmt.Sprintf("%d gone (404 or 410)", s.gone))
		}
		if s.unanswered > 0 {
			why = append(why, fmt.Sprintf("%d named and not answered", s.unanswered))
		}
		parts = append(parts, fmt.Sprintf("left out %d URLs with no live answer (%s), which -coverage %s lists", left, strings.Join(why, ", "), coverageAll))
	}
	if len(s.debris) > 0 {
		reasons := make([]string, 0, len(s.debris))
		total := 0
		for why, n := range s.debris {
			reasons = append(reasons, fmt.Sprintf("%d %s", n, why))
			total += n
		}
		sort.Strings(reasons)
		parts = append(parts, fmt.Sprintf("dropped %d archive URLs as debris (%s)", total, strings.Join(reasons, ", ")))
	}
	if len(parts) == 0 {
		return ""
	}
	return "azhaq export: " + strings.Join(parts, "; ")
}

// exportURLs writes the URLs the run got a live answer for (see answeredLive):
// the map's URL rows, with the archive's one example for each shape. With
// -coverage all it adds every URL the workspace learned, the rest of what
// the archives gave too, which the workspace keeps in a list beside it. An
// archived URL no request was made for is a hint. An archive's URL that is
// debris is dropped in every case; stderr counts what was left out.
func exportURLs(g *graphView, path string, o listOpts, w io.Writer) error {
	var skip skippedURLs
	seen := map[string]bool{}
	for _, r := range g.rows {
		if r.Entity.Type != types.TypeURL || seen[r.Entity.Key] {
			continue
		}
		seen[r.Entity.Key] = true
		live := answeredLive(r)
		if !live && r.Evidence == engine.EvArchived {
			if why := archiveDebris(r.Entity.Key); why != "" {
				skip.drop(why)
				continue
			}
		}
		switch {
		case o.coverage != "":
			if !inList(o.coverage, r.Coverage) {
				continue
			}
		case !o.all && !live:
			switch {
			case urlGone(r):
				skip.gone++
			case r.Evidence == engine.EvArchived:
				skip.archived++
			default:
				skip.unanswered++
			}
			continue
		}
		o.line(w, "url", r.Entity.Key, r.Coverage, r.Status, strings.Join(r.EvidenceFrom, ","))
	}
	listed := false
	if err := urlcol.ReadArchive(urlcol.ArchivePath(path), g.run, func(u, source string) {
		listed = true
		if seen[u] {
			return
		}
		seen[u] = true
		if why := archiveDebris(u); why != "" {
			skip.drop(why)
			return
		}
		switch {
		case o.coverage != "":
			if !inList(o.coverage, "hint") {
				return
			}
		case !o.all:
			skip.archived++
			return
		}
		o.line(w, "url", u, "hint", 0, source)
	}); err != nil {
		return err
	}
	if n := skip.note(); n != "" {
		fmt.Fprintln(os.Stderr, n)
	}
	if !listed {
		if n := urlcol.Held(g.obs, false); n != "" {
			fmt.Fprintf(os.Stderr, "azhaq export: %s\n", n)
		}
	}
	return nil
}

// coverageOrder ranks the coverages of a name's URLs: the best one stands
// for the name.
var coverageOrder = map[string]int{"visited": 0, "catchall": 1, "gone": 2, "error": 3, "skipped": 4, "capped": 5, "hint": 6}

// nameCoverage is what the run did with each name: the best coverage among
// the URLs it holds on that name (visited, catchall, gone, error, skipped,
// capped), with that URL's status; a name no URL was asked on is a hint.
func nameCoverage(rows []engine.MapEntry) map[string]engine.MapEntry {
	best := map[string]engine.MapEntry{}
	for _, r := range rows {
		if r.Entity.Type != types.TypeURL {
			continue
		}
		h := normalize.HostFromURL(r.Entity.Key)
		b, ok := best[h]
		switch {
		case !ok, coverageOrder[r.Coverage] < coverageOrder[b.Coverage]:
		case coverageOrder[r.Coverage] == coverageOrder[b.Coverage] && !frontPage(b.Entity.Key) && frontPage(r.Entity.Key):
		default:
			continue
		}
		best[h] = r
	}
	return best
}

func frontPage(key string) bool {
	u, err := url.Parse(key)
	return err == nil && (u.Path == "" || u.Path == "/")
}

// exportNames writes every hostname in the graph, resolved or not.
func exportNames(g *graphView, o listOpts, w io.Writer) {
	best := nameCoverage(g.rows)
	type name struct {
		key, cov, source string
		status           int
	}
	var names []name
	for _, r := range g.rows {
		if r.Entity.Type != types.TypeHostname {
			continue
		}
		n := name{key: r.Entity.Key, cov: "hint", source: strings.Join(r.EvidenceFrom, ",")}
		if b, ok := best[n.key]; ok {
			n.cov, n.status = b.Coverage, b.Status
		}
		if inList(o.coverage, n.cov) {
			names = append(names, n)
		}
	}
	sort.Slice(names, func(i, j int) bool { return names[i].key < names[j].key })
	for _, n := range names {
		o.line(w, "name", n.key, n.cov, n.status, n.source)
	}
}
