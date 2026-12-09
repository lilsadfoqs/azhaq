package main

import (
	"fmt"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/productname"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

// An expected range is what a stage with no ceiling is likely to send, from
// what a run does for each answer: the floor, plus each part's low and high.
// It is shown to the user and caps nothing; -max-requests is the only ceiling.
// A part is counted from the code that sends it, or measured on the fixtures
// of the tests (cost_range_test.go measures them again), and says which.

// What the fixtures of the tests show for a service the size of a Juice
// Shop-, VAmPI- or DVWA-shaped app, which no code can say before a page is read.
const (
	// The pages and scripts the crawl reads beyond the front page: 9 on the
	// Juice Shop-shaped app (7 routes and 2 scripts), 3 on the DVWA-shaped one, 0 on VAmPI's.
	crawlHigh = 9
	// The requests Chrome sends for a front page, its own included: 10 on the
	// Juice Shop-shaped app (the page, its script and 8 API calls), 5 on the
	// DVWA-shaped one (a redirect chain and its styles and image), 1 on VAmPI's.
	chromeHigh = 10
	// The favicon takes at most two requests (httpcol's favicon).
	faviconHigh = 2
)

// rangePart is what one thing a run does for each answer adds to a stage:
// the most and the least, over all the answers, and where the numbers come from.
type rangePart struct {
	What   string `json:"what"`
	Low    int64  `json:"low"`
	High   int64  `json:"high"`
	Source string `json:"source"`
}

// expectedRange is what a stage with no ceiling is expected to send: low and
// high count requests, connects and datagrams, as the floor does.
type expectedRange struct {
	Low     int64       `json:"low"`
	High    int64       `json:"high"`
	Answers int64       `json:"answers"` // the answers the parts are counted for, each taken as given
	Per     string      `json:"per"`     // what an answer is: a web service, or the run
	Parts   []rangePart `json:"parts"`
	// NotIn names what a stage may send that the range leaves out.
	NotIn []string `json:"not_in_range,omitempty"`
}

// text says the range in a line: "expected 1,961 to 2,200".
func (r *expectedRange) text() string {
	return fmt.Sprintf("expected %s to %s", commas(r.Low), commas(r.High))
}

// rangeCounts are what the estimate learned of the answers a run may get,
// to count the ranges from.
type rangeCounts struct {
	services   int64 // web services given, as URLs
	names      int64 // names asked for their page: each is taken to answer with a web service
	swept      int64 // services whose path sweep runs, the names included when it does
	descRoot   int64 // the guesses of an API description the sweeps of the services given ask
	sweepName  int64 // what the sweep of the service of one name asks beyond its page
	descName   int64 // its description guesses
	sweepsRun  bool
	httpRuns   bool
	totalFloor int64 // the requests the floor counts, for the session's checks
}

// answers is the web services the floor is taken to answer with.
func (c rangeCounts) answers() int64 { return c.services + c.names }

// rangesOf sets the expected range of each stage of est that has no ceiling:
// web, shots, verify and other.
func rangesOf(est *costEstimate, c rangeCounts, env costEnv) {
	for i := range est.Stages {
		st := &est.Stages[i]
		// A stage whose own flags leave it open, whether or not -max-requests bounds it.
		if len(st.ceil.tOpen) == 0 || st.Estimate == nil {
			continue
		}
		floor := st.Estimate.contacts()
		var r *expectedRange
		switch st.Stage {
		case "web":
			r = webRange(c, env)
		case "shots":
			r = shotsRange(floor)
		case "verify":
			r = verifyRange(c, env)
		case "other":
			r = sessionRange(c, env)
		}
		if r == nil {
			continue
		}
		r.Low, r.High = floor, floor
		for _, p := range r.Parts {
			r.Low += p.Low
			r.High += p.High
		}
		st.Expected = r
	}
}

func rangeOf(what string, low, high int64, source string) rangePart {
	return rangePart{What: what, Low: low, High: high, Source: source}
}

// webRange is the web stage: for each web service that answers, what the
// sweep, the crawl and the page's own load ask beside what the floor counts.
func webRange(c rangeCounts, env costEnv) *expectedRange {
	n := c.answers()
	if n == 0 {
		return nil
	}
	r := &expectedRange{Answers: n, Per: "web service"}
	if c.names > 0 && c.sweepName > 0 {
		r.Parts = append(r.Parts, rangeOf("the path sweep of the web service each name answers with", c.names*c.sweepName, c.names*c.sweepName,
			"code: pathscol.Sweep of one origin, the checks, product checks and exposure pack; the floor counts only a name's page"))
	}
	if c.sweepsRun {
		perBase, bases := pathscol.BaseGuesses()
		r.Parts = append(r.Parts,
			rangeOf("the guesses of an API description at the root", c.swept, c.descRoot+c.names*c.descName,
				"code: pathscol.Sweep counts the guesses; they stop at the first found, so at least the likeliest one is asked"),
			rangeOf("the guesses of an API description under the API bases the pages name", 0, c.swept*int64(perBase*bases),
				fmt.Sprintf("code: pathscol, %d guesses for each base, at most %d bases on an origin", perBase, bases)),
		)
	}
	if c.httpRuns {
		controls := int64(fetch.MaxProbeDirs)
		if c.sweepsRun {
			controls += pathscol.MaxControls
		}
		r.Parts = append(r.Parts, rangeOf("control requests that tell a catch-all answer from a page", 0, n*controls,
			fmt.Sprintf("code: fetch.MaxProbeDirs (%d) for the crawl's directories, and pathscol.MaxControls (%d) for the sweep's guard, sent only once an answer could be a hit", fetch.MaxProbeDirs, pathscol.MaxControls)))
		if !env.noFavicon {
			r.Parts = append(r.Parts, rangeOf("the favicon", 0, n*faviconHigh, "code: httpcol's favicon asks at most two requests; one may be a path the sweep asks already"))
		}
		r.Parts = append(r.Parts, rangeOf("the pages, routes and scripts the crawl reads beyond the front page", 0, n*crawlHigh,
			"measured: 9 on the Juice Shop-shaped fixture, 3 on the DVWA-shaped one, 0 on VAmPI's; a larger site sends more"))
	}
	if env.render {
		r.Parts = append(r.Parts, rangeOf("Chrome's requests for the pages it loads (-browser)", n, n*chromeHigh,
			"measured: 10 on the Juice Shop-shaped fixture, 9 on the DVWA-shaped one (two pages), 1 on VAmPI's; -browser loads each page the crawl finds, so a larger site sends more"))
	}
	r.NotIn = retriesNote
	return r
}

// retriesNote is what no range counts: a request sent again after it failed.
var retriesNote = []string{"requests sent again: by default at most one for each request that got no answer from a host that had answered (-retry 1; -retry 0 turns it off, -retry N allows N), and with -backoff up to 3 for one answered 429 or 503; each is a line of the ledger marked with its attempt"}

// shotsRange is the shots stage: Chrome's own requests for each page.
func shotsRange(floor int64) *expectedRange {
	if floor == 0 {
		return nil
	}
	return &expectedRange{Answers: floor, Per: "web service", NotIn: retriesNote, Parts: []rangePart{
		rangeOf("Chrome's requests for the page's scripts, styles, images and API calls", 0, floor*(chromeHigh-1),
			"measured: 9 on the Juice Shop-shaped fixture, 4 on the DVWA-shaped one, 0 on VAmPI's; a heavier page asks for more"),
	}}
}

// verifyRange is the verify stage: for each web service, the reads and the
// sign-in attempts of the catalog for the product it is confirmed to run.
func verifyRange(c rangeCounts, env costEnv) *expectedRange {
	n := c.answers()
	if n == 0 || !env.verify && !env.verifyLogins {
		return nil
	}
	r := &expectedRange{Answers: n, Per: "web service"}
	// One service runs one product: the most a service can be asked is the
	// most any one product has, of the checks that are on.
	reads, logins := map[string]int{}, map[string]int{}
	if env.verify {
		for _, u := range verify.UnauthReads() {
			reads[productname.Key(u.Product)] = len(verify.ReadsForProduct(u.Product))
		}
	}
	if env.verifyLogins {
		for _, l := range verify.DefaultLogins() {
			logins[productname.Key(l.Product)] += 3
		}
	}
	most := 0
	for k := range reads {
		most = max(most, reads[k]+logins[k])
	}
	for k := range logins {
		most = max(most, reads[k]+logins[k])
	}
	var from []string
	if env.verify {
		from = append(from, "one GET for each plain read of verify.UnauthReads")
	}
	if env.verifyLogins {
		from = append(from, "3 requests for each default pair of verify.DefaultLogins (2 controls and the attempt)")
	}
	r.Parts = append(r.Parts, rangeOf("the reads and default sign-ins of the product a service is confirmed to run", 0, n*int64(most),
		fmt.Sprintf("code: the catalog, %s; the most any one product has is %d requests", strings.Join(from, ", "), most)))
	r.NotIn = []string{
		"the read of each distinct path the advisories of a confirmed product name (-advisories-confirm): one GET each, from the advisory index",
		"one connect for each data-store or console service the port scan finds open (-verify, -verify-logins): known when the scan ends",
	}
	return r
}

// sessionRange is the stage of requests sent with no collector named: the
// checks a run with a session makes that it still holds.
func sessionRange(c rangeCounts, env costEnv) *expectedRange {
	every := int64(max(env.sessionEvery, 1))
	checks := (c.totalFloor + every - 1) / every
	return &expectedRange{Answers: 1, Per: "run", Parts: []rangePart{
		rangeOf("the start's search for a page that answers differently with the session and without it", 0, 2*sessionCandidates,
			fmt.Sprintf("code: watchSession, at most %d pages, each asked twice", sessionCandidates)),
		rangeOf("the later search for it in the answers the run gets", 0, 2*int64(fetch.SessionProbes),
			fmt.Sprintf("code: fetch.SessionProbes, at most %d JSON answers, each asked twice", fetch.SessionProbes)),
		rangeOf("the check that the session holds", 0, checks,
			fmt.Sprintf("code: fetch's session guard, one request for each -session-every (%d) requests the run sends", every)),
	}, NotIn: []string{"signing in again when the session ends (-login): Chrome's requests are the sign-in stage's"}}
}
