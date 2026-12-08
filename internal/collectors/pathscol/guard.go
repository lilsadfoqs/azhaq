package pathscol

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// Why the guard drops an answer. Each is counted in the sweep's record
// (`dropped`) and the summary's path_checks, never discarded silently.
const (
	DropReference = "the answer is the host's answer for a path that cannot exist"
	DropDirectory = "the answer is the host's answer for a path that cannot exist in its directory"
	DropRoot      = "the answer is the same page as the host's root"
	DropEcho      = "the answer is a login or not-found page that names the path asked"
)

// ProductDrop is the reason under which a product check's answer is counted
// when the guard judged it to say nothing of its path: the check matched, and
// no product is named for it. why is one of the reasons above.
func ProductDrop(why string) string { return "no product named: " + why }

// MaxControls is the most requests the guard sends for one origin's sweep:
// the reference answer (a path that cannot exist) and the root page, which
// the page stage has answered already in a run, so it is not sent again.
// The directory references of fetch.CatchAll come on top, at most 24 an
// origin for the whole run, as for every catch-all check.
const MaxControls = 2

// wildcard judges the answers of one origin's sweep before any counts as a
// hit. It asks nothing until an answer could be one, and then two requests
// at most, whatever the number of paths: a host that answers every path
// the same way costs the same as one that answers none. Under a request
// cap the sweep asks both first (calibrate), so the checks in flight cannot
// spend the budget before an answer is judged.
type wildcard struct {
	origin string
	refed  sync.Once
	once   sync.Once
	sent   atomic.Int32
	root   fetch.Result
	rooted bool // the root page answered with a body, to compare with
	ref    *fetch.Control
	rootOK bool // the root page was answered or held: asked for, not refused
}

// reference asks for the path that cannot exist, once, unless the run holds it.
func (g *wildcard) reference(ctx context.Context, client *http.Client) {
	g.refed.Do(func() {
		ctl, asked := fetch.Reference(ledger.WithPurpose(ctx, ledger.PurposeControls), client, g.origin)
		g.ref = ctl
		if asked {
			g.sent.Add(1)
		}
	})
}

func (g *wildcard) calibrate(ctx context.Context, client *http.Client) {
	g.reference(ctx, client)
	g.once.Do(func() {
		ctx = ledger.WithPurpose(ctx, ledger.PurposeControls)
		res, cached, err := fetch.Do(ctx, client, g.origin+"/")
		if err == nil && !cached {
			g.sent.Add(1)
		}
		g.rootOK = err == nil
		g.root, g.rooted = res, err == nil && res.Status >= 200 && res.Status < 300 && len(res.Body) > 0
	})
}

// drop says why res says nothing of the path it asked, or "".
func (g *wildcard) drop(ctx context.Context, client *http.Client, res fetch.Result) string {
	g.calibrate(ctx, client)
	if same, _ := fetch.MatchesReference(ctx, client, res); same {
		return DropReference
	}
	if fetch.CatchAll(ctx, client, res) {
		return DropDirectory
	}
	if res.Status < 200 || res.Status >= 300 {
		return ""
	}
	u, err := url.Parse(res.RequestURL)
	if err != nil || u.Path == "" || u.Path == "/" {
		return ""
	}
	if g.rooted && fetch.SameAsRoot(g.root, res) {
		return DropRoot
	}
	var ct string
	if res.Header != nil {
		ct = res.Header.Get("Content-Type")
	}
	f := proof.Fields(u.Path, ct, res.Body)
	title, _ := f["answer_title"].(string)
	login, _ := f["login"].(bool)
	if proof.EchoPage(u.EscapedPath(), title, login, res.Body) != "" {
		return DropEcho
	}
	return ""
}

// settled says the guard judged res with every control it needs: a budget
// that refused one leaves an answer it cannot tell from a catch-all page, which
// a stopped run must not keep as a hit. Call it after drop.
func (g *wildcard) settled(ctx context.Context, client *http.Client, res fetch.Result) bool {
	return g.ref != nil && g.rootOK && fetch.CatchAllJudged(ctx, client, res)
}
