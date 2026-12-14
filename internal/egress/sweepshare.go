package egress

import (
	"context"
	"maps"
	"net/http"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// The request budget is shared by stage. The built-in sweep (azhaq-paths: the
// guesses of an API description, the path checks, the exposure and product
// checks) may send up to its share and no more; the rest of the budget is
// held for the pages, scripts and descriptions the answers lead to, which
// the sweep would otherwise take whole.
const sweepCollector = "azhaq-paths"

var sweep struct {
	mu      sync.Mutex
	on      bool
	limit   int64
	spent   int64
	refused map[string]int64 // purpose → checks refused
	by      map[string]int64 // purpose → checks sent
}

type exemptKey struct{}

// WithoutSweepShare marks ctx so that the requests made with it are not
// counted against the sweep's share: the description guesses under an API
// base are asked late, and what they find is what the held requests are for.
func WithoutSweepShare(ctx context.Context) context.Context {
	return context.WithValue(ctx, exemptKey{}, true)
}

// SetSweepShare sets the most requests the built-in sweep may send; a negative
// n, the default, sets no share.
func SetSweepShare(n int64) {
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	sweep.on, sweep.limit, sweep.spent = n >= 0, max(n, 0), 0
	sweep.refused, sweep.by = map[string]int64{}, map[string]int64{}
}

// SweepShare is the share set, what the sweep has sent of it and by purpose,
// and the checks it was refused, by purpose. on is false when there is no
// share.
func SweepShare() (limit, spent int64, sent, refused map[string]int64, on bool) {
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	return sweep.limit, sweep.spent, maps.Clone(sweep.by), maps.Clone(sweep.refused), sweep.on
}

// admitSweep counts a request of the sweep against its share, or refuses it
// with neterr.ErrSweepShare once the share is spent.
func admitSweep(req *http.Request) error {
	if req.URL == nil || req.Response != nil || ledger.CollectorOf(req.Context()) != sweepCollector {
		return nil
	}
	if req.Context().Value(exemptKey{}) != nil {
		return nil
	}
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	if !sweep.on {
		return nil
	}
	purpose := ledger.PurposeOf(req.Context())
	if sweep.spent >= sweep.limit {
		sweep.refused[purpose]++
		MarkRefused(req.Context())
		return neterr.ErrSweepShare
	}
	sweep.spent++
	sweep.by[purpose]++
	return nil
}
