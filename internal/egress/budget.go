package egress

import (
	"context"
	"sync"
	"sync/atomic"

	"golang.org/x/time/rate"

	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// SessionTick, when set, is asked about each request counted with Spend:
// a signed-in run checks that its session lives, and an error refuses the
// request (fetch sets it).
var SessionTick func(ctx context.Context) error

// SetMaxRequests caps the requests a run sends to its targets (-max-requests,
// or what is left of a program's daily budget); zero is no cap.
func (p *Policy) SetMaxRequests(n int64) { p.maxReq.Store(n) }

// MaxRequests is the cap, zero for none.
func (p *Policy) MaxRequests() int64 { return p.maxReq.Load() }

// SetRate paces the requests to targets: perSecond over all hosts (-rate);
// zero is no pace. The bucket holds 4% of a second, so no second of requests
// is more than 5% over the rate.
func (p *Policy) SetRate(perSecond float64) {
	p.paceMu.Lock()
	defer p.paceMu.Unlock()
	p.pace, p.paceR = nil, 0
	if perSecond > 0 {
		p.pace, p.paceR = rate.NewLimiter(rate.Limit(perSecond), max(1, int(perSecond/25))), perSecond
	}
}

// Rate is the pace in requests per second (-rate), or 0 without one.
func (p *Policy) Rate() float64 {
	p.paceMu.Lock()
	defer p.paceMu.Unlock()
	return p.paceR
}

// Spend accounts for one request to a target before it is sent: it waits
// for the run's pace, and refuses with neterr.ErrBudget once the budget is
// spent, and with neterr.ErrKilled once the kill file exists. Every request
// to a target goes through it (GETs, path and parameter guesses, GraphQL,
// pages loaded in Chrome).
func (p *Policy) Spend(ctx context.Context) error { return p.spend(ctx, true) }

// SpendUnpaced is Spend without the wait for the pace: for a request
// whose sender waits for it itself, when it is sent (Chrome's pages),
// not when it is counted, so that no number of them is let go at once.
func (p *Policy) SpendUnpaced(ctx context.Context) error { return p.spend(ctx, false) }

func (p *Policy) spend(ctx context.Context, paced bool) error {
	if err := p.SpendCounted(ctx, paced); err != nil {
		return err
	}
	if f := SessionTick; f != nil {
		if err := f(ctx); err != nil {
			p.Refund() // never sent: the session ended
			if w, _ := ctx.Value(refusedKey{}).(*watch); w != nil {
				w.used.Add(-1)
			}
			return err
		}
	}
	return nil
}

// SpendCounted is Spend without the session check: for the check's own
// requests.
func (p *Policy) SpendCounted(ctx context.Context, paced bool) error {
	w, _ := ctx.Value(refusedKey{}).(*watch)
	if err := p.Killed(); err != nil {
		if w != nil {
			w.refused.Store(true)
		}
		return err
	}
	for {
		n := p.sent.Load()
		if m := p.maxReq.Load(); m > 0 && n >= m {
			if w != nil {
				w.refused.Store(true)
			}
			return neterr.ErrBudget
		}
		if p.sent.CompareAndSwap(n, n+1) {
			break
		}
	}
	p.useReserve()
	if w != nil {
		w.used.Add(1)
	}
	if !paced {
		return nil
	}
	if err := p.Pace(ctx); err != nil {
		p.Refund() // never sent
		if w != nil {
			w.used.Add(-1)
		}
		return err
	}
	return nil
}

// Pace waits for the run's pace (-rate) without counting a request: for
// one counted with Take that is sent as a run's own request would be (a
// request of Chrome's).
//
// The kill file ends the wait: a request counted before it appeared and
// still waiting its turn is not sent after it.
func (p *Policy) Pace(ctx context.Context) error { return p.pace1(ctx, 1, true) }

// PaceN waits for the places of n sends at once (a port scan's batch of
// connects, a datagram), counting none: the caller counts them as it sends.
// Without a pace it only looks for the kill file.
func (p *Policy) PaceN(ctx context.Context, n int) error { return p.pace1(ctx, n, false) }

func (p *Policy) pace1(ctx context.Context, n int, hold bool) error {
	p.paceMu.Lock()
	lim := p.pace
	p.paceMu.Unlock()
	if lim != nil && hold {
		p.held.Add(1) // counted, and waiting for its turn: not sent yet
		defer p.held.Add(-1)
	}
	wake := p.killWake()
	if lim != nil {
		wctx, stop := ctx, func() {}
		if wake != nil {
			var cancel context.CancelFunc
			wctx, cancel = context.WithCancel(ctx)
			go func() {
				select {
				case <-wake:
					cancel()
				case <-wctx.Done():
				}
			}()
			stop = cancel
		}
		var err error
		for n > 0 && err == nil { // a batch larger than the burst goes in parts
			k := min(n, max(lim.Burst(), 1))
			err = lim.WaitN(wctx, k)
			n -= k
		}
		stop()
		if k := p.Killed(); k != nil {
			return k
		}
		if err != nil {
			if ctx.Err() == nil {
				// Too little time left to keep the pace: the work stops at
				// the deadline, as a run's -timeout stops it, and is not
				// a failure of the target.
				select {
				case <-ctx.Done():
				case <-wake:
					return p.Killed()
				}
				return ctx.Err()
			}
			return err
		}
		return nil
	}
	if k := p.Killed(); k != nil {
		return k
	}
	return ctx.Err()
}

type refusedKey struct{}

type watch struct {
	refused atomic.Bool
	used    atomic.Int64

	mu   sync.Mutex
	down error // the first request refused for an origin that stopped answering
}

// Stopped is the refusal a request made with ctx (marked by WatchBudget)
// got because its origin stopped answering, or nil: the task is not done,
// and azhaq resume runs it again.
func Stopped(ctx context.Context) error {
	w, _ := ctx.Value(refusedKey{}).(*watch)
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.down
}

// MarkStopped notes on ctx (marked by WatchBudget) that a request was
// refused because its origin stopped answering. Harmless without a mark.
func MarkStopped(ctx context.Context, err error) {
	if w, _ := ctx.Value(refusedKey{}).(*watch); w != nil {
		w.mu.Lock()
		if w.down == nil {
			w.down = err
		}
		w.mu.Unlock()
	}
}

// MarkRefused notes on ctx that the budget refused a request made with it.
func MarkRefused(ctx context.Context) {
	if w, _ := ctx.Value(refusedKey{}).(*watch); w != nil {
		w.refused.Store(true)
	}
}

// WatchBudget marks ctx so that refused reports whether the budget refused
// a request made with it (a collector may take a refused request for a
// path that does not exist, and its work is then not done), and used how
// many it allowed.
func WatchBudget(ctx context.Context) (_ context.Context, refused func() bool, used func() int) {
	w := new(watch)
	return context.WithValue(ctx, refusedKey{}, w), w.refused.Load, func() int { return int(w.used.Load()) }
}

// Take accounts for one connection to a target that is not an HTTP
// request (a port scan's connect): it counts against the budget, which
// may refuse it with neterr.ErrBudget, and is paced by its caller.
func (p *Policy) Take() error {
	if err := p.Killed(); err != nil {
		return err
	}
	for {
		n := p.sent.Load()
		if m := p.maxReq.Load(); m > 0 && n >= m {
			return neterr.ErrBudget
		}
		if p.sent.CompareAndSwap(n, n+1) {
			return nil
		}
	}
}

// Reserve sets aside n more requests of the budget for web work already
// known to be coming: a service a port sweep found open and named web. A
// sweep (TakeSweep) leaves them unspent, and each request a web task sends
// uses one of them up, so that a budget smaller than the sweep still maps
// the services found. Without a budget it holds nothing back.
func (p *Policy) Reserve(n int64) { p.reserve.Add(n) }

// Reserved is what Reserve set aside and web requests have not yet used.
func (p *Policy) Reserved() int64 { return p.reserve.Load() }

func (p *Policy) useReserve() {
	for {
		r := p.reserve.Load()
		if r <= 0 || p.reserve.CompareAndSwap(r, r-1) {
			return
		}
	}
}

// TakeSweep is Take for the connections of a port sweep: it refuses what
// the reserve holds for web work (Reserve), with neterr.ErrBudget.
func (p *Policy) TakeSweep() error {
	if err := p.Killed(); err != nil {
		return err
	}
	for {
		n := p.sent.Load()
		if m := p.maxReq.Load(); m > 0 && n+p.reserve.Load() >= m {
			return neterr.ErrBudget
		}
		if p.sent.CompareAndSwap(n, n+1) {
			return nil
		}
	}
}

// SweepRoom is how many connects a sweep may still send: the budget left,
// less what the reserve holds. Without a budget nothing refuses a sweep, and
// it is 0.
func (p *Policy) SweepRoom() int64 {
	m := p.maxReq.Load()
	if m <= 0 {
		return 0
	}
	return max(0, m-p.sent.Load()-p.reserve.Load())
}

// Refund gives back one request counted with Take or Spend that was not
// sent after all (the page closed while it waited for the pace).
func (p *Policy) Refund() {
	for {
		n := p.sent.Load()
		if n <= 0 || p.sent.CompareAndSwap(n, n-1) {
			return
		}
	}
}

// Count accounts for requests already sent without asking (a worker
// process's): they count against the budget, which may then be spent.
func (p *Policy) Count(n int) { p.sent.Add(int64(n)) }

// Spent says nothing more is sent: the budget is spent or a kill file exists.
func (p *Policy) Spent() bool {
	m := p.maxReq.Load()
	return m > 0 && p.sent.Load() >= m || p.Killed() != nil
}

// Sent is how many requests the run has sent to its targets.
func (p *Policy) Sent() int64 { return p.sent.Load() }

// DNSQueries is how many DNS queries the run has sent to resolvers, retries
// and wildcard probes included: the lines of class dns in the ledger. They
// are not requests to targets and are not in Sent.
func (p *Policy) DNSQueries() int64 { return p.dnsq.Load() }

// DNSTotal is how many DNS queries the process has sent since it started,
// over every Reset: what a command or a ledger reads its own from, as the
// difference of two.
func (p *Policy) DNSTotal() int64 { return p.dnsAll.Load() + p.dnsq.Load() }

// Total is how many requests the process has sent to its targets since it
// started, over every Reset: a command that resets between its parts (roles
// does) reads what it sent from the difference of two.
func (p *Policy) Total() int64 { return p.gone.Load() + p.sent.Load() }

// Hold notes n requests counted and not yet known to have left (one Chrome
// was let send); Release says they left or were given back. Departed does
// not count them.
func (p *Policy) Hold(n int) { p.held.Add(int64(n)) }

// Release is Hold's end.
func (p *Policy) Release(n int) {
	for {
		h := p.held.Load()
		if p.held.CompareAndSwap(h, max(h-int64(n), 0)) {
			return
		}
	}
}

// Departed is Sent without the requests still waiting for the pace or not
// yet seen leaving Chrome: what a progress line reports, which never goes
// back when one of those is given back.
func (p *Policy) Departed() int64 { return max(p.sent.Load()-p.held.Load(), 0) }

// Package-level forms for the policy in use.

func SetMaxRequests(n int64)                             { Current().SetMaxRequests(n) }
func MaxRequests() int64                                 { return Current().MaxRequests() }
func SetRate(perSecond float64)                          { Current().SetRate(perSecond) }
func Rate() float64                                      { return Current().Rate() }
func Spend(ctx context.Context) error                    { return Current().Spend(ctx) }
func SpendUnpaced(ctx context.Context) error             { return Current().SpendUnpaced(ctx) }
func SpendCounted(ctx context.Context, paced bool) error { return Current().SpendCounted(ctx, paced) }
func Pace(ctx context.Context) error                     { return Current().Pace(ctx) }
func PaceN(ctx context.Context, n int) error             { return Current().PaceN(ctx, n) }
func Take() error                                        { return Current().Take() }
func TakeSweep() error                                   { return Current().TakeSweep() }
func SweepRoom() int64                                   { return Current().SweepRoom() }
func Reserve(n int64)                                    { Current().Reserve(n) }
func Reserved() int64                                    { return Current().Reserved() }
func Refund()                                            { Current().Refund() }
func Count(n int)                                        { Current().Count(n) }
func Spent() bool                                        { return Current().Spent() }
func Sent() int64                                        { return Current().Sent() }
func Total() int64                                       { return Current().Total() }
func DNSQueries() int64                                  { return Current().DNSQueries() }
func DNSTotal() int64                                    { return Current().DNSTotal() }
func Hold(n int)                                         { Current().Hold(n) }
func Release(n int)                                      { Current().Release(n) }
func Departed() int64                                    { return Current().Departed() }
