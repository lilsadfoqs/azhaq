package engine

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/types"
)

// The reserve a port sweep holds for the web mapping of each service it finds
// (egress.ReserveFor) is given back when that mapping ends: when every task
// on the service's origins has finished, whatever it did not spend goes back
// to the sweep. A task the budget stopped, or one cancelled, has not finished,
// so its origin keeps the reserve for the resume.
//
// A sweep the reserve stopped (the budget was not spent) may end before the
// mapping does, and the room comes back after: the scan is run again, from
// where it stopped, once a reserve has been given back (regain).

// webOrigins are the host:port origins a task's work is done under: a URL's
// own, and, for a host or an address, its ports 80 and 443 (what the HTTP
// collector asks of every name). Lower case.
func webOrigins(seed types.Seed) []string {
	switch seed.Type {
	case types.TypeURL:
		u, err := url.Parse(seed.Key())
		if err != nil || u.Hostname() == "" {
			return nil
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		return []string{strings.ToLower(net.JoinHostPort(u.Hostname(), port))}
	case types.TypeHostname, types.TypeIPAddress:
		h := strings.ToLower(seed.Key())
		return []string{net.JoinHostPort(h, "80"), net.JoinHostPort(h, "443")}
	}
	return nil
}

// reserveWatch counts the tasks of each origin the reserve may be given back
// for: recorded and not finished.
type reserveWatch struct {
	live    map[string]int
	seen    map[string]bool // origins a task was recorded on
	touched map[string]bool // origins a task finished on
}

// counts says the task's origins are tracked: the port scan's own task is
// not (it ends with the sweep the reserve is held against).
func (s *scheduler) counts(t task) []string {
	col, ok := s.e.Cat.Get(t.col)
	if !ok || catalog.InfoOf(col).Flag == "ports" {
		return nil
	}
	return webOrigins(t.seed)
}

func (s *scheduler) noteRecorded(t task) {
	for _, o := range s.counts(t) {
		if s.rw.live == nil {
			s.rw.live, s.rw.seen, s.rw.touched = map[string]int{}, map[string]bool{}, map[string]bool{}
		}
		s.rw.live[o]++
		s.rw.seen[o] = true
	}
}

func (s *scheduler) noteFinished(t task) {
	for _, o := range s.counts(t) {
		if s.rw.live[o] > 0 {
			s.rw.live[o]--
			s.rw.touched[o] = true
		}
	}
}

// releaseMapped gives back the reserve of every service whose mapping has
// ended: all the origins its web work runs under have no task left, and some
// task ran on them.
func (s *scheduler) releaseMapped() {
	keys := egress.TakeFresh()
	for o := range s.rw.touched {
		keys = append(keys, egress.ReserveKeys(o)...)
	}
	clear(s.rw.touched)
	for _, k := range keys {
		ran, busy := false, false
		for _, o := range egress.ReserveOrigins(k) {
			ran = ran || s.rw.seen[o]
			busy = busy || s.rw.live[o] > 0
		}
		if ran && !busy {
			egress.ReleaseFor(k)
		}
	}
}

// regain is a port sweep a reserve stopped, with the count of reserves given
// back when its run began: it is run again once more have been given back.
type regain struct {
	t   task
	rel int64
}

// noteStarted keeps what a port sweep that may be stopped needs to be run
// again: the reserves given back when it began, so that one given back after
// it was refused, but before the loop saw it end, still counts.
func (s *scheduler) noteStarted(t task) {
	if s.sweeps(t) {
		if s.began == nil {
			s.began = map[string]int64{}
		}
		s.began[workID(t.col, t.seed)] = egress.Releases()
	}
}

// sweeps says t is a port sweep, the one task a reserve stops.
func (s *scheduler) sweeps(t task) bool {
	col, ok := s.e.Cat.Get(t.col)
	return ok && catalog.InfoOf(col).Flag == "ports"
}

// noteCapped keeps a port sweep the budget stopped while it was not spent: the
// reserve of a service still being mapped did. Only a sweep this process ran
// (noteStarted): a lent one's rows are the worker's, and the collector here has
// not learnt them.
func (s *scheduler) noteCapped(t task) {
	rel, ran := s.began[workID(t.col, t.seed)]
	if !ran || egress.Spent() {
		return
	}
	s.regain = append(s.regain, regain{t: t, rel: rel})
}

// startRegain runs again a sweep a reserve stopped, once a reserve was given
// back and the budget has room for it. It goes on where the first run
// stopped (the collector reads that from the row the run kept), so no port is
// asked twice, and the sweep never goes past what the budget less the
// reserves still held allows. A sweep stopped again with nothing given back
// since is left for azhaq resume.
func (s *scheduler) startRegain(ctx context.Context) bool {
	if ctx.Err() != nil || len(s.regain) == 0 || s.itemsSpent() || egress.Spent() || egress.SweepRoom() == 0 {
		return false
	}
	rel := egress.Releases()
	for i := 0; i < len(s.regain); {
		r := s.regain[i]
		if rel <= r.rel {
			i++
			continue
		}
		s.regain = slices.Delete(s.regain, i, i+1)
		if s.skip(r.t) {
			s.finish(r.t)
			s.unpark(r.t)
			continue
		}
		s.ran++
		s.start(ctx, r.t)
		return true
	}
	return false
}
