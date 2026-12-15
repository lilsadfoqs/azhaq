package egress

import (
	"net"
	"net/http"
	"strings"
	"sync"
)

// resendLimit is how many requests to one origin the HTTP client may send
// again before the run stops reusing connections to it. One alone is an idle
// timeout after a pause; a second says the listener closes the connections
// it leaves open.
const resendLimit = 2

// resends is, for each origin of the run, how many of its requests were
// written more than once, and which origins are no longer given a pooled
// connection.
type resends struct {
	mu    sync.Mutex
	count map[string]int
	fresh map[string]bool
}

func (r *resends) clear() {
	r.mu.Lock()
	r.count, r.fresh = nil, nil
	r.mu.Unlock()
}

// originOf is scheme, host and port of req's URL: what a connection belongs to.
func originOf(req *http.Request) string {
	u := req.URL
	if u == nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// resent is the ledger's word that the HTTP client wrote req again (writes
// is how many times it has now): the send is already out, so it is charged to
// the budget as a request, which may leave the budget spent and the next
// request refused; its answer is kept. The second request of an origin sent
// again ends the reuse of connections to it for the rest of the run.
func (p *Policy) resent(class Class, req *http.Request, writes int) {
	if class == Target || class == Proxy {
		p.Count(1)
	}
	if class != Target || writes != 2 {
		return
	}
	o := originOf(req)
	p.resend.mu.Lock()
	defer p.resend.mu.Unlock()
	if p.resend.count == nil {
		p.resend.count, p.resend.fresh = map[string]int{}, map[string]bool{}
	}
	if p.resend.count[o]++; p.resend.count[o] >= resendLimit {
		p.resend.fresh[o] = true
	}
}

// noReuse says req goes to an origin that is asked on a new connection each
// time (see resent).
func (p *Policy) noReuse(req *http.Request) bool {
	p.resend.mu.Lock()
	defer p.resend.mu.Unlock()
	return p.resend.fresh[originOf(req)]
}
