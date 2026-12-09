package egress

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
)

// The kinds of lookup the scope holds, as the summary counts them.
const (
	HeldName     = "names"          // a name asked of a resolver, a name server's included
	HeldReverse  = "reverse names"  // the PTR of an address
	HeldTarget   = "CNAME targets"  // the registration of a CNAME target's domain
	HeldZone     = "wildcard zones" // a parent zone's random-label probe
	HeldRedirect = "redirects"      // a redirect hop to a host
)

// HeldKinds lists the kinds in the order the summary names them.
var HeldKinds = []string{HeldName, HeldReverse, HeldTarget, HeldZone, HeldRedirect}

type askKey struct{}

type judgedKey struct{}

// judged marks ctx: the name was settled by something else, so CheckDNS lets
// it through. A connection's name is the URL's host, held to the scope when
// the request was checked, or the user's own proxy, which is not a target.
func judged(ctx context.Context) context.Context { return context.WithValue(ctx, judgedKey{}, true) }

type asking struct{ kind, about string }

// Asking marks ctx: the DNS questions made with it are of this kind, and,
// when about is not empty, are about that name or address (a service asked
// for the AS of a target's address): the scope judges it in place of the
// question's own name. A reverse name is judged by its address anyway.
func Asking(ctx context.Context, kind, about string) context.Context {
	about = strings.TrimSuffix(about, ".")
	if about != "" {
		ctx = ledger.WithAbout(ctx, about)
	}
	return context.WithValue(ctx, askKey{}, asking{kind: kind, about: about})
}

// subject is what the scope judges of a DNS question and the kind it counts as.
func subject(ctx context.Context, name string, qtype uint16) (what, kind string) {
	a, _ := ctx.Value(askKey{}).(asking)
	what, kind = strings.TrimSuffix(name, "."), a.kind
	if ip, ok := normalize.ReverseAddr(what); ok {
		what = ip.String()
		if kind == "" {
			kind = HeldReverse
		}
	}
	if a.about != "" {
		what = a.about
	}
	if kind == "" {
		kind = HeldName
	}
	return what, kind
}

// heldSamples is how many subjects of a kind the summary names.
const heldSamples = 3

type heldTally struct {
	mu sync.Mutex
	n  map[string]int
	at map[string][]string
}

func (h *heldTally) add(kind, what string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.n == nil {
		h.n, h.at = map[string]int{}, map[string][]string{}
	}
	h.n[kind]++
	if len(h.at[kind]) < heldSamples {
		for _, s := range h.at[kind] {
			if s == what {
				return
			}
		}
		h.at[kind] = append(h.at[kind], what)
	}
}

func (h *heldTally) clear() {
	h.mu.Lock()
	h.n, h.at = nil, nil
	h.mu.Unlock()
}

// Held is how many lookups of each kind the scope kept from being sent, and
// the first few names or addresses of each.
func (p *Policy) Held() (counts map[string]int, samples map[string][]string) {
	p.heldQ.mu.Lock()
	defer p.heldQ.mu.Unlock()
	counts, samples = map[string]int{}, map[string][]string{}
	for k, n := range p.heldQ.n {
		counts[k], samples[k] = n, append([]string(nil), p.heldQ.at[k]...)
	}
	return counts, samples
}

// CheckDNS holds a DNS question to the scope before it is sent, as a request
// to a target is held in check: nil when it is in scope (or the run has none),
// else neterr.ErrOutOfScope, with the lookup counted under its kind. The
// resolver asked is not judged, only what is asked of it: the question's
// name, or the address of a reverse name.
func (p *Policy) CheckDNS(ctx context.Context, name string, qtype uint16) error {
	allow := p.Scope()
	if allow == nil || ctx.Value(judgedKey{}) != nil {
		return nil
	}
	what, kind := subject(ctx, name, qtype)
	if allow(what) {
		return nil
	}
	p.heldQ.add(kind, what)
	return fmt.Errorf("%w: the %s question about %s is not asked", neterr.ErrOutOfScope, dns.TypeToString[qtype], what)
}

// CheckDNS is Current().CheckDNS.
func CheckDNS(ctx context.Context, name string, qtype uint16) error {
	return Current().CheckDNS(ctx, name, qtype)
}

// CheckHop holds a redirect hop to next to the scope before it is requested:
// nil when its host is in scope, else neterr.ErrOutOfScope, counted. A host in
// scope on another port only is not counted here: the port skip says it.
func (p *Policy) CheckHop(next string) error {
	allow := p.Scope()
	if allow == nil {
		return nil
	}
	u, err := url.Parse(next)
	if err != nil || u.Hostname() == "" || allow(u.Hostname()) {
		return nil
	}
	p.heldQ.add(HeldRedirect, normalize.Hostname(u.Hostname()))
	return neterr.ErrOutOfScope
}

// CheckHop is Current().CheckHop.
func CheckHop(next string) error { return Current().CheckHop(next) }

// Held is Current().Held.
func Held() (counts map[string]int, samples map[string][]string) { return Current().Held() }
