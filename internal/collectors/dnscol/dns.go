package dnscol

import (
	"context"
	"encoding/json"
	"github.com/lilsadfoqs/azhaq/internal/guard"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/fingerprint"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/takeover"
	"github.com/lilsadfoqs/azhaq/types"
)

const Name = "azhaq-dns"

// describeWorkers is how many names of a batch have their wildcard and
// takeover questions asked at once.
const describeWorkers = 64

// Collector resolves hostnames in batches through a resolver pool and
// drops names that do not resolve or only answer through a wildcard, so
// nothing probes them over HTTP.
type Collector struct {
	Pool    *dnsr.Pool
	Wild    *dnsr.Wildcards
	Workers int
	// KeepWild keeps a name that resolves only through a wildcard, marked
	// in its record: the names of a probe are the user's own.
	KeepWild bool
	// NoHints is a probe's: a CNAME's target is left to its own answer (a probe
	// asks the names it was given, and those its certificates and policies
	// name), and an apex is not asked for MX, TXT and NS.
	NoHints bool
	// NoTakeover leaves out the takeover check, and with it the question
	// about a CNAME target's domain.
	NoTakeover bool
}

// New returns a collector on pool, or on the default resolvers when nil.
func New(pool *dnsr.Pool) *Collector {
	if pool == nil {
		pool = dnsr.New(dnsr.Options{})
	}
	return &Collector{Pool: pool, Wild: dnsr.NewWildcards(pool), Workers: 128}
}

func Register(cat *catalog.Catalog) {
	cat.MustRegister(New(nil))
}

func (c *Collector) Name() string { return Name }

// Info: this collector only asks third parties or DNS resolvers.
func (c *Collector) Info() catalog.Info { return catalog.Info{Kind: catalog.Passive} }

func (c *Collector) Inputs() []types.SeedType { return []types.SeedType{types.TypeHostname} }

func (c *Collector) Outputs() []string { return []string{"dns"} }

// Asks no source: a name is looked up on the run's resolvers.
func (c *Collector) Asks(types.Seed) []string { return nil }

// Reach: the run's resolvers.
func (c *Collector) Reach() string { return catalog.ReachResolvers }

func (c *Collector) BatchSize() int { return 256 }

func (c *Collector) Run(ctx context.Context, seed types.Seed, emit func(types.Observation) error) (types.RunMeta, error) {
	metas, err := c.RunBatch(ctx, []types.Seed{seed}, func(_ types.Seed, o types.Observation) error { return emit(o) })
	if len(metas) == 0 {
		return types.RunMeta{Status: types.StatusOK}, err
	}
	return metas[0], err
}

func (c *Collector) RunBatch(ctx context.Context, seeds []types.Seed, emit func(types.Seed, types.Observation) error) ([]types.RunMeta, error) {
	hosts := make([]string, len(seeds))
	var names []string
	for i, s := range seeds {
		hosts[i] = hostOnly(s.Keys["fqdn"])
		if hosts[i] != "" && net.ParseIP(hosts[i]) == nil {
			names = append(names, hosts[i])
		}
	}
	answers := map[string]dnsr.Answer{}
	for _, a := range c.Pool.ResolveMany(ctx, names, c.Workers) {
		answers[a.Name] = a
	}
	metas := make([]types.RunMeta, len(seeds))
	// A run stopped in the middle of the batch keeps the names that were
	// answered; the rest are not recorded, and a resume asks them. What is
	// left to ask about an answered name (a wildcard check) gets a moment
	// of its own, and a name it cannot settle is not kept either.
	stopped := ctx.Err() != nil
	dctx := ctx
	if stopped {
		var cancel context.CancelFunc
		dctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
	}
	// What is left to ask about the answered names (the wildcard probes of
	// their parent zones, a CNAME target's registration) is asked for them
	// all at once: one after another each cost a round trip, and a batch of
	// names under many zones spent seconds in them after the last answer.
	// A zone is still probed once (Wildcards holds each to one probe).
	payloads := make([]map[string]any, len(seeds))
	described := make([]types.RunMeta, len(seeds))
	unsettled := make([]bool, len(seeds)) // the stopped run's moment ended before its questions were answered
	var wg sync.WaitGroup
	sem := make(chan struct{}, describeWorkers)
	for i := range seeds {
		host := hosts[i]
		payloads[i] = map[string]any{"fqdn": host}
		described[i] = types.RunMeta{Status: types.StatusOK}
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		if a := answers[host]; stopped && (a.Status == dnsr.StatusFailed || a.Status == dnsr.StatusBroken) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host string) {
			defer guard.Recover(ctx)
			defer wg.Done()
			defer func() { <-sem }()
			c.describe(dctx, host, answers[host], payloads[i], &described[i])
			unsettled[i] = stopped && dctx.Err() != nil
		}(i, host)
	}
	wg.Wait()
	for i, seed := range seeds {
		host := hosts[i]
		meta := described[i]
		payload := payloads[i]
		switch {
		case host == "":
			meta.Status, meta.Error = types.StatusError, "empty host"
			metas[i] = meta
			continue
		case net.ParseIP(host) != nil:
			payload["ips"] = []string{host}
		default:
			if a := answers[host]; stopped && (a.Status == dnsr.StatusFailed || a.Status == dnsr.StatusBroken) {
				metas[i] = types.RunMeta{Status: types.StatusCancelled}
				continue
			}
			if unsettled[i] {
				metas[i] = types.RunMeta{Status: types.StatusCancelled}
				continue
			}
		}
		raw, _ := json.Marshal(payload)
		if err := emit(seed, types.Observation{
			Collector: Name, Source: "dns", Kind: "dns",
			Payload: raw, Confidence: 0.95, ObservedAt: time.Now().UTC(),
		}); err != nil {
			return metas, err
		}
		meta.EmitCount = 1
		metas[i] = meta
	}
	return metas, ctx.Err()
}

// describe fills payload and meta from one answer.
func (c *Collector) describe(ctx context.Context, host string, a dnsr.Answer, payload map[string]any, meta *types.RunMeta) {
	payload["result"] = a.Status
	if len(a.CNAME) > 0 {
		payload["cname"] = a.CNAME[0]
		payload["cnames"] = a.CNAME
		if cn := a.CNAME[0]; cn != host && normalize.SameSite(host, cn) && !c.NoHints {
			meta.NextHints = append(meta.NextHints, types.Seed{Type: types.TypeHostname, Keys: map[string]string{"fqdn": cn}})
		}
	}
	if d, ok := takeover.Measure(host, a.CNAME, a.Status == dnsr.StatusNXDomain, a.Server); ok {
		payload["dangling"] = d
	}
	if len(a.CNAME) > 0 && !c.NoTakeover && (a.Status == dnsr.StatusNXDomain || a.Status == dnsr.StatusCNAME) {
		target := a.CNAME[len(a.CNAME)-1]
		gone := a.Status == dnsr.StatusNXDomain
		registered := true
		if gone && takeover.Service(target) == "" && !normalize.SameSite(host, target) {
			if d := takeover.Domain(target); d != "" {
				var asked bool
				if registered, asked = c.Pool.Registered(ctx, d); !asked {
					payload["takeover_not_asked"] = d + " is outside the scope: its registration was not asked (add it to -allow to ask)"
					registered = true // not shown free
				}
			}
		}
		if f, ok := takeover.ByCNAME(host, a.CNAME, gone, registered); ok {
			payload["takeover"] = f
		}
	}
	if len(a.CNAME) > 0 && !a.Live() && (a.Status == dnsr.StatusCNAME || a.Status == dnsr.StatusNXDomain) {
		// A name that is only a CNAME exists in DNS: a wildcard's is told
		// from a real one, as for a name with an address.
		if apex := normalize.RegistrableDomain(host); apex != "" && host != apex {
			if zone, answer, ok := c.Wild.Which(ctx, host, apex, a); ok {
				payload["wildcard"], payload["wildcard_of"], payload["wildcard_answer"] = true, zone, answer
				delete(payload, "dangling") // a wildcard's name is no record of the owner's
			}
		}
	}
	switch a.Status {
	case dnsr.StatusReserved:
		payload["skipped"] = "reserved" // may still be in /etc/hosts: let HTTP try
	case dnsr.StatusFailed:
		payload["error"] = a.Err
		payload["degraded"] = true // a resolver problem, not an answer
		if a.Resolver != "" {
			payload["resolver"] = a.Resolver
		}
	case dnsr.StatusNXDomain:
		payload["error"] = "nxdomain"
		meta.Drop = true
	case dnsr.StatusBroken:
		// Resolvers answered, all alike: the name resolves for nobody.
		payload["error"] = a.Err
		meta.Drop = true
	case dnsr.StatusNoData, dnsr.StatusCNAME:
		meta.Drop = true
	case dnsr.StatusHeld:
		payload["error"] = "not asked: outside the scope" // the egress scope kept the question back
		meta.Drop = true
	case dnsr.StatusOK:
		payload["ips"] = a.IPs()
		if name, kind := network(a); name != "" {
			payload["cdn"], payload["cdn_type"] = name, kind
		}
		apex := normalize.RegistrableDomain(host)
		if zone, answer, ok := c.Wild.Which(ctx, host, apex, a); apex != "" && host != apex && ok {
			payload["wildcard"], payload["wildcard_of"], payload["wildcard_answer"] = true, zone, answer
			if c.KeepWild {
				return
			}
			meta.Drop = true
			meta.NextHints = nil
			return
		}
		if host == apex && !c.NoHints {
			c.extras(ctx, host, payload) // a probe asks no MX, TXT or NS
		}
	}
}

// extras adds MX, TXT and NS records; asked for registrable domains only.
func (c *Collector) extras(ctx context.Context, host string, payload map[string]any) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, qt := range []uint16{dns.TypeMX, dns.TypeTXT, dns.TypeNS} {
		wg.Add(1)
		go func(qt uint16) {
			defer guard.Recover(ctx)
			defer wg.Done()
			m, err := c.Pool.Query(ctx, host, qt)
			if err != nil || m.Rcode != dns.RcodeSuccess {
				return
			}
			var hosts, txt []string
			for _, rr := range m.Answer {
				switch r := rr.(type) {
				case *dns.MX:
					hosts = append(hosts, r.Mx)
				case *dns.NS:
					hosts = append(hosts, r.Ns)
				case *dns.TXT:
					txt = append(txt, strings.Join(r.Txt, ""))
				}
			}
			mu.Lock()
			defer mu.Unlock()
			switch qt {
			case dns.TypeMX:
				payload["mx"] = recordHosts(hosts)
			case dns.TypeNS:
				payload["ns"] = recordHosts(hosts)
			case dns.TypeTXT:
				if len(txt) > 0 {
					payload["txt"] = txt
				}
			}
		}(qt)
	}
	wg.Wait()
}

func hostOnly(raw string) string {
	h := normalize.Hostname(raw)
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// recordHosts drops empty and "."-only names so JSON is [] rather than [""].
func recordHosts(xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if h := normalize.Hostname(x); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// network names the CDN, WAF or cloud in front of a name: by address
// first, then by CNAME target.
func network(a dnsr.Answer) (name, kind string) {
	for _, ip := range a.IPs() {
		if name, kind = fingerprint.Network(net.ParseIP(ip)); name != "" {
			return name, kind
		}
	}
	return fingerprint.NetworkByName(a.CNAME...)
}

// NoAddress says a dns row's name has no address of its own: it does not
// exist, has no address, ends a CNAME chain without one, or only a wildcard
// answers. Work waiting on such a name is dropped (Drop in describe).
func NoAddress(payload json.RawMessage) bool {
	var p struct {
		Result   string `json:"result"`
		Wildcard bool   `json:"wildcard"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return false
	}
	switch p.Result {
	case dnsr.StatusNXDomain, dnsr.StatusBroken, dnsr.StatusNoData, dnsr.StatusCNAME, dnsr.StatusHeld:
		return true
	}
	return p.Wildcard
}
