package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/hosts"
	"github.com/lilsadfoqs/azhaq/internal/names"
	"github.com/lilsadfoqs/azhaq/internal/prints"
	"github.com/lilsadfoqs/azhaq/internal/web"
	"github.com/lilsadfoqs/azhaq/internal/whole"
)

// everything goes from a domain to its names, their machines and their sites.
// LIKE says how a site is read.
func everything(ctx context.Context, domain string, c *web.Client, like *web.Run, private bool, stdout, stderr io.Writer) error {
	d, err := names.NewDNS(names.Resolvers)
	if err != nil {
		return err
	}
	defer d.Close()
	begin, out := time.Now(), &locked{w: flushing{bufio.NewWriter(stdout)}}
	var mu sync.Mutex
	found := map[string]int{}
	count := func(kind string, n int) { mu.Lock(); found[kind] += n; mu.Unlock() }
	line := func(kind string, v any) {
		b, _ := json.Marshal(v)
		_, _ = out.Write(append(b, '\n'))
		if kind != "" {
			count(kind, 1)
		}
	}
	type read struct {
		URL      string `json:"url"`
		Seconds  int    `json:"seconds"`
		NotAsked int    `json:"not_asked,omitempty"`
		Stopped  string `json:"stopped,omitempty"`
	}
	var webs []read
	var machines hosts.Sum
	s := &whole.Steps{
		Names: func(ctx context.Context) (all []whole.Name) {
			r := &names.Run{DNS: d, Asker: names.NewAsker(), Domain: domain, Words: names.Words(), Sources: 2 * time.Minute, Emit: func(f names.Fact) {
				line(f.Kind, f)
				if f.Kind == "name" {
					mu.Lock()
					all = append(all, whole.Name{Name: f.Name, Addr: f.Addr})
					mu.Unlock()
				}
			}}
			r.Do(ctx)
			return all
		},
		Fronts: func(ctx context.Context, all []string) (sites []whole.Site) {
			few := web.NewClient(4, c.Rate, c.Header)
			few.HTTP.Timeout = 10 * time.Second
			few.HTTP.Transport.(*http.Transport).IdleConnTimeout = 2 * time.Second // thousands of hosts
			for _, x := range web.Sites(ctx, few, all, like.Threads, out) {
				sites = append(sites, whole.Site{URL: x.URL, Face: x.Face})
			}
			count("site", len(sites))
			return sites
		},
		Ports: func(ctx context.Context, all []netip.Addr) (sites []whole.Site) {
			r := &hosts.Run{Scan: hosts.NewScan(2000, c.Rate), Teller: teller(), Webs: 8, Pause: 15 * time.Second, Holes: prints.Load().CVEs,
				Emit: func(f hosts.Fact) { line(f.Kind, f) },
				Web: func(_ context.Context, u *url.URL) {
					if p := u.Port(); p != "80" && p != "443" { // the front pages of names are read by name
						mu.Lock()
						sites = append(sites, whole.Site{URL: u})
						mu.Unlock()
					}
				}}
			machines = r.Do(ctx, all)
			return sites
		},
		Read: func(ctx context.Context, x whole.Site) {
			sink, start := web.NewSink(out), time.Now()
			r := &web.Run{Client: c, Sink: sink, Guesses: web.Guesses(), Prints: prints.Load(), Probes: like.Probes, Back: like.Back, Names: web.Names(), More: web.MoreNames(), Post: like.Post, Threads: like.Threads, In: inside(x.URL)}
			one := read{URL: x.URL.String()}
			for _, t := range r.Do(ctx, x.URL) {
				one.NotAsked += t.Left
			}
			one.Seconds, one.Stopped = int(time.Since(start).Seconds()), r.Stopped
			mu.Lock()
			webs = append(webs, one)
			mu.Unlock()
			for k, n := range sink.N {
				count(k, n)
			}
		},
		Skipped: func(name, why string) {
			line("", map[string]string{"kind": "skipped", "name": name, "why": why})
		},
		Private: private,
		AtOnce:  4, // a choice
	}
	sum := s.Do(ctx)
	secs := int(time.Since(begin).Seconds())
	slices.SortFunc(webs, func(a, b read) int { return cmp.Compare(b.Seconds, a.Seconds) })
	line("", map[string]any{"kind": "run", "target": "*." + domain, "questions": d.Asked, "requests": c.Asked, "calls": machines.Calls, "ports_not_called": machines.NotAsked, "seconds": secs, "memory_mb": memory(), "found": found, "done": sum, "webs": webs, "no_answer": c.Failed})
	fmt.Fprintf(stderr, "*.%s: %d names, %d machines with %d open ports, %d sites (%d read, %d the same as another, %d not read for want of time), %d routes, %d sets of parameters, %d open or known holes; %ds\n",
		domain, sum.Names, sum.Machines, found["port"], sum.Sites, sum.Read, sum.Alike, len(sum.Unread), found["route"], found["param"], found["open"]+found["hole"], secs)
	return nil
}

// teller tells services by what they say.
func teller() *hosts.Teller {
	t := hosts.NewTeller()
	t.Known = func(kind, said string) (string, string) {
		for _, f := range prints.Load().Voice(kind, said) {
			return f.Product, f.Version
		}
		return "", ""
	}
	return t
}
