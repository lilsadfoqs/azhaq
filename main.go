// azhaq: the only recon tool you need. One command: azhaq TARGET.
package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/hosts"
	"github.com/lilsadfoqs/azhaq/internal/names"
	"github.com/lilsadfoqs/azhaq/internal/prints"
	"github.com/lilsadfoqs/azhaq/internal/web"
)

type headers http.Header

func (h headers) String() string { return "" }
func (h headers) Set(s string) error {
	k, v, ok := strings.Cut(s, ":")
	if !ok {
		return fmt.Errorf("%q is not Name: value", s)
	}
	http.Header(h).Add(strings.TrimSpace(k), strings.TrimSpace(v))
	return nil
}

// roles are the values of -as: NAME=Header: value, one name as often as needed.
type roles []role

type role struct {
	name string
	h    headers
}

func (r *roles) String() string { return "" }
func (r *roles) Set(s string) error {
	name, h, ok := strings.Cut(s, "=")
	if !ok || name == "" || name == web.Nobody || strings.ContainsAny(name, ": ") {
		return fmt.Errorf("%q is not NAME=Header: value", s)
	}
	for _, x := range *r {
		if x.name == name {
			return x.h.Set(h)
		}
	}
	*r = append(*r, role{name, headers{}})
	return (*r)[len(*r)-1].h.Set(h)
}

func main() {
	if to := os.Getenv("AZHAQ_HEAP"); to != "" {
		go heap(to)
	}
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "azhaq:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("azhaq", flag.ContinueOnError)
	fs.SetOutput(stderr)
	h := headers{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"}}
	rate := fs.Float64("rate", 0, "requests a second (0: as fast as the target answers)")
	limit := fs.Duration("time", 30*time.Minute, "stop after this long and say what was not asked")
	post := fs.Bool("post", false, "try names of parameters in POST bodies as well; this may leave data behind")
	probe := fs.Bool("probe", false, "send what shows known holes and try factory passwords, some 4,000 requests a web server, for targets whose rules allow that; with -post also what writes")
	back := fs.String("back", "", "with -probe: `HOST` or HOST:FROM-TO, this machine as the target reaches it; azhaq listens there, and sends what makes a target call")
	all := fs.Bool("all", false, "with *.example.com: go on from the names to what their front pages show, the ports of their machines, and read each site that is not the same as another; give it hours with -time")
	private := fs.Bool("private", false, "with -all: names that point into a private network too")
	sites := fs.Bool("sites", false, "with *.example.com: look at the front page of every name found, over https and http")
	threads := fs.Int("threads", 40, "requests in flight")
	ua := fs.String("ua", "", "User-Agent")
	fs.Var(h, "H", "header `Name: value`, for every request; may be repeated")
	var as roles
	fs.Var(&as, "as", "somebody who is signed in, as `NAME=Header: value` (admin=Cookie: s=1f3); repeat it for others: what each of them and nobody gets is then compared")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: azhaq TARGET [flags]\nOne JSON fact a line on stdout; the summary on stderr.")
		fs.PrintDefaults()
	}
	target := ""
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return nil
			}
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		if target != "" {
			return fmt.Errorf("one target at a time: %s, %s", target, fs.Arg(0))
		}
		target, rest = fs.Arg(0), fs.Args()[1:]
	}
	if target == "" {
		fs.Usage()
		return fmt.Errorf("no target")
	}
	if *ua != "" {
		h["User-Agent"] = []string{*ua}
	}
	var caller *web.Back
	if *back != "" {
		var err error
		if caller, err = web.NewBack(*back); err != nil {
			return err
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, *limit)
	defer stop()
	if *all && (!strings.HasPrefix(target, "*.") || len(as) > 0) {
		return fmt.Errorf("-all goes with *.example.com, and without -as")
	}
	if d, ok := strings.CutPrefix(target, "*."); ok && *all {
		return everything(ctx, strings.ToLower(strings.TrimSuffix(d, ".")), web.NewClient(*threads, *rate, http.Header(h)), &web.Run{Probes: probes(*probe), Back: caller, Post: *post, Threads: *threads}, *private, stdout, stderr)
	}
	if d, ok := strings.CutPrefix(target, "*."); ok {
		var look func(ctx context.Context, names []string, w io.Writer) int
		if *sites {
			c := web.NewClient(4, *rate, http.Header(h))
			c.HTTP.Timeout = 10 * time.Second
			c.HTTP.Transport.(*http.Transport).IdleConnTimeout = 2 * time.Second // thousands of hosts
			look = func(ctx context.Context, names []string, w io.Writer) int {
				return len(web.Sites(ctx, c, names, *threads, w))
			}
		}
		return under(ctx, strings.ToLower(strings.TrimSuffix(d, ".")), look, stdout, stderr)
	}
	c := web.NewClient(*threads, *rate, http.Header(h))
	if _, err := netip.ParsePrefix(target); err == nil || net.ParseIP(target) != nil {
		all, err := hosts.Addresses(target)
		if err != nil {
			return err
		}
		return machines(ctx, target, all, c, *threads, *probe, *post, caller, stdout, stderr)
	}
	u, err := origin(ctx, c, target)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(stdout)
	sink := web.NewSink(flushing{w})
	begin := time.Now()
	r := &web.Run{Client: c, Sink: sink, Guesses: web.Guesses(), Prints: prints.Load(), Probes: probes(*probe), Back: caller, Names: web.Names(), More: web.MoreNames(), Post: *post, Threads: *threads, In: inside(u)}
	// A session given with -H is somebody's as well.
	if len(as) == 0 && (http.Header(h).Get("Cookie") != "" || http.Header(h).Get("Authorization") != "") {
		me := headers{}
		for _, k := range []string{"Cookie", "Authorization"} {
			if v := h[k]; len(v) > 0 {
				me[k] = v
			}
			delete(h, k)
		}
		as = roles{{"me", me}}
	}
	rules, notes := map[string]web.Tally(nil), []string(nil)
	if len(as) == 0 {
		rules = r.Do(ctx, u)
	} else {
		all := make([]*web.Role, len(as))
		for i, x := range as {
			all[i] = &web.Role{Name: x.name, Client: c.As(http.Header(x.h))}
		}
		rules, notes = web.Roles(ctx, r, all, u)
	}
	left := 0
	for _, t := range rules {
		left += t.Left
	}
	sum := map[string]any{"kind": "run", "target": u.String(), "requests": c.Asked, "seconds": int(time.Since(begin).Seconds()), "memory_mb": memory(), "found": sink.N, "rules": rules, "not_asked": left, "names_unheard": r.Unheard, "no_answer": c.Failed, "at_once": c.AtOnce(u.Host), "listened": listened(r.Listened), "listening": r.Listening}
	if len(as) > 0 {
		sum["sessions"], sum["not_asked_to_keep_the_session"] = notes, r.Left
		for _, x := range notes {
			fmt.Fprintln(stderr, "azhaq:", x)
		}
	}
	if len(r.Fell) > 0 {
		sum["asked_when_it_went_away"] = r.Fell
	}
	if len(r.Deadly) > 0 {
		sum["takes_it_down"] = r.Deadly
		fmt.Fprintln(stderr, "azhaq: the target goes away when this is asked:", strings.Join(r.Deadly, " "))
	}
	if r.Stopped != "" {
		sum["stopped"] = r.Stopped
		fmt.Fprintln(stderr, "stopped early:", r.Stopped)
	}
	b, _ := json.Marshal(sum)
	fmt.Fprintf(w, "%s\n", b)
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s: %d routes, %d files, %d sets of parameters, %d products, %d open or known holes; %d requests in %ds; not asked: %d\n", u, sink.N["route"], sink.N["file"], sink.N["param"], sink.N["product"], sink.N["open"]+sink.N["hole"], c.Asked, int(time.Since(begin).Seconds()), left)
	return nil
}

func probes(wanted bool) []*prints.Probe {
	if !wanted {
		return nil
	}
	return prints.Probes()
}

// machines finds the open ports of the addresses and what runs there. Web
// servers are read by their links and by the addresses products answer at.
func machines(ctx context.Context, target string, all []netip.Addr, c *web.Client, threads int, probe, post bool, back *web.Back, stdout, stderr io.Writer) error {
	begin, w, found := time.Now(), &locked{w: stdout}, map[string]int{}
	var mu sync.Mutex
	count := func(kind string, n int) { mu.Lock(); found[kind] += n; mu.Unlock() }
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	left := 0
	// What each web server took: the longest may be the one to leave out.
	type taken struct {
		URL     string               `json:"url"`
		Seconds int                  `json:"seconds"`
		Rules   map[string]web.Tally `json:"rules"`
	}
	webs := []taken{}
	r := &hosts.Run{Scan: hosts.NewScan(2000, c.Rate), Teller: teller(), Webs: 8, Pause: 15 * time.Second, Holes: prints.Load().CVEs,
		Emit: func(f hosts.Fact) { _ = enc.Encode(f); count(f.Kind, 1) },
		Web: func(ctx context.Context, u *url.URL) {
			sink := web.NewSink(w)
			x := &web.Run{Client: c, Sink: sink, Prints: prints.Load(), Probes: probes(probe), Back: back, Post: post, Guesses: web.ByPrints(), Threads: threads, In: inside(u)}
			start := time.Now()
			rules := x.Do(ctx, u)
			mu.Lock()
			webs = append(webs, taken{u.String(), int(time.Since(start).Seconds()), rules})
			for _, t := range rules {
				left += t.Left
			}
			mu.Unlock()
			for k, n := range sink.N {
				count(k, n)
			}
		}}
	sum := r.Do(ctx, all)
	secs := int(time.Since(begin).Seconds())
	slices.SortFunc(webs, func(a, b taken) int { return cmp.Compare(b.Seconds, a.Seconds) })
	if err := enc.Encode(map[string]any{"kind": "run", "target": target, "machines": sum.Machines, "quiet": sum.Quiet, "calls": sum.Calls, "requests": c.Asked, "seconds": secs, "memory_mb": memory(), "found": found, "no_answer": c.Failed, "ports_not_called": sum.NotAsked, "not_asked": left, "webs": webs}); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s: %d machines (%d addresses quiet), %d open ports, %d products, %d routes; %d calls and %d requests in %ds; not called: %d, not asked: %d\n", target, sum.Machines, sum.Quiet, found["port"], found["product"], found["route"], sum.Calls, c.Asked, secs, sum.NotAsked, left)
	return nil
}

// locked lets several write whole lines to one place.
type locked struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *locked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// under finds the names under a domain.
func under(ctx context.Context, domain string, look func(ctx context.Context, names []string, w io.Writer) int, stdout, stderr io.Writer) error {
	d, err := names.NewDNS(names.Resolvers)
	if err != nil {
		return err
	}
	defer d.Close()
	begin, n, leads := time.Now(), 0, 0
	var there []string
	var mu sync.Mutex
	w := bufio.NewWriter(stdout)
	line := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(v)
		fmt.Fprintf(w, "%s\n", b)
		w.Flush()
	}
	r := &names.Run{DNS: d, Asker: names.NewAsker(), Domain: domain, Words: names.Words(), Sources: 2 * time.Minute, Emit: func(f names.Fact) {
		line(f)
		mu.Lock()
		defer mu.Unlock()
		if f.Kind == "name" {
			n++
			there = append(there, f.Name)
		} else {
			leads++
		}
	}}
	rules := r.Do(ctx)
	found := map[string]int{"name": n, "lead": leads}
	if look != nil {
		found["site"] = look(ctx, there, &locked{w: flushing{w}})
	}
	secs := int(time.Since(begin).Seconds())
	line(map[string]any{"kind": "run", "target": "*." + domain, "questions": d.Asked, "seconds": secs, "memory_mb": memory(), "found": found, "rules": rules, "not_finished": r.Bad, "not_answered": r.Silent, "servers": d.Load()})
	fmt.Fprintf(stderr, "*.%s: %d names, %d leads; %d questions in %ds; names without an answer: %d; sources that did not finish: %d\n", domain, n, leads, d.Asked, secs, r.Silent, len(r.Bad))
	return ctx.Err()
}

type flushing struct{ *bufio.Writer }

func (f flushing) Write(p []byte) (int, error) {
	n, err := f.Writer.Write(p)
	if err == nil {
		err = f.Flush()
	}
	return n, err
}

// origin turns what the user typed into an address that answers.
func origin(ctx context.Context, c *web.Client, s string) (*url.URL, error) {
	try := []string{s}
	if !strings.Contains(s, "://") {
		try = []string{"https://" + s, "http://" + s}
	}
	for _, t := range try {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("%q is not a target", s)
		}
		if u.Path == "" {
			u.Path = "/"
		}
		if c.Get(ctx, u).Status != 0 {
			return u, nil
		}
	}
	return nil, fmt.Errorf("%s does not answer", s)
}

// inside: a target with a port is that port only; one without is the host's
// web ports.
func inside(t *url.URL) func(*url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return func(u *url.URL) bool {
		if !strings.EqualFold(u.Hostname(), t.Hostname()) {
			return false
		}
		if t.Port() != "" {
			return port(u) == port(t)
		}
		return port(u) == "80" || port(u) == "443"
	}
}

// listened says where names of parameters were looked for, each page once.
func listened(all []string) []string {
	slices.Sort(all)
	return slices.Compact(all)
}

// heap writes who holds the memory each time it has doubled, from 1 GB on.
func heap(to string) {
	for at := 1 << 30; ; time.Sleep(time.Second) {
		var m runtime.MemStats
		if runtime.ReadMemStats(&m); m.HeapInuse < uint64(at) {
			continue
		}
		if f, err := os.Create(fmt.Sprintf("%s.%d", to, at>>30)); err == nil {
			_ = pprof.WriteHeapProfile(f)
			_ = f.Close()
		}
		at *= 2
	}
}

// memory is what the run took from the system at its most, in MB.
func memory() int {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.Sys >> 20)
}
