// azhaq: the only recon tool you need. One command: azhaq TARGET.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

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

func main() {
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
	threads := fs.Int("threads", 40, "requests in flight")
	ua := fs.String("ua", "", "User-Agent")
	fs.Var(h, "H", "header `Name: value`, for every request; may be repeated")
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
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, *limit)
	defer stop()
	if d, ok := strings.CutPrefix(target, "*."); ok {
		return under(ctx, strings.ToLower(strings.TrimSuffix(d, ".")), stdout, stderr)
	}
	c := web.NewClient(*threads, *rate, http.Header(h))
	u, err := origin(ctx, c, target)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(stdout)
	sink := web.NewSink(flushing{w})
	begin := time.Now()
	r := &web.Run{Client: c, Sink: sink, Guesses: web.Guesses(), Prints: prints.Load(), Threads: *threads, In: inside(u)}
	rules := r.Do(ctx, u)
	left := 0
	for _, t := range rules {
		left += t.Left
	}
	sum := map[string]any{"kind": "run", "target": u.String(), "requests": c.Asked, "seconds": int(time.Since(begin).Seconds()), "found": sink.N, "rules": rules, "not_asked": left}
	if r.Stopped != "" {
		sum["stopped"] = r.Stopped
		fmt.Fprintln(stderr, "stopped early:", r.Stopped)
	}
	b, _ := json.Marshal(sum)
	fmt.Fprintf(w, "%s\n", b)
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s: %d routes, %d files, %d sets of parameters, %d products; %d requests in %ds; not asked: %d\n", u, sink.N["route"], sink.N["file"], sink.N["param"], sink.N["product"], c.Asked, int(time.Since(begin).Seconds()), left)
	return nil
}

// under finds the names under a domain.
func under(ctx context.Context, domain string, stdout, stderr io.Writer) error {
	d, err := names.NewDNS(names.Resolvers)
	if err != nil {
		return err
	}
	defer d.Close()
	begin, n, leads := time.Now(), 0, 0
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
		} else {
			leads++
		}
	}}
	rules := r.Do(ctx)
	secs := int(time.Since(begin).Seconds())
	line(map[string]any{"kind": "run", "target": "*." + domain, "questions": d.Asked, "seconds": secs, "found": map[string]int{"name": n, "lead": leads}, "rules": rules, "not_finished": r.Bad, "not_answered": r.Silent, "servers": d.Load()})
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
