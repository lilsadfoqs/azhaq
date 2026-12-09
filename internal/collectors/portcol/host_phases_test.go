package portcol

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/types"
)

// zonePool answers the A queries of the names given, with their addresses in
// the order given.
func zonePool(zone map[string][]string) *dnsr.Pool {
	pool := dnsr.New(dnsr.Options{Resolvers: []string{"192.0.2.1"}, PerSecond: -1})
	pool.Exchange = func(_ context.Context, q *dns.Msg, _ string) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetReply(q)
		name := q.Question[0].Name
		if q.Question[0].Qtype == dns.TypeA {
			for _, ip := range zone[name[:len(name)-1]] {
				rr, _ := dns.NewRR(name + " 60 IN A " + ip)
				m.Answer = append(m.Answer, rr)
			}
		}
		return m, nil
	}
	return pool
}

func nameSeed(name string) types.Seed {
	return types.Seed{Type: types.TypeHostname, Keys: map[string]string{"fqdn": name}}
}

// quietPass2 leaves a second pass of the 40 ports 30000-30039 and no other.
func quietPass2() (keep int, noPorts []int) {
	for p := 1; p <= 65535; p++ {
		if p < 30000 || p >= 30040 {
			noPorts = append(noPorts, p)
		}
	}
	return 40, noPorts
}

// listenOn serves on every address at one port and returns it.
func listenOn(t *testing.T, ips ...string) int {
	t.Helper()
	port := 0
	for _, ip := range ips {
		port = serve(t, net.JoinHostPort(ip, strconv.Itoa(port)))
	}
	return port
}

type emitted struct {
	mu  sync.Mutex
	obs []types.StoredObservation
}

func (r *emitted) emit(o types.Observation) error {
	o.ObservedAt = time.Now()
	r.mu.Lock()
	r.obs = append(r.obs, types.StoredObservation{Observation: o})
	r.mu.Unlock()
	return nil
}

// last is the latest row of the address that is not a checkpoint.
func (r *emitted) last(t *testing.T, ip string) portscan.Row {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var got *portscan.Row
	for _, o := range r.obs {
		row, err := portscan.ParseRow(o.Payload)
		if err == nil && row.IP == ip && !row.Checkpoint {
			got = &row
		}
	}
	if got == nil {
		t.Fatalf("no row of %s", ip)
	}
	return *got
}

// A name with several addresses asks the first pass of every one before the
// second pass of any: under a cap of pass 1 plus a little, no address is left
// unasked while another is asked twice. The stop keeps what was asked, and a
// resume asks the rest, no port twice.
func TestNameAsksPassOneOnEveryAddressBeforePassTwo(t *testing.T) {
	ips := []string{"127.0.10.1", "127.0.10.2", "127.0.10.3"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	keep, noPorts := quietPass2()
	perAddr := len(first) + keep
	var opened sync.Map
	var takes atomic.Int32
	run := func(budget int32, prior map[string]Prior) (*emitted, types.RunMeta, error) {
		takes.Store(0)
		c := New(zonePool(map[string][]string{"multi.example.org": ips}), first, 0)
		c.Apply(Config{Escalate: true, AllIPs: true, NoPorts: noPorts, Prior: prior, Detect: portscan.DetectNone})
		c.Scanner.Take = func() error {
			if takes.Add(1) > budget {
				return neterr.ErrBudget
			}
			return nil
		}
		c.Scanner.Opened = func(ip string, p int) {
			if p == port {
				n, _ := opened.LoadOrStore(ip, new(atomic.Int32))
				n.(*atomic.Int32).Add(1)
			}
		}
		r := &emitted{}
		meta, err := c.Run(context.Background(), nameSeed("multi.example.org"), r.emit)
		return r, meta, err
	}

	cut, meta, err := run(int32(len(ips)*len(first)+5), nil)
	if !stopped(err) || meta.Status != types.StatusCapped {
		t.Fatalf("the cap did not stop the scan: %v %+v", err, meta)
	}
	for _, ip := range ips {
		if n, ok := opened.Load(ip); !ok || n.(*atomic.Int32).Load() != 1 {
			t.Errorf("%s was not asked its pass-1 ports before the cap was spent", ip)
		}
	}
	for i, ip := range ips {
		row := cut.last(t, ip)
		want := len(first)
		if i == 0 {
			want += 5 // pass 2 began on the first address, with what the cap left
		}
		if !row.Partial || row.Pass != 2 || row.Scanned != want {
			t.Errorf("%s: partial %v, pass %d, scanned %d; want a partial row of pass 2 with %d ports asked", ip, row.Partial, row.Pass, row.Scanned, want)
		}
		if !slices.Equal([]int(row.Open), []int{port}) {
			t.Errorf("%s: open %v, want the port it answered on", ip, row.Open)
		}
	}

	// The resume asks what is left: every address's pass 2, once.
	prior := Priors(cut.obs)
	if len(prior) != len(ips) {
		t.Fatalf("%d addresses kept for the resume, want %d", len(prior), len(ips))
	}
	whole, meta, err := run(1<<20, prior)
	if err != nil || meta.Status != types.StatusOK {
		t.Fatalf("the resume: %v %+v", err, meta)
	}
	if got, want := takes.Load(), int32(len(ips)*perAddr-(len(ips)*len(first)+5)); got != want {
		t.Errorf("the resume asked %d ports, want the %d the stop left", got, want)
	}
	for _, ip := range ips {
		if row := whole.last(t, ip); row.Partial || row.Scanned != perAddr {
			t.Errorf("%s after the resume: partial %v, scanned %d, want a whole row of %d ports", ip, row.Partial, row.Scanned, perAddr)
		}
		if n, _ := opened.Load(ip); n.(*atomic.Int32).Load() != 1 {
			t.Errorf("%s was asked its pass-1 port again by the resume", ip)
		}
	}
}

// A stop in the first pass of a later address still gives the earlier address a
// row, which keeps the first pass it asked whole.
func TestStopInPassOneOfALaterAddressKeepsTheEarlierOne(t *testing.T) {
	ips := []string{"127.0.10.5", "127.0.10.6"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	_, noPorts := quietPass2()
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"stop.example.org": ips}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	c.Scanner.Take = func() error {
		if takes.Add(1) > int32(len(first)+2) {
			return neterr.ErrBudget
		}
		return nil
	}
	r := &emitted{}
	if _, err := c.Run(context.Background(), nameSeed("stop.example.org"), r.emit); !stopped(err) {
		t.Fatalf("the cap did not stop the scan: %v", err)
	}
	a, b := r.last(t, ips[0]), r.last(t, ips[1])
	if !a.Partial || a.Pass != 2 || a.Scanned != len(first) {
		t.Errorf("first address: partial %v, pass %d, scanned %d; want its pass 1 kept whole, pass 2 not begun", a.Partial, a.Pass, a.Scanned)
	}
	if !b.Partial || b.Pass != 1 || b.Scanned != 2 {
		t.Errorf("second address: partial %v, pass %d, scanned %d; want pass 1 cut after 2 ports", b.Partial, b.Pass, b.Scanned)
	}
	assertNoClaimLeft(t, c)
}

// An error in a later address's first pass also keeps the earlier one, and no
// claim is left for another task to wait on.
func TestErrorInPassOneOfALaterAddressKeepsTheEarlierOne(t *testing.T) {
	ips := []string{"127.0.10.7", "127.0.10.8"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	_, noPorts := quietPass2()
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"err.example.org": ips}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	boom := errors.New("proxy unreachable")
	c.Scanner.Take = func() error {
		if takes.Add(1) > int32(len(first)) {
			return boom
		}
		return nil
	}
	r := &emitted{}
	meta, err := c.Run(context.Background(), nameSeed("err.example.org"), r.emit)
	if err == nil || meta.Status != types.StatusError {
		t.Fatalf("the error did not end the scan: %v %+v", err, meta)
	}
	if a := r.last(t, ips[0]); !a.Partial || a.Pass != 2 || a.Scanned != len(first) {
		t.Errorf("first address: partial %v, pass %d, scanned %d; want its pass 1 kept whole", a.Partial, a.Pass, a.Scanned)
	}
	assertNoClaimLeft(t, c)
}

// A task cancelled between the phases lets go of every claim it held.
func TestCancelBetweenThePhasesLetsGoOfTheClaims(t *testing.T) {
	ips := []string{"127.0.10.9", "127.0.10.10"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	_, noPorts := quietPass2()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"gone.example.org": ips}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	c.Scanner.Take = func() error {
		if takes.Add(1) == int32(len(first)+1) {
			cancel()
		}
		return nil
	}
	r := &emitted{}
	meta, err := c.Run(ctx, nameSeed("gone.example.org"), r.emit)
	if err == nil || meta.Status != types.StatusCancelled {
		t.Fatalf("the cancel did not end the scan: %v %+v", err, meta)
	}
	assertNoClaimLeft(t, c)
}

// assertNoClaimLeft: every scan the collector keeps is over, so no task waits on one.
func assertNoClaimLeft(t *testing.T, c *Collector) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for ip, s := range c.byIP {
		select {
		case <-s.done:
		default:
			t.Errorf("the claim on %s was left open", ip)
		}
	}
}

// Two tasks for names that share addresses, each asking them in another order,
// hold one claim each when they meet the other's: neither waits for a claim
// while it holds one, so both end, and every address is asked once.
func TestTwoNamesOfTheSameAddressesInOppositeOrderDoNotWaitOnEachOther(t *testing.T) {
	ips := []string{"127.0.11.1", "127.0.11.2"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	keep, noPorts := quietPass2()
	var takes atomic.Int32
	var arrived sync.WaitGroup
	arrived.Add(2)
	both := make(chan struct{})
	go func() { arrived.Wait(); close(both) }()
	c := New(zonePool(map[string][]string{
		"a.example.org": {ips[0], ips[1]},
		"b.example.org": {ips[1], ips[0]},
	}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	var seen sync.Map
	c.Scanner.Opened = func(ip string, p int) {
		// Each task holds the claim on its first address when its connect is answered.
		if _, dup := seen.LoadOrStore(ip, true); !dup {
			arrived.Done()
		}
		select {
		case <-both:
		case <-time.After(10 * time.Second):
		}
	}
	c.Scanner.Take = func() error { takes.Add(1); return nil }
	var wg sync.WaitGroup
	for _, name := range []string{"a.example.org", "b.example.org"} {
		bind, release := c.Expect(nameSeed(name))
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer release()
			r := &emitted{}
			if _, err := c.Run(bind(context.Background()), nameSeed(name), r.emit); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			for _, ip := range ips {
				if row := r.last(t, ip); row.Partial || row.Scanned != len(first)+keep {
					t.Errorf("%s %s: partial %v, scanned %d, want a whole row of %d ports", name, ip, row.Partial, row.Scanned, len(first)+keep)
				}
			}
		}()
	}
	waitOrFail(t, &wg, "two tasks waited on each other's claims")
	if got, want := takes.Load(), int32(len(ips)*(len(first)+keep)); got != want {
		t.Errorf("%d connects, want %d: each address asked once, whatever the names", got, want)
	}
}

// A range holds the claim on one of the name's addresses while the name's task
// holds another: the task does not wait for the range's scan with its own claim
// held, and the range, which waits for the other first passes, is not held back
// by it.
func TestNameWhileARangeHoldsOneOfItsAddresses(t *testing.T) {
	ips := []string{"127.0.12.1", "127.0.12.2"} // the range is 127.0.12.2/31: .2 and .3
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	keep, noPorts := quietPass2()
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"mix.example.org": ips}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	c.Scanner.Take = func() error { takes.Add(1); return nil }
	rIn, releaseR := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c.Scanner.Opened = func(ip string, p int) {
		switch ip {
		case ips[1]: // the range's scan of its address stays under its claim
			once.Do(func() { close(rIn) })
			<-releaseR
		case ips[0]:
			<-rIn
		}
	}
	rangeSeed := types.Seed{Type: types.TypePrefix, Keys: map[string]string{"prefix": "127.0.12.2/31"}}
	var wg sync.WaitGroup
	rangeBind, rangeRelease := c.Expect(rangeSeed)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer rangeRelease()
		if _, err := c.Run(rangeBind(context.Background()), rangeSeed, func(types.Observation) error { return nil }); err != nil {
			t.Errorf("range: %v", err)
		}
	}()
	<-rIn // the range holds .2
	nameBind, nameRelease := c.Expect(nameSeed("mix.example.org"))
	r := &emitted{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer nameRelease()
		if _, err := c.Run(nameBind(context.Background()), nameSeed("mix.example.org"), r.emit); err != nil {
			t.Errorf("name: %v", err)
		}
	}()
	// The name's task has asked .1 and left .2, which the range holds, for later:
	// only the range's count is left, and the range goes on.
	if !waitFor(func() bool { return c.pass1.Load() == 1 }) {
		t.Fatalf("the task kept its count, or its claim, while the range held .2 (counted %d)", c.pass1.Load())
	}
	close(releaseR)
	waitOrFail(t, &wg, "the name and the range waited on each other")
	for _, ip := range ips {
		if row := r.last(t, ip); row.Partial || row.Scanned != len(first)+keep {
			t.Errorf("%s: partial %v, scanned %d, want a whole row of %d ports", ip, row.Partial, row.Scanned, len(first)+keep)
		}
	}
	if got, want := takes.Load(), int32(3*len(first)+2*keep); got != want {
		t.Errorf("%d connects, want %d: .1 and .2 each asked once, and .3", got, want)
	}
}

func waitOrFail(t *testing.T, wg *sync.WaitGroup, msg string) {
	t.Helper()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal(msg)
	}
}

// The task counts as asking its first pass until its last address has had it:
// a second pass of another task, waiting for the first passes, is not let go
// in the gap between two addresses of the name. The gap is held open by the
// scope check of the second address.
func TestNameKeepsItsCountBetweenItsAddresses(t *testing.T) {
	ips := []string{"127.0.13.1", "127.0.13.2", "127.0.13.3"} // the name's first, its second, and the other task's
	port := listenOn(t, ips[1], ips[2])                       // the first address answers nothing
	first := []int{port - 1, port, port + 1}
	_, noPorts := quietPass2()
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"gap.example.org": ips[:2]}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Discover: DiscoverOff, Detect: portscan.DetectNone})
	c.Scanner.Take = func() error { takes.Add(1); return nil }
	atGap, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	egress.SetScope(func(string) bool { return true })
	egress.SetScopeAddr(func(host, _ string) bool {
		if host == ips[1] {
			once.Do(func() { close(atGap); <-release }) // the name's task is about to ask its second address
		}
		return true
	})
	t.Cleanup(egress.Reset)

	var wg sync.WaitGroup
	start := func(seed types.Seed) {
		bind, done := c.Expect(seed)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer done()
			if _, err := c.Run(bind(context.Background()), seed, func(types.Observation) error { return nil }); err != nil {
				t.Errorf("%v: %v", seed.Key(), err)
			}
		}()
	}
	// The other task's second pass waits for the first passes, which the name's
	// task, counted from the start the scheduler gives it, still has to ask.
	nameBind, nameDone := c.Expect(nameSeed("gap.example.org"))
	start(tokenSeed(ips[2]))
	if !waitFor(func() bool { return takes.Load() == int32(len(first)) && c.pass1.Load() == 1 }) {
		t.Fatalf("the other task did not come to wait for its second pass: %d connects, %d counted", takes.Load(), c.pass1.Load())
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer nameDone()
		if _, err := c.Run(nameBind(context.Background()), nameSeed("gap.example.org"), func(types.Observation) error { return nil }); err != nil {
			t.Errorf("name: %v", err)
		}
	}()
	select {
	case <-atGap:
	case <-time.After(10 * time.Second):
		t.Fatal("the name's task did not reach its second address")
	}
	if n := c.pass1.Load(); n == 0 {
		t.Error("the name's task let go of its count with an address left to ask its first pass")
	}
	time.Sleep(200 * time.Millisecond) // ten polls of the waiting second pass
	if got := takes.Load(); got != int32(2*len(first)) {
		t.Errorf("%d connects before the name's second address was asked, want %d: a second pass began in the gap", got, 2*len(first))
	}
	close(release)
	waitOrFail(t, &wg, "the tasks did not end")
}

// A task that returns with claims held (its emit failing, a panic) ends them:
// no task waits on one for good, and the address is asked again.
func TestClaimsHeldAreEndedWhenTheTaskReturns(t *testing.T) {
	ips := []string{"127.0.14.1", "127.0.14.2"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	_, noPorts := quietPass2()
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"emit.example.org": ips}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	c.Scanner.Take = func() error { takes.Add(1); return nil }
	boom := errors.New("the workspace is full")
	// The first address's whole row is where the store fails: the second address's
	// claim is held, its first pass asked, its second not.
	_, err := c.Run(context.Background(), nameSeed("emit.example.org"), func(o types.Observation) error {
		if row, err := portscan.ParseRow(o.Payload); err == nil && row.IP == ips[0] && !row.Checkpoint && !row.Partial {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("the emit error did not end the task: %v", err)
	}
	assertNoClaimLeft(t, c)
	before := takes.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := c.scanOnce(ctx, "emit.example.org", ips[1], first, nil, nil, true); err != nil {
		t.Fatalf("a later scan of the address waited on the claim: %v", err)
	}
	if got := takes.Load() - before; got != int32(len(first)) {
		t.Errorf("the address was asked %d ports again, want its %d", got, len(first))
	}
}

// An address whose second pass has no port to ask is whole after its first:
// a stop in a later address leaves no row for it beyond the first pass's own.
func TestStopLeavesNoSecondPassRowForAnAddressWithNothingToAsk(t *testing.T) {
	ips := []string{"127.0.14.5", "127.0.14.6"}
	port := listenOn(t, ips...)
	first := []int{port - 1, port, port + 1}
	var noPorts []int
	for p := 1; p <= 65535; p++ {
		if !slices.Contains(first, p) {
			noPorts = append(noPorts, p)
		}
	}
	var takes atomic.Int32
	c := New(zonePool(map[string][]string{"none.example.org": ips}), first, 0)
	c.Apply(Config{Escalate: true, NoPorts: noPorts, Detect: portscan.DetectNone})
	c.Scanner.Take = func() error {
		if takes.Add(1) > int32(len(first)+1) {
			return neterr.ErrBudget
		}
		return nil
	}
	r := &emitted{}
	if _, err := c.Run(context.Background(), nameSeed("none.example.org"), r.emit); !stopped(err) {
		t.Fatalf("the cap did not stop the scan: %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.obs {
		if row, err := portscan.ParseRow(o.Payload); err == nil && row.IP == ips[0] && !row.Checkpoint {
			t.Errorf("a row for %s that asked all it has to ask: %s", ips[0], o.Payload)
		}
	}
}
