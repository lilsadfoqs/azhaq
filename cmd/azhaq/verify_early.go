package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// verifyRun is the state of one run's -verify reads, shared by the early worker
// (reads sent while the stages go on) and verifyStage (the rest, after them):
// the results, the counts of what was not sent, and the listeners and web
// products already asked, so each is asked once.
type verifyRun struct {
	ctx, cctx context.Context
	st        *store.Store
	command   string
	dialer    *egress.PortDialer
	start     time.Time
	doer      verify.HTTPDoer

	mu                               sync.Mutex
	results, declined                []verify.Result
	failed, refused, stopped, denied int
	tcpDone                          map[string][]string // verify.ReadKey → versions read
	webDone                          map[string]bool     // origin + read id
	plain                            plainTally
	firstProved                      string
	firstProvedAt                    time.Duration
}

func newVerifyRun(ctx context.Context, st *store.Store, command string) *verifyRun {
	return &verifyRun{
		ctx: ctx, cctx: ledger.WithCollector(ctx, "azhaq-verify"), st: st, command: command,
		dialer: egress.NewPortDialer(5*time.Second, nil, "", ""), start: time.Now(), doer: newPlainDoer(),
		tcpDone: map[string][]string{}, webDone: map[string]bool{},
	}
}

// count adds one to a counter of what was not sent.
func (r *verifyRun) count(n *int) {
	r.mu.Lock()
	*n++
	r.mu.Unlock()
}

func (r *verifyRun) counts() (failed, refused, stopped, denied int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed, r.refused, r.stopped, r.denied
}

func (r *verifyRun) snapshot() (results, declined []verify.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]verify.Result(nil), r.results...), append([]verify.Result(nil), r.declined...)
}

// FirstProved is the first proved finding and how long after the run began it
// was proved; empty before there is one.
func (r *verifyRun) FirstProved() (string, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.firstProved, r.firstProvedAt
}

// keep stores a result as one observation of its host, the moment it is made,
// so a run that streams names it then and not when every check is done.
func (r *verifyRun) keep(res verify.Result) {
	res = capVerifyResult(res)
	r.mu.Lock()
	r.results = append(r.results, res)
	if res.Label == verify.Proved && r.firstProved == "" {
		what := res.Product
		if what == "" {
			what = res.Service
		}
		r.firstProved = fmt.Sprintf("%s on %s (%s)", what, res.Target, res.Kind)
		r.firstProvedAt = time.Since(r.start)
	}
	r.mu.Unlock()
	if res.Host == "" {
		return
	}
	raw, _ := json.Marshal(res)
	now := time.Now().UTC()
	ent, err := r.st.UpsertEntity(types.TypeHostname, res.Host, now)
	if err != nil {
		return
	}
	src := res.Kind
	if res.AdvisoryID != "" {
		src = res.AdvisoryID
	}
	if _, err := r.st.AddObservation(ent.ID, types.Observation{
		Collector: "azhaq-verify", Source: src, Kind: "verify",
		Payload: raw, Confidence: 0.9, ObservedAt: now,
	}); err == nil {
		liveWake(r.ctx)
	}
}

// covered says rd's listener was read already (by the early worker), as the
// same read Reads would make of it.
func (r *verifyRun) covered(svc advisory.Service, addrs map[string]string) bool {
	key, ok := verify.ReadKey(svc, addrs)
	if !ok {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range r.tcpDone[key] {
		if verify.VersionsAgree(v, svc.Version) {
			return true
		}
	}
	return false
}

// claim marks svc's read as made or queued; false when it already was.
func (r *verifyRun) claim(svc advisory.Service, addrs map[string]string) bool {
	if r.covered(svc, addrs) {
		return false
	}
	key, _ := verify.ReadKey(svc, addrs)
	r.mu.Lock()
	r.tcpDone[key] = append(r.tcpDone[key], svc.Version)
	r.mu.Unlock()
	return true
}

// tcp makes the one read of a listener through egress: the budget, the pace,
// the kill file and, with the collector azhaq-verify, the ledger.
func (r *verifyRun) tcp(ctx context.Context, rd verify.Read) {
	check, svc := rd.Check, rd.Svc
	if err := egress.Take(); err != nil {
		r.count(&r.stopped)
		return
	}
	if err := egress.Pace(ctx); err != nil {
		egress.Refund()
		r.count(&r.stopped)
		return
	}
	dial := func(ctx context.Context, host, ip string, port int) (net.Conn, error) {
		addrHost := ip
		if addrHost == "" {
			addrHost = host
		}
		addr := net.JoinHostPort(addrHost, strconv.Itoa(port))
		if svc.TLS { // a service the scan found inside TLS is read inside it
			return r.dialer.TLS(ctx, host, addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, 10*time.Second)
		}
		return r.dialer.TCPDirect(ctx, host, addr)
	}
	res, err := check.Execute(r.cctx, svc, dial)
	if err != nil {
		r.count(&r.failed)
		return
	}
	res.Command = r.command
	if len(rd.Names) > 1 {
		res.Names = rd.Names
	}
	if res.Declined { // refused, nothing identified: counted apart, not a result row
		r.mu.Lock()
		r.declined = append(r.declined, res)
		r.mu.Unlock()
		return
	}
	r.keep(res)
}

// webErr sorts a plain read that was not answered by its cause.
func (r *verifyRun) webErr(err error) {
	switch {
	case isDenied(err):
		r.count(&r.denied)
	case isScopeRefusal(err):
		r.count(&r.refused)
	case isStop(err):
		r.count(&r.stopped)
	default:
		r.count(&r.failed)
	}
}

// web makes the catalog's reads of one web service.
func (r *verifyRun) web(ctx context.Context, svc advisory.Service) {
	plainRead(r.cctx, r.doer, svc, r.command, r.keep, r.webErr, r.webDone, &r.plain)
}

// earlyItem is one read waiting for its turn.
type earlyItem struct {
	rank, seq int
	tcp       *verify.Read
	web       *advisory.Service
}

// earlyVerify sends -verify's reads while the stages go on: a listener is read
// the moment a row names its service, and a web product the moment a page
// names it, instead of after the sweep and every stage. It sends through the
// same egress as verifyStage (scope, budget, pace, kill file, ledger) and one
// read at a time, the lowest rank first (verify.RankOfCheck). verifyStage sends
// what it did not.
type earlyVerify struct {
	run *verifyRun

	mu      sync.Mutex
	pending []types.StoredObservation
	wakeCh  chan struct{}
	stopCh  chan struct{}
	doneCh  chan struct{}
	once    sync.Once
	aborted atomic.Bool

	// the worker's alone
	queue []earlyItem
	addrs map[string]string
	seq   int
}

// earlyVerifyOn is false only in a test that runs the checks after the stages
// to compare what it makes with the early run's.
var earlyVerifyOn = true

type earlyKey struct{}

func earlyVerifyOf(ctx context.Context) *earlyVerify {
	e, _ := ctx.Value(earlyKey{}).(*earlyVerify)
	return e
}

// startEarlyVerify starts the worker for the run st holds and returns ctx
// carrying it for verifyStage to find.
func startEarlyVerify(ctx context.Context, st *store.Store, command string) (context.Context, *earlyVerify) {
	e := &earlyVerify{
		run: newVerifyRun(ctx, st, command), wakeCh: make(chan struct{}, 1),
		stopCh: make(chan struct{}), doneCh: make(chan struct{}), addrs: map[string]string{},
	}
	go e.loop()
	return context.WithValue(ctx, earlyKey{}, e), e
}

// note hands the worker a row that can name a service. It runs where the row is
// written (inside the stage's open batch), so it only queues the row.
func (e *earlyVerify) note(o types.Observation) {
	switch o.Collector {
	case "azhaq-ports", "azhaq-http", "azhaq-paths":
	default:
		return
	}
	e.mu.Lock()
	e.pending = append(e.pending, types.StoredObservation{Observation: o})
	e.mu.Unlock()
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

// drain ends the worker after the reads it has queued: the stages are over.
func (e *earlyVerify) drain() {
	e.once.Do(func() { close(e.stopCh) })
	<-e.doneCh
}

// abandon ends the worker without sending what it has queued (the run failed
// before verifyStage). A no-op once drain has run.
func (e *earlyVerify) abandon() {
	e.once.Do(func() {
		e.aborted.Store(true)
		close(e.stopCh)
	})
	<-e.doneCh
}

func (e *earlyVerify) loop() {
	defer close(e.doneCh)
	for {
		e.ingest()
		if e.aborted.Load() {
			return
		}
		if it, ok := e.pop(); ok {
			if it.tcp != nil {
				e.run.tcp(e.run.ctx, *it.tcp)
			} else {
				e.run.web(e.run.ctx, *it.web)
			}
			continue
		}
		select {
		case <-e.wakeCh:
		case <-e.stopCh:
			e.ingest()
			if len(e.queue) == 0 {
				return
			}
		}
	}
}

// ingest queues the reads the rows noted since the last call name.
func (e *earlyVerify) ingest() {
	e.mu.Lock()
	batch := e.pending
	e.pending = nil
	e.mu.Unlock()
	for _, o := range batch {
		one := []types.StoredObservation{o}
		for n, ip := range advisory.NameAddrs(one) {
			e.addrs[n] = ip
		}
		for _, svc := range advisory.ServicesAnyVersion(one) {
			if _, ok := verify.ForService(svc); !ok {
				continue
			}
			host := svc.Host
			if host == "" {
				host = svc.IP
			}
			// A target the scope leaves out is counted by verifyStage, once.
			if egress.Current().CheckAddr(host, strconv.Itoa(svc.Port)) != nil {
				continue
			}
			rd := verify.Reads([]advisory.Service{svc}, e.addrs)
			if len(rd) == 1 && e.run.claim(rd[0].Svc, e.addrs) {
				e.push(earlyItem{rank: verify.RankOfCheck(rd[0].Check), tcp: &rd[0]})
			}
		}
		for _, svc := range loginWebServices(one) {
			reads := verify.ReadsForProduct(svc.Product)
			if len(reads) == 0 || svc.Origin == "" {
				continue
			}
			e.run.mu.Lock()
			taken := plainAsked(e.run.webDone, svc)
			e.run.mu.Unlock()
			if taken || e.queuedWeb(svc) {
				continue
			}
			s := svc
			e.push(earlyItem{rank: verify.RankOfProduct(svc.Product), web: &s})
		}
	}
}

func (e *earlyVerify) queuedWeb(svc advisory.Service) bool {
	for _, it := range e.queue {
		if it.web != nil && plainWebKey(*it.web) == plainWebKey(svc) {
			return true
		}
	}
	return false
}

func (e *earlyVerify) push(it earlyItem) {
	e.seq++
	it.seq = e.seq
	e.queue = append(e.queue, it)
}

// pop takes the waiting read of the lowest rank, the oldest of them first.
func (e *earlyVerify) pop() (earlyItem, bool) {
	best := -1
	for i, it := range e.queue {
		if best < 0 || it.rank < e.queue[best].rank || it.rank == e.queue[best].rank && it.seq < e.queue[best].seq {
			best = i
		}
	}
	if best < 0 {
		return earlyItem{}, false
	}
	it := e.queue[best]
	e.queue = append(e.queue[:best], e.queue[best+1:]...)
	return it, true
}
