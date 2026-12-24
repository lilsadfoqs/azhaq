package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// earlyScan sweeps 127.0.0.0/30 for the Redis stand-in's port and the 200
// after it. Two addresses are swept at a time, in order, so the stand-in's
// address (the second) is done with the first pair and the second pair is still
// being swept; -rate slows the sweep so that lasts a second or more. It returns the ledger and the verify results stored.
func earlyScan(t *testing.T, fx *redisFixture, early bool) (leds []ledger.Entry, results []verify.Result) {
	t.Helper()
	egress.Reset()
	t.Cleanup(egress.Reset)
	earlyVerifyOn = early
	t.Cleanup(func() { earlyVerifyOn = true })
	dir := t.TempDir()
	led := filepath.Join(dir, "l.jsonl")
	db := filepath.Join(dir, "w.db")
	_, errOut, err := captureBoth(t, func() error {
		return cmdPorts([]string{"-host", "127.0.0.0/30", "-p", strconv.Itoa(fx.port) + "-" + strconv.Itoa(fx.port+200), "-order", "asc", "-rate", "300", "-workers", "2", "-detect", "all",
			"-db", db, "-ledger", led, "-json", "-verify"})
	})
	if err != nil {
		t.Fatalf("ports: %v\n%s", err, errOut)
	}
	if err := ledger.Read(led, func(e ledger.Entry) error { leds = append(leds, e); return nil }); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	obs, _ := st.Observations()
	return leds, verifyResultsOf(obs)
}

// A Redis stand-in is open on the first address of a range and the sweep is
// slowed: the INFO read is sent, and its row stored, while the sweep goes on.
func TestEarlyVerifyProvesRedisBeforeTheSweepEnds(t *testing.T) {
	fx := newRedisFixture(t, redisInfoResp())
	leds, results := earlyScan(t, fx, true)
	var firstVerify, lastPorts *ledger.Entry
	for i, e := range leds {
		switch e.Collector {
		case "azhaq-verify":
			if firstVerify == nil {
				firstVerify = &leds[i]
			}
		case "azhaq-ports":
			lastPorts = &leds[i]
		}
	}
	if firstVerify == nil || lastPorts == nil {
		t.Fatalf("ledger has no azhaq-verify line (%v) or no azhaq-ports line (%v)", firstVerify, lastPorts)
	}
	if firstVerify.Seq > lastPorts.Seq || lastPorts.Time.Sub(firstVerify.Time) < 500*time.Millisecond {
		t.Errorf("the INFO read is line %d at %s and the sweep's last connect is line %d at %s: the read waited for the sweep",
			firstVerify.Seq, firstVerify.Time.Format(time.RFC3339Nano), lastPorts.Seq, lastPorts.Time.Format(time.RFC3339Nano))
	}
	if len(results) != 1 || results[0].Label != verify.Observed || results[0].Product != "Redis" {
		t.Fatalf("results %+v, want the one proved Redis row", results)
	}
	if n := fx.infoCount(); n != 1 {
		t.Errorf("%d INFO reads, want 1: the stage after the sweep asked again", n)
	}
}

// The reads made while the sweep goes on and the reads made after it are the
// same: the same results and the same ledger lines of azhaq-verify, in another order.
func TestEarlyVerifyMakesTheSameResultsAsChecksAfterTheStages(t *testing.T) {
	fx := newRedisFixture(t, redisInfoResp())
	same := func(leds []ledger.Entry, results []verify.Result) (rows, lines []string) {
		for _, r := range results {
			r.Command = ""
			if r.Proof != nil {
				p := *r.Proof
				p.ObservedAt = ""
				r.Proof = &p
			}
			raw, _ := json.Marshal(r)
			rows = append(rows, string(raw))
		}
		for _, e := range leds {
			if e.Collector == "azhaq-verify" {
				lines = append(lines, e.Kind+" "+e.Target+" "+e.Proto+" "+e.Sent)
			}
		}
		slices.Sort(rows)
		slices.Sort(lines)
		return rows, lines
	}
	lateLeds, late := earlyScan(t, fx, false)
	earlyLeds, early := earlyScan(t, fx, true)
	lateRows, lateLines := same(lateLeds, late)
	earlyRows, earlyLines := same(earlyLeds, early)
	if len(lateRows) != 1 {
		t.Fatalf("the run with the checks after the stages made %d results, want 1", len(lateRows))
	}
	if !slices.Equal(lateRows, earlyRows) || !slices.Equal(lateLines, earlyLines) {
		t.Errorf("results differ:\nafter  %v\nearly  %v\nledger after %v\nledger early %v", lateRows, earlyRows, lateLines, earlyLines)
	}
}

// earlyHold runs the early worker on the rows obs and then verifyStage on the
// same rows, as a run does, and returns what the stage reported.
func earlyHold(t *testing.T, obs []types.StoredObservation) (results []verify.Result, note string, ev *earlyVerify) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx, ev := startEarlyVerify(context.Background(), st, "azhaq run -verify")
	for _, o := range obs {
		ev.note(o.Observation)
	}
	ev.drain()
	results, _, note = verifyStage(ctx, st, obs, nil, "azhaq run -verify")
	return results, note, ev
}

// An early read is held to the scope, the budget and the kill file as the
// stage's is: nothing is sent outside the scope or past the budget, each is
// counted once in the note, and the stage does not send it again.
func TestEarlyVerifyHoldsScopeAndBudget(t *testing.T) {
	setup := func(t *testing.T) *redisFixture {
		t.Helper()
		egress.Reset()
		t.Cleanup(egress.Reset)
		return newRedisFixture(t, redisInfoResp())
	}
	t.Run("scope", func(t *testing.T) {
		fx := setup(t)
		egress.SetScope(func(host string) bool { return host == "192.0.2.99" })
		results, note, _ := earlyHold(t, redisObs(fx.port, ""))
		if len(results) != 0 || len(fx.requests()) != 0 || !strings.Contains(note, "1 verification reads were not sent: their targets are outside the scope") {
			t.Errorf("results %v, %d requests, note %q", results, len(fx.requests()), note)
		}
	})
	t.Run("budget", func(t *testing.T) {
		fx := setup(t)
		egress.SetMaxRequests(1)
		_ = egress.Take()
		results, note, _ := earlyHold(t, redisObs(fx.port, ""))
		if len(results) != 0 || len(fx.requests()) != 0 || !strings.Contains(note, "1 verification reads were not sent: the run's limit stopped them") {
			t.Errorf("results %v, %d requests, note %q", results, len(fx.requests()), note)
		}
	})
	t.Run("the read is a request of the run's budget", func(t *testing.T) {
		fx := setup(t)
		egress.SetMaxRequests(10)
		before := egress.Sent()
		results, note, _ := earlyHold(t, redisObs(fx.port, ""))
		if len(results) != 1 || fx.infoCount() != 1 || egress.Sent()-before != 1 {
			t.Errorf("%d results, %d INFO reads, %d requests counted (want 1 each): %s", len(results), fx.infoCount(), egress.Sent()-before, note)
		}
	})
	t.Run("pace", func(t *testing.T) {
		fx := setup(t)
		other, third := newRedisFixture(t, redisInfoResp()), newRedisFixture(t, redisInfoResp())
		obs := append(append(redisObs(fx.port, ""), redisObs(other.port, "")...), redisObs(third.port, "")...)
		egress.SetRate(4) // a burst of one: the next two wait 250 ms each
		t0 := time.Now()
		results, _, _ := earlyHold(t, obs)
		if took := time.Since(t0); len(results) != 3 || took < 450*time.Millisecond {
			t.Errorf("%d results in %s at 4 a second: the early reads are not paced", len(results), took)
		}
	})
}

// With several reads waiting, a data store with no credential goes first, then
// a console, then the rest, and the oldest of a rank first.
func TestEarlyVerifyQueueIsRankedStoresConsolesRest(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	e := &earlyVerify{addrs: map[string]string{}, run: newVerifyRun(context.Background(), nil, "azhaq run -verify")}
	var obs []types.StoredObservation
	for i, s := range []string{"smtp", "rdp", "mysql", "redis", "jdwp", "mongodb", "kafka"} {
		obs = append(obs, namedServiceObs(7000+i, s)...)
	}
	for _, o := range obs {
		e.pending = append(e.pending, o)
	}
	e.ingest()
	var got []string
	for {
		it, ok := e.pop()
		if !ok {
			break
		}
		got = append(got, it.tcp.Check.Service)
	}
	if want := []string{"redis", "mongodb", "kafka", "rdp", "jdwp", "smtp", "mysql"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}

// A web product is read the moment a row names it, with the same GET the
// stage sends, once.
func TestEarlyVerifyReadsAWebProductAsSoonAsItIsNamed(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newLoginFixture(t, "", func(n int, w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"health":"true","reason":""}`))
	})
	u, _ := url.Parse(fx.URL)
	port, _ := strconv.Atoi(u.Port())
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "ip": "127.0.0.1",
		"services": []map[string]any{{"port": port, "service": "http", "product": "etcd"}}})
	obs := []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw}}}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, ev := startEarlyVerify(context.Background(), st, "azhaq run -verify")
	ev.note(obs[0].Observation)
	ev.drain()
	if got, _ := ev.run.snapshot(); len(got) != 1 || got[0].Label != verify.Observed || got[0].URL != fx.URL+"/health" {
		t.Fatalf("early results %+v, want the proved /health read", got)
	}
	results, _, _ := verifyStage(ctx, st, obs, nil, "azhaq run -verify")
	if n := len(fx.requests()); n != 1 || len(results) != 1 {
		t.Errorf("%d requests, %d results after the stage, want 1 each: %v", n, len(results), fx.requests())
	}
}

// The first finding a read showed and the time it took are on the progress line, and
// in its JSON.
func TestProgressLineNamesTheFirstFinding(t *testing.T) {
	cfg := progressCfg{}
	cur := progressSnap{At: 40 * time.Second, Left: -1, FirstProved: "Redis on 127.0.0.1:6379 (unauthenticated-read)", FirstProvedAt: 3 * time.Second}
	if line := cfg.line(progressSnap{Left: -1}, cur); !strings.Contains(line, "first finding: Redis on 127.0.0.1:6379 (unauthenticated-read), 3s after the run began") {
		t.Errorf("line %q", line)
	}
	if o := cfg.object(progressSnap{Left: -1}, cur); o.FirstProved == "" || o.FirstProvedSec == nil || *o.FirstProvedSec != 3 {
		t.Errorf("object %+v", o)
	}
	if line := cfg.line(progressSnap{Left: -1}, progressSnap{At: time.Second, Left: -1}); strings.Contains(line, "first finding") {
		t.Errorf("line %q names a finding before there is one", line)
	}
}

// Each stage that names a DNS server hands it to the early reads again: it is
// asked for its version once, and is one result.
func TestEarlyVerifyAsksADNSServerOnceHoweverOftenItIsNamed(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	m := []byte("\x01\x02\x85\x00\x00\x01\x00\x01\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03" +
		"\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00\x00\x07\x069.18.1")
	fx := newRedisFixture(t, string(append([]byte{0, byte(len(m))}, m...)))
	raw, _ := json.Marshal(map[string]any{
		"host": "127.0.0.1", "ip": "127.0.0.1",
		"services": []map[string]any{{"port": fx.port, "service": "dns", "product": "ISC BIND", "version": "9.18.1"}},
	})
	row := types.StoredObservation{Observation: types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw}}
	results, _, _ := earlyHold(t, []types.StoredObservation{row, row, row})
	asked := 0
	for _, r := range fx.requests() {
		asked += strings.Count(r, "version\x04bind")
	}
	if asked != 1 || len(results) != 1 {
		t.Errorf("asked %d times, %d results, want 1 and 1", asked, len(results))
	}
}
