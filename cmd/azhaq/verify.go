package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// verifyFlags is -verify, shared by run and ports (ports passes it to
// the run it makes). Off unless given: a plain run sends no
// verification read beyond naming a service.
type verifyFlags struct {
	on bool
}

func (v *verifyFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&v.on, "verify", false, "with the services this run confirmed: make each enumerated safe read-only verification (one fixed request a client with no credentials sends, listed by plan: Redis INFO server, MongoDB isMaster, memcached version, ZooKeeper srvr and so on, and for a web product the catalog names, one GET of the page or API call its docs say anyone may read: OpenTSDB /api/config, Elasticsearch /_cluster/health, etcd /health and so on; with -advisories, each advisory lead is labelled from its confirmation read) and label the results observed, handshake, version-read, version-only or conditional, each with the exact request sent and an excerpt of the answer; every read goes through the scope, run's -deny-path (for the advisory GET), -max-requests, the pace, the kill file and the ledger; no payload, no credential, no write and no request that tries to trigger an issue")
}

// verifyStage is the whole of -verify after a run. The data-store
// checks send one read each, through egress (scope, budget, pace,
// kill file, ledger, collector azhaq-verify); the advisory results
// send nothing more: they label the leads -advisories already made
// (and, with -advisories-confirm, already read for) as version-read,
// version-only or conditional. Each result is stored as one
// observation of its host, so the summary's counts are derivable
// from the workspace: one stored result per line printed.
//
// A read the scope refuses, a -deny-path rule keeps out or a limit
// stops is a note, not a failure: those are the user's own settings.
// A read that gets no answer is asked once more after a short pause, through
// the same budget, pace and ledger; one that still gets none is a failure
// (exit 3) naming its listener, as a confirmation read that fails is.
func verifyStage(ctx context.Context, st *store.Store, obs []types.StoredObservation, leads []advisory.Lead, command string) (results []verify.Result, failures []engine.Failure, note string) {
	// What the early worker already read while the stages ran is in run: the
	// stage sends the rest.
	run := newVerifyRun(ctx, st, command)
	if ev := earlyVerifyOf(ctx); ev != nil {
		ev.drain()
		run = ev.run
		run.command = command
	}
	var asked []advisory.Service
	for _, svc := range advisory.ServicesAnyVersion(obs) {
		if _, ok := verify.ForService(svc); !ok {
			continue
		}
		host := svc.Host
		if host == "" {
			host = svc.IP
		}
		if err := egress.Current().CheckAddr(host, strconv.Itoa(svc.Port)); err != nil {
			run.count(&run.refused)
			continue
		}
		asked = append(asked, svc)
	}
	addrs := advisory.NameAddrs(obs)
	// One read of each listener, whatever names reached it: it lists them.
	for _, rd := range verify.Reads(asked, addrs) {
		if run.covered(rd.Svc, addrs) {
			continue
		}
		run.tcp(ctx, rd)
	}
	plainReads(run.cctx, obs, command, run.keep, run.webErr, run.webDone, &run.plain)
	for _, lead := range leads {
		// The request is only carried when a confirmation read was
		// actually sent (a confidence was recorded); a lead that was
		// never read must not claim one.
		request := ""
		if lead.Confidence != "" {
			request = lead.ConfirmReq
		}
		if r, ok := verify.AdvisoryResult(lead, request); ok {
			r.Command = command
			run.keep(r)
		}
	}
	results, declined := run.snapshot()
	failed, refused, stopped, denied := run.counts()
	now := time.Now().UTC()
	for _, r := range declined {
		if raw, err := json.Marshal(r); err == nil && r.Host != "" {
			if ent, err := st.UpsertEntity(types.TypeHostname, r.Host, now); err == nil {
				_, _ = st.AddObservation(ent.ID, types.Observation{
					Collector: "azhaq-verify", Source: r.Kind, Kind: verifyDeclinedKind,
					Payload: raw, Confidence: 0.9, ObservedAt: now,
				})
			}
		}
	}
	run.mu.Lock()
	silent := append([]string(nil), run.silent...)
	noAnswer, askedAgain, answeredAgain := run.noAnswer, run.askedAgain, run.answeredAgain
	run.mu.Unlock()
	if n := len(silent); n > 0 {
		failures = append(failures, engine.Failure{Collector: "azhaq-verify", Error: "a verification read still got no answer when asked again", Count: n, Targets: silent, Retryable: true})
	}
	if other := failed - len(silent); other > 0 {
		failures = append(failures, engine.Failure{Collector: "azhaq-verify", Error: "a verification read got no answer", Count: other, Retryable: true})
	}
	var proved, observed, handshake, versionRead, versionOnly, conditional int
	for _, r := range results {
		switch r.Label {
		case verify.Proved:
			proved++
		case verify.Observed:
			observed++
		case verify.Handshake:
			handshake++
		case verify.VersionRead:
			versionRead++
		case verify.VersionOnly:
			versionOnly++
		case verify.Conditional:
			conditional++
		}
	}
	note = fmt.Sprintf("verify: %d results (%d proved, %d observed, %d handshake, %d version-read, %d version-only, %d conditional) from the enumerated read-only checks; each result is a stored verify row and a line of the output, carries the exact request sent and an excerpt of the answer, and proved and observed name what was answered only, never exploitability",
		len(results), proved, observed, handshake, versionRead, versionOnly, conditional)
	if p := run.plain; p.answered > 0 {
		note += fmt.Sprintf("; plain reads: %d answered, %d observed, %d not open (401 or 403)", p.answered, p.observed, p.notOpen)
	}
	if askedAgain > 0 {
		note += fmt.Sprintf("; %d verification reads got no answer and were sent again; %d of them then answered", askedAgain, answeredAgain)
	}
	if n := noAnswer - askedAgain; n > 0 {
		note += fmt.Sprintf("; %d verification reads got no answer and were not sent again", n)
	}
	if n := len(declined); n > 0 {
		note += fmt.Sprintf("; %d declined: the service refused the read and nothing was identified, so they are no result rows", n)
	}
	if refused > 0 {
		note += fmt.Sprintf("; %d verification reads were not sent: their targets are outside the scope", refused)
	}
	if denied > 0 {
		note += fmt.Sprintf("; %d verification reads were not sent: a -deny-path rule keeps their paths out", denied)
	}
	if stopped > 0 {
		note += fmt.Sprintf("; %d verification reads were not sent: the run's limit stopped them", stopped)
	}
	return results, failures, note
}

// plainReads is the catalog's one GET of each web product a run confirmed
// (internal/verify's reads_http.go), sent with no credential through egress:
// the scope, -deny-path, the budget, the pace, the kill file and the ledger.
// A read whose answer shows the product's own content is an observed
// unauthenticated-read, given to keep; one that is refused, or shows something
// else, is no result. onErr is told of each read that was not answered, for the
// caller to sort by cause. done holds the origin and read already asked:
// what the early worker asked is in it, and a product's aliases ask it once.
func plainReads(ctx context.Context, obs []types.StoredObservation, command string, keep func(verify.Result), onErr func(error), done map[string]bool, tally *plainTally) {
	doer := newPlainDoer()
	for _, svc := range loginWebServices(obs) {
		plainRead(ctx, doer, svc, command, keep, onErr, done, tally)
	}
}

// plainTally counts the plain reads that were answered, how many showed the
// product's content and how many were refused with a 401 or a 403.
type plainTally struct{ answered, observed, notOpen int }

func newPlainDoer() verify.HTTPDoer {
	client := egress.TargetClient(egress.TargetOptions{Timeout: 15 * time.Second})
	return verify.HTTPDoer{Client: client, Spend: func(ctx context.Context) error { return egress.Spend(ctx) }}
}

// plainWebKey is what makes two web services one queued item: the origin and
// the product.
func plainWebKey(svc advisory.Service) string {
	return svc.Origin + "\x00" + loginsKey(svc.Product)
}

// plainReadKey is one plain read of one origin.
func plainReadKey(origin, id string) string { return origin + "\x00" + id }

// plainAsked says every catalog read of the service's product was asked of its
// origin already.
func plainAsked(done map[string]bool, svc advisory.Service) bool {
	for _, u := range verify.ReadsForProduct(svc.Product) {
		if !done[plainReadKey(svc.Origin, u.ID)] {
			return false
		}
	}
	return true
}

// plainRead makes the catalog's reads of one web service that were not asked
// of its origin yet (done), and counts their answers in tally.
func plainRead(ctx context.Context, doer verify.HTTPDoer, svc advisory.Service, command string, keep func(verify.Result), onErr func(error), done map[string]bool, tally *plainTally) {
	reads := verify.ReadsForProduct(svc.Product)
	if len(reads) == 0 || svc.Origin == "" {
		return
	}
	for _, u := range reads {
		key := plainReadKey(svc.Origin, u.ID)
		if done[key] {
			continue
		}
		done[key] = true
		status, ok, request, evidence, err := u.Probe(ctx, doer, svc.Origin)
		if err != nil {
			onErr(err)
			continue
		}
		tally.answered++
		if !ok {
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				tally.notOpen++
			}
			continue
		}
		tally.observed++
		r := verify.Result{
			Kind: verify.KindUnauthenticatedRead, Label: verify.Observed,
			Host: svcHost(svc), Port: svc.Port, Target: svc.Target(),
			Service: svc.Service, Product: svc.Product, Version: svc.Version,
			URL: svc.Origin + u.Path, Request: request, Evidence: evidence,
			Command: command,
			Proof: &proof.Proof{
				ObservedAt: time.Now().UTC().Format(time.RFC3339), Method: http.MethodGet, Target: svc.Origin + u.Path,
				Excerpt: evidence, ExcerptPart: "response", How: "azhaq-verify", Reproduce: proof.Curl(http.MethodGet, svc.Origin+u.Path),
			},
		}
		r.Severity = verify.SeverityOf(r)
		keep(r)
	}
}

// verifyDeclinedKind is the stored kind of a refused read: no result row.
const verifyDeclinedKind = "verify-declined"

// verifyDeclinedOf counts the refused reads a run stored.
func verifyDeclinedOf(obs []types.StoredObservation) int {
	n := 0
	for _, o := range obs {
		if o.Collector == "azhaq-verify" && o.Kind == verifyDeclinedKind {
			n++
		}
	}
	return n
}

// verifyResultsOf reads the results a run stored, as ports prints
// them after the run that made them.
func verifyResultsOf(obs []types.StoredObservation) []verify.Result {
	var out []verify.Result
	for _, o := range obs {
		if o.Collector != "azhaq-verify" || o.Kind != "verify" {
			continue
		}
		var r verify.Result
		if json.Unmarshal(o.Payload, &r) == nil {
			if r.Kind == verify.KindAdvisoryPrecond && r.Label == verify.Proved {
				// Stored before version-read existed: the same read, as it is
				// now named.
				r.Label = verify.VersionRead
				r.Severity = verify.SeverityOf(r)
			}
			if r.Kind == verify.KindUnauthenticatedHandshake && r.Label == verify.Proved {
				// Stored before handshake was a label: an opening that read no
				// data, as it is now named.
				r.Label = verify.Handshake
			}
			if verify.ReadsNoData(r.Request) {
				// Stored as a read: the greeting anyone is sent.
				r.Kind, r.Label = verify.KindUnauthenticatedHandshake, verify.Handshake
				r.Severity = verify.SeverityOf(r)
			}
			if r.Label == verify.Proved && (r.Proof == nil || !r.Proof.Control.Complete()) {
				// Stored before proved asked for a control.
				r.Label = verify.Observed
			}
			r.Severity = hunt.Cap(r.Label, r.Kind, r.Severity)
			out = append(out, r)
		}
	}
	return foldVerifyResults(out, advisory.NameAddrs(obs))
}

// verifyRow is a result as a -json line: its fields and its type.
func verifyRow(r verify.Result) map[string]any {
	raw, _ := json.Marshal(r)
	var row map[string]any
	_ = json.Unmarshal(raw, &row)
	row["type"] = "verify"
	return row
}
