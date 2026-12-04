package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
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
	fs.BoolVar(&v.on, "verify", false, "with the services this run confirmed: make each enumerated safe read-only verification (one fixed request a client with no credentials sends, listed by plan: Redis INFO server, MongoDB isMaster, memcached version, ZooKeeper srvr and so on, and for a web product the catalog names, one GET of the page or API call its docs say anyone may read: OpenTSDB /api/config, Elasticsearch /_cluster/health, etcd /health and so on; with -advisories, each advisory lead is labelled from its confirmation read) and label the results proved, version-read, version-only or conditional, each with the exact request sent and an excerpt of the answer; every read goes through the scope, run's -deny-path (for the advisory GET), -max-requests, the pace, the kill file and the ledger; no payload, no credential, no write and no request that tries to trigger an issue")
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
// A read that gets no answer is a failure (exit 3), as a confirmation
// read that fails is.
func verifyStage(ctx context.Context, st *store.Store, obs []types.StoredObservation, leads []advisory.Lead, command string) (results []verify.Result, failures []engine.Failure, note string) {
	cctx := ledger.WithCollector(ctx, "azhaq-verify")
	dialer := egress.NewPortDialer(5*time.Second, nil, "", "")
	failed, refused, stopped, denied := 0, 0, 0, 0
	var declined []verify.Result
	// A result is stored as its read answers, so a run that streams names it
	// then and not when every check is done.
	now := time.Now().UTC()
	keep := func(r verify.Result) {
		results = append(results, r)
		raw, _ := json.Marshal(r)
		if r.Host == "" {
			return
		}
		ent, err := st.UpsertEntity(types.TypeHostname, r.Host, now)
		if err != nil {
			return
		}
		src := r.Kind
		if r.AdvisoryID != "" {
			src = r.AdvisoryID
		}
		if _, err := st.AddObservation(ent.ID, types.Observation{
			Collector: "azhaq-verify", Source: src, Kind: "verify",
			Payload: raw, Confidence: 0.9, ObservedAt: now,
		}); err == nil {
			liveWake(ctx)
		}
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
			refused++
			continue
		}
		asked = append(asked, svc)
	}
	// One read of each listener, whatever names reached it: it lists them.
	for _, rd := range verify.Reads(asked, advisory.NameAddrs(obs)) {
		check, svc := rd.Check, rd.Svc
		if err := egress.Take(); err != nil {
			stopped++
			continue
		}
		if err := egress.Pace(ctx); err != nil {
			egress.Refund()
			stopped++
			continue
		}
		dial := func(ctx context.Context, host, ip string, port int) (net.Conn, error) {
			addrHost := ip
			if addrHost == "" {
				addrHost = host
			}
			addr := net.JoinHostPort(addrHost, strconv.Itoa(port))
			if svc.TLS { // a service the scan found inside TLS is read inside it
				return dialer.TLS(ctx, host, addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, 10*time.Second)
			}
			return dialer.TCPDirect(ctx, host, addr)
		}
		r, err := check.Execute(cctx, svc, dial)
		if err != nil {
			failed++
			continue
		}
		r.Command = command
		if len(rd.Names) > 1 {
			r.Names = rd.Names
		}
		if r.Declined { // refused, nothing identified: counted apart, not a result row
			declined = append(declined, r)
			continue
		}
		keep(r)
	}
	var plain plainTally
	plainReads(cctx, obs, command, keep, &plain, func(err error) {
		switch {
		case isDenied(err):
			denied++
		case isScopeRefusal(err):
			refused++
		case isStop(err):
			stopped++
		default:
			failed++
		}
	})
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
			keep(r)
		}
	}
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
	if failed > 0 {
		failures = append(failures, engine.Failure{Collector: "azhaq-verify", Error: "a verification read got no answer", Count: failed, Retryable: true})
	}
	var proved, versionRead, versionOnly, conditional int
	for _, r := range results {
		switch r.Label {
		case verify.Proved:
			proved++
		case verify.VersionRead:
			versionRead++
		case verify.VersionOnly:
			versionOnly++
		case verify.Conditional:
			conditional++
		}
	}
	note = fmt.Sprintf("verify: %d results (%d proved, %d version-read, %d version-only, %d conditional) from the enumerated read-only checks; each result is a stored verify row and a line of the output, carries the exact request sent and an excerpt of the answer, and proved names that read only, never exploitability",
		len(results), proved, versionRead, versionOnly, conditional)
	if plain.answered > 0 {
		note += fmt.Sprintf("; plain reads: %d answered, %d proved, %d not open (401 or 403)", plain.answered, plain.proved, plain.notOpen)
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

// plainTally counts the plain reads that were answered, how many showed the
// product's content and how many were refused with a 401 or a 403.
type plainTally struct{ answered, proved, notOpen int }

// plainReads is the catalog's one GET of each web product a run confirmed
// (internal/verify's reads_http.go), sent with no credential through egress:
// the scope, -deny-path, the budget, the pace, the kill file and the ledger.
// A read whose answer shows the product's own content is a proved
// unauthenticated-read, given to keep; one that is refused, or shows something
// else, is no result. onErr is told of each read that was not answered, for the
// caller to sort by cause.
func plainReads(ctx context.Context, obs []types.StoredObservation, command string, keep func(verify.Result), tally *plainTally, onErr func(error)) {
	client := egress.TargetClient(egress.TargetOptions{Timeout: 15 * time.Second})
	doer := verify.HTTPDoer{Client: client, Spend: func(ctx context.Context) error { return egress.Spend(ctx) }}
	done := map[string]bool{} // origin + read already asked this run: a product's aliases ask it once
	for _, svc := range loginWebServices(obs) {
		reads := verify.ReadsForProduct(svc.Product)
		if len(reads) == 0 || svc.Origin == "" {
			continue
		}
		for _, u := range reads {
			key := svc.Origin + "\x00" + u.ID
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
			tally.proved++
			r := verify.Result{
				Kind: verify.KindUnauthenticatedRead, Label: verify.Proved,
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
