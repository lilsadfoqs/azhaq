package main

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// A read with no credential rests on one answer: it is labelled observed, and
// it is still a finding, in hunt's default list, at the severity it had.
func TestAReadWithNoCredentialStaysAFindingAndIsObserved(t *testing.T) {
	stage := func(t *testing.T, port int, service string) string {
		db := filepath.Join(t.TempDir(), "w.db")
		st, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		obs := namedServiceObs(port, service)
		ent, err := st.UpsertEntity(types.TypeHostname, "127.0.0.1", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddObservation(ent.ID, obs[0].Observation); err != nil {
			t.Fatal(err)
		}
		if _, failures, _ := verifyStage(context.Background(), st, obs, nil, "azhaq ports -verify"); len(failures) > 0 {
			t.Fatalf("failures %v", failures)
		}
		return db
	}
	cases := map[string]func(t *testing.T) string{
		"Redis": func(t *testing.T) string {
			return stage(t, newRedisFixture(t, redisInfoResp()).port, "redis")
		},
		"Java Debug Wire Protocol": func(t *testing.T) string {
			return stage(t, newRedisFixture(t, "JDWP-Handshake"+string(jdwpVersionReply())).port, "jdwp")
		},
		"Elasticsearch": func(t *testing.T) string {
			fx := newLoginFixture(t, "Elasticsearch/7.17.0", func(n int, w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/_cluster/health" {
					w.Write([]byte(`{"cluster_name":"prod-cluster","status":"green"}`))
					return
				}
				w.Write([]byte("<html>front page</html>"))
			})
			db := filepath.Join(t.TempDir(), "w.db")
			if _, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) }); err != nil {
				t.Fatalf("run: %v\n%s", err, errOut)
			}
			return db
		},
	}
	for product, run := range cases {
		t.Run(product, func(t *testing.T) {
			egress.Reset()
			t.Cleanup(egress.Reset)
			db := run(t)
			g, err := readGraph(db)
			if err != nil {
				t.Fatal(err)
			}
			var found []findingRecord
			for _, r := range buildFindings(g).Findings {
				if r.Kind == "unauthenticated-read" {
					found = append(found, r)
				}
			}
			if len(found) != 1 || found[0].Tier != proof.TierFinding || found[0].Label != "observed" || found[0].Severity != "info" || found[0].NotTested == "" {
				t.Fatalf("findings %+v, want one observed unauthenticated-read, info, that says what it did not test", found)
			}
			if c, _ := hunt.Ceiling("observed", "unauthenticated-read"); c != "medium" {
				t.Errorf("an observed read may carry %s, want medium as a proved one did", c)
			}
			list, _ := hunt.Headline(huntRows(g, db, nil, 0))
			var listed int
			for _, r := range list {
				if r.Ident != nil && r.Ident.Kind == "finding" && strings.Contains(strings.ToLower(r.Product), strings.ToLower(product)) && r.Label == "observed" && r.Tier == proof.TierFinding {
					listed++
				}
			}
			if listed != 1 {
				t.Errorf("hunt's list holds %d observed finding rows of %s, want 1: %+v", listed, product, list)
			}
		})
	}
}

// A workspace of an older run holds proved on rows of one answer: they are
// read as observed, and a MySQL greeting as a handshake among the
// identifications. A row with its control stays proved.
func TestAReadStoredAsProvedByAnOlderRunIsObservedInFindings(t *testing.T) {
	db := filepath.Join(t.TempDir(), "w.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := st.UpsertEntity(types.TypeHostname, "127.0.0.1", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	pr := func(c *proof.Control) *proof.Proof {
		return &proof.Proof{ObservedAt: "2026-01-01T00:00:00Z", Method: "TCP", Target: "127.0.0.1:1", Excerpt: "x", ExcerptPart: "body", How: "azhaq-verify", Reproduce: "nc 127.0.0.1 1", Control: c}
	}
	old := func(port int, kind, request string, c *proof.Control) verify.Result {
		return verify.Result{Kind: kind, Label: verify.Proved, Severity: "info", Host: "127.0.0.1", Port: port, Target: "127.0.0.1:" + strconv.Itoa(port),
			Service: "s" + strconv.Itoa(port), Request: request, Evidence: "x", Proof: pr(c)}
	}
	for _, r := range []verify.Result{
		old(1, verify.KindUnauthenticatedRead, "INFO server", nil),
		old(2, verify.KindUnauthenticatedRead, "none: the greeting the server sends on connect", nil),
		old(3, verify.KindDefaultLogin, "GET /", &proof.Control{Request: "r", Answer: "a", Difference: "d"}),
	} {
		raw, _ := json.Marshal(r)
		if _, err := st.AddObservation(ent.ID, types.Observation{Collector: "azhaq-verify", Kind: "verify", Payload: raw, ObservedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	set := buildFindings(g)
	for _, r := range append(append([]findingRecord{}, set.Findings...), set.Identifications...) {
		got[r.Port] = r.Tier + " " + r.Kind + " " + r.Label
	}
	want := map[int]string{1: "finding unauthenticated-read observed", 2: "identification unauthenticated-handshake handshake", 3: "finding default-login proved"}
	if !maps.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
