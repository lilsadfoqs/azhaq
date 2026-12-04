package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// plan prints the fence: each rule as given and what it opens, in text and
// in -json, and sends nothing.
func TestPlanPrintsWhatAllowAndDenyOpen(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	port := portOfURL(srv.URL)
	// A stand-in that counts connects: the plan must not make one.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close()
		}
	}()
	args := []string{"-url", srv.URL + "/", "-allow", "127.0.0.1:" + port, "-allow", "10.0.0.0/24", "-deny", "10.0.0.9", "-deny-path", "^/logout", "-sources", "none", "-depth", "0"}

	p := planJSON(t, args...)
	if p.Scope == nil || p.Scope.TargetsAreScope || len(p.Scope.Allow) != 2 || len(p.Scope.Deny) != 1 || len(p.Scope.DenyPath) != 1 {
		t.Fatalf("scope: %+v", p.Scope)
	}
	one, rng, deny := p.Scope.Allow[0], p.Scope.Allow[1], p.Scope.Deny[0]
	if one.Rule != "127.0.0.1:"+port || one.Kind != "address" || one.Ports != "port "+port+" only" {
		t.Errorf("host and port: %+v", one)
	}
	if rng.Rule != "10.0.0.0/24" || rng.Kind != "range" || rng.Addresses != 256 || !strings.Contains(rng.Opens, "256 addresses") {
		t.Errorf("range: %+v", rng)
	}
	if deny.Rule != "10.0.0.9" || deny.Kind != "address" || deny.Ports != "every port" {
		t.Errorf("deny: %+v", deny)
	}
	if p.Scope.DenyPath[0] != "^/logout" {
		t.Errorf("deny-path: %v", p.Scope.DenyPath)
	}

	text, _, err := captureBoth(t, func() error { return cmdPlan(args) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"scope (what the run may touch",
		"-allow 127.0.0.1:" + port + ": the address 127.0.0.1, on port " + port + " only",
		"-allow 10.0.0.0/24: 256 addresses (10.0.0.0/24), on every port",
		"-deny 10.0.0.9: kept out: the address 10.0.0.9, on every port",
		"-deny-path ^/logout:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "no -allow") {
		t.Errorf("a plan with -allow says there is none:\n%s", text)
	}
	if hits.Load() != 0 || conns.Load() != 0 {
		t.Errorf("the plan sent %d requests and made %d connects", hits.Load(), conns.Load())
	}
}

// With no -allow the fence is the targets, and plan says so.
func TestPlanSaysTheTargetsAreTheScopeWithoutAllow(t *testing.T) {
	args := []string{"-url", "http://127.0.0.1:18081/", "-sources", "none", "-depth", "0"}
	p := planJSON(t, args...)
	if p.Scope == nil || !p.Scope.TargetsAreScope || len(p.Scope.Allow) != 0 || p.Scope.Allow == nil {
		t.Errorf("scope: %+v", p.Scope)
	}
	text, _, err := captureBoth(t, func() error { return cmdPlan(args) })
	if err != nil || !strings.Contains(text, "no -allow: the targets given are the scope") {
		t.Errorf("%v:\n%s", err, text)
	}
}

// run prints the same lines on stderr before it sends anything.
func TestRunPrintsTheFenceFirst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><title>x</title></html>"))
	}))
	defer srv.Close()
	_, errOut, _ := cli(t, "run", "-url", srv.URL+"/", "-allow", "127.0.0.1:"+portOfURL(srv.URL), "-allow", "10.0.0.0/24", "-deny", "10.0.0.9",
		"-sources", "none", "-depth", "0", "-no-paths", "-ledger", "off", "-db", filepath.Join(t.TempDir(), "w.db"))
	for _, want := range []string{"scope: -allow 10.0.0.0/24: 256 addresses", "scope: -deny 10.0.0.9: kept out"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("run's stderr lacks %q:\n%s", want, errOut)
		}
	}
	_, errOut, _ = cli(t, "run", "-url", srv.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-depth", "0", "-json", "-db", filepath.Join(t.TempDir(), "j.db"))
	if strings.Contains(errOut, "scope: -allow") {
		t.Errorf("-json prints the fence on stderr:\n%s", errOut)
	}
}

// A long rule list is cut in the text and whole in -json.
func TestFenceTextCutsALongList(t *testing.T) {
	var allow []string
	for i := 0; i < fenceListMax+5; i++ {
		allow = append(allow, fmt.Sprintf("10.0.0.%d/32", i))
	}
	f := fenceOf(allow, nil, nil)
	lines := f.lines()
	if len(lines) != fenceListMax+1 || !strings.Contains(lines[len(lines)-1], "5 more -allow rules") || len(f.Allow) != len(allow) {
		t.Errorf("%d lines, last %q", len(lines), lines[len(lines)-1])
	}
}
