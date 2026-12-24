package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// scripted is a raw TCP stand-in on 127.0.0.1: it says greeting on connect, if
// it has one, and answers each request by its exact bytes on the same
// connection; any other request ends the connection.
func scripted(t *testing.T, greeting string, answers map[string]string) (port int, sent func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				if greeting != "" {
					_, _ = c.Write([]byte(greeting))
				}
				buf := make([]byte, 4096)
				for {
					n, _ := c.Read(buf)
					if n == 0 {
						return
					}
					req := string(buf[:n])
					mu.Lock()
					got = append(got, req)
					mu.Unlock()
					a, ok := answers[req]
					if !ok {
						return
					}
					_, _ = c.Write([]byte(a))
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// A service of the added reads is read through egress like the older ones:
// one connect each, the requests the plan lists and no other, every one a
// ledger line of azhaq-verify, and a result that carries what was read.
func TestVerifyStageReadsTheMoreServicesWithOneRequestEach(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	redisPort, redisSent := scripted(t, "", map[string]string{
		"INFO server\r\n":   "$41\r\n# Server\r\nredis_version:7.2.4\r\nos:Linux\r\n\r\n",
		"INFO keyspace\r\n": "$44\r\n# Keyspace\r\ndb0:keys=10,expires=3,avg_ttl=0\r\n\r\n",
	})
	stats := "---\ncurrent-jobs-ready: 4\ncmd-peek: 0\nversion: \"1.12\"\n"
	beanPort, beanSent := scripted(t, "", map[string]string{"stats\r\n": "OK " + strconv.Itoa(len(stats)) + "\r\n" + stats + "\r\n"})
	smtpPort, smtpSent := scripted(t, "220 mail.example.com ESMTP\r\n", map[string]string{
		"EHLO azhaq.invalid\r\n": "250-mail.example.com\r\n250-PIPELINING\r\n250 STARTTLS\r\n",
	})
	// The same bytes of the Smart Install detection message, answered with a refusal that is no answer of the protocol.
	siReq, _ := hex.DecodeString("000000010000000100000004000000080000000100000000")
	siPort, siSent := scripted(t, "", map[string]string{string(siReq): strings.Repeat("\x00", 24)})

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledPath := filepath.Join(dir, "ledger.jsonl")
	led, err := ledger.Open(ledPath)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(led)
	defer ledger.Use(nil)
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "ip": "127.0.0.1", "services": []map[string]any{
		{"port": redisPort, "service": "redis", "product": "Redis"},
		{"port": beanPort, "service": "beanstalkd?"},
		{"port": smtpPort, "service": "smtp"},
		{"port": siPort, "service": "smart-install?"},
	}})
	obs := []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw}}}
	results, failures, _ := verifyStage(context.Background(), st, obs, nil, "azhaq run -verify")
	if err := led.Close(); err != nil {
		t.Fatal(err)
	}
	if len(failures) > 0 {
		t.Fatalf("failures %v", failures)
	}
	by := map[int]verify.Result{}
	for _, r := range results {
		by[r.Port] = r
	}
	if r := by[redisPort]; r.Label != verify.Observed || !strings.Contains(r.Evidence, "1 databases hold 10 entries") || r.Request != "INFO server, then INFO keyspace" {
		t.Errorf("redis: %+v", r)
	}
	if r := by[beanPort]; r.Label != verify.Observed || r.Version != "1.12" {
		t.Errorf("beanstalkd: %+v", r)
	}
	if r := by[smtpPort]; r.Label != verify.Observed || !strings.Contains(r.Evidence, "PIPELINING; STARTTLS") {
		t.Errorf("smtp: %+v", r)
	}
	if r := by[siPort]; r.Label != verify.Conditional {
		t.Errorf("smart install: %+v", r)
	}
	if got := redisSent(); len(got) != 2 || got[0] != "INFO server\r\n" || got[1] != "INFO keyspace\r\n" {
		t.Errorf("redis was sent %q", got)
	}
	if got := beanSent(); len(got) != 1 || got[0] != "stats\r\n" {
		t.Errorf("beanstalkd was sent %q", got)
	}
	if got := smtpSent(); len(got) != 1 || got[0] != "EHLO azhaq.invalid\r\n" {
		t.Errorf("smtp was sent %q", got)
	}
	if got := siSent(); len(got) != 1 || got[0] != string(siReq) {
		t.Errorf("smart install was sent %x", got)
	}
	connects, probes := 0, 0
	if err := ledger.Read(ledPath, func(e ledger.Entry) error {
		if e.Collector == "azhaq-verify" {
			switch e.Kind {
			case "tcp":
				connects++
			case "probe":
				probes++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if connects != 4 {
		t.Errorf("ledger holds %d azhaq-verify connects, want 4", connects)
	}
	if probes != 5 { // redis 2, one each for the others
		t.Errorf("ledger holds %d azhaq-verify probe lines, want 5", probes)
	}
	// The plan lists the second request of Redis and of Kafka.
	var second int
	for _, l := range func() []string { _, o := planSends(engine.Budgets{}, sendLimits{verify: true}); return o }() {
		if strings.Contains(l, "only if the first was answered") {
			second++
		}
	}
	if second != 2 {
		t.Errorf("plan lists %d second requests, want 2", second)
	}
}
