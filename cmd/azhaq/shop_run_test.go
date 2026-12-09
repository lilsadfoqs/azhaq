package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
)

// cpuSeconds is the CPU time this process has used, user and system.
func cpuSeconds() float64 {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return float64(u.Utime.Sec+u.Stime.Sec) + float64(u.Utime.Usec+u.Stime.Usec)/1e6
}

// quietRun is cmdRun with its map and summary thrown away.
func quietRun(tb testing.TB, args []string) {
	tb.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		tb.Fatal(err)
	}
	defer null.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = null, null
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	if err := run(args); err != nil {
		tb.Fatalf("run: %v", err)
	}
}

// ledgerRequests is the number of lines of the run's ledger: one per request.
func ledgerRequests(tb testing.TB, path string) int {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

// BenchmarkRunShopShaped is the CPU of `azhaq run -url` on the shop-shaped
// app, per run and per request sent (cpu-ms/req): the cost that must not
// creep back. The app is another process, so the count is the run's alone.
func BenchmarkRunShopShaped(b *testing.B) {
	restore := advisory.SetBuiltin(nil)
	defer restore()
	base, stop := startShopApp(b)
	defer stop()
	b.ReportAllocs()
	var cpu float64
	var reqs int
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		dir := b.TempDir()
		db := filepath.Join(dir, "w.db")
		args := []string{"run", "-url", base + "/", "-db", db, "-quiet"}
		b.StartTimer()
		c0 := cpuSeconds()
		quietRun(b, args)
		cpu += cpuSeconds() - c0
		reqs += ledgerRequests(b, db+".ledger.jsonl")
	}
	b.ReportMetric(cpu/float64(b.N), "cpu-s/op")
	b.ReportMetric(float64(reqs)/float64(b.N), "req/op")
	b.ReportMetric(cpu*1000/float64(reqs), "cpu-ms/req")
}
