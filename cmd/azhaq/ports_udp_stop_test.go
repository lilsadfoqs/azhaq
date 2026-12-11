package main

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

// udpStandIn binds a UDP port on 127.0.0.1 that counts what it reads; it
// answers when reply is set.
func udpStandIn(t *testing.T, reply string) (port int, reads *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	reads = new(atomic.Int32)
	go func() {
		buf := make([]byte, 2048)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reads.Add(1)
			if reply != "" {
				pc.WriteTo([]byte(reply), from)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, reads
}

// A UDP scan a request cap stops prints what it has, an answered port and
// the silent ones asked so far, and resuming under the same cap goes on
// from there: each silent port is asked its four requests in all, and the
// scan finishes.
func TestPortsUDPStoppedScanKeepsRowsAndResumeFinishes(t *testing.T) {
	t.Chdir(t.TempDir())
	answering, answerReads := udpStandIn(t, "hello")
	quietA, readsA := udpStandIn(t, "")
	quietB, readsB := udpStandIn(t, "")
	closed := deadUDPPort(t)
	spec := fmt.Sprintf("%d,%d,%d,%d", answering, quietA, quietB, closed)

	out, rep, code := runContract(t, "ports", "-host", "127.0.0.1", "-p", "none", "-pu", spec, "-max-requests", "4", "-allow", "127.0.0.1", "-db", "u.db")
	if code != exitLimit {
		t.Fatalf("exit %d, want %d\n%+v", code, exitLimit, rep)
	}
	if !strings.Contains(out, fmt.Sprintf(`"port":%d`, answering)) || rep.Results != 2 || rep.Counts["open"] != 1 || rep.Counts["open|filtered"] != 2 {
		t.Errorf("a stopped scan printed %d results, counts %v\n%s", rep.Results, rep.Counts, out)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "not final") {
		t.Errorf("the summary does not say the silent ports are not final: %v", rep.Notes)
	}
	var finished bool
	for i := 0; i < 5 && !finished; i++ {
		_, rep, code = runContract(t, "resume", "-db", "u.db", "-max-requests", "4")
		finished = code == exitOK
		if code != exitOK && code != exitLimit {
			t.Fatalf("resume exit %d\n%+v", code, rep)
		}
	}
	if !finished {
		t.Fatal("resuming under the same cap never finished the scan")
	}
	if answerReads.Load() != 1 || readsA.Load() != 4 || readsB.Load() != 4 {
		t.Errorf("datagrams read: answering %d, silent %d and %d; want 1, 4 and 4", answerReads.Load(), readsA.Load(), readsB.Load())
	}
}

func deadUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	p := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	return p
}

// A deadline stops a UDP scan the way a request cap does: the port that
// answered before it is stored, the silent one is kept with how far it was
// asked, and resuming asks only the rest. At 2 a second the first two
// datagrams go out in the first half second and the fourth of the silent
// port never goes out before 1.2 s, whatever the machine.
func TestPortsUDPStoppedByTimeoutKeepsRowsAndResumeFinishes(t *testing.T) {
	t.Chdir(t.TempDir())
	answering, answerReads := udpStandIn(t, "hello")
	quiet, quietReads := udpStandIn(t, "")
	spec := fmt.Sprintf("%d,%d", answering, quiet)

	out, rep, code := runContract(t, "ports", "-host", "127.0.0.1", "-p", "none", "-pu", spec, "-timeout", "1200ms",
		"-connect-timeout", "400ms", "-retries", "0", "-rate", "2", "-allow", "127.0.0.1", "-db", "t.db")
	if code != exitLimit || rep.Complete {
		t.Fatalf("exit %d, want %d\n%+v", code, exitLimit, rep)
	}
	if !strings.Contains(out, fmt.Sprintf(`"port":%d`, answering)) || rep.Results != 2 || rep.Counts["open"] != 1 || rep.Counts["open|filtered"] != 1 {
		t.Errorf("the stopped scan printed %d results, counts %v\n%s", rep.Results, rep.Counts, out)
	}
	stored, _, _ := runContract(t, "query", "-db", "t.db", "-type", "Port")
	if !regexp.MustCompile(fmt.Sprintf(`"key":"127\.0\.0\.1:%d/udp"[^\n]*"state":"open"`, answering)).MatchString(stored) {
		t.Errorf("the answering port %d is not stored:\n%s", answering, stored)
	}
	want := regexp.MustCompile(fmt.Sprintf(`127\.0\.0\.1:%d/udp: [1-3] of 4 payloads asked before the run stopped`, quiet))
	if notes := strings.Join(rep.Notes, "\n"); !want.MatchString(notes) || rep.Datagrams < 2 {
		t.Errorf("the summary does not say how far the silent port was asked (%d datagrams): %s", rep.Datagrams, notes)
	}
	_, rep, code = runContract(t, "resume", "-db", "t.db")
	if code != exitOK {
		t.Fatalf("resume exit %d\n%+v", code, rep)
	}
	if answerReads.Load() != 1 || quietReads.Load() != 4 {
		t.Errorf("datagrams read: answering %d, silent %d; want 1 and 4", answerReads.Load(), quietReads.Load())
	}
}

// The range path keeps the answering port of a deadline's stop as well.
func TestPortsUDPRangeStoppedByTimeoutKeepsTheAnsweringPort(t *testing.T) {
	t.Chdir(t.TempDir())
	answering, _ := udpStandIn(t, "hello")
	quiet, _ := udpStandIn(t, "")
	spec := fmt.Sprintf("%d,%d", answering, quiet)

	out, rep, code := runContract(t, "ports", "127.0.0.1/32", "-p", "none", "-pu", spec, "-timeout", "1200ms",
		"-connect-timeout", "400ms", "-retries", "0", "-rate", "2", "-allow", "127.0.0.1", "-db", "r.db")
	if code != exitLimit || rep.Complete || !strings.Contains(out, fmt.Sprintf(`"port":%d`, answering)) {
		t.Fatalf("exit %d, want %d\n%+v\n%s", code, exitLimit, rep, out)
	}
	stored, _, _ := runContract(t, "query", "-db", "r.db", "-type", "Port")
	if !strings.Contains(stored, fmt.Sprintf("127.0.0.1:%d/udp", answering)) {
		t.Errorf("the answering port %d is not stored:\n%s", answering, stored)
	}
}
