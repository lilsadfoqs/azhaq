package main

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
)

// sshStub greets as OpenSSH, and answers an identification of SSH 1337 with
// refusal.
func sshStub(t *testing.T, greeting, refusal string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte(greeting))
				buf := make([]byte, 64)
				if n, _ := c.Read(buf); n > 0 {
					c.Write([]byte(refusal))
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A port a honeypot's signature matches keeps its identification and gains a
// honeypot field in -json; its product and version are matched against no
// advisory, while the same product on a real server is.
func TestPortsFlagsAHoneypotAndMatchesNoAdvisory(t *testing.T) {
	useBuiltinIndex(t)
	egress.Reset()
	t.Cleanup(egress.Reset)
	decoy := sshStub(t, "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n", "Protocol major versions differ.\n")
	real := sshStub(t, "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n", "Invalid SSH identification string.\r\n")
	mine := `[{"id":"CVE-TEST-0300","affected":[{"package":{"name":"OpenSSH"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"99"}]}]}]}]`
	out, errOut, err := captureBoth(t, func() error {
		return cmdPorts([]string{"-host", "127.0.0.1", "-p", strconv.Itoa(decoy) + "," + strconv.Itoa(real), "-db", filepath.Join(t.TempDir(), "w.db"), "-json", "-detect", "all",
			"-advisory-source", writeAdvFixture(t, mine)})
	})
	if err != nil {
		t.Fatalf("ports: %v\n%s", err, errOut)
	}
	rows := map[int]map[string]any{}
	for _, line := range strings.Split(out, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["port"] != nil {
			rows[int(m["port"].(float64))] = m
		}
	}
	d, r := rows[decoy], rows[real]
	if d == nil || r == nil {
		t.Fatalf("rows %v in:\n%s", rows, out)
	}
	if d["honeypot"] != "Cowrie" || d["service"] != "ssh" || d["product"] != "OpenSSH" || d["version"] != "6.0p1" {
		t.Errorf("decoy row %v, want its identification kept and honeypot Cowrie", d)
	}
	if _, has := r["honeypot"]; has || r["product"] != "OpenSSH" {
		t.Errorf("real row %v", r)
	}
	rep := lastReport(t, errOut)
	if len(rep.Advisories) != 1 || !strings.Contains(rep.Advisories[0].Target, strconv.Itoa(real)) {
		t.Errorf("advisory leads %+v, want one, for the real server on %d", rep.Advisories, real)
	}
}
