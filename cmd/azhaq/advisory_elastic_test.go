package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
)

// elasticRoot answers GET / as an Elasticsearch node of the given version does.
func elasticRoot(t *testing.T, version string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		fmt.Fprintf(w, `{"version":{"number":%q},"tagline":"You Know, for Search"}`, version)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// esTransport is a node's transport port: it answers the keep-alive ping and
// says nothing of its version. It needs one of 9300 to 9303, the ports the
// ping is sent to.
func esTransport(t *testing.T) string {
	t.Helper()
	var ln net.Listener
	var err error
	for p := 9300; p <= 9303; p++ {
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			break
		}
	}
	if err != nil {
		t.Skip("none of the ports 9300 to 9303 is free")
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
				buf := make([]byte, 6)
				if _, err := io.ReadFull(c, buf); err == nil && bytes.Equal(buf, []byte("ES\xff\xff\xff\xff")) {
					c.Write(buf)
				}
			}()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// An Elasticsearch root that answers its version names CVE-2014-3120 (CISA KEV)
// in the run's lead and in its text line, through the web path alone (#658).
func TestRunNamesTheCVEOfAnElasticsearchRoot(t *testing.T) {
	useBuiltinIndex(t)
	srv := elasticRoot(t, "1.1.1")
	egress.Reset()
	db := filepath.Join(t.TempDir(), "w.db")
	text, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-db", db, "-depth", "0", "-no-paths", "-no-favicon"})
	})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	if !strings.Contains(text, "advisory: Elasticsearch 1.1.1 on 127.0.0.1:") || !strings.Contains(text, "CVE-2014-3120") || !strings.Contains(text, "known exploited (CISA KEV)") {
		t.Errorf("the run's line does not name CVE-2014-3120 for Elasticsearch 1.1.1:\n%s", text)
	}
	egress.Reset()
	out, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + "/", "-db", filepath.Join(t.TempDir(), "j.db"), "-json", "-depth", "0", "-no-paths", "-no-favicon"})
	})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	rep := lastReport(t, errOut)
	if len(rep.Advisories) != 1 || rep.Advisories[0].Product != "Elasticsearch" || rep.Advisories[0].VersionSeen != "1.1.1" {
		t.Fatalf("leads %+v, want one for Elasticsearch 1.1.1", rep.Advisories)
	}
	// The stored lead holds the whole list.
	rows := advRows(withStoredAdvisories(t, db, rep))
	r := ref(rows, "CVE-2014-3120")
	if r == nil || r.Label != "affected" || !r.KEV || r.Range != "<1.2.0" {
		t.Errorf("CVE-2014-3120 is %+v, want affected, KEV, range <1.2.0", r)
	}
	// hunt names it too, with the label that says nothing was checked.
	h, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h, "identified: Elasticsearch 1.1.1") || !strings.Contains(h, "CVE-2014-3120 (version-only, KEV") {
		t.Errorf("hunt does not name CVE-2014-3120:\n%s", h)
	}
}

// The port scan reads the same root, and the web path and the port scan give
// the same version and the same advisory; a node's transport port names the
// product and no version, and the run says so instead of saying nothing.
func TestElasticsearchRootAndTransportAgree(t *testing.T) {
	useBuiltinIndex(t)
	srv := elasticRoot(t, "1.1.1")
	u, _ := url.Parse(srv.URL)
	transport := esTransport(t)
	db := filepath.Join(t.TempDir(), "w.db")
	_, errOut, code := cli(t, "run", "-cidr", "127.0.0.1/32", "-ports", u.Port()+","+transport, "-allow", "127.0.0.1", "-sources", "none",
		"-depth", "0", "-no-paths", "-no-favicon", "-db", db)
	if code != exitOK {
		t.Fatalf("run: exit %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "no version was read for 1 listeners named by product alone (Elasticsearch on 127.0.0.1:"+transport+")") ||
		!strings.Contains(errOut, "does not say they have none") {
		t.Errorf("the run does not say that no version was read of the transport port:\n%s", errOut)
	}
	h, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h, "127.0.0.1:"+u.Port()+"  identified: Elasticsearch 1.1.1") || !strings.Contains(h, "CVE-2014-3120 (version-only, KEV") {
		t.Errorf("hunt does not name CVE-2014-3120 on the root's port:\n%s", h)
	}
	if !strings.Contains(h, "127.0.0.1:"+transport+"  identified: Elasticsearch (no version seen)") {
		t.Errorf("hunt does not say that no version was read of the transport port:\n%s", h)
	}
}
