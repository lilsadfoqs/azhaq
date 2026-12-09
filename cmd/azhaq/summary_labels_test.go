package main

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

// The head line's requests are every request, connection and datagram sent to
// targets, and it says what is in them: a UDP-only scan is not "1 requests".
func TestHeadLineRequestsNameWhatIsInThem(t *testing.T) {
	for _, c := range []struct {
		rep  report
		want string
	}{
		{report{Requests: 1, Datagrams: 1}, "1 request (1 UDP datagram)"},
		{report{Requests: 9, Connections: 5, Datagrams: 4}, "9 requests (5 connects, 4 UDP datagrams)"},
		{report{Requests: 1333, HTTPConns: 41}, "1333 requests (41 HTTP connections opened)"},
		{report{Requests: 40, Connections: 1, HTTPConns: 1}, "40 requests (1 connect, 1 HTTP connection opened)"},
		{report{Requests: 12}, "12 requests"},
	} {
		if got := c.rep.requestsText(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.rep, got, c.want)
		}
		c.rep.Command = "ports"
		var b bytes.Buffer
		c.rep.print(&b)
		if !strings.Contains(b.String(), " · "+c.want+" · ") {
			t.Errorf("the head line lacks %q: %s", c.want, b.String())
		}
	}
}

// query says how many stored rows its filters match beside the rows it printed.
func TestQueryHeadLineSaysTheStoredRows(t *testing.T) {
	rep := report{Command: "query", what: "rows", Results: 16, Stored: 46}
	var b bytes.Buffer
	rep.print(&b)
	if !strings.Contains(b.String(), "16 rows (46 stored rows match, before templates fold and -limit cuts)") {
		t.Errorf("the head line does not say the stored rows: %s", b.String())
	}
	rep = report{Command: "query", what: "rows", Results: 16, Stored: 16}
	b.Reset()
	rep.print(&b)
	if strings.Contains(b.String(), "stored") {
		t.Errorf("the head line says stored rows when the rows are the stored rows: %s", b.String())
	}
}

// The ledger summary says the summary's requests and its probes apart.
func TestLedgerSummaryGivesRequestsAndProbes(t *testing.T) {
	t.Chdir(t.TempDir())
	out, errOut, code := cli(t, "ports", "-host", "127.0.0.1", "-p", "none", "-pu", "9", "-detect", "none", "-allow", "127.0.0.1", "-ledger", "l.jsonl", "-json")
	if code != exitOK {
		t.Fatalf("exit %d: %s%s", code, out, errOut)
	}
	rep := lastReport(t, errOut)
	sum, _, _ := cli(t, "ledger", "-summary", "l.jsonl", "-json")
	want := `"requests":` + strconv.FormatInt(rep.Requests, 10)
	if !strings.Contains(sum, want) || !strings.Contains(sum, `"probes":0`) {
		t.Errorf("ledger -summary %s lacks %s and probes 0", sum, want)
	}
}
