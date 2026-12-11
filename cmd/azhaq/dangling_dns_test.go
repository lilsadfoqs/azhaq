package main

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/store"
	"github.com/miekg/dns"
)

// danglingLab is a resolver for a zone with a CNAME to a name on a provider's
// list (gone.azurewebsites.net), one to a name on no list
// (x.cloudprovider.example), one to the owner's own missing name, one whose
// target resolves, and one a wildcard (not a name) answers; every target but
// the live one answers NXDOMAIN.
func danglingLab(t *testing.T) (resolver string) {
	t.Helper()
	res, _ := danglingLabAsked(t)
	return res
}

// danglingLabAsked is danglingLab with the names the resolver was asked, each
// with its type ("gone.azurewebsites.net. A"), in the order they came.
func danglingLabAsked(t *testing.T) (resolver string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no UDP: %v", err)
	}
	cname := map[string]string{
		"shop.example.org.":   "gone.azurewebsites.net.",
		"old.example.org.":    "x.cloudprovider.example.",
		"own.example.org.":    "missing.example.org.",
		"live.example.org.":   "up.example.net.",
		"legacy.example.org.": "gone.nobody-holds.com.",
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		mu.Lock()
		got = append(got, q.Name+" "+dns.TypeToString[q.Qtype])
		mu.Unlock()
		rr := func(s string) dns.RR { x, _ := dns.NewRR(s); return x }
		switch target, ok := cname[q.Name]; {
		case q.Name == "up.example.net.":
			if q.Qtype == dns.TypeA {
				m.Answer = []dns.RR{rr("up.example.net. 60 IN A 192.0.2.7")}
			}
		case ok && q.Name == "live.example.org.":
			m.Answer = []dns.RR{rr(q.Name + " 60 IN CNAME " + target)}
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, rr("up.example.net. 60 IN A 192.0.2.7"))
			}
		case ok && q.Qtype == dns.TypeA:
			m.Answer = []dns.RR{rr(q.Name + " 60 IN CNAME " + target)}
			m.Rcode = dns.RcodeNameError
		case ok && q.Qtype == dns.TypeCNAME:
			m.Answer = []dns.RR{rr(q.Name + " 60 IN CNAME " + target)}
		case ok:
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func jsonLines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	for _, l := range lines(out) {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			rows = append(rows, m)
		}
	}
	return rows
}

// A CNAME to a name that answered NXDOMAIN is a dangling-dns candidate, a lead,
// of what was measured (the chain, the answer, the resolver and a dig command),
// with or without the target on a provider list; the takeover stays a separate
// lead, and the owner's own name, a live target and a name with no CNAME are
// none. The candidate is in report -findings and export -format findings, and
// the default hunt lists it among the leads, one row for the name.
func TestDanglingDNSFindingAndTakeoverLead(t *testing.T) {
	res := danglingLab(t)
	db := filepath.Join(t.TempDir(), "w.db")
	t.Chdir(t.TempDir())
	ls, _, code := dnsOut(t, "-d", "shop.example.org,old.example.org,own.example.org,live.example.org,www.example.org", "-r", res, "-db", db, "-json")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	// The name's row carries the measurement, with or without a takeover entry.
	rows := dnsRows(t, ls)
	if d, _ := rows["old.example.org"]["dangling"].(map[string]any); d["target"] != "x.cloudprovider.example" || d["rcode"] != "NXDOMAIN" || d["server"] != res || rows["old.example.org"]["takeover"] != nil {
		t.Errorf("old row %v", rows["old.example.org"])
	}
	for _, h := range []string{"own.example.org", "live.example.org", "www.example.org"} {
		if rows[h]["dangling"] != nil {
			t.Errorf("%s is not dangling: %v", h, rows[h])
		}
	}
	out, _, err := captureBoth(t, func() error {
		return run([]string{"report", "-findings", "-db", db, "-format", "jsonl"})
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	leads := map[string]map[string]any{}
	for _, r := range jsonLines(t, out) {
		host, _ := r["host"].(string)
		switch {
		case r["type"] == "lead" && r["kind"] == "dangling-dns":
			got[host] = r
		case r["type"] == "finding" && r["kind"] == "dangling-dns":
			t.Errorf("a dangling-dns finding: %v", r)
		case r["type"] == "lead" && r["kind"] == "takeover":
			leads[host] = r
		case r["kind"] == "takeover" && r["type"] == "finding":
			t.Errorf("a takeover finding: %v", r)
		}
	}
	if len(got) != 2 || got["shop.example.org"] == nil || got["old.example.org"] == nil {
		t.Fatalf("dangling-dns candidates %v, want shop and old only", got)
	}
	f := got["old.example.org"]
	dig, _ := f["reproduce"].(string)
	ev, _ := f["evidence"].(string)
	if f["severity"] != "info" || f["tier"] != "lead" || f["label"] != "candidate" || f["excerpt_part"] != "dns" ||
		!strings.Contains(ev, "x.cloudprovider.example, a name that does not exist, answered NXDOMAIN from "+res) || !strings.Contains(ev, "Candidate") || !strings.HasPrefix(dig, "dig @127.0.0.1 -p ") || !strings.Contains(dig, "A 'old.example.org'") {
		t.Errorf("finding %v", f)
	}
	if leads["shop.example.org"] == nil || leads["old.example.org"] != nil {
		t.Errorf("takeover leads %v: only the name on a provider's list has one", leads)
	}
	if l := leads["shop.example.org"]; l != nil && !strings.Contains(l["check"].(string), "claim the name at Azure") {
		t.Errorf("lead %v", l)
	}
	// export -format findings holds it too.
	exp, _, err := captureBoth(t, func() error {
		return run([]string{"export", "-db", db, "-format", "findings"})
	})
	if err != nil || strings.Count(exp, `"kind":"dangling-dns"`) != 2 {
		t.Errorf("export (%v): %s", err, exp)
	}
	// The default hunt lists no finding for them: one lead row for each name.
	hout, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json"}) })
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, r := range jsonLines(t, hout) {
		if r["type"] == "summary" {
			continue
		}
		if reasons, _ := r["reasons"].([]any); len(reasons) > 0 && reasons[0].(map[string]any)["signal"] == "dangling-dns" {
			if r["tier"] != "lead" {
				t.Errorf("a dangling-dns row in the %v tier: %v", r["tier"], r)
			}
			found = append(found, r["key"].(string))
		}
	}
	if strings.Join(found, ",") != "old.example.org,shop.example.org" && strings.Join(found, ",") != "shop.example.org,old.example.org" {
		t.Errorf("hunt's dangling-dns lead rows %v\n%s", found, hout)
	}
}

// -no-takeover turns the questions about the target's domain off, not the
// measurement: with A asked the answer already ends at the name that did not
// exist, and the row says so; -cname alone has no answer that follows the
// chain, so the name is asked for A once (its own question) and the row has
// the measurement too.
func TestDanglingStandsUnderNoTakeover(t *testing.T) {
	res := danglingLab(t)
	ls, _, code := dnsOut(t, "-d", "shop.example.org", "-r", res, "-no-takeover", "-json")
	row := dnsRows(t, ls)["shop.example.org"]
	if d, _ := row["dangling"].(map[string]any); code != exitOK || d["target"] != "gone.azurewebsites.net" || row["takeover"] != nil {
		t.Errorf("exit %d row %v", code, row)
	}
	ls, _, _ = dnsOut(t, "-d", "shop.example.org", "-r", res, "-cname", "-no-takeover", "-json")
	if row := dnsRows(t, ls)["shop.example.org"]; row["dangling"] == nil || row["cname_status"] != "NXDOMAIN" || row["takeover"] != nil {
		t.Errorf("-cname with -no-takeover: the name's own A, no takeover: %v", row)
	}
	// With the question, -cname alone gets the measurement too.
	ls, _, _ = dnsOut(t, "-d", "old.example.org", "-r", res, "-cname", "-json")
	if row := dnsRows(t, ls)["old.example.org"]; row["dangling"] == nil || row["cname_status"] != "NXDOMAIN" {
		t.Errorf("-cname: %v", row)
	}
}

// A dangling-dns row is under the leads header, says candidate, and says in its
// own line that the name was not tested as claimable; no output calls it
// "proven", and the JSON values (tier, type) are lead.
func TestFindingsTierHeaderIsNotAVerdictOnADanglingRow(t *testing.T) {
	res := danglingLab(t)
	db := filepath.Join(t.TempDir(), "w.db")
	t.Chdir(t.TempDir())
	if _, _, code := dnsOut(t, "-d", "old.example.org", "-r", res, "-db", db, "-json"); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	text, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db}) })
	if err != nil {
		t.Fatal(err)
	}
	ls := lines(text)
	if len(ls) < 2 || !strings.HasPrefix(ls[0], "leads (1): inferred") || !strings.Contains(ls[1], "dangling-dns") ||
		!strings.Contains(ls[1], "Candidate: whether anyone can create that name was not tested") {
		t.Errorf("hunt text:\n%s", text)
	}
	md, _, err := captureBoth(t, func() error { return run([]string{"export", "-db", db, "-format", "findings-md"}) })
	if err != nil || !strings.Contains(md, "## Leads (1)") || strings.Contains(md, "## Findings (") {
		t.Fatalf("findings-md (%v):\n%s", err, md)
	}
	for name, out := range map[string]string{"hunt text": text, "findings-md": md} {
		if strings.Contains(strings.ToLower(out), "proven") {
			t.Errorf("%s calls a finding proven:\n%s", name, out)
		}
	}
	jout, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json"}) })
	if err != nil || !strings.Contains(jout, `"tier":"lead"`) || strings.Contains(jout, `"tier":"finding"`) {
		t.Errorf("hunt -json (%v): %s", err, jout)
	}
	rep, _, err := captureBoth(t, func() error { return run([]string{"report", "-findings", "-db", db, "-format", "jsonl"}) })
	if err != nil || !strings.Contains(rep, `"type":"lead"`) || !strings.Contains(rep, `"label":"candidate"`) || strings.Contains(rep, `"type":"finding"`) {
		t.Errorf("report -findings (%v): %s", err, rep)
	}
}

// A dns run keeps its own arguments, not the process's: in-process (tests,
// mcp) os.Args belongs to another command, and the findings echo the command.
func TestDNSKeepsItsOwnArgumentsWithTheRun(t *testing.T) {
	res := danglingLab(t)
	db := filepath.Join(t.TempDir(), "w.db")
	t.Chdir(t.TempDir())
	if _, _, code := dnsOut(t, "-d", "old.example.org", "-r", res, "-db", db, "-json"); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	runs, err := st.Runs()
	if err != nil || len(runs) == 0 {
		t.Fatalf("runs %v %v", runs, err)
	}
	st.UseRun(runs[len(runs)-1].ID)
	got := strings.Join(st.RunArgs(), " ")
	if !strings.HasPrefix(got, "dns ") || !strings.Contains(got, "-d old.example.org") || strings.Contains(got, "-test.") {
		t.Errorf("run args %q, want dns and its own flags", got)
	}
}
