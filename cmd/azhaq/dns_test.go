package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/scope"
)

// dnsLab is a zone with every record type, a reverse zone and a zone
// transfer, on loopback (UDP and TCP). asked counts the questions.
type dnsLab struct {
	addr   string
	asked  atomic.Int64
	qtypes sync.Map // the types asked, uint16 → true
	names  sync.Map // the questions asked, "TYPE name" → true
}

// askedAbout lists the questions asked whose name ends with suffix.
func (lab *dnsLab) askedAbout(suffix string) []string {
	var out []string
	lab.names.Range(func(k, _ any) bool {
		if strings.HasSuffix(k.(string), suffix) {
			out = append(out, k.(string))
		}
		return true
	})
	return out
}

func nowMs() int64 { return time.Now().UnixMilli() }

func startLab(t *testing.T) *dnsLab {
	t.Helper()
	lab := &dnsLab{}
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ; i++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Skipf("no UDP: %v", err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close() // the TCP port of this UDP port is taken: try another
		if i == 20 {
			t.Skipf("no TCP: %v", err)
		}
	}
	h := dns.HandlerFunc(lab.handle)
	us, ts := &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: ln, Handler: h}
	go func() { _ = us.ActivateAndServe() }()
	go func() { _ = ts.ActivateAndServe() }()
	t.Cleanup(func() { _ = us.Shutdown(); _ = ts.Shutdown() })
	lab.addr = pc.LocalAddr().String()
	return lab
}

// labZoneMu guards labZone: a test adds names while earlier labs' servers
// may still answer.
var labZoneMu sync.RWMutex

var labZone = map[string][]string{
	"lab.zz.":           {"A 192.0.2.1", "NS ns.lab.zz.", "MX 10 mail.lab.zz.", `TXT "v=spf1 -all"`, "SOA ns.lab.zz. h.lab.zz. 5 1 2 3 4", `CAA 0 issue "ca.test"`},
	"ns.lab.zz.":        {"A 127.0.0.1"},
	"www.lab.zz.":       {"A 192.0.2.1"},
	"api.lab.zz.":       {"CNAME www.lab.zz."},
	"v6.lab.zz.":        {"AAAA 2001:db8::1"},
	"dual.lab.zz.":      {"A 192.0.2.5", "AAAA 2001:db8::5"},
	"_dmarc.lab.zz.":    {`TXT "v=DMARC1; p=none"`},
	"_sip._tcp.lab.zz.": {"SRV 1 2 5060 www.lab.zz."},
	"real.wild.lab.zz.": {"A 192.0.2.50"},
}

func (lab *dnsLab) handle(w dns.ResponseWriter, r *dns.Msg) {
	lab.asked.Add(1)
	q := r.Question[0]
	lab.qtypes.Store(q.Qtype, true)
	name := strings.ToLower(q.Name)
	lab.names.Store(dns.TypeToString[q.Qtype]+" "+strings.TrimSuffix(name, "."), true)
	m := new(dns.Msg)
	m.SetReply(r)
	if q.Qtype == dns.TypeAXFR {
		if w.RemoteAddr().Network() != "tcp" || name != "lab.zz." {
			m.Rcode = dns.RcodeRefused
			_ = w.WriteMsg(m)
			return
		}
		var all []dns.RR
		for n, recs := range labZone {
			for _, rec := range recs {
				if rr, err := dns.NewRR(n + " 60 IN " + rec); err == nil {
					all = append(all, rr)
				}
			}
		}
		soa, _ := dns.NewRR("lab.zz. 60 IN SOA ns.lab.zz. h.lab.zz. 5 1 2 3 4")
		ch := make(chan *dns.Envelope, 1)
		ch <- &dns.Envelope{RR: append(append([]dns.RR{soa}, all...), soa)}
		close(ch)
		_ = new(dns.Transfer).Out(w, r, ch)
		return
	}
	if strings.HasSuffix(name, ".in-addr.arpa.") {
		labZoneMu.RLock()
		recs, named := labZone[name]
		labZoneMu.RUnlock()
		if name == "7.2.0.192.in-addr.arpa." {
			rr, _ := dns.NewRR(name + " 60 IN PTR www.lab.zz.")
			m.Answer = append(m.Answer, rr)
		} else if named { // a test's reverse name: its PTR record
			for _, rec := range recs {
				if rr, err := dns.NewRR(name + " 60 IN " + rec); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			}
		} else {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
		return
	}
	switch name {
	case "servfail.lab.zz.":
		m.Rcode = dns.RcodeServerFailure
	case "refused.lab.zz.":
		m.Rcode = dns.RcodeRefused
	default:
		labZoneMu.RLock()
		recs, ok := labZone[name]
		labZoneMu.RUnlock()
		if !ok && strings.HasSuffix(name, ".wild.lab.zz.") {
			recs, ok = []string{"A 192.0.2.99"}, true
		}
		if !ok && (strings.HasSuffix(name, ".dev.corp.lab.zz.") || strings.HasSuffix(name, ".dev.corp.test.")) {
			recs, ok = []string{"A 192.0.2.77"}, true // a wildcard one label below the apex
		}
		if !ok {
			m.Rcode = dns.RcodeNameError
			break
		}
		for _, rec := range recs {
			rr, err := dns.NewRR(name + " 60 IN " + rec)
			if err != nil {
				continue
			}
			if rr.Header().Rrtype == q.Qtype || rr.Header().Rrtype == dns.TypeCNAME {
				m.Answer = append(m.Answer, rr)
			}
			if c, ok := rr.(*dns.CNAME); ok && q.Qtype == dns.TypeA {
				if strings.HasSuffix(c.Target, ".gone-co.com.") {
					m.Rcode = dns.RcodeNameError // a dangling CNAME: the target does not exist
				}
				labZoneMu.RLock()
				target := labZone[c.Target]
				labZoneMu.RUnlock()
				for _, t := range target {
					if rr, err := dns.NewRR(c.Target + " 60 IN " + t); err == nil && rr.Header().Rrtype == dns.TypeA {
						m.Answer = append(m.Answer, rr)
					}
				}
			}
		}
	}
	_ = w.WriteMsg(m)
}

// dnsOut runs azhaq dns and returns stdout lines, the summary and the exit code.
func dnsOut(t *testing.T, args ...string) ([]string, report, int) {
	t.Helper()
	out, errOut, err := captureBoth(t, func() error {
		e := run(append([]string{"dns"}, args...))
		reportError(args, e)
		return e
	})
	var rep report
	if strings.Contains(errOut, `{"type":"summary"`) {
		rep = lastReport(t, errOut)
	}
	return lines(out), rep, exitCode(err)
}

func dnsRows(t *testing.T, ls []string) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, l := range ls {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not a row: %q", l)
		}
		out[m["host"].(string)] = m
	}
	return out
}

func writeList(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDNSRecordTypesAndFields(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	l := writeList(t, "lab.zz", "www.lab.zz", "api.lab.zz", "v6.lab.zz", "nope.lab.zz", "_sip._tcp.lab.zz", "dual.lab.zz")
	// default: A only; a name without an A is not printed; AAAA-only v6 is not
	ls, rep, code := dnsOut(t, "-l", l, "-r", lab.addr, "-silent")
	sort.Strings(ls)
	if !reflect.DeepEqual(ls, []string{"api.lab.zz", "dual.lab.zz", "lab.zz", "www.lab.zz"}) || code != exitOK {
		t.Errorf("default: %v exit %d %+v", ls, code, rep)
	}
	// -json: a row for each name with an A (the default type), empty fields left out
	ls, _, _ = dnsOut(t, "-l", l, "-r", lab.addr, "-j")
	r := dnsRows(t, ls)
	if len(r) != 4 || r["nope.lab.zz"] != nil || r["v6.lab.zz"] != nil {
		t.Errorf("rows %d: %v", len(r), r)
	}
	// -rcode asks for the others, with their status
	ls, _, _ = dnsOut(t, "-l", l, "-r", lab.addr, "-j", "-rcode", "nxdomain")
	if nx := dnsRows(t, ls)["nope.lab.zz"]; nx["status_code"] != "NXDOMAIN" || nx["status_code_raw"] != float64(3) {
		t.Errorf("-rcode row: %v", ls)
	}
	if _, ok := r["www.lab.zz"]["aaaa"]; ok {
		t.Error("an empty aaaa is in the row")
	}
	if _, ok := r["api.lab.zz"]["cdn_name"]; ok {
		t.Error("cdn_name is in a row")
	}
	// types
	for flag, want := range map[string]string{"-mx": "mail.lab.zz", "-ns": "ns.lab.zz", "-txt": "v=spf1 -all", "-caa": "ca.test"} {
		ls, _, _ := dnsOut(t, "-d", "lab.zz", "-r", lab.addr, flag, "-j")
		r := dnsRows(t, ls)["lab.zz"]
		key := strings.TrimPrefix(flag, "-")
		if got, _ := r[key].([]any); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %v", flag, r)
		}
		if _, ok := r["a"]; ok {
			t.Errorf("%s asked A too", flag)
		}
	}
	ls, _, _ = dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-soa", "-j")
	if s, _ := dnsRows(t, ls)["lab.zz"]["soa"].([]any); len(s) != 1 || s[0].(map[string]any)["serial"] != float64(5) {
		t.Errorf("soa %v", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "_sip._tcp.lab.zz", "-r", lab.addr, "-srv", "-resp")
	if !reflect.DeepEqual(ls, []string{"_sip._tcp.lab.zz [SRV] [www.lab.zz]"}) {
		t.Errorf("srv: %v", ls)
	}
	// both families: dual.lab.zz has an AAAA beside its A
	ls, _, _ = dnsOut(t, "-d", "dual.lab.zz", "-r", lab.addr, "-a", "-aaaa", "-j")
	if r := dnsRows(t, ls)["dual.lab.zz"]; r["a"] == nil || r["aaaa"] == nil {
		t.Errorf("dual: %v", r)
	}
	// text forms
	ls, _, _ = dnsOut(t, "-d", "api.lab.zz", "-r", lab.addr, "-resp", "-a", "-cname")
	if !reflect.DeepEqual(ls, []string{"api.lab.zz [A] [192.0.2.1]", "api.lab.zz [CNAME] [www.lab.zz]"}) {
		t.Errorf("-resp: %v", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "api.lab.zz", "-r", lab.addr, "-ro", "-cname")
	if !reflect.DeepEqual(ls, []string{"www.lab.zz"}) {
		t.Errorf("-ro: %v", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "api.lab.zz", "-r", lab.addr, "-ot", "{{host}} {{a}} {{cname}} {{ip}}!")
	if !reflect.DeepEqual(ls, []string{"api.lab.zz 192.0.2.1 www.lab.zz 192.0.2.1!"}) {
		t.Errorf("-ot: %v", ls)
	}
	// -rcode
	ls, _, _ = dnsOut(t, "-l", l, "-r", lab.addr, "-rcode", "nxdomain")
	if !reflect.DeepEqual(ls, []string{"nope.lab.zz [NXDOMAIN]"}) {
		t.Errorf("-rcode: %v", ls)
	}
	// -rtf: names without an A
	ls, _, _ = dnsOut(t, "-l", writeList(t, "lab.zz", "_dmarc.lab.zz"), "-r", lab.addr, "-rtf", "a", "-a", "-txt")
	if !reflect.DeepEqual(ls, []string{"_dmarc.lab.zz"}) {
		t.Errorf("-rtf: %v", ls)
	}
	// -all asks every type but PTR for names
	ls, _, _ = dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-all", "-e", "txt,soa")
	for _, l := range ls {
		if strings.Contains(l, "[TXT]") || strings.Contains(l, "[SOA]") {
			t.Errorf("-e kept %s", l)
		}
	}
	if !strings.Contains(strings.Join(ls, "\n"), "lab.zz [MX] [mail.lab.zz]") {
		t.Errorf("-all: %v", ls)
	}
}

// A record's value is printed as the resolver sent it, in -resp, -resp-only
// and -output-template alike: a DMARC TXT keeps its DMARC1, a CAA its value's
// case, an SOA its mailbox's, a target name its capitals.
func TestDNSTextFormsKeepTheCaseOfValues(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	added := map[string][]string{
		"case.lab.zz.": {`TXT "v=DMARC1; p=none; rua=mailto:DMARC@Lab.zz"`, `CAA 0 issue "CA.Test; accounturi=https://Acme.test/Acct/7"`,
			"SOA NS.Lab.ZZ. Host.Master.lab.zz. 5 1 2 3 4", "SRV 1 2 5060 Sip.Lab.ZZ.", "MX 10 Mail.Lab.ZZ.", "NS NS2.Lab.ZZ."},
		"alias.lab.zz.": {"CNAME Target.Lab.ZZ."},
	}
	for k, v := range added {
		labZoneMu.Lock()
		labZone[k] = v
		labZoneMu.Unlock()
		t.Cleanup(func() { labZoneMu.Lock(); delete(labZone, k); labZoneMu.Unlock() })
	}
	for _, tt := range []struct {
		host, flag string
		want       []string
	}{
		{"case.lab.zz", "-txt", []string{"case.lab.zz [TXT] [v=DMARC1; p=none; rua=mailto:DMARC@Lab.zz]"}},
		{"case.lab.zz", "-caa", []string{"case.lab.zz [CAA] [CA.Test; accounturi=https://Acme.test/Acct/7]"}},
		{"case.lab.zz", "-soa", []string{"case.lab.zz [SOA] [NS.Lab.ZZ]", "case.lab.zz [SOA] [Host.Master.lab.zz]"}},
		{"case.lab.zz", "-srv", []string{"case.lab.zz [SRV] [Sip.Lab.ZZ]"}},
		{"case.lab.zz", "-mx", []string{"case.lab.zz [MX] [Mail.Lab.ZZ]"}},
		{"case.lab.zz", "-ns", []string{"case.lab.zz [NS] [NS2.Lab.ZZ]"}},
		{"alias.lab.zz", "-cname", []string{"alias.lab.zz [CNAME] [Target.Lab.ZZ]"}},
	} {
		ls, _, _ := dnsOut(t, "-d", tt.host, "-r", lab.addr, tt.flag, "-resp")
		if !reflect.DeepEqual(ls, tt.want) {
			t.Errorf("%s -resp: %q, want %q", tt.flag, ls, tt.want)
		}
		var only []string
		for _, l := range tt.want {
			only = append(only, strings.TrimSuffix(l[strings.Index(l, "] [")+3:], "]"))
		}
		if ls, _, _ := dnsOut(t, "-d", tt.host, "-r", lab.addr, tt.flag, "-resp-only"); !reflect.DeepEqual(ls, only) {
			t.Errorf("%s -resp-only: %q, want %q", tt.flag, ls, only)
		}
	}
	ls, _, _ := dnsOut(t, "-d", "case.lab.zz", "-r", lab.addr, "-txt", "-ot", "{{txt}}")
	if !reflect.DeepEqual(ls, []string{"v=DMARC1; p=none; rua=mailto:DMARC@Lab.zz"}) {
		t.Errorf("-ot: %q", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "case.lab.zz", "-r", lab.addr, "-txt", "-j")
	if r := dnsRows(t, ls)["case.lab.zz"]; r["txt"].([]any)[0] != "v=DMARC1; p=none; rua=mailto:DMARC@Lab.zz" {
		t.Errorf("-j: %v", r)
	}
}

func TestDNSFailuresAreSaid(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	l := writeList(t, "www.lab.zz", "servfail.lab.zz", "refused.lab.zz")
	// One name answered and two failed: the run did its job, and counts the failures.
	ls, _, code := dnsOut(t, "-l", l, "-r", lab.addr, "-silent", "-a")
	if !reflect.DeepEqual(ls, []string{"www.lab.zz"}) || code != exitOK {
		t.Errorf("%v exit %d", ls, code)
	}
	_, rep, _ := dnsOut(t, "-l", l, "-r", lab.addr, "-j", "-a")
	if len(rep.Failed) != 2 || rep.Failed[0].Count != 1 || rep.Failed[1].Count != 1 || rep.Failures != 2 || !rep.Complete {
		t.Errorf("a failure of each kind: %+v, failures %d", rep.Failed, rep.Failures)
	}
	// -strict-exit: any failure exits 3.
	was := strictExit
	t.Cleanup(func() { strictExit = was })
	if _, rep, code := dnsOut(t, "-l", l, "-r", lab.addr, "-j", "-a", "-strict-exit"); code != exitPartial || rep.Failures != 2 || rep.Complete {
		t.Errorf("-strict-exit: exit %d, failures %d, complete %v", code, rep.Failures, rep.Complete)
	}
	strictExit = false
	// Every name failed: the run did not do its job.
	bad := writeList(t, "servfail.lab.zz", "refused.lab.zz")
	if _, rep, code := dnsOut(t, "-l", bad, "-r", lab.addr, "-j", "-a"); code != exitPartial || rep.Failures != 2 || rep.Complete {
		t.Errorf("all failed: exit %d, failures %d, complete %v", code, rep.Failures, rep.Complete)
	}
	// asked for with -rcode, they are results, not failures
	ls, _, code = dnsOut(t, "-l", l, "-r", lab.addr, "-rcode", "servfail,refused")
	sort.Strings(ls)
	if !reflect.DeepEqual(ls, []string{"refused.lab.zz [REFUSED]", "servfail.lab.zz [SERVFAIL]"}) || code != exitOK {
		t.Errorf("%v exit %d", ls, code)
	}
}

func TestDNSPTRAndCIDR(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	ls, rep, _ := dnsOut(t, "-l", "192.0.2.4/30", "-ptr", "-r", lab.addr, "-j")
	if len(ls) != 1 || rep.Counts["asked"] != 4 || rep.Counts["did not resolve"] != 3 {
		t.Errorf("a /30 asks 4 addresses, one has a name: %d rows %v", len(ls), rep.Counts)
	}
	ls, _, _ = dnsOut(t, "-l", "192.0.2.6/31", "-ptr", "-r", lab.addr, "-silent")
	if !reflect.DeepEqual(ls, []string{"192.0.2.7"}) {
		t.Errorf("ptr: %v", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "192.0.2.7", "-ptr", "-r", lab.addr, "-j")
	if p, _ := dnsRows(t, ls)["192.0.2.7"]["ptr"].([]any); len(p) != 1 || p[0] != "www.lab.zz" {
		t.Errorf("ptr row: %v", ls)
	}
	// without -ptr the addresses are left out, and the summary says so
	_, rep, _ = dnsOut(t, "-l", "192.0.2.0/30", "-r", lab.addr, "-silent", "-json")
	if rep.Results != 0 || len(rep.Notes) == 0 || rep.Counts["left out"] != 1 {
		t.Errorf("%+v", rep)
	}
}

func TestDNSInputForms(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	ls, _, _ := dnsOut(t, "-l", "www.lab.zz,api.lab.zz", "-r", lab.addr, "-silent")
	sort.Strings(ls)
	if !reflect.DeepEqual(ls, []string{"api.lab.zz", "www.lab.zz"}) {
		t.Errorf("comma list: %v", ls)
	}
	ls, _, _ = dnsOut(t, "-l", writeList(t, "http://www.lab.zz/x", "WWW.lab.zz", "www.lab.zz:8080"), "-r", lab.addr, "-silent")
	if !reflect.DeepEqual(ls, []string{"www.lab.zz"}) {
		t.Errorf("urls: %v", ls)
	}
	// -w: a file, a comma list; labels with an underscore are asked
	w := writeList(t, "www", "_dmarc", "zzz")
	ls, rep, _ := dnsOut(t, "-d", "lab.zz", "-w", w, "-r", lab.addr, "-txt", "-j")
	if r := dnsRows(t, ls); len(r) != 1 || r["_dmarc.lab.zz"] == nil || rep.Counts["asked"] != 3 {
		t.Errorf("-w: %v %v", ls, rep.Counts)
	}
	ls, _, _ = dnsOut(t, "-d", "FUZZ.lab.zz", "-w", "www,zzz", "-r", lab.addr, "-silent")
	if !reflect.DeepEqual(ls, []string{"www.lab.zz"}) {
		t.Errorf("FUZZ: %v", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "lab.zz,wild.lab.zz", "-w", "www,real", "-r", lab.addr, "-silent")
	sort.Strings(ls)
	if !reflect.DeepEqual(ls, []string{"real.wild.lab.zz", "www.lab.zz"}) {
		t.Errorf("-d list: %v", ls)
	}
	// a word that makes no name is counted, not dropped
	_, rep, _ = dnsOut(t, "-d", "lab.zz", "-w", "www,bad word", "-r", lab.addr, "-silent", "-json")
	if rep.Counts["left out"] != 1 || len(rep.Notes) == 0 {
		t.Errorf("%+v", rep)
	}
}

func TestDNSWildcards(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	l := writeList(t, "x.wild.lab.zz", "real.wild.lab.zz", "www.lab.zz")
	ls, rep, _ := dnsOut(t, "-l", l, "-r", lab.addr, "-a", "-json")
	if r := dnsRows(t, ls); len(r) != 2 || r["real.wild.lab.zz"] == nil || r["www.lab.zz"] == nil || rep.Counts["wildcard answers left out"] != 1 {
		t.Errorf("%v %v", ls, rep.Counts)
	}
	ls, _, _ = dnsOut(t, "-l", l, "-r", lab.addr, "-silent", "-no-wildcard")
	if len(ls) != 3 {
		t.Errorf("-no-wildcard: %v", ls)
	}
}

// A dns run sent its queries to resolvers, not to targets: the summary
// says how many in dns_queries, with or without a ledger, and the number is
// the ledger's dns lines (retries and wildcard probes included).
func TestDNSSummaryCountsItsQueries(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	l := writeList(t, "x.wild.lab.zz", "real.wild.lab.zz", "www.lab.zz", "nope.lab.zz")
	_, bare, _ := dnsOut(t, "-l", l, "-r", lab.addr, "-a", "-json")
	if bare.Requests != 0 || bare.DNSQueries < 4 {
		t.Fatalf("no ledger: requests %d, dns_queries %d (4 names asked, the wildcard probe too)", bare.Requests, bare.DNSQueries)
	}
	_, rep, _ := dnsOut(t, "-l", l, "-r", lab.addr, "-a", "-json", "-ledger", "l.jsonl")
	lines := 0
	if err := ledger.Read("l.jsonl", func(e ledger.Entry) error {
		if e.Class == ledger.ClassDNS {
			lines++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if lines == 0 || rep.DNSQueries != int64(lines) || rep.DNSQueries != bare.DNSQueries {
		t.Errorf("summary dns_queries %d, ledger dns lines %d, same run without a ledger %d", rep.DNSQueries, lines, bare.DNSQueries)
	}
	for _, n := range rep.Notes {
		if strings.Contains(n, "DNS queries and the ledger lists") {
			t.Errorf("the summary and the ledger disagree: %s", n)
		}
	}
}

// A wildcard below the apex (*.dev.corp.lab.zz) is found as one at the apex is:
// its names are left out and counted, and a name beside it stays. A special-use
// apex (.test) is asked of the named resolver like any other.
func TestDNSNestedWildcard(t *testing.T) {
	for _, apex := range []string{"corp.lab.zz", "corp.test"} {
		t.Run(apex, func(t *testing.T) {
			t.Chdir(t.TempDir())
			lab := startLab(t)
			www := "www." + apex + "."
			labZoneMu.Lock()
			labZone[www] = []string{"A 192.0.2.77"}
			labZoneMu.Unlock()
			t.Cleanup(func() { labZoneMu.Lock(); delete(labZone, www); labZoneMu.Unlock() })
			w := writeList(t, "www", "a.dev", "b.dev", "c.dev")
			ls, rep, _ := dnsOut(t, "-d", apex, "-w", w, "-r", lab.addr, "-a", "-json")
			if r := dnsRows(t, ls); len(r) != 1 || r["www."+apex] == nil || rep.Counts["wildcard answers left out"] != 3 {
				t.Errorf("%v %v", ls, rep.Counts)
			}
		})
	}
}

// an apex name costs one question, not four.
func TestDNSAsksOnlyWhatWasAsked(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-silent", "-no-wildcard")
	if n := lab.asked.Load(); n != 1 {
		t.Errorf("%d questions for one apex name", n)
	}
	lab.asked.Store(0)
	dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-silent", "-mx", "-txt", "-ns")
	if n := lab.asked.Load(); n != 3 {
		t.Errorf("%d questions for three types", n)
	}
}

func TestDNSRetryAndTimeoutAreWhatDnsxMeans(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	for retry, want := range map[string]int64{"1": 1, "2": 2, "4": 4} {
		lab.asked.Store(0)
		dnsOut(t, "-d", "refused.lab.zz", "-r", lab.addr, "-silent", "-retry", retry)
		if lab.asked.Load() != want {
			t.Errorf("-retry %s: %d questions", retry, lab.asked.Load())
		}
	}
	// -timeout is the wait for one answer: the run is not cut short
	l := writeList(t, "www.lab.zz", "api.lab.zz")
	_, rep, code := dnsOut(t, "-l", l, "-r", lab.addr, "-j", "-a", "-timeout", "1s")
	if code != exitOK || rep.Stopped != "" || rep.Results != 2 {
		t.Errorf("exit %d %+v", code, rep)
	}
	_, _, code = dnsOut(t, "-d", "x.test", "-retry", "-1")
	if code != exitUsage {
		t.Errorf("-retry -1: exit %d", code)
	}
}

func TestDNSResolverSpecs(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	f := writeList(t, "# lab", "tcp:"+lab.addr)
	for _, spec := range []string{lab.addr, "udp:" + lab.addr, "tcp:" + lab.addr, lab.addr + "," + "tcp:" + lab.addr, f} {
		ls, _, code := dnsOut(t, "-d", "www.lab.zz", "-r", spec, "-silent")
		if !reflect.DeepEqual(ls, []string{"www.lab.zz"}) || code != exitOK {
			t.Errorf("-r %s: %v exit %d", spec, ls, code)
		}
	}
	ls, _, code := dnsOut(t, "-d", "www.lab.zz", "-resolvers", f, "-silent")
	if len(ls) != 1 || code != exitOK {
		t.Errorf("-resolvers: %v %d", ls, code)
	}
	if _, _, code := dnsOut(t, "-d", "www.lab.zz", "-r", "nofile.txt", "-silent"); code != exitUsage {
		t.Errorf("a missing file: exit %d", code)
	}
	if _, _, code := dnsOut(t, "-d", "www.lab.zz", "-r", "doh:nowhere", "-silent"); code != exitUsage {
		t.Errorf("a bad doh: exit %d", code)
	}
}

func TestDNSRateIsPerNameAcrossResolvers(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	l := writeList(t, "a.lab.zz", "b.lab.zz", "c.lab.zz", "d.lab.zz", "e.lab.zz", "f.lab.zz")
	start := nowMs()
	// 3 names a second: 6 names need at least a second beyond the first burst
	dnsOut(t, "-l", l, "-r", lab.addr+",tcp:"+lab.addr, "-silent", "-rl", "3", "-t", "2")
	if d := nowMs() - start; d < 900 {
		t.Errorf("6 names at -rl 3 took %d ms", d)
	}
}

func TestDNSAppendsToO(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	for i := 0; i < 2; i++ {
		dnsOut(t, "-d", "www.lab.zz", "-r", lab.addr, "-silent", "-o", "out.txt")
	}
	raw, _ := os.ReadFile("out.txt")
	if got := strings.Count(string(raw), "www.lab.zz"); got != 2 {
		t.Errorf("-o holds %d lines after two runs", got)
	}
}

func TestDNSMoreThan20000Names(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	var b strings.Builder
	for i := 0; i < 21001; i++ {
		fmt.Fprintf(&b, "n%d.lab.zz\n", i)
	}
	b.WriteString("www.lab.zz\n")
	p := filepath.Join(t.TempDir(), "big.txt")
	_ = os.WriteFile(p, []byte(b.String()), 0o644)
	ls, rep, code := dnsOut(t, "-l", p, "-r", lab.addr, "-j", "-a", "-t", "200")
	if r := dnsRows(t, ls); len(r) != 1 || r["www.lab.zz"] == nil || code != exitOK || rep.Counts["asked"] != 21002 {
		t.Errorf("%v exit %d %v", ls, code, rep.Counts)
	}
	if lab.asked.Load() < 21002 {
		t.Errorf("the lab was asked %d times", lab.asked.Load())
	}
}

func TestDNSTransferIsHeldToTheScope(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	// the lab is the resolver the user named: it is asked. The zone's name
	// server, ns.lab.zz at 127.0.0.1, is in the scope by name, and nothing
	// listens on its port 53.
	ls, rep, _ := dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms")
	r := dnsRows(t, ls)["lab.zz"]
	axfr, _ := r["axfr"].(map[string]any)
	if chain, _ := axfr["chain"].([]any); len(chain) != 1 {
		t.Fatalf("zone: %v\n%+v", ls, rep)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "127.0.0.1:53 did not transfer") {
		t.Errorf("the name server that did not answer is not said: %v", rep.Notes)
	}
	// denied, it is not asked, and the summary says so
	_, rep, _ = dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "lab.zz", "-allow", "127.0.0.1", "-deny", "127.0.0.1")
	n := strings.Join(rep.Notes, "\n")
	if !strings.Contains(n, "outside the scope not asked") || strings.Contains(n, "127.0.0.1:53 did not transfer") {
		t.Errorf("%v", rep.Notes)
	}
	// the text form is the records of the zone, one per line
	ls, _, _ = dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-silent", "-timeout", "300ms")
	if !strings.Contains(strings.Join(ls, "\n"), "www.lab.zz. 60 IN A 192.0.2.1") {
		t.Errorf("zone: %v", ls)
	}
}

// -axfr asks the same servers in text and in -json, and -json keeps the
// transfer on the row of a zone apex that has no A record. A transfer no
// server gave is a failed technique asked for: the failed list and exit 3.
func TestDNSAXFRJSONAndTextAskTheSameServers(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	labZoneMu.Lock()
	old := labZone["lab.zz."]
	labZone["lab.zz."] = []string{"NS ns.lab.zz.", "SOA ns.lab.zz. h.lab.zz. 5 1 2 3 4"}
	labZoneMu.Unlock()
	t.Cleanup(func() { labZoneMu.Lock(); labZone["lab.zz."] = old; labZoneMu.Unlock() })
	args := []string{"-d", "lab.zz", "-r", lab.addr, "-axfr", "-allow", "lab.zz", "-allow", "127.0.0.1", "-timeout", "300ms"}
	ls, jrep, code := dnsOut(t, append(args, "-json")...)
	r := dnsRows(t, ls)["lab.zz"]
	axfr, _ := r["axfr"].(map[string]any)
	if chain, _ := axfr["chain"].([]any); len(chain) != 1 || code != exitOK {
		t.Fatalf("a transfer that worked is not on the row (exit %d): %v\n%+v", code, ls, jrep)
	}
	ts, _, _ := dnsOut(t, append(args, "-resp")...)
	if !strings.Contains(strings.Join(ts, "\n"), "ns.lab.zz. 60 IN A 127.0.0.1") {
		t.Errorf("the text form lost the zone: %v", ts)
	}
	// The server that gave the zone is named before the one that refused.
	if len(jrep.Notes) != 2 || !strings.Contains(jrep.Notes[0], lab.addr+" transferred the zone (") || !strings.Contains(jrep.Notes[1], "127.0.0.1:53 did not transfer") {
		t.Errorf("the notes do not name who gave the zone and who did not: %v", jrep.Notes)
	}
	// The lab refuses the zone of another name: every server fails.
	for _, form := range []string{"-json", "-resp"} {
		_, rep, code := dnsOut(t, "-d", "www.lab.zz", "-r", lab.addr, "-axfr", "-allow", "lab.zz", "-allow", "127.0.0.1", "-timeout", "300ms", form)
		if code != exitPartial {
			t.Errorf("%s: exit %d, want %d", form, code, exitPartial)
		}
		if form == "-json" && (len(rep.Failed) != 1 || !strings.Contains(rep.Failed[0].Error, "no server transferred the zone (1 asked)") || !reflect.DeepEqual(rep.Failed[0].Targets, []string{"www.lab.zz"})) {
			t.Errorf("failed %+v", rep.Failed)
		}
	}
}

func TestDNSHostsFile(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	hosts := writeList(t, "192.0.2.77 mine.lab.zz")
	old := dnsr.HostsPath
	dnsr.HostsPath = hosts
	t.Cleanup(func() { dnsr.HostsPath = old })
	ls, _, _ := dnsOut(t, "-d", "mine.lab.zz", "-r", lab.addr, "-hf", "-j")
	if r := dnsRows(t, ls)["mine.lab.zz"]; r == nil || r["hosts_file"] != true {
		t.Errorf("%v", ls)
	}
}

func TestDNSKeepsTheGraphWithDB(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	_, rep, code := dnsOut(t, "-d", "www.lab.zz", "-d", "nope.lab.zz", "-r", lab.addr, "-j", "-db", "g.db")
	if code != exitOK || rep.DB != "g.db" {
		t.Fatalf("exit %d %+v", code, rep)
	}
	out, _, err := captureBoth(t, func() error { return run([]string{"query", "-db", "g.db", "-type", "Hostname"}) })
	if err != nil || !strings.Contains(out, "www.lab.zz  target  live") || !strings.Contains(out, "nope.lab.zz  target  dead") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestDNSStopsWithAnExitAndSaysWhereToGoOn(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "n%d.lab.zz\n", i)
	}
	p := filepath.Join(t.TempDir(), "n.txt")
	_ = os.WriteFile(p, []byte(b.String()), 0o644)
	_, rep, code := dnsOut(t, "-l", p, "-r", lab.addr, "-silent", "-rl", "50", "-maxtime", "0.5", "-json")
	if code != exitLimit || !strings.Contains(rep.Stopped, "-maxtime") || !strings.Contains(rep.Resume, "-start") || rep.Counts["not asked"] == 0 {
		t.Errorf("exit %d %+v", code, rep)
	}
}

func TestDNSSpecialUseNamesGoToTheSystemOnlyWithTheDefaultResolvers(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	// no -r: the defaults are public resolvers, and localhost is not theirs
	ls, rep, _ := dnsOut(t, "-d", "localhost", "-json")
	if len(dnsRows(t, ls)) != 1 || len(rep.Notes) == 0 {
		t.Errorf("%v %v", ls, rep.Notes)
	}
	// -r names a resolver: everything is asked of it, as dnsx does
	_, _, _ = dnsOut(t, "-d", "x.test", "-r", lab.addr, "-silent")
	if lab.asked.Load() != 1 {
		t.Errorf("a .test name asked of the named resolver %d times", lab.asked.Load())
	}
	if !dnsr.New(dnsr.Options{}).Reserved("a.test") || dnsr.New(dnsr.Options{Resolvers: []string{lab.addr}}).Reserved("a.test") {
		t.Error("Reserved is not about the default resolvers")
	}
}

// Names that are all outside the scope are a usage error naming them,
// not an empty success.
func TestDNSAllNamesOutsideTheScope(t *testing.T) {
	_, errOut, code := cli(t, "dns", "-d", "a.test,b.test", "-allow", "127.0.0.1", "-resolvers", "127.0.0.1:9", "-json")
	if code != exitUsage || !strings.Contains(errOut, "every target is outside the scope (2 left out): a.test, b.test") {
		t.Errorf("exit %d\n%s", code, errOut)
	}
}

// A line for each record is not a name: the summary counts the lines as
// records of so many names, the way -json counts the rows.
func TestDNSSummaryCountsRecordsAndNames(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	labZoneMu.Lock()
	labZone["two.lab.zz."] = []string{"A 192.0.2.7", "A 192.0.2.8"}
	labZone["one.lab.zz."] = []string{"A 192.0.2.9"}
	labZoneMu.Unlock()
	t.Cleanup(func() {
		labZoneMu.Lock()
		delete(labZone, "two.lab.zz.")
		delete(labZone, "one.lab.zz.")
		labZoneMu.Unlock()
	})
	l := writeList(t, "two.lab.zz", "one.lab.zz")
	summary := func(args ...string) ([]string, string) {
		out, errOut, err := captureBoth(t, func() error { return run(append([]string{"dns", "-l", l, "-r", lab.addr}, args...)) })
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return lines(out), errOut
	}
	ls, head := summary("-a", "-resp")
	if len(ls) != 3 || !strings.Contains(head, "3 records of 2 names") {
		t.Errorf("-resp: %d lines, summary %q", len(ls), head)
	}
	ls, head = summary("-a")
	if len(ls) != 2 || !strings.Contains(head, "2 names") || strings.Contains(head, "records") {
		t.Errorf("one line each: %d lines, summary %q", len(ls), head)
	}
	ls, rep, _ := dnsOut(t, "-l", l, "-r", lab.addr, "-a", "-resp", "-json")
	if len(ls) != 2 || rep.Results != 2 {
		t.Errorf("-json: %d rows, results %d", len(ls), rep.Results)
	}
}

// A is the default type: -w with -json prints the names that have an A and
// nothing for the NXDOMAIN, TXT-only or AAAA-only guesses; the count note
// reconciles: asked - did not resolve = results.
func TestDNSWordlistJSONPrintsOnlyTheAskedRecord(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	w := writeList(t, "www", "api", "v6", "_dmarc", "zzz")
	ls, rep, code := dnsOut(t, "-d", "lab.zz", "-w", w, "-r", lab.addr, "-json")
	r := dnsRows(t, ls)
	if code != exitOK || len(r) != 2 || r["www.lab.zz"] == nil || r["api.lab.zz"] == nil {
		t.Fatalf("exit %d rows %v", code, ls)
	}
	if rep.Results != len(ls) || rep.Counts["asked"]-rep.Counts["did not resolve"] != rep.Results || rep.Counts["did not resolve"] != 3 {
		t.Errorf("results %d, rows %d, counts %v", rep.Results, len(ls), rep.Counts)
	}
	// -rcode asks for the NXDOMAIN rows
	ls, rep, _ = dnsOut(t, "-d", "lab.zz", "-w", w, "-r", lab.addr, "-json", "-rcode", "nxdomain")
	if r := dnsRows(t, ls); len(r) != 1 || r["zzz.lab.zz"] == nil || rep.Results != 1 {
		t.Errorf("-rcode: %v %+v", ls, rep.Counts)
	}
}

// The zone's name server is in the scope by its name and at an address
// outside it: with a scope given, that address is not contacted. The summary
// names the server and says what allows the transfer; adding the address to
// -allow asks it, and without any scope the name given holds, as before.
func TestDNSTransferStaysInTheScopeByAddress(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	old := axfrPort
	axfrPort = port
	t.Cleanup(func() { axfrPort = old })

	// -allow names the zone, not the name server's address.
	_, rep, _ := dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "lab.zz")
	n := strings.Join(rep.Notes, "\n")
	if accepted.Load() != 0 {
		t.Fatalf("the name server was contacted %d times at an address outside the scope", accepted.Load())
	}
	if !strings.Contains(n, "-axfr lab.zz: name servers outside the scope not asked: ns.lab.zz (127.0.0.1) (add the address to -allow to ask it)") {
		t.Errorf("the skipped server is not said: %v", rep.Notes)
	}
	// Adding the address to the scope allows the transfer.
	dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "lab.zz", "-allow", "127.0.0.1:"+port)
	if accepted.Load() == 0 {
		t.Errorf("the name server was not asked once its address was allowed")
	}
	// An address allowed on another port is not the transfer's port.
	before := accepted.Load()
	dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "lab.zz", "-allow", "127.0.0.1:1")
	if accepted.Load() != before {
		t.Errorf("an address allowed on another port was asked")
	}
	// No scope: the name given holds, as it did.
	before = accepted.Load()
	dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms")
	if accepted.Load() == before {
		t.Errorf("without a scope the zone's name server was not asked")
	}
}

// A zone in scope whose name server is on another domain: the server's name
// is asked under the zone's rule, and the transfer goes to its address only
// when -allow holds the address.
func TestDNSAsksTheNameOfAZonesNameServerOnAnotherDomain(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	addLabNames(t, map[string][]string{
		"xfr.example.com.":  {"A 127.0.0.1", "NS ns1.dnshost.test."},
		"ns1.dnshost.test.": {"A 127.0.0.1"},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	old := axfrPort
	axfrPort = port
	t.Cleanup(func() { axfrPort = old })

	// The zone alone: the server's name is asked, its address is not contacted.
	_, rep, _ := dnsOut(t, "-d", "xfr.example.com", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "example.com", "-ledger", "a.jsonl")
	if got := lab.askedAbout("ns1.dnshost.test"); len(got) == 0 {
		t.Errorf("the name of the zone's name server was not asked")
	}
	if accepted.Load() != 0 {
		t.Fatalf("the name server was contacted %d times at an address outside the scope", accepted.Load())
	}
	if n := strings.Join(rep.Notes, "\n"); !strings.Contains(n, "-axfr xfr.example.com: name servers outside the scope not asked: ns1.dnshost.test (127.0.0.1)") {
		t.Errorf("the skipped server is not said: %v", rep.Notes)
	}
	if out := outsideLines(t, "a.jsonl", scope.Rules{Allow: []string{"example.com"}}); len(out) != 0 {
		t.Errorf("ledger lines outside the allowlist, or with no rule:\n%s", strings.Join(out, "\n"))
	}
	// The zone and the server's address: the transfer is tried.
	dnsOut(t, "-d", "xfr.example.com", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "example.com", "-allow", "127.0.0.1:"+port)
	if accepted.Load() == 0 {
		t.Errorf("the transfer was not tried with the zone and the server's address allowed")
	}
}

// -hc asks the resolvers given for a fixed name: it is not a lookup about a
// target, so a scope flag does not hold it. A resolver that answers is ok and
// one that does not says why it failed, not that the name is outside the scope.
func TestDNSHealthCheckIsNotHeldToTheScope(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	ls, _, code := dnsOut(t, "-hc", "-r", lab.addr, "-allow", "foo.test", "-j", "-timeout", "300ms")
	if code != exitOK || len(ls) != 1 || !strings.Contains(ls[0], `"ok":true`) {
		t.Errorf("-hc -allow against a resolver that answers: exit %d, %v", code, ls)
	}
	ls, _, code = dnsOut(t, "-hc", "-r", "127.0.0.1:9", "-allow", "foo.test", "-j", "-timeout", "300ms")
	if code != exitPartial || len(ls) != 1 || !strings.Contains(ls[0], `"ok":false`) || strings.Contains(ls[0], "scope") {
		t.Errorf("-hc -allow against a closed port: exit %d, %v: want the true error", code, ls)
	}
}

// serveDanglingSOA answers dangling.lab.zz with a CNAME to a name under a
// registrable domain that does not exist, and counts what it is asked, the SOA questions apart.
func serveDanglingSOA(t *testing.T, asked, soa *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeSOA {
			soa.Add(1)
		}
		name := strings.ToLower(q.Name)
		if name == "dangling.lab.zz." && q.Qtype == dns.TypeA {
			rr, _ := dns.NewRR("dangling.lab.zz. 60 IN CNAME app.gone-co.com.")
			m.Answer = append(m.Answer, rr)
		}
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

// A name outside the scope is never asked, a CNAME target's domain included:
// the takeover check leaves it, says so in the row and in the summary, and
// makes no finding from what it did not ask. With the domain in the scope, or
// no scope given, it asks, as before; -no-takeover asks nothing.
func TestDNSTakeoverDoesNotAskOutsideTheScope(t *testing.T) {
	t.Chdir(t.TempDir())
	var asked, soa atomic.Int64
	addr := serveDanglingSOA(t, &asked, &soa)
	ls, rep, code := dnsOut(t, "-d", "dangling.lab.zz", "-r", addr, "-a", "-j", "-allow", "lab.zz")
	if got := soa.Load(); got != 0 {
		t.Errorf("%d SOA questions went out about a domain outside the scope", got)
	}
	n := strings.Join(rep.Notes, "\n")
	if !strings.Contains(n, "not asked: 1 CNAME target on a domain outside the scope (gone-co.com)") {
		t.Errorf("the target left out is not in the summary: %v", rep.Notes)
	}
	if len(rep.Takeover) != 0 || code != exitOK {
		t.Errorf("exit %d, a finding was made from what was not asked: %+v", code, rep.Takeover)
	}
	row := dnsRows(t, ls)["dangling.lab.zz"]
	if why, _ := row["takeover-not-asked"].(string); !strings.Contains(why, "gone-co.com is outside the scope") || row["takeover"] != nil {
		t.Errorf("the row does not say the target was not asked: %v", row)
	}
	// With the domain in the scope, it is asked.
	before := soa.Load()
	_, rep, _ = dnsOut(t, "-d", "dangling.lab.zz", "-r", addr, "-a", "-j", "-allow", "lab.zz", "-allow", "gone-co.com")
	if soa.Load() == before || len(rep.Takeover) != 1 || strings.Contains(strings.Join(rep.Notes, "\n"), "takeover check") {
		t.Errorf("a target inside the scope: %d questions, %+v, %v", soa.Load()-before, rep.Takeover, rep.Notes)
	}
	// -no-takeover asks nothing about the target.
	before = soa.Load()
	_, rep, _ = dnsOut(t, "-d", "dangling.lab.zz", "-r", addr, "-a", "-j", "-allow", "lab.zz", "-no-takeover")
	if len(rep.Takeover) != 0 || strings.Contains(strings.Join(rep.Notes, "\n"), "takeover check") {
		t.Errorf("-no-takeover still checked: %+v %v", rep.Takeover, rep.Notes)
	}
	if got := soa.Load() - before; got != 0 {
		t.Errorf("-no-takeover asked %d registration questions", got)
	}
}

// -rtf a with no type flag keeps every answered name that has no A: one with
// only another type (AAAA, SRV), no record at all, and a name that does not
// exist, in -json as dnsx gives them; the names with an A are left out.
func TestDNSResponseTypeFilterKeepsEveryNameWithoutThatRecord(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	l := writeList(t, "lab.zz", "www.lab.zz", "api.lab.zz", "v6.lab.zz", "nope.lab.zz", "_sip._tcp.lab.zz", "dual.lab.zz")
	ls, rep, code := dnsOut(t, "-l", l, "-r", lab.addr, "-rtf", "a", "-json")
	r := dnsRows(t, ls)
	if code != exitOK || len(r) != 3 || r["v6.lab.zz"] == nil || r["_sip._tcp.lab.zz"] == nil || r["nope.lab.zz"]["status_code"] != "NXDOMAIN" || rep.Results != 3 {
		t.Errorf("exit %d, rows %d: %v", code, len(r), ls)
	}
	// a type flag too: a name needs a record of a type asked
	ls, _, _ = dnsOut(t, "-l", l, "-r", lab.addr, "-rtf", "a", "-a", "-json")
	if len(ls) != 0 {
		t.Errorf("-a -rtf a: %v", ls)
	}
}

// dns -a -json gives a dangling CNAME a row that dnsx gives none: it has
// `takeover` and no `a`, so `select(.a)` leaves it out. MIGRATING says so.
func TestDNSJSONRowOfADanglingCNAMEHasTakeoverAndNoA(t *testing.T) {
	migrating := readDoc(t, "../../docs/MIGRATING.md")
	t.Chdir(t.TempDir())
	var asked, soa atomic.Int64
	addr := serveDanglingSOA(t, &asked, &soa)
	ls, _, _ := dnsOut(t, "-d", "dangling.lab.zz", "-r", addr, "-a", "-j", "-allow", "lab.zz", "-allow", "gone-co.com")
	row := dnsRows(t, ls)["dangling.lab.zz"]
	if row == nil || row["takeover"] == nil || row["a"] != nil {
		t.Fatalf("the row of a dangling CNAME: %v", row)
	}
	for _, want := range []string{"adds a row for a name whose CNAME points at what is gone", "`takeover` and no `a`", "jq 'select(.a)'"} {
		if !strings.Contains(migrating, want) {
			t.Errorf("docs/MIGRATING.md does not say %q", want)
		}
	}
}

// -axfr asks a resolver given with a port at that port, and the zone's name
// server at its own address and the transfer port (53, as dig does with no
// @server): a name server nobody listens on is a note, and the zone the
// resolver gave is still the answer.
func TestDNSAXFRAsksTheResolverAtItsPortAndTheNameServerAtTheTransferPort(t *testing.T) {
	t.Chdir(t.TempDir())
	resolver := startLab(t)
	ns := startLab(t) // the zone's name server, on the transfer port of this run
	_, nsPort, _ := net.SplitHostPort(ns.addr)
	old := axfrPort
	axfrPort = nsPort
	t.Cleanup(func() { axfrPort = old })
	ls, rep, code := dnsOut(t, "-d", "lab.zz", "-r", resolver.addr, "-axfr", "-j", "-timeout", "300ms")
	axfr, _ := dnsRows(t, ls)["lab.zz"]["axfr"].(map[string]any)
	chain, _ := axfr["chain"].([]any)
	var from []string
	for _, c := range chain {
		from = append(from, c.(map[string]any)["resolver"].([]any)[0].(string))
	}
	if code != exitOK || !reflect.DeepEqual(from, []string{"127.0.0.1:" + nsPort, resolver.addr}) {
		t.Errorf("exit %d, the zone came from %v, want the name server at 127.0.0.1:%s then the resolver at %s\n%v", code, from, nsPort, resolver.addr, rep.Notes)
	}
	// Each server that gave the zone is named; none refused.
	if len(rep.Notes) != 2 || !strings.Contains(rep.Notes[0], "127.0.0.1:"+nsPort+" transferred the zone (") || !strings.Contains(rep.Notes[1], resolver.addr+" transferred the zone (") {
		t.Errorf("notes %v", rep.Notes)
	}
}

// -deny holds a zone transfer from a resolver the user named, as from a name
// server: a transfer is not a lookup. The lookups still go to it, and the run
// says so before it sends.
func TestDNSAXFRDoesNotAskADeniedResolver(t *testing.T) {
	t.Chdir(t.TempDir())
	resolver := startLab(t)
	ls, rep, _ := dnsOut(t, "-d", "lab.zz", "-r", resolver.addr, "-axfr", "-j", "-timeout", "300ms", "-deny", "127.0.0.1")
	if axfr, ok := dnsRows(t, ls)["lab.zz"]["axfr"].(map[string]any); ok && axfr["chain"] != nil {
		t.Errorf("the zone was transferred from a denied resolver: %v", axfr)
	}
	notes := strings.Join(rep.Notes, "\n")
	for _, want := range []string{
		"-deny 127.0.0.1 names the resolver " + resolver.addr + ": every lookup still goes to it",
		"resolvers not asked for the zone, denied: " + resolver.addr + " (-deny 127.0.0.1)",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note %q in:\n%s", want, notes)
		}
	}
}

// The status_code of a row is the code the resolver returned for the question
// asked, as dnsx writes it: a dangling CNAME's A question gets NXDOMAIN with
// the CNAME in the answer. The chain stays in the row, and cname_status and
// takeover still say the owner is a CNAME.
func TestDNSRcodeOfADanglingCNAMEIsWhatTheResolverGave(t *testing.T) {
	t.Chdir(t.TempDir())
	var asked, soa atomic.Int64
	addr := serveDanglingSOA(t, &asked, &soa)
	args := []string{"-d", "dangling.lab.zz", "-r", addr, "-allow", "lab.zz", "-no-takeover"}
	ls, _, _ := dnsOut(t, append(args, "-rcode", "nxdomain")...)
	if !reflect.DeepEqual(ls, []string{"dangling.lab.zz [NXDOMAIN]"}) {
		t.Errorf("-rcode nxdomain: %v", ls)
	}
	ls, _, _ = dnsOut(t, append(args, "-rcode", "noerror")...)
	if len(ls) != 0 {
		t.Errorf("-rcode noerror lists the dangling CNAME: %v", ls)
	}
	ls, _, _ = dnsOut(t, "-d", "dangling.lab.zz", "-r", addr, "-a", "-j", "-allow", "lab.zz", "-allow", "gone-co.com")
	row := dnsRows(t, ls)["dangling.lab.zz"]
	if row["status_code"] != "NXDOMAIN" || row["status_code_raw"] != float64(3) || row["cname_status"] != "NXDOMAIN" || row["takeover"] == nil || row["dangling"] == nil || row["cname"] == nil {
		t.Errorf("the row: %v", row)
	}
	// a name that is not a CNAME has no cname_status
	ls, _, _ = dnsOut(t, "-d", "nope.lab.zz", "-r", addr, "-rcode", "nxdomain", "-j")
	row = dnsRows(t, ls)["nope.lab.zz"]
	if row["status_code"] != "NXDOMAIN" || row["cname_status"] != nil {
		t.Errorf("a name that does not exist: %v", row)
	}
}

// Dangling CNAMEs and a name that does not exist are all listed by -rcode
// nxdomain, a name with a CNAME that resolves is not.
func TestDNSRcodeNXDomainListsDanglingCNAMEsToo(t *testing.T) {
	t.Chdir(t.TempDir())
	addr, _ := serveCNAMEZone(t)
	l := writeList(t, "dang.lab.zz", "fine.lab.zz", "plain.lab.zz", "missing.lab.zz")
	ls, rep, _ := dnsOut(t, "-l", l, "-r", addr, "-rcode", "nxdomain", "-json", "-no-wildcard")
	rows := dnsRows(t, ls)
	if len(rows) != 2 || rows["dang.lab.zz"]["status_code"] != "NXDOMAIN" || rows["missing.lab.zz"]["status_code"] != "NXDOMAIN" {
		t.Errorf("rows %v", ls)
	}
	if cn, _ := rows["dang.lab.zz"]["cname"].([]any); len(cn) != 1 || cn[0] != "gone-app.azurewebsites.net" {
		t.Errorf("the chain of the dangling row: %v", rows["dang.lab.zz"])
	}
	if rep.Counts["other codes"] != 2 {
		t.Errorf("counts %v", rep.Counts)
	}
}

// serveCNAMEZone is a resolver stand-in as a recursive one answers: dang
// is a CNAME to an Azure name that does not exist (a CNAME question gets
// the record and NOERROR, every other type the record and NXDOMAIN), fine
// a CNAME to a name that has an address, plain no CNAME. It counts the
// questions by type.
func serveCNAMEZone(t *testing.T) (addr string, asked func(qtype uint16) int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no UDP: %v", err)
	}
	var mu sync.Mutex
	by := map[uint16]int64{}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		mu.Lock()
		by[q.Qtype]++
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		add := func(s string) {
			rr, _ := dns.NewRR(s)
			m.Answer = append(m.Answer, rr)
		}
		switch strings.ToLower(q.Name) {
		case "dang.lab.zz.":
			add("dang.lab.zz. 60 IN CNAME gone-app.azurewebsites.net.")
			if q.Qtype != dns.TypeCNAME {
				m.Rcode = dns.RcodeNameError
			}
		case "fine.lab.zz.":
			add("fine.lab.zz. 60 IN CNAME www.lab.zz.")
			if q.Qtype == dns.TypeA {
				add("www.lab.zz. 60 IN A 192.0.2.1")
			}
		case "plain.lab.zz.":
			if q.Qtype == dns.TypeA {
				add("plain.lab.zz. 60 IN A 192.0.2.2")
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String(), func(qt uint16) int64 {
		mu.Lock()
		defer mu.Unlock()
		return by[qt]
	}
}

// -cname alone asks for the record and no more, so it does not see where the
// chain ends: the name with a CNAME is then asked for A once, and a CNAME to
// what does not exist gets its cname_status and takeover as it does with -a.
// Types whose answer follows the chain (-txt, -aaaa) need no such question.
func TestDNSCNAMEAloneChecksTheTarget(t *testing.T) {
	t.Chdir(t.TempDir())
	addr, asked := serveCNAMEZone(t)
	l := writeList(t, "dang.lab.zz", "fine.lab.zz", "plain.lab.zz")
	wantRow := func(what string, ls []string) {
		t.Helper()
		rows := dnsRows(t, ls)
		d := rows["dang.lab.zz"]
		tk, _ := d["takeover"].(map[string]any)
		if d["cname_status"] != "NXDOMAIN" || tk == nil || tk["service"] != "Azure" || tk["status"] != "candidate" {
			t.Errorf("%s: dangling row %v", what, d)
		}
		if f := rows["fine.lab.zz"]; f != nil && (f["cname_status"] != nil || f["takeover"] != nil) {
			t.Errorf("%s: a CNAME to a name that resolves has %v", what, f)
		}
	}
	ls, rep, code := dnsOut(t, "-l", l, "-r", addr, "-cname", "-resp", "-json", "-no-wildcard")
	wantRow("-cname", ls)
	if code != exitOK || len(rep.Takeover) != 1 || rep.Takeover[0].Host != "dang.lab.zz" {
		t.Errorf("exit %d, summary takeover %+v", code, rep.Takeover)
	}
	if len(dnsRows(t, ls)) != 2 {
		t.Errorf("rows %v: the name with no CNAME has none", ls)
	}
	// 3 CNAME questions, and A for the two names that are CNAMEs; plain has none.
	if got := asked(dns.TypeCNAME); got != 3 {
		t.Errorf("%d CNAME questions", got)
	}
	if got := asked(dns.TypeA); got != 2 {
		t.Errorf("%d A questions: one for each name with a CNAME, none for the other", got)
	}
	if rep.DNSQueries != 5 {
		t.Errorf("dns_queries %d, want the 5 asked", rep.DNSQueries)
	}
	// The same names with -a -cname: the same fields, and no extra question.
	before := asked(dns.TypeA)
	ls, _, _ = dnsOut(t, "-l", l, "-r", addr, "-a", "-cname", "-resp", "-json", "-no-wildcard")
	wantRow("-a -cname", ls)
	if got := asked(dns.TypeA) - before; got != 3 {
		t.Errorf("-a -cname asked %d A questions, want one for each of the 3 names", got)
	}
	// A type that follows the chain says where it ends: no A question is added.
	before = asked(dns.TypeA)
	ls, _, _ = dnsOut(t, "-l", l, "-r", addr, "-aaaa", "-json", "-no-wildcard")
	if r := dnsRows(t, ls); r["dang.lab.zz"]["takeover"] == nil {
		t.Errorf("-aaaa: %v", ls)
	}
	if got := asked(dns.TypeA) - before; got != 0 {
		t.Errorf("-aaaa asked %d A questions", got)
	}
	// -no-takeover: no takeover and no question about a target's domain, but the
	// name's own A is still asked once for each CNAME, and the dangling row is
	// made from it.
	before = asked(dns.TypeA)
	ls, rep, _ = dnsOut(t, "-l", l, "-r", addr, "-cname", "-json", "-no-takeover", "-no-wildcard")
	if d := dnsRows(t, ls)["dang.lab.zz"]; d["cname_status"] != "NXDOMAIN" || d["dangling"] == nil || d["takeover"] != nil || len(rep.Takeover) != 0 {
		t.Errorf("-no-takeover: %v %+v", d, rep.Takeover)
	}
	if got := asked(dns.TypeA) - before; got != 2 {
		t.Errorf("-no-takeover asked %d A questions, want one for each name with a CNAME", got)
	}
}

// -all goes with -w: every generated name is asked its types (an address
// type, PTR, is not asked of a name), and only a flag of its own that cannot
// go with a wordlist is refused.
func TestDNSAllGoesWithAWordlist(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	w := writeList(t, "www", "zzz")
	ls, _, code := dnsOut(t, "-d", "lab.zz", "-w", w, "-all", "-resp", "-json", "-r", lab.addr)
	r := dnsRows(t, ls)
	if code != exitOK || r["www.lab.zz"] == nil {
		t.Fatalf("exit %d rows %v", code, ls)
	}
	for _, q := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeMX, dns.TypeCAA} {
		if _, ok := lab.qtypes.Load(q); !ok {
			t.Errorf("type %s was not asked", dns.TypeToString[q])
		}
	}
	if _, ok := lab.qtypes.Load(dns.TypePTR); ok {
		t.Errorf("PTR was asked of a name")
	}
	for _, f := range []string{"-axfr", "-ptr"} {
		if _, _, code := dnsOut(t, "-d", "lab.zz", "-w", w, f, "-r", lab.addr); code != exitUsage {
			t.Errorf("%s with -w: exit %d, want the usage code", f, code)
		}
	}
}

// -axfr asks each -resolvers address for the zone, outside -allow, and the
// ledger line of that question says the resolver is why it was allowed; the
// help line says both.
func TestDNSAXFRToAResolverNamesTheResolverInTheLedger(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	led := filepath.Join(t.TempDir(), "l.jsonl")
	// -allow names the zone: the name server at 127.0.0.1 is outside it, the resolver is not held to it.
	_, rep, _ := dnsOut(t, "-d", "lab.zz", "-r", lab.addr, "-axfr", "-j", "-timeout", "300ms", "-allow", "lab.zz", "-ledger", led)
	var axfr, other int
	if err := ledger.Read(led, func(e ledger.Entry) error {
		switch {
		case e.Kind == "dns" && e.Method == "AXFR":
			axfr++
			if e.Target != lab.addr || e.Rule != "-resolvers "+lab.addr {
				t.Errorf("the AXFR line for the resolver %s has rule %q, want %q", e.Target, e.Rule, "-resolvers "+lab.addr)
			}
		case e.Kind == "dns" && e.Host == "lab.zz":
			other++
			if e.Rule != "lab.zz" { // the ordinary lookups keep the domain's rule
				t.Errorf("a lookup of lab.zz has rule %q", e.Rule)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if axfr != 1 || other == 0 {
		t.Errorf("%d AXFR lines and %d lookups of lab.zz in the ledger: %+v", axfr, other, rep.Notes)
	}
	out, _, _ := cli(t, "help", "dns")
	for _, want := range []string{"each -resolvers address too", "a resolver you named is not held to them"} {
		if !strings.Contains(out, want) {
			t.Errorf("azhaq help dns lacks %q", want)
		}
	}
}
