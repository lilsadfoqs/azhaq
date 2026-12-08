package portscan

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// rpcRecord is a reply of an RPC server to our call: the record mark, our
// transaction id, an accepted reply with an empty verifier, the status, and
// what follows it.
func rpcRecord(stat uint32, rest ...uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, 0x80000000|uint32(24+4*len(rest)))
	for _, v := range append([]uint32{rpcXid, 1, 0, 0, 0, stat}, rest...) {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// rpcDumpReply is what a portmapper answers to a DUMP: an entry (program,
// version, protocol, port) for each line.
func rpcDumpReply(lines ...[4]uint32) []byte {
	var rest []uint32
	for _, l := range lines {
		rest = append(rest, 1, l[0], l[1], l[2], l[3])
	}
	return rpcRecord(0, append(rest, 0)...)
}

var linuxDump = [][4]uint32{
	{100000, 4, 6, 111}, {100000, 3, 6, 111}, {100000, 2, 6, 111}, {100000, 2, 17, 111},
	{100003, 3, 6, 2049}, {100003, 4, 6, 2049}, {100005, 1, 6, 20048}, {100005, 3, 6, 20048}, {100005, 3, 17, 20048},
	{100021, 4, 6, 40511},
}

// dceBindAck is the bind_ack of a Windows endpoint mapper: the secondary
// address "135", one context, accepted, with the NDR transfer syntax.
func dceBindAck(result uint16) []byte {
	b := []byte{5, 0, 12, 3, 0x10, 0, 0, 0, 60, 0, 0, 0, 1, 0, 0, 0}
	b = append(b, 0xd0, 0x16, 0xd0, 0x16, 0x34, 0x12, 0, 0, 4, 0, '1', '3', '5', 0, 0, 0)
	b = append(b, 1, 0, 0, 0, byte(result), byte(result>>8), 0, 0)
	return append(b, 0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0)
}

func iscsiResponse(class, detail byte, text string) []byte {
	b := make([]byte, 48)
	b[0], b[1] = 0x23, 0x87
	b[5], b[6], b[7] = byte(len(text)>>16), byte(len(text)>>8), byte(len(text))
	binary.BigEndian.PutUint32(b[16:], iscsiTag)
	b[36], b[37] = class, detail
	b = append(b, text...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// ndmpNotify is NDMP_NOTIFY_CONNECTION_STATUS: connected, protocol version 4.
func ndmpNotify(reason, ver uint32, text string) []byte {
	m := []byte{}
	for _, v := range []uint32{1, 1700000000, 0, 0x502, 0, 0, reason, ver, uint32(len(text))} {
		m = binary.BigEndian.AppendUint32(m, v)
	}
	m = append(m, text...)
	for len(m)%4 != 0 {
		m = append(m, 0)
	}
	return append(binary.BigEndian.AppendUint32(nil, 0x80000000|uint32(len(m))), m...)
}

func TestRPCFamilyReaders(t *testing.T) {
	for _, tt := range []struct {
		proto, banner, extra string
		raw                  []byte
	}{
		{"rpcbind", "rpcbind: portmapper, nfs, mountd, nlockmgr", "mountd (100005) v1,3 tcp 20048 udp 20048", rpcDumpReply(linuxDump...)},
		{"rpcbind", "rpcbind: portmapper, nfs, mountd, nlockmgr", "portmapper (100000) v2,3,4 tcp 111 udp 111; nfs (100003) v3,4 tcp 2049", rpcDumpReply(linuxDump...)},
		{"rpcbind", "rpcbind", "", rpcDumpReply()},
		{"rpcbind", "rpcbind: 390113", "390113 (390113) v1 tcp 7937", rpcDumpReply([4]uint32{390113, 1, 6, 7937})},
		{"nfs", "rpc null call answered", "program 100003 answers a null call", rpcRecord(0)},
		{"nfs", "rpc null call answered", "program 100003, version 4", rpcRecord(2, 4, 4)},
		{"nfs", "rpc null call answered", "program 100003, version 1 to 2", rpcRecord(2, 1, 2)},
		{"msrpc", "dce/rpc bind_ack: endpoint mapper accepted", `association group 4660, secondary address "135"`, dceBindAck(0)},
		{"msrpc", "dce/rpc bind_ack: endpoint mapper refused (reason 0)", "", dceBindAck(2)},
		{"iscsi", "iscsi login response", "login response: success, AuthMethod=CHAP", iscsiResponse(0, 0, "AuthMethod=CHAP\x00")},
		{"iscsi", "iscsi login response", "authentication failed", iscsiResponse(2, 1, "")},
		{"iscsi", "iscsi login response", "status 3/9", iscsiResponse(3, 9, "")},
		{"ndmp", "ndmp notify connection status", "ndmp version 4, connection connected", ndmpNotify(0, 4, "")},
		{"ndmp", "ndmp notify connection status", `connection refused, "Too many"`, ndmpNotify(2, 3, "Too many")},
	} {
		p := protocolNamed(tt.proto)
		if p.frame != nil && p.frame(tt.raw) != len(tt.raw) {
			t.Errorf("%s: frame says %d of %d bytes", tt.proto, p.frame(tt.raw), len(tt.raw))
		}
		var o Open
		if !p.read(tt.raw, &o) {
			t.Errorf("%s: %x not recognised", tt.proto, tt.raw)
			continue
		}
		if o.Service != tt.proto || !strings.Contains(o.Banner, tt.banner) || !strings.Contains(o.Extra, tt.extra) || o.Product != "" || o.Version != "" {
			t.Errorf("%s: %+v", tt.proto, o)
		}
	}
	// A dump lists a program once per name in the banner and each version of it
	// as the portmapper states it.
	var o Open
	protocolNamed("rpcbind").read(rpcDumpReply(linuxDump...), &o)
	if o.rpc == nil || len(o.rpc.entries) != len(linuxDump) {
		t.Errorf("the dump is not kept: %+v", o.rpc)
	}
}

func TestRPCFamilyReadersRefuseOthers(t *testing.T) {
	web := []byte("HTTP/1.1 400 Bad Request\r\nServer: nginx\r\n\r\n")
	foreign := rpcRecord(0)
	binary.BigEndian.PutUint32(foreign[4:], 7) // another transaction
	denied := rpcRecord(0)
	binary.BigEndian.PutUint32(denied[12:], 1) // reply_stat: denied
	ack := dceBindAck(0)
	badCall := slices.Clone(ack)
	badCall[12] = 9
	badVersion := slices.Clone(ack)
	badVersion[0] = 4
	trailing := append(rpcRecord(0), 0)
	badTag := iscsiResponse(0, 0, "")
	badTag[19] ^= 1
	badClass := iscsiResponse(4, 0, "")
	badReserved := iscsiResponse(0, 0, "")
	badReserved[21] = 1
	notLogin := iscsiResponse(0, 0, "")
	notLogin[0] = 0x25
	refused := map[string][][]byte{
		"rpcbind": {web, foreign, denied, rpcRecord(1), rpcRecord(2, 1, 1), trailing, rpcDumpReply()[:20], nil},
		"nfs":     {web, foreign, denied, rpcRecord(1), rpcRecord(2, 4, 3), rpcRecord(0, 1), rpcRecord(3), trailing},
		"msrpc":   {web, ack[:40], badCall, badVersion, bytes.Replace(ack, []byte{12}, []byte{14}, 1), append(ack, 0)},
		"iscsi":   {web, badTag, badClass, badReserved, notLogin, iscsiResponse(0, 0, "")[:47]},
		"ndmp":    {web, ndmpNotify(3, 4, ""), ndmpNotify(0, 6, ""), ndmpNotify(0, 0, ""), ndmpNotify(0, 4, "")[:30], {0x15, 3, 3, 0, 2, 2, 40}},
	}
	// The record of an NDMP message that is a reply, or has another message
	// number, or says it is not the last fragment.
	for _, f := range []func(b []byte){
		func(b []byte) { b[4+11] = 1 },
		func(b []byte) { b[4+15] = 0x03 },
		func(b []byte) { b[0] &^= 0x80 },
		func(b []byte) { b[4+23] = 1 },
	} {
		b := ndmpNotify(0, 4, "")
		f(b)
		refused["ndmp"] = append(refused["ndmp"], b)
	}
	for proto, answers := range refused {
		p := protocolNamed(proto)
		for _, a := range answers {
			var o Open
			if p.read(a, &o) {
				t.Errorf("%s took %x: %+v", proto, a, o)
			}
		}
	}
	// Each answer is only its own service's: the nfs success is not rpcbind's,
	// and neither is read as the other's.
	var o Open
	if protocolNamed("rpcbind").read(rpcRecord(0), &o) && len(o.rpc.entries) != 0 {
		t.Error("an empty body lists programs")
	}
}

// The request each service is sent is the first message of its protocol: no
// program the dump lists is called, nothing is mounted, no credential or
// session is offered.
func TestRPCFamilyRequests(t *testing.T) {
	tgt := target{host: "example.com", port: 111}
	for _, tt := range []struct {
		proto string
		prog  uint32
		vers  uint32
		proc  uint32
	}{{"rpcbind", 100000, 2, 4}, {"nfs", 100003, 3, 0}} {
		got := protocolNamed(tt.proto).request(tgt)
		want := binary.BigEndian.AppendUint32(nil, 0x80000028)
		for _, v := range []uint32{rpcXid, 0, 2, tt.prog, tt.vers, tt.proc, 0, 0, 0, 0} {
			want = binary.BigEndian.AppendUint32(want, v)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: request %x, want %x", tt.proto, got, want)
		}
	}
	b := dceBind()
	if len(b) != 72 || binary.LittleEndian.Uint16(b[8:]) != 72 || b[2] != 11 || binary.LittleEndian.Uint16(b[10:]) != 0 {
		t.Errorf("msrpc: %x", b)
	}
	// The interface is the endpoint mapper's (e1af8308-5d1f-11c9-91a4-08002b14a0fa v3), and it is the only one.
	ept := []byte{0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa, 3, 0, 0, 0}
	if !bytes.Equal(b[32:52], ept) || b[28] != 0 || b[30] != 1 || b[24] != 1 {
		t.Errorf("msrpc: the bind is not for the endpoint mapper alone: %x", b)
	}
	l := iscsiLogin()
	if len(l)%4 != 0 || l[0] != 0x03 || l[1]&0xc0 != 0 || l[1]&0x0f != 0 {
		t.Errorf("iscsi: the login moves on (transit or next stage set): %x", l[:8])
	}
	if text := string(l[48:]); !strings.Contains(text, "SessionType=Discovery") || !strings.Contains(text, "AuthMethod=None") ||
		strings.Contains(text, "CHAP") || strings.Contains(text, "TargetName") || strings.Contains(text, "Password") {
		t.Errorf("iscsi: %q", text)
	}
	// NDMP says its name on connect, and mountd is named from the dump: neither is sent anything.
	for _, n := range []string{"ndmp", "mountd"} {
		if p := protocolNamed(n); p != nil && p.request != nil {
			t.Errorf("%s has a request", n)
		}
	}
	if protocolNamed("msmq") != nil {
		t.Error("msmq has a reader, and no hello was found that is read-only")
	}
}

func rpcCases() []helloCase {
	rpcCall := func(prog, vers, proc uint32, answer []byte) func([]byte, net.Conn) []byte {
		return func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, rpcCall(prog, vers, proc)) {
				return answer
			}
			return nil
		}
	}
	notMounted := func(t *testing.T, got []byte) {
		// A call carries its procedure at byte 24 (after the mark, xid, type,
		// rpc version, program and version): only 0, and 4 for the dump.
		if len(got) != 44 || got[27] != 0 && got[27] != 4 {
			t.Errorf("rpc: %d bytes were sent, procedure %d; want one NULL or DUMP call", len(got), got[len(got)-1])
		}
	}
	return []helloCase{
		{name: "rpcbind", registered: "rpcbind", reply: rpcCall(100000, 2, 4, rpcDumpReply(linuxDump...)), first: notMounted},
		{name: "nfs", registered: "nfs", reply: rpcCall(100003, 3, 0, rpcRecord(0)), first: notMounted},
		{name: "msrpc", registered: "msrpc", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, dceBind()) {
				return dceBindAck(0)
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.Equal(got, dceBind()) {
				t.Errorf("msrpc: sent %x, want the one bind and nothing after the ack", got)
			}
		}},
		{name: "iscsi", registered: "iscsi", reply: func(req []byte, _ net.Conn) []byte {
			if len(req) > 48 && req[0] == 0x03 {
				return iscsiResponse(0, 0, "AuthMethod=CHAP\x00")
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.Equal(got, iscsiLogin()) {
				t.Errorf("iscsi: sent %x, want the one login and nothing after the answer", got)
			}
		}},
	}
}

func TestRPCFamilyIsNamedFromItsHello(t *testing.T) {
	for _, c := range rpcCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, c.reply)
			onPort(t, c.name, port, c.registered)
			o := scanLegacy(t, port)
			if o.Service != c.name || o.Product != "" {
				t.Fatalf("%+v", o)
			}
			switch c.name {
			case "rpcbind":
				if !strings.Contains(o.Extra, "mountd (100005) v1,3 tcp 20048") {
					t.Errorf("rpcbind row: %+v", o)
				}
			case "iscsi":
				if !strings.Contains(o.Extra, "AuthMethod=CHAP") {
					t.Errorf("iscsi row: %+v", o)
				}
			}
			time.Sleep(100 * time.Millisecond)
			c.first(t, sk.bytes())
			if n := sk.conns(); n > 1+MaxConnectsPerOpenPort {
				t.Errorf("%d connects, the allowance is 1 + %d", n, MaxConnectsPerOpenPort)
			}
		})
	}
}

// A port that takes the request and closes keeps the registry's guess, and one
// that closes at once is a wrapper, as for any port.
func TestRPCFamilyThatSaysNothingKeepsTheQuestionMark(t *testing.T) {
	cases := append(rpcCases(), helloCase{name: "msmq", registered: "msmq"})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, func([]byte, net.Conn) []byte { return nil })
			onPort(t, c.name, port, c.registered)
			if o := scanLegacy(t, port); o.Service != c.registered+"?" {
				t.Errorf("%+v", o)
			}
		})
		port := listen(t, func(net.Conn) {})
		onPort(t, c.name, port, c.registered)
		if o := scanLegacy(t, port); o.Service != "tcpwrapped" {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
}

// A port of the family that answers HTTP is a web port.
func TestRPCFamilyPortsThatAnswerSomethingElse(t *testing.T) {
	web := func([]byte, net.Conn) []byte {
		return []byte("HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
	}
	for _, c := range append(rpcCases(), helloCase{name: "msmq", registered: "msmq"}) {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, web)
			onPort(t, c.name, port, c.registered)
			if o := scanLegacy(t, port); o.Service != "http" || o.Product != "nginx" {
				t.Errorf("%+v", o)
			}
		})
	}
}

// MSMQ: no read-only hello is known, so nothing is sent for it and the guess
// by port keeps its question mark.
func TestMSMQKeepsItsQuestionMarkAndGetsNothingOfItsOwn(t *testing.T) {
	if wellKnown[1801] != "msmq" || protocolNamed("msmq") != nil {
		t.Fatalf("msmq: %q, %v", wellKnown[1801], protocolNamed("msmq"))
	}
	var sk sink
	port := serve(t, &sk, nil, nil)
	onPort(t, "msmq", port, "msmq")
	if o := scanLegacy(t, port); o.Service != "msmq?" {
		t.Errorf("%+v", o)
	}
	time.Sleep(100 * time.Millisecond)
	// LIOR is the signature of every MSMQ packet.
	if got := sk.bytes(); bytes.Contains(got, []byte("LIOR")) {
		t.Errorf("an MSMQ packet was sent: %q", got)
	}
}

// NDMP is named from the message it sends on connect, and is sent nothing.
func TestNDMPIsNamedFromWhatItVolunteers(t *testing.T) {
	var sk sink
	port := serve(t, &sk, ndmpNotify(0, 4, ""), nil)
	o := scanLegacy(t, port)
	if o.Service != "ndmp" || !strings.Contains(o.Extra, "ndmp version 4, connection connected") {
		t.Fatalf("%+v", o)
	}
	time.Sleep(200 * time.Millisecond)
	if got := sk.bytes(); len(got) != 0 {
		t.Errorf("%q was sent to a port that volunteered its name", got)
	}
	if n := sk.conns(); n != 1 {
		t.Errorf("%d connects, want the scan's alone", n)
	}
}

// Webmin shares NDMP's port: its answers are not NDMP's, and a port that sends
// bytes of another protocol first is not named for them.
func TestNDMPIsNotTakenForWebminOrOtherGreetings(t *testing.T) {
	for _, greet := range []string{
		"HTTP/1.0 200 OK\r\nServer: MiniServ/2.105\r\n\r\n",
		"\x15\x03\x03\x00\x02\x02\x46", // a TLS alert
		"SSH-2.0-OpenSSH_9.6\r\n",
		string(ndmpNotify(0, 4, ""))[:20],
	} {
		var o Open
		if passiveRead([]byte(greet), &o) && o.Service == "ndmp" {
			t.Errorf("%q was taken for NDMP", greet)
		}
	}
	var sk sink
	port := serve(t, &sk, nil, func([]byte, net.Conn) []byte {
		return []byte("HTTP/1.0 200 OK\r\nServer: MiniServ/2.105\r\nContent-Length: 0\r\n\r\n")
	})
	if o := scanLegacy(t, port); o.Service != "http" || o.Product != "MiniServ" {
		t.Errorf("%+v", o)
	}
}

// The ports an rpcbind lists for NFS or mountd over TCP are named from the
// dump when nothing else names them: no connect is made for it.
func TestRPCBindNamesTheMountdAndNFSPortsItLists(t *testing.T) {
	var silent, web sink
	mountd := serve(t, &silent, nil, nil)
	nfs := serve(t, &silent, nil, nil)
	http := serve(t, &web, nil, func([]byte, net.Conn) []byte {
		return []byte("HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\nContent-Length: 0\r\n\r\n")
	})
	var sk sink
	reg := serve(t, &sk, nil, func(req []byte, _ net.Conn) []byte {
		return rpcDumpReply([4]uint32{100000, 2, 6, 111}, [4]uint32{100005, 3, 6, uint32(mountd)}, [4]uint32{100005, 3, 17, uint32(mountd)},
			[4]uint32{100003, 3, 6, uint32(nfs)}, [4]uint32{100003, 3, 17, 40000}, [4]uint32{100005, 1, 6, uint32(http)})
	})
	onPort(t, "rpcbind", reg, "rpcbind")
	s := &Scanner{Banner: 150 * time.Millisecond, Timeout: time.Second}
	r, err := s.ScanEach(t.Context(), "", "127.0.0.1", []int{reg, mountd, nfs, http})
	if err != nil || len(r.Open) != 4 {
		t.Fatalf("scan: %v %+v", err, r)
	}
	got := map[int]Open{}
	for _, o := range r.Open {
		got[o.Port] = o
	}
	if o := got[mountd]; o.Service != "mountd" || !strings.Contains(o.Banner, "registered with rpcbind, version 3") {
		t.Errorf("mountd: %+v", o)
	}
	if o := got[nfs]; o.Service != "nfs" {
		t.Errorf("nfs: %+v", o)
	}
	if o := got[http]; o.Service != "http" {
		t.Errorf("a port that answers HTTP was named from the dump: %+v", o)
	}
	if got[reg].Service != "rpcbind" {
		t.Errorf("rpcbind: %+v", got[reg])
	}
}

func TestNameFromRPCBindLeavesWhatIsNamedOrSaysSomething(t *testing.T) {
	l := &rpcListing{[]rpcEntry{{100005, 3, 6, 5001}, {100005, 3, 17, 5002}, {100003, 4, 6, 5003}, {100021, 4, 6, 5004}}}
	open := []Open{
		{Port: 111, Service: "rpcbind", rpc: l},
		{Port: 5001}, {Port: 5002}, {Port: 5003, Service: "nfs?"}, {Port: 5004},
		{Port: 5001 + 1000, Service: "ssh"},
	}
	nameFromRPCBind(open)
	for i, want := range []string{"rpcbind", "mountd", "", "nfs", "", "ssh"} {
		if open[i].Service != want {
			t.Errorf("%d: %+v, want %q", open[i].Port, open[i], want)
		}
	}
	// A port that said something, one named by a protocol and one that a
	// wrapper closed on are not renamed.
	open = []Open{
		{Port: 111, Service: "rpcbind", rpc: l},
		{Port: 5001, Banner: "(binary) 0102"}, {Port: 5003, Service: "tcpwrapped"}, {Port: 5004, Service: "http"},
	}
	nameFromRPCBind(open)
	for _, o := range open[1:] {
		if o.Service == "mountd" || o.Service == "nfs" {
			t.Errorf("%+v", o)
		}
	}
	// With no rpcbind in the report, nothing is named.
	alone := []Open{{Port: 5001}}
	nameFromRPCBind(alone)
	if alone[0].Service != "" {
		t.Errorf("%+v", alone[0])
	}
}

func TestRPCFamilyNamesAreIdentifiedServices(t *testing.T) {
	got := IdentifiedServices()
	for _, n := range []string{"rpcbind", "nfs", "mountd", "msrpc", "iscsi", "ndmp"} {
		if !slices.Contains(got, n) {
			t.Errorf("%s is not an identified service", n)
		}
	}
	for port, want := range map[int]string{135: "msrpc", 111: "rpcbind", 2049: "nfs", 3260: "iscsi", 1801: "msmq"} {
		if ServiceName(port) != want {
			t.Errorf("port %d is named %q, want %q", port, ServiceName(port), want)
		}
	}
	// Each request goes to the usual ports of its service only.
	for name, want := range map[string][]int{"rpcbind": {111}, "nfs": {2049}, "msrpc": {135}, "iscsi": {3260}} {
		if got := ProtocolPorts(name); !slices.Equal(got, want) {
			t.Errorf("%s asked first on %v, want %v", name, got, want)
		}
	}
}
