package portscan

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Where each answer below comes from:
//   - T3: the patterns of nmap's weblogic-t3-info script (HELO:, VERS:) and the
//     layout WebLogic prints (version, then the secure flag, then the AS, HL and MS lines).
//   - GIOP: the CORBA 3.x message layout (15.4), built byte by byte.
//   - RocketMQ: the RemotingCommand layout of rocketmq's remoting module (a
//     length, the serialize type and header length, the JSON header, the body)
//     with the field names of RemotingCommand.java, the code 3 and remark
//     of NettyRemotingAbstract for a request nobody handles, and the
//     brokerVersionDesc key of AdminBrokerProcessor.
//   - Dubbo: ExchangeCodec's constants (magic 0xdabb, flags 0x80 request,
//     0x40 two way, 0x20 event, Hessian2 id 2, status 20) and Hessian2's null, 'N'.
//   - ClickHouse and Hadoop: the strings of TCPHandler.cpp and of
//     Server.java (RECEIVED_HTTP_REQ_RESPONSE, setupBadVersionResponse).
//   - Riak: the hex of the protocol buffers pages of Riak KV's docs (ping,
//     server info).
const (
	t3Answer     = "HELO:12.2.1.4.0.false\nAS:2048\nHL:19\nMS:10000000\n\n"
	t3Answer1036 = "HELO:10.3.6.0.false\nAS:2048\nHL:19\nMS:10000000\n\n"
	t3Refusal    = "VERS:Incompatible versions - this server:12.2.1.3.0 client:6.1.0.0\n\n"

	clickhouseAnswer = "HTTP/1.0 400 Bad Request\r\n\r\nPort 9000 is for clickhouse-client program\r\nYou must use port 8123 for HTTP.\r\n" +
		"You can also use the /play endpoint for interactive queries\r\nand the /dashboard endpoint for the Dashboard.\r\n"
	clickhouseOld = "HTTP/1.0 400 Bad Request\r\n\r\nPort 9440 is for clickhouse-client program\r\n"

	hadoopAnswer = "HTTP/1.1 404 Not Found\r\nContent-type: text/plain\r\n\r\n" +
		"It looks like you are making an HTTP request to a Hadoop IPC port. This is not the correct port for the web interface on this daemon.\r\n"
	// What a Hadoop IPC server sends to first bytes that are not "hrpc": a call
	// id of -1, the fatal status, the class and the message, in a frame of
	// its own. The reader keys on the message, so the frame is a stand-in.
	hadoopFatal = "\x00\x00\x00\x6e\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01\x10\x02\x18\x01" +
		"\x22\x2aorg.apache.hadoop.ipc.RPC$VersionMismatch" +
		"\x2a\x3aServer IPC version 9 cannot communicate with client version 32"
)

var (
	riakPingAnswer = []byte{0, 0, 0, 1, 2}
	riakInfoAnswer = []byte{0x00, 0x00, 0x00, 0x17, 0x08, 0x0A, 0x0E, 0x72, 0x69, 0x61, 0x6B, 0x40, 0x31, 0x32, 0x37, 0x2E,
		0x30, 0x2E, 0x30, 0x2E, 0x31, 0x12, 0x04, 0x30, 0x2E, 0x31, 0x30}
	dubboAnswer = []byte{0xda, 0xbb, 0x22, 0x14, 0x61, 0x7a, 0x68, 0x71, 0x0a, 0x0b, 0x0c, 0x0d, 0, 0, 0, 1, 'N'}
)

// rmqResponse is a response of a RocketMQ server: flag 1, our opaque.
func rmqResponse(code int, remark string, version int, body string) []byte {
	h := map[string]any{"code": code, "flag": 1, "language": "JAVA", "opaque": rocketmqOpaque,
		"serializeTypeCurrentRPC": "JSON", "version": version}
	if remark != "" {
		h["remark"] = remark
	}
	hj, _ := json.Marshal(h)
	b := binary.BigEndian.AppendUint32(nil, uint32(4+len(hj)+len(body)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(hj)))
	b = append(b, hj...)
	return append(b, body...)
}

func rmqBroker() []byte {
	return rmqResponse(0, "", 395, `{"table":{"brokerVersionDesc":"V5_5_1","msgPutTotalToday":"0"}}`)
}

func rmqNameServer() []byte { return rmqResponse(3, "request type 28 not supported", 395, "") }

// giopReply is a LocateReply of GIOP 1.0, big endian, for our request id.
func giopReply(status uint32) []byte {
	b := []byte{'G', 'I', 'O', 'P', 1, 0, 0, 4, 0, 0, 0, 8}
	b = binary.BigEndian.AppendUint32(b, giopID)
	return binary.BigEndian.AppendUint32(b, status)
}

func TestMiddlewareReaders(t *testing.T) {
	for _, tt := range []struct {
		proto   string
		raw     []byte
		service string
		product string
		version string
		banner  string
		extra   string
	}{
		{"weblogic-t3", []byte(t3Answer), "weblogic-t3", "Oracle WebLogic Server", "12.2.1.4.0", "HELO:12.2.1.4.0.false", ""},
		{"weblogic-t3", []byte(t3Answer1036), "weblogic-t3", "Oracle WebLogic Server", "10.3.6.0", "HELO:10.3.6.0.false", ""},
		{"weblogic-t3", []byte(t3Refusal), "weblogic-t3", "Oracle WebLogic Server", "12.2.1.3.0", "VERS:Incompatible", ""},
		{"iiop", giopReply(0), "iiop", "", "", "GIOP 1.0 LocateReply", "unknown object"},
		{"iiop", giopReply(1), "iiop", "", "", "LocateReply", "object here"},
		{"iiop", []byte{'G', 'I', 'O', 'P', 1, 0, 0, 6, 0, 0, 0, 0}, "iiop", "", "", "GIOP 1.0 MessageError", ""},
		{"iiop", []byte{'G', 'I', 'O', 'P', 1, 2, 1, 5, 0, 0, 0, 0}, "iiop", "", "", "GIOP 1.2 CloseConnection", ""},
		{"rocketmq", rmqBroker(), "rocketmq", "Apache RocketMQ", "5.5.1", "RocketMQ remoting response", "remoting version 395, broker V5_5_1"},
		{"rocketmq", rmqNameServer(), "rocketmq", "Apache RocketMQ", "", "request type 28 not supported", "remoting version 395"},
		{"rocketmq", rmqResponse(0, "", 12, `{"table":{"brokerVersionDesc":"V4_9_4_SNAPSHOT"}}`), "rocketmq", "Apache RocketMQ", "4.9.4-snapshot", "", "V4_9_4_SNAPSHOT"},
		{"rocketmq", rmqResponse(0, "", 12, `{"table":{"brokerVersionDesc":"HIGHER_VERSION"}}`), "rocketmq", "Apache RocketMQ", "", "", "HIGHER_VERSION"},
		{"dubbo", dubboAnswer, "dubbo", "", "", "dubbo heartbeat response", "status 20 (OK)"},
		{"clickhouse", []byte(clickhouseAnswer), "clickhouse", "ClickHouse", "", "Port 9000 is for clickhouse-client program", "native port 9000, HTTP port 8123"},
		{"clickhouse", []byte(clickhouseOld), "clickhouse", "ClickHouse", "", "Port 9440", "native port 9440"},
		{"riak", riakPingAnswer, "riak", "Riak", "", "riak pong", ""},
		{"hadoop-ipc", []byte(hadoopAnswer), "hadoop-ipc", "Apache Hadoop", "", "Hadoop IPC port", ""},
		{"hadoop-ipc", []byte(hadoopFatal), "hadoop-ipc", "Apache Hadoop", "", "Server IPC version 9 cannot communicate with client version 32", "IPC version 9"},
	} {
		p := protocolNamed(tt.proto)
		if p == nil {
			t.Fatalf("no protocol %s", tt.proto)
		}
		if p.frame != nil && p.frame(tt.raw) > len(tt.raw) {
			t.Errorf("%s: frame says %d of %d bytes", tt.proto, p.frame(tt.raw), len(tt.raw))
		}
		var o Open
		if !p.read(tt.raw, &o) {
			t.Errorf("%s: %q not recognised", tt.proto, tt.raw)
			continue
		}
		if o.Service != tt.service || o.Product != tt.product || o.Version != tt.version ||
			!strings.Contains(o.Banner, tt.banner) || !strings.Contains(o.Extra, tt.extra) {
			t.Errorf("%s: %+v", tt.proto, o)
		}
	}
	node, version, ok := riakServerInfo(riakInfoAnswer)
	if !ok || node != "riak@127.0.0.1" || version != "0.10" {
		t.Errorf("riak server info: %q %q %v", node, version, ok)
	}
}

// Each reader refuses what is another service's: the answers of the others, a
// half of its own, and the HTTP answer of a web port.
func TestMiddlewareReadersRefuseOthers(t *testing.T) {
	web := []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Length: 2\r\n\r\nok")
	badOpaque := rmqBroker()
	badOpaque = bytes.Replace(badOpaque, []byte(strconv.Itoa(rocketmqOpaque)), []byte("1"), 1)
	// A request (flag 0) is not a response.
	asked := bytes.Replace(rmqBroker(), []byte(`"flag":1`), []byte(`"flag":0`), 1)
	otherID := slices.Clone(dubboAnswer)
	otherID[11] = 0
	request := dubboHeartbeat()
	otherGiop := giopReply(0)
	binary.BigEndian.PutUint32(otherGiop[12:], 7)
	badStatus := giopReply(9)
	refused := map[string][][]byte{
		"weblogic-t3": {web, []byte("HELO:12.2\n\n"), []byte("HELO:x.y.z\n\n"), []byte("SSH-2.0-OpenSSH_9.6\r\n"),
			[]byte("VERS:Incompatible\n\n"), []byte(" HELO:12.2.1.4.0\n\n")},
		"iiop": {web, giopReply(0)[:11], otherGiop, badStatus, []byte{'G', 'I', 'O', 'P', 2, 0, 0, 6, 0, 0, 0, 0},
			[]byte{'G', 'I', 'O', 'P', 1, 0, 0, 6, 0, 0, 0, 4}, []byte("GIOP")},
		"rocketmq": {web, badOpaque, asked, rmqBroker()[:7], []byte("\x00\x00\x00\x04\x00\x00\x00\x00"),
			[]byte("\x00\x00\x00\x10\x01\x00\x00\x04{}{}")},
		"dubbo": {web, otherID, request, dubboAnswer[:15], dubboAnswer[:16], []byte{0xda, 0xbb}},
		"clickhouse": {web, []byte(hadoopAnswer), []byte("HTTP/1.0 400 Bad Request\r\n\r\nPort 80 is for the web\r\n"),
			[]byte("HTTP/1.1 400 Bad Request\r\n\r\nPort 9000 is for clickhouse-client program\r\n")},
		"riak":       {web, {0, 0, 0, 1, 1}, {0, 0, 0, 1, 2, 0}, {0, 0, 0, 2, 2, 0}, {'A', 'B', 0, 1, 9}},
		"hadoop-ipc": {web, []byte(clickhouseAnswer), []byte("HTTP/1.1 404 Not Found\r\nContent-type: text/plain\r\n\r\nnot here\r\n"), []byte("HTTP/1.0 200 OK\r\n\r\nServer IPC version 9 cannot communicate with client version 32"), []byte("Server IPC version cannot communicate with client version")},
	}
	for proto, answers := range refused {
		p := protocolNamed(proto)
		for _, a := range answers {
			var o Open
			if p.read(a, &o) {
				t.Errorf("%s took %q: %+v", proto, a, o)
			}
		}
	}
	// A server-info answer that is not Riak's: wrong code, a length that
	// disagrees, a field of another number.
	for _, bad := range [][]byte{riakInfoAnswer[:20], append([]byte{0, 0, 0, 0x17, 0x09}, riakInfoAnswer[5:]...), {0, 0, 0, 1, 8}, nil} {
		if _, _, ok := riakServerInfo(bad); ok {
			t.Errorf("server info %x taken", bad)
		}
	}
}

// The request each service is sent, byte for byte, and what it is not: no
// login, no message that publishes, registers or calls.
func TestMiddlewareRequests(t *testing.T) {
	tgt := target{host: "example.com", port: 9000, agent: "azhaq-test"}
	get := []byte("GET / HTTP/1.0\r\nHost: example.com:9000\r\nUser-Agent: azhaq-test\r\nAccept: */*\r\n\r\n")
	for _, tt := range []struct {
		proto string
		want  []byte
	}{
		{"weblogic-t3", []byte("t3 12.2.1\nAS:255\nHL:19\n\n")},
		{"iiop", []byte{'G', 'I', 'O', 'P', 1, 0, 0, 3, 0, 0, 0, 13, 0x61, 0x7a, 0x68, 0x71, 0, 0, 0, 5, 'a', 'z', 'h', 'a', 'q'}},
		{"dubbo", []byte{0xda, 0xbb, 0xe2, 0, 0x61, 0x7a, 0x68, 0x71, 0x0a, 0x0b, 0x0c, 0x0d, 0, 0, 0, 1, 'N'}},
		{"clickhouse", get},
		{"riak", []byte{0, 0, 0, 1, 1}},
		{"hadoop-ipc", get},
	} {
		if got := protocolNamed(tt.proto).request(tgt); !bytes.Equal(got, tt.want) {
			t.Errorf("%s: request %x, want %x", tt.proto, got, tt.want)
		}
	}
	// RocketMQ: code 28 (GET_BROKER_RUNTIME_INFO), JSON, no body, no extra field.
	req := protocolNamed("rocketmq").request(tgt)
	hl := int(binary.BigEndian.Uint32(req[4:]) & 0xffffff)
	if req[4] != 0 || int(binary.BigEndian.Uint32(req)) != 4+hl || len(req) != 8+hl {
		t.Fatalf("rocketmq: framing of %x", req)
	}
	var h map[string]any
	if err := json.Unmarshal(req[8:], &h); err != nil || h["code"] != float64(28) || h["flag"] != float64(0) || h["extFields"] != nil || h["opaque"] != float64(rocketmqOpaque) {
		t.Errorf("rocketmq: header %s (%v)", req[8:], err)
	}
	// ClickHouse is never sent its native Hello (a packet of type 0 that holds a
	// user name and a password), and Hadoop never the connection header.
	for _, n := range []string{"clickhouse", "hadoop-ipc"} {
		if r := protocolNamed(n).request(tgt); r[0] != 'G' || bytes.Contains(r, []byte("hrpc")) || bytes.Contains(r, []byte("POST")) {
			t.Errorf("%s: %q", n, r)
		}
	}
}

// Every reader's usual ports are in the default set, plain and TLS, and are
// named by it.
func TestMiddlewareUsualPortsAreInDefault(t *testing.T) {
	def := DefaultPorts()
	want := map[string][]int{
		"weblogic-t3": {7001, 7002},
		"iiop":        {683, 684, 2809, 3700},
		"rocketmq":    {9876, 10909, 10911},
		"dubbo":       {20880},
		"clickhouse":  {9000, 9440},
		"riak":        {8087},
		"hadoop-ipc":  {8020, 9820, 8030, 8031, 8032, 8033, 9867, 50020, 10020},
	}
	for name, ports := range want {
		got := ProtocolPorts(name)
		slices.Sort(got)
		slices.Sort(ports)
		if !slices.Equal(got, ports) {
			t.Errorf("%s: ports %v, want %v", name, got, ports)
		}
		for _, q := range got {
			if !slices.Contains(def, q) {
				t.Errorf("the default set lacks %d, a usual port of %s", q, name)
			}
		}
		if !slices.Contains(IdentifiedServices(), name) {
			t.Errorf("%s is not an identified service", name)
		}
	}
}

// replyRequest: the stand-ins read the first request and answer by its kind.
type middlewareCase struct {
	name       string
	registered string
	reply      func(req []byte, c net.Conn) []byte
	product    string
	version    string
	first      func(t *testing.T, got []byte)
}

func hasPrefixReply(prefix string, out []byte) func([]byte, net.Conn) []byte {
	return func(req []byte, _ net.Conn) []byte {
		if bytes.HasPrefix(req, []byte(prefix)) {
			return out
		}
		return nil
	}
}

func middlewareCases() []middlewareCase {
	return []middlewareCase{
		{name: "weblogic-t3", registered: "weblogic-t3", product: "Oracle WebLogic Server", version: "12.2.1.4.0",
			reply: hasPrefixReply("t3 12.2.1\nAS:255\nHL:19\n\n", []byte(t3Answer)),
			first: func(t *testing.T, got []byte) {
				if string(got) != "t3 12.2.1\nAS:255\nHL:19\n\n" {
					t.Errorf("t3: sent %q, want the one hello", got)
				}
			}},
		{name: "iiop", registered: "iiop", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, giopLocate()) {
				return giopReply(0)
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.Equal(got, giopLocate()) || got[7] != 3 {
				t.Errorf("iiop: sent %x, want the one LocateRequest", got)
			}
		}},
		{name: "rocketmq", registered: "rocketmq", product: "Apache RocketMQ", version: "5.5.1", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, rocketmqRequest()) {
				return rmqBroker()
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			if !bytes.Equal(got, rocketmqRequest()) {
				t.Errorf("rocketmq: sent %q", got)
			}
		}},
		{name: "dubbo", registered: "dubbo", reply: func(req []byte, _ net.Conn) []byte {
			if bytes.Equal(req, dubboHeartbeat()) {
				return dubboAnswer
			}
			return nil
		}, first: func(t *testing.T, got []byte) {
			// An event (0x20): no service is invoked.
			if !bytes.Equal(got, dubboHeartbeat()) || got[2]&0x20 == 0 {
				t.Errorf("dubbo: sent %x, want the one heartbeat event", got)
			}
		}},
		{name: "clickhouse", registered: "clickhouse", product: "ClickHouse",
			reply: hasPrefixReply("GET / HTTP/1.0\r\n", []byte(clickhouseAnswer)),
			first: func(t *testing.T, got []byte) {
				if !bytes.HasPrefix(got, []byte("GET / HTTP/1.0\r\n")) || got[0] == 0 {
					t.Errorf("clickhouse: sent %q, want an HTTP GET and no native Hello", got)
				}
			}},
		{name: "hadoop-ipc", registered: "hadoop-ipc", product: "Apache Hadoop",
			reply: hasPrefixReply("GET / HTTP/1.0\r\n", []byte(hadoopAnswer)),
			first: func(t *testing.T, got []byte) {
				if !bytes.HasPrefix(got, []byte("GET / HTTP/1.0\r\n")) || bytes.Contains(got, []byte("hrpc")) {
					t.Errorf("hadoop: sent %q, want an HTTP GET and no connection header", got)
				}
			}},
	}
}

// A stand-in that speaks the service is named without the "?", with the product
// and version its answer states; the one request is all it is sent.
func TestMiddlewareServicesAreNamedFromTheirHello(t *testing.T) {
	for _, c := range middlewareCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, c.reply)
			onPort(t, c.name, port, c.registered)
			o := scanLegacy(t, port)
			if o.Service != c.name || o.Product != c.product || o.Version != c.version {
				t.Fatalf("%+v", o)
			}
			time.Sleep(100 * time.Millisecond)
			c.first(t, sk.bytes())
			if n := sk.conns(); n > 1+MaxConnectsPerOpenPort {
				t.Errorf("%d connects, the allowance is 1 + %d", n, MaxConnectsPerOpenPort)
			}
		})
	}
}

// A stand-in that takes the request and closes with no word keeps the "?";
// one that closes before any request is a wrapper.
func TestMiddlewareServicesThatSayNothingKeepTheQuestionMark(t *testing.T) {
	for _, c := range middlewareCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, func([]byte, net.Conn) []byte { return nil })
			onPort(t, c.name, port, c.registered)
			if o := scanLegacy(t, port); o.Service != c.registered+"?" {
				t.Errorf("%+v", o)
			}
			closed := listen(t, func(net.Conn) {})
			onPort(t, c.name, closed, c.registered)
			if o := scanLegacy(t, closed); o.Service != "tcpwrapped" {
				t.Errorf("closed: %+v", o)
			}
		})
	}
}

// A port that answers something else is named by the answer, not by the
// service whose port it is: nginx on 9000 is a web server, and no reader
// takes it.
func TestMiddlewarePortsThatAnswerSomethingElseKeepTheAnswersName(t *testing.T) {
	web := func(req []byte, _ net.Conn) []byte {
		return []byte("HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
	}
	for _, c := range middlewareCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, web)
			onPort(t, c.name, port, c.registered)
			o := scanLegacy(t, port)
			if o.Service != "http" || o.Product != "nginx" {
				t.Errorf("%+v", o)
			}
		})
	}
}

// A web service on 9000, where ClickHouse's native port is, is read as a web
// service: the GET it is sent first is answered, not taken, and its own page
// is then read on a second connection.
func TestClickHouseDoesNotTakeAWebPortOn9000(t *testing.T) {
	var sk sink
	port := serve(t, &sk, nil, func(req []byte, _ net.Conn) []byte {
		return []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok")
	})
	onPort(t, "clickhouse", port, "http")
	o := scanLegacy(t, port)
	if o.Service != "http" || o.Product != "nginx" || o.Version != "1.25.3" {
		t.Errorf("%+v", o)
	}
	if !strings.HasPrefix(string(sk.bytes()), "GET / HTTP/1.0\r\n") {
		t.Errorf("first bytes %q", sk.bytes())
	}
	// The registry's name of 9000 is still the web's for a silent port.
	if wellKnown[9000] != "http" {
		t.Errorf("9000 is %q", wellKnown[9000])
	}
}

// The other port numbers of a reader give the same answer as the usual ones
// only on the usual ports: a stand-in on another port is not sent the request.
func TestMiddlewareRequestsGoToUsualPortsOnly(t *testing.T) {
	for _, c := range middlewareCases() {
		t.Run(c.name, func(t *testing.T) {
			var sk sink
			port := serve(t, &sk, nil, c.reply)
			// The port is not one of the reader's.
			o := scanLegacy(t, port)
			if o.Service == c.name && c.name != "hadoop-ipc" {
				t.Errorf("%+v", o)
			}
			got := sk.bytes()
			for _, bad := range [][]byte{{'t', '3', ' '}, {0xda, 0xbb}, {'G', 'I', 'O', 'P'}, {0, 0, 0, 1, 1}} {
				if bytes.HasPrefix(got, bad) {
					t.Errorf("a request of %s was sent to a port that is not its own: %q", c.name, got)
				}
			}
		})
	}
}

// Riak: the ping and then the server info, on the one connection, and nothing
// else.
func TestRiakIsPingedThenAskedItsServerInfo(t *testing.T) {
	var sk sink
	port := listen(t, func(c net.Conn) {
		sk.conn()
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		buf := make([]byte, 64)
		for {
			n, err := c.Read(buf)
			sk.add(buf[:n])
			switch {
			case bytes.Equal(buf[:n], []byte{0, 0, 0, 1, 1}):
				c.Write(riakPingAnswer)
			case bytes.Equal(buf[:n], []byte{0, 0, 0, 1, 7}):
				c.Write(riakInfoAnswer)
			}
			if err != nil {
				return
			}
		}
	})
	onPort(t, "riak", port, "riak")
	o := scanLegacy(t, port)
	if o.Service != "riak" || o.Product != "Riak" || o.Version != "0.10" || o.Extra != "node riak@127.0.0.1" {
		t.Errorf("%+v", o)
	}
	time.Sleep(100 * time.Millisecond)
	if got := sk.bytes(); !bytes.Equal(got, []byte{0, 0, 0, 1, 1, 0, 0, 0, 1, 7}) {
		t.Errorf("sent %x, want the ping and the server info request", got)
	}
	if n := sk.conns(); n != 1 {
		t.Errorf("%d connects, want one", n)
	}
}

// A Riak that answers the ping but not the server info is named without a
// version.
func TestRiakWithNoServerInfoIsNamedWithoutAVersion(t *testing.T) {
	var sk sink
	port := serve(t, &sk, nil, hasPrefixReply("\x00\x00\x00\x01\x01", riakPingAnswer))
	onPort(t, "riak", port, "riak")
	o := scanLegacy(t, port)
	if o.Service != "riak" || o.Version != "" {
		t.Errorf("%+v", o)
	}
}

// A Hadoop IPC server is named on any port from the answer to the scan's own
// HEAD, which it takes for a client of another IPC version.
func TestHadoopIPCIsNamedOnAnyPortFromTheAnswerToTheHead(t *testing.T) {
	var sk sink
	port := serve(t, &sk, nil, func(req []byte, _ net.Conn) []byte {
		if bytes.HasPrefix(req, []byte("HEAD ")) {
			return []byte(hadoopFatal)
		}
		return nil
	})
	o := scanLegacy(t, port)
	if o.Service != "hadoop-ipc" || o.Product != "Apache Hadoop" || o.Extra != "IPC version 9" {
		t.Errorf("%+v", o)
	}
	if n := sk.conns(); n != 1 {
		t.Errorf("%d connects, want the scan's own", n)
	}
}

// A silent 9000 is still the web's guess, not ClickHouse's: the port number
// names no native port.
func TestSilentNineThousandKeepsTheWebGuess(t *testing.T) {
	var sk sink
	port := serve(t, &sk, nil, func([]byte, net.Conn) []byte { return nil })
	onPort(t, "clickhouse", port, "http")
	if o := scanLegacy(t, port); o.Service != "http?" {
		t.Errorf("%+v", o)
	}
	if ServiceName(9000) != "clickhouse" || wellKnown[9000] != "http" {
		t.Errorf("9000: asked as %q, guessed as %q", ServiceName(9000), wellKnown[9000])
	}
}
