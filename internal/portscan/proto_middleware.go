package portscan

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
)

// Middleware and data services named from the read-only first exchange of
// their protocol, sent to the usual ports of the service only. None logs in,
// publishes, writes or calls a method:
//
//   - WebLogic T3: the hello every T3 client opens with.
//   - IIOP: a GIOP LocateRequest, which asks whether an object exists.
//   - RocketMQ: GET_BROKER_RUNTIME_INFO, a statistics read the broker answers
//     and a name server refuses (the refusal carries its protocol version).
//   - Dubbo: the heartbeat event, which only echoes.
//   - ClickHouse: no first message of its native protocol is free of a sign-in
//     (the Hello carries a user name and password), so an HTTP GET is sent;
//     the native port answers it with a text naming itself.
//   - Riak: the protocol buffers ping, then the server-info read.
//   - Hadoop IPC: a GET too, answered by a text naming the IPC port; a
//     bad-version answer to any other first bytes names it on any port.
func init() {
	register(
		// WebLogic: the T3 hello (Oracle's t3 protocol; nmap's weblogic-t3-info
		// sends the same line), answered "HELO:<version>".
		&protocol{name: "weblogic-t3", ports: []int{7001}, tlsPorts: []int{7002},
			request: func(target) []byte { return []byte(t3Hello) }, frame: t3Frame, read: t3Read},
		// IIOP: GIOP 1.0 LocateRequest for a key that is nobody's (CORBA 3.x,
		// 15.4.5); the answer is a LocateReply or a MessageError.
		&protocol{name: "iiop", ports: []int{683, 2809, 3700}, tlsPorts: []int{684},
			request: func(target) []byte { return giopLocate() }, frame: giopFrame, read: giopRead},
		// RocketMQ remoting: GET_BROKER_RUNTIME_INFO (code 28). It reads the
		// broker's counters and changes nothing; it registers no client (a
		// heartbeat does), creates no topic (a route lookup on a broker can)
		// and is no send. A name server answers it "not supported".
		&protocol{name: "rocketmq", ports: []int{9876, 10909, 10911},
			request: func(target) []byte { return rocketmqRequest() }, frame: rocketmqFrame, read: rocketmqRead},
		// Dubbo: the heartbeat event of the Dubbo 2 protocol, which the
		// exchange layer answers itself, before any service is called.
		&protocol{name: "dubbo", ports: []int{20880},
			request: func(target) []byte { return dubboHeartbeat() }, frame: dubboFrame, read: dubboRead},
		// ClickHouse: GET /, which a native port answers with the port it is
		// (TCPHandler.cpp, receiveHello: a first byte of G or P).
		&protocol{name: "clickhouse", ports: []int{9000}, tlsPorts: []int{9440},
			request: ippGet, read: clickhouseRead},
		// Riak: RpbPingReq (code 1), then RpbGetServerInfoReq (code 7) on the
		// same connection for the node and version.
		&protocol{name: "riak", ports: []int{8087},
			request: func(target) []byte { return []byte{0, 0, 0, 1, 1} },
			frame:   lengthFrame(0, 4, 0), read: riakRead, deepen: riakDeepen},
		// Hadoop IPC: GET /, which the IPC server answers with a 404 naming
		// itself; and passive, for the version mismatch it sends to first bytes
		// that are not "hrpc" (the scan's own HEAD).
		&protocol{name: "hadoop-ipc", ports: hadoopPorts, passive: true,
			request: ippGet, read: hadoopRead},
	)
}

// hadoopPorts: the NameNode (8020 of the code, 9820 of Hadoop 3), the
// ResourceManager's client, scheduler, tracker and admin ports (yarn-default),
// the DataNode's IPC (9867, 50020 of Hadoop 2) and the JobHistory server.
var hadoopPorts = []int{8020, 9820, 8030, 8031, 8032, 8033, 9867, 50020, 10020}

// t3Hello is the line a T3 client opens with: its version, the largest
// message it takes and the length of the header it sends.
const t3Hello = "t3 12.2.1\nAS:255\nHL:19\n\n"

var (
	t3Helo = lazyre.New(`^HELO:(\d+(?:\.\d+){2,4})(?:\.(?:true|false))?\r?\n`)
	t3Vers = lazyre.New(`^VERS:Incompatible versions - this server:(\d+(?:\.\d+){2,4})`)
)

// t3Frame ends the answer at its blank line.
func t3Frame(b []byte) int {
	if len(b) > 0 && (b[0] < 'A' || b[0] > 'Z') {
		return -1
	}
	if i := bytes.Index(b, []byte("\n\n")); i >= 0 {
		return i + 2
	}
	return 0
}

// t3Read takes the HELO answer, which states the server's version, and the
// refusal of a client version, which states it too.
func t3Read(r []byte, o *Open) bool {
	m := t3Helo.FindSubmatch(r)
	if m == nil {
		m = t3Vers.FindSubmatch(r)
	}
	if m == nil {
		return false
	}
	o.Service, o.Product, o.Version = "weblogic-t3", "Oracle WebLogic Server", string(m[1])
	o.Banner = printable(r)
	return true
}

// giopID is the request id of our LocateRequest, so that its reply is told.
const giopID = 0x617a6871

// giopLocate is a GIOP 1.0 LocateRequest, big endian, for the object key
// "azhaq": the header (magic, version, byte order, type 3, size 13), the
// request id and the key as a sequence of octets.
func giopLocate() []byte {
	b := []byte{'G', 'I', 'O', 'P', 1, 0, 0, 3, 0, 0, 0, 13}
	b = binary.BigEndian.AppendUint32(b, giopID)
	b = binary.BigEndian.AppendUint32(b, 5)
	return append(b, "azhaq"...)
}

func giopFrame(b []byte) int {
	if !bytes.HasPrefix([]byte("GIOP"), b[:min(len(b), 4)]) {
		return -1
	}
	if len(b) < 12 {
		return 0
	}
	n := giopSize(b)
	if n > 1<<16 {
		return -1
	}
	return 12 + n
}

// giopSize is the message size of a header, in the byte order it states.
func giopSize(b []byte) int {
	if b[6]&1 == 1 {
		return int(binary.LittleEndian.Uint32(b[8:]))
	}
	return int(binary.BigEndian.Uint32(b[8:]))
}

var giopLocateStatus = map[uint32]string{0: "unknown object", 1: "object here", 2: "object forward"}

// giopRead takes a LocateReply for our request id, and the header-only
// CloseConnection and MessageError of a server that will not talk GIOP 1.0.
func giopRead(r []byte, o *Open) bool {
	if len(r) < 12 || !bytes.HasPrefix(r, []byte("GIOP")) || r[4] != 1 || r[5] > 4 || r[6]&^3 != 0 {
		return false
	}
	order := binary.ByteOrder(binary.BigEndian)
	if r[6]&1 == 1 {
		order = binary.LittleEndian
	}
	n := giopSize(r)
	if n != len(r)-12 {
		return false
	}
	ver := fmt.Sprintf("GIOP %d.%d", r[4], r[5])
	switch r[7] {
	case 4: // LocateReply: request id, locate status
		if n < 8 || order.Uint32(r[12:]) != giopID {
			return false
		}
		st, ok := giopLocateStatus[order.Uint32(r[16:])]
		if !ok {
			return false
		}
		o.Banner, o.Extra = ver+" LocateReply", st
	case 5, 6: // CloseConnection, MessageError
		if n != 0 {
			return false
		}
		o.Banner = ver + map[byte]string{5: " CloseConnection", 6: " MessageError"}[r[7]]
	default:
		return false
	}
	o.Service = "iiop"
	return true
}

// rocketmqOpaque is the request id of our request.
const rocketmqOpaque = 0x617a6871

// rocketmqRequest is a RemotingCommand in the JSON serialization: the length
// of what follows, the serialize type (0) and the header length in one word,
// then the header. Code 28 is GET_BROKER_RUNTIME_INFO; there is no body.
func rocketmqRequest() []byte {
	h := `{"code":28,"flag":0,"language":"OTHER","opaque":` + strconv.Itoa(rocketmqOpaque) +
		`,"serializeTypeCurrentRPC":"JSON","version":0}`
	b := binary.BigEndian.AppendUint32(nil, uint32(4+len(h)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(h)))
	return append(b, h...)
}

func rocketmqFrame(b []byte) int {
	if len(b) >= 5 && b[4] != 0 {
		return -1
	}
	return lengthFrame(0, 4, 0)(b)
}

var rocketmqVersionDesc = lazyre.New(`^V(\d+(?:_\d+)*)(?:_([A-Z]+\d*))?$`)

// rocketmqVersion is the release a broker's version name stands for: V5_5_1
// is 5.5.1 and V4_9_4_SNAPSHOT is 4.9.4-snapshot. "" for a name that is none
// (HIGHER_VERSION).
func rocketmqVersion(desc string) string {
	m := rocketmqVersionDesc.FindStringSubmatch(desc)
	if m == nil {
		return ""
	}
	v := strings.ReplaceAll(m[1], "_", ".")
	if m[2] != "" {
		v += "-" + strings.ToLower(m[2])
	}
	return v
}

// rocketmqRead takes the response of a name server (not supported, with the
// protocol version in the header) or of a broker (its runtime table, which
// names its version).
func rocketmqRead(r []byte, o *Open) bool {
	if len(r) < 8 || r[4] != 0 {
		return false
	}
	total := int(binary.BigEndian.Uint32(r))
	hlen := int(binary.BigEndian.Uint32(r[4:]) & 0xffffff)
	if total < 4+hlen || total > 1<<20 || len(r) < 8+hlen || len(r) > 4+total {
		return false
	}
	var h struct {
		Code     int    `json:"code"`
		Language string `json:"language"`
		Version  int    `json:"version"`
		Opaque   int    `json:"opaque"`
		Flag     int    `json:"flag"`
		Remark   string `json:"remark"`
	}
	if json.Unmarshal(r[8:8+hlen], &h) != nil || h.Opaque != rocketmqOpaque || h.Flag&1 != 1 || h.Language == "" {
		return false
	}
	o.Service, o.Product = "rocketmq", "Apache RocketMQ"
	o.Extra = fmt.Sprintf("remoting version %d", h.Version)
	o.Banner = "RocketMQ remoting response"
	if h.Remark != "" {
		o.Banner += ": " + printable([]byte(h.Remark))
	}
	if h.Code != 0 || len(r) < 4+total {
		return true
	}
	var body struct {
		Table map[string]string `json:"table"`
	}
	if json.Unmarshal(r[8+hlen:4+total], &body) == nil {
		if desc := body.Table["brokerVersionDesc"]; desc != "" {
			o.Version = rocketmqVersion(desc)
			o.Extra += ", broker " + printable([]byte(desc))
		}
	}
	return true
}

// dubboID is the request id of the heartbeat, echoed by the answer.
const dubboID = 0x617a68710a0b0c0d

// dubboHeartbeat is the Dubbo 2 header (magic 0xdabb; flags: request, two
// way, event, Hessian2; no status; the id; a length of 1) and the body, the
// Hessian2 null.
func dubboHeartbeat() []byte {
	b := []byte{0xda, 0xbb, 0x80 | 0x40 | 0x20 | 2, 0}
	b = binary.BigEndian.AppendUint64(b, dubboID)
	b = binary.BigEndian.AppendUint32(b, 1)
	return append(b, 'N')
}

func dubboFrame(b []byte) int {
	if len(b) >= 1 && b[0] != 0xda || len(b) >= 2 && b[1] != 0xbb {
		return -1
	}
	if len(b) < 16 {
		return 0
	}
	n := int(binary.BigEndian.Uint32(b[12:]))
	if n > 1<<12 {
		return -1
	}
	return 16 + n
}

// dubboRead takes a response (the request bit clear) to our id: the answer
// to the heartbeat is an event with status 20 (OK).
func dubboRead(r []byte, o *Open) bool {
	if len(r) < 16 || r[0] != 0xda || r[1] != 0xbb || r[2]&0x80 != 0 ||
		binary.BigEndian.Uint64(r[4:]) != dubboID || int(binary.BigEndian.Uint32(r[12:])) != len(r)-16 {
		return false
	}
	o.Service, o.Banner = "dubbo", "dubbo heartbeat response"
	o.Extra = "status " + strconv.Itoa(int(r[3]))
	if r[3] == 20 {
		o.Extra += " (OK)"
	}
	return true
}

var (
	clickhousePort = lazyre.New(`^HTTP/1\.0 400 Bad Request\r\n\r\nPort (\d{1,5}) is for clickhouse-client program\r\n(?:You must use port (\d{1,5}) for HTTP\.\r\n)?`)
)

// clickhouseRead takes the text a native port answers to an HTTP request. It
// says nothing of the version.
func clickhouseRead(r []byte, o *Open) bool {
	m := clickhousePort.FindSubmatch(r)
	if m == nil {
		return false
	}
	o.Service, o.Product = "clickhouse", "ClickHouse"
	o.Banner = "Port " + string(m[1]) + " is for clickhouse-client program"
	o.Extra = "native port " + string(m[1])
	if len(m[2]) > 0 {
		o.Extra += ", HTTP port " + string(m[2])
	}
	return true
}

// riakRead takes RpbPingResp: a length of 1 and the code 2.
func riakRead(r []byte, o *Open) bool {
	if !bytes.Equal(r, []byte{0, 0, 0, 1, 2}) {
		return false
	}
	o.Service, o.Product, o.Banner = "riak", "Riak", "riak pong"
	return true
}

// riakDeepen asks RpbGetServerInfoReq on the connection the ping was answered
// on: the node name and the version.
func riakDeepen(s *Scanner, c net.Conn, o *Open) {
	r := s.talk(c, []byte{0, 0, 0, 1, 7}, lengthFrame(0, 4, 0), s.Banner)
	if node, version, ok := riakServerInfo(r); ok {
		o.Version = version
		if node != "" {
			o.Extra = "node " + node
		}
	}
}

// riakServerInfo reads RpbGetServerInfoResp (code 8): the node (field 1) and
// server_version (field 2), both length-delimited.
func riakServerInfo(r []byte) (node, version string, ok bool) {
	if len(r) < 5 || int(binary.BigEndian.Uint32(r)) != len(r)-4 || r[4] != 8 {
		return "", "", false
	}
	b := r[5:]
	for len(b) > 0 {
		tag := b[0]
		l, n := binary.Uvarint(b[1:])
		if n <= 0 || (tag != 0x0a && tag != 0x12) || uint64(len(b)-1-n) < l {
			return "", "", false
		}
		v := b[1+n : 1+n+int(l)]
		for _, c := range v {
			if c < 0x20 || c > 0x7e {
				return "", "", false
			}
		}
		if tag == 0x0a {
			node = string(v)
		} else {
			version = string(v)
		}
		b = b[1+n+int(l):]
	}
	return node, version, version != ""
}

const hadoopHTTP = "HTTP/1.1 404 Not Found\r\nContent-type: text/plain\r\n\r\nIt looks like you are making an HTTP request to a Hadoop IPC port. "

var hadoopMismatch = lazyre.New(`Server IPC version (\d{1,3}) cannot communicate with client version \d{1,3}`)

// hadoopRead takes the 404 an IPC server answers to a GET (Server.java,
// RECEIVED_HTTP_REQ_RESPONSE), and the fatal answer to a client of another
// IPC version, which holds its message whatever frames it. The IPC version is
// the protocol's, not Hadoop's.
func hadoopRead(r []byte, o *Open) bool {
	switch {
	case bytes.HasPrefix(r, []byte(hadoopHTTP)):
		o.Banner = "It looks like you are making an HTTP request to a Hadoop IPC port."
	default:
		m := hadoopMismatch.FindSubmatch(r)
		if m == nil || bytes.HasPrefix(r, []byte("HTTP/")) {
			return false
		}
		o.Banner = string(m[0])
		o.Extra = "IPC version " + string(m[1])
	}
	o.Service, o.Product = "hadoop-ipc", "Apache Hadoop"
	return true
}
