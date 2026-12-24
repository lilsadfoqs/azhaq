package verify

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
)

// wantKinds is the kind each check gives: a read when its answer holds what
// the service exposes, a handshake when it only opens the protocol. A check
// added without a row here fails the test below.
var wantKinds = map[string]string{
	"redis-info": KindUnauthenticatedRead, "mongodb-isMaster": KindUnauthenticatedRead, "memcached-version": KindUnauthenticatedRead,
	"zookeeper-srvr": KindUnauthenticatedRead, "ldap-rootdse": KindUnauthenticatedRead, "dns-version-bind": KindUnauthenticatedRead,
	"jdwp-version": KindUnauthenticatedRead, "java-rmi-list": KindUnauthenticatedRead, "afp-getstatus": KindUnauthenticatedRead,
	"minecraft-status": KindUnauthenticatedRead, "smtp-ehlo": KindUnauthenticatedRead, "mysql-greeting": KindUnauthenticatedHandshake,
	"beanstalkd-stats": KindUnauthenticatedRead, "adb-connect": KindUnauthenticatedRead, "checkmk-agent": KindUnauthenticatedRead,
	"clamav-version": KindUnauthenticatedRead, "ganglia-xml": KindUnauthenticatedRead,

	"postgresql-startup": KindUnauthenticatedHandshake, "kafka-apiversions": KindUnauthenticatedHandshake, "mssql-prelogin": KindUnauthenticatedHandshake,
	"cassandra-options": KindUnauthenticatedHandshake, "oracle-tns-ping": KindUnauthenticatedHandshake, "rtsp-options": KindUnauthenticatedHandshake,
	"sip-options": KindUnauthenticatedHandshake, "socks5-methods": KindUnauthenticatedHandshake, "smb-negotiate": KindUnauthenticatedHandshake,
	"netbios-ssn-request": KindUnauthenticatedHandshake, "rdp-x224": KindUnauthenticatedHandshake, "x11-setup": KindUnauthenticatedHandshake,
	"elasticsearch-transport-ping": KindUnauthenticatedHandshake, "mqtt-connect": KindUnauthenticatedHandshake, "amqp-header": KindUnauthenticatedHandshake,
	"stomp-connect": KindUnauthenticatedHandshake, "xmpp-stream": KindUnauthenticatedHandshake, "smart-install-hello": KindUnauthenticatedHandshake,
}

// ---- stand-ins that count every call that is not a read ----

// rmiCalls reads what a client wrote to a registry: the stream header, the
// client's endpoint, then Call messages (the registry's operations: 0 bind,
// 1 list, 2 lookup, 3 rebind, 4 unbind). It returns the operation of each
// whole Call and the number of bytes it could not account for, which could be
// any other message.
func rmiCalls(b []byte) (ops []int, unknown int) {
	if len(b) < 7 || string(b[:4]) != "JRMI" || b[6] != 0x4b {
		return nil, len(b)
	}
	b = b[7:]
	if len(b) < 2 {
		return nil, len(b)
	}
	n := 2 + int(binary.BigEndian.Uint16(b)) + 4
	if len(b) < n {
		return nil, len(b)
	}
	b = b[n:]
	const call = 1 + 4 + 2 + 22 + 4 + 8 // 0x50, stream header, block header, ObjID, operation, hash
	for len(b) >= call && b[0] == 0x50 {
		ops = append(ops, int(binary.BigEndian.Uint32(b[1+4+2+22:])))
		b = b[call:]
	}
	return ops, len(b)
}

// rmiRegistry is a registry that answers list() and counts every other
// operation, and any bytes that are not a whole Call.
type rmiRegistry struct {
	*fixture
	lists, nonRead atomic.Int32
}

func newRMIRegistry(t *testing.T, names ...string) *rmiRegistry {
	r := &rmiRegistry{}
	r.fixture = listen(t, func(req []byte) []byte {
		ops, unknown := rmiCalls(req)
		for _, op := range ops {
			if op == 1 {
				r.lists.Add(1)
			} else {
				r.nonRead.Add(1)
			}
		}
		r.nonRead.Add(int32(min(unknown, 1)))
		return registryAnswer(names...)
	})
	return r
}

// jdwpPackets reads what a client wrote to a debug port after the handshake:
// command packets of a length, an id, flags, a command set and a command. It
// returns the (set, command) pairs and the bytes it could not account for.
func jdwpPackets(b []byte) (cmds [][2]byte, unknown int) {
	if !bytes.HasPrefix(b, []byte("JDWP-Handshake")) {
		return nil, len(b)
	}
	b = b[len("JDWP-Handshake"):]
	for len(b) >= 11 {
		n := int(binary.BigEndian.Uint32(b))
		if n < 11 || n > len(b) || b[8] != 0 {
			break
		}
		cmds = append(cmds, [2]byte{b[9], b[10]})
		b = b[n:]
	}
	return cmds, len(b)
}

// jdwpPort answers VirtualMachine.Version and counts every command that is
// not VirtualMachine.Version (1, 1) or VirtualMachine.IDSizes (1, 7).
type jdwpPort struct {
	*fixture
	versions, nonRead atomic.Int32
}

func newJDWPPort(t *testing.T) *jdwpPort {
	p := &jdwpPort{}
	p.fixture = listen(t, func(req []byte) []byte {
		cmds, unknown := jdwpPackets(req)
		for _, c := range cmds {
			switch c {
			case [2]byte{1, 1}:
				p.versions.Add(1)
			case [2]byte{1, 7}:
			default:
				p.nonRead.Add(1)
			}
		}
		p.nonRead.Add(int32(min(unknown, 1)))
		return goodJDWPAnswer()
	})
	return p
}

// kafkaRequests reads one request of the Kafka protocol: the API key and, for
// Metadata v0, the number of topic names asked (a broker creates a topic
// only for a name it is asked for).
func kafkaRequest(b []byte) (key int, topics int, whole bool) {
	if len(b) < 14 || int(binary.BigEndian.Uint32(b)) != len(b)-4 {
		return 0, 0, false
	}
	key = int(binary.BigEndian.Uint16(b[4:]))
	if key == 3 { // after the header: client id (string), then the topic array
		at := 14 + int(binary.BigEndian.Uint16(b[12:]))
		if len(b) >= at+4 {
			topics = int(binary.BigEndian.Uint32(b[at:]))
		}
	}
	return key, topics, true
}

// kafkaBroker answers ApiVersions and Metadata and counts every request that
// is not one of them, and every Metadata that names a topic.
type kafkaBroker struct {
	*fixture
	apiVersions, metadata, nonRead atomic.Int32
}

func newKafkaBroker(t *testing.T) *kafkaBroker {
	k := &kafkaBroker{}
	k.fixture = listen(t, func(req []byte) []byte {
		key, topics, whole := kafkaRequest(req)
		switch {
		case !whole:
			k.nonRead.Add(1)
			return nil
		case key == 18:
			k.apiVersions.Add(1)
			return kafkaVersions()
		case key == 3:
			k.metadata.Add(1)
			if topics != 0 {
				k.nonRead.Add(1)
			}
			return kafkaMetadataAnswer("orders")
		}
		k.nonRead.Add(1)
		return nil
	})
	return k
}

// The counters of the stand-ins see what is not a read: a bind, a rebind, an
// unbind, a JDWP command that is neither Version nor IDSizes, a Kafka request
// that is neither ApiVersions nor Metadata, and bytes that are none of them.
func TestStandInsCountWhatIsNotARead(t *testing.T) {
	call := func(op uint32) []byte {
		b := append([]byte("JRMI\x00\x02\x4b\x00\x09127.0.0.1\x00\x00\x00\x00"), 0x50, 0xac, 0xed, 0, 5, 0x77, 0x22)
		b = append(b, make([]byte, 22)...)
		b = binary.BigEndian.AppendUint32(b, op)
		return append(b, make([]byte, 8)...)
	}
	for op, want := range map[uint32][]int{0: {0}, 1: {1}, 2: {2}, 3: {3}, 4: {4}} {
		if ops, unknown := rmiCalls(call(op)); len(ops) != 1 || ops[0] != want[0] || unknown != 0 {
			t.Errorf("op %d: %v, %d unknown", op, ops, unknown)
		}
	}
	if _, unknown := rmiCalls(append(call(1), 0x52)); unknown == 0 {
		t.Error("a message after list() is not counted")
	}
	jdwp := func(set, cmd byte) []byte {
		return append([]byte("JDWP-Handshake"), 0, 0, 0, 11, 0, 0, 0, 1, 0, set, cmd)
	}
	if cmds, unknown := jdwpPackets(jdwp(1, 7)); len(cmds) != 1 || cmds[0] != [2]byte{1, 7} || unknown != 0 {
		t.Errorf("jdwp: %v, %d", cmds, unknown)
	}
	if cmds, _ := jdwpPackets(jdwp(15, 1)); len(cmds) != 1 || cmds[0] == ([2]byte{1, 1}) {
		t.Errorf("an event request is read as %v", cmds)
	}
	if key, _, ok := kafkaRequest(framed(append([]byte{0, 0, 0, 1}, "\x00\x00\x00\x00azhq\x00\x00"...))); !ok || key != 0 {
		t.Errorf("a produce request is read as key %d, whole %v", key, ok)
	}
	meta := framed(append([]byte{0, 3, 0, 0, 0x61, 0x7a, 0x68, 0x72, 0, 0}, 0, 0, 0, 1, 0, 1, 'x'))
	if _, topics, _ := kafkaRequest(meta); topics != 1 {
		t.Errorf("a Metadata that names a topic counts %d topics", topics)
	}
}

// A -verify run of a registry, a debug port and a broker leaves each with
// nothing but reads: no bind, rebind or unbind, no JDWP command other than
// VirtualMachine.Version, no Kafka request other than ApiVersions and Metadata.
func TestStatefulProtocolsReceiveReadsOnly(t *testing.T) {
	t.Run("rmi", func(t *testing.T) {
		reg := newRMIRegistry(t, "jmxrmi")
		r := runOne(t, advisory.Service{Service: "java-rmi"}, reg.fixture)
		if r.Kind != KindUnauthenticatedRead || r.Label != Observed {
			t.Errorf("%+v, want a proved read", r)
		}
		if reg.lists.Load() != 1 || reg.nonRead.Load() != 0 {
			t.Errorf("registry: %d list() calls, %d calls that are not reads, want 1 and 0", reg.lists.Load(), reg.nonRead.Load())
		}
	})
	t.Run("rmi that is not a registry answer", func(t *testing.T) {
		f := listen(t, func(req []byte) []byte { return rmiAck("127.0.0.1", 1) })
		if r := runOne(t, advisory.Service{Service: "java-rmi"}, f); r.Kind != KindUnauthenticatedHandshake || r.Label != Handshake {
			t.Errorf("%+v, want a handshake", r)
		}
	})
	t.Run("jdwp", func(t *testing.T) {
		p := newJDWPPort(t)
		r := runOne(t, advisory.Service{Service: "jdwp"}, p.fixture)
		if r.Kind != KindUnauthenticatedRead || r.Label != Observed {
			t.Errorf("%+v, want a proved read", r)
		}
		if p.versions.Load() != 1 || p.nonRead.Load() != 0 {
			t.Errorf("debug port: %d Version commands, %d commands that are not reads, want 1 and 0", p.versions.Load(), p.nonRead.Load())
		}
	})
	t.Run("jdwp handshake alone", func(t *testing.T) {
		f := listen(t, func([]byte) []byte { return []byte("JDWP-Handshake") })
		if r := runOne(t, advisory.Service{Service: "jdwp"}, f); r.Kind != KindUnauthenticatedHandshake || r.Label != Handshake {
			t.Errorf("%+v, want a handshake", r)
		}
	})
	t.Run("kafka", func(t *testing.T) {
		k := newKafkaBroker(t)
		r := runOne(t, advisory.Service{Service: "kafka"}, k.fixture)
		if r.Kind != KindUnauthenticatedRead || r.Label != Observed {
			t.Errorf("%+v, want a proved read", r)
		}
		if k.apiVersions.Load() != 1 || k.metadata.Load() != 1 || k.nonRead.Load() != 0 {
			t.Errorf("broker: %d ApiVersions, %d Metadata, %d requests that are not reads, want 1, 1 and 0",
				k.apiVersions.Load(), k.metadata.Load(), k.nonRead.Load())
		}
	})
	t.Run("kafka that closes on metadata", func(t *testing.T) {
		f := listen(t, func(req []byte) []byte {
			if key, _, _ := kafkaRequest(req); key == 18 {
				return kafkaVersions()
			}
			return nil
		})
		if r := runOne(t, advisory.Service{Service: "kafka"}, f); r.Kind != KindUnauthenticatedHandshake || r.Label != Handshake {
			t.Errorf("%+v, want a handshake", r)
		}
	})
}

// Every check names its kind, and a result of a handshake check is worded
// handshake in its label and in the text row, while a read is observed. No
// check is proved: each is one answer, with no control.
func TestEveryCheckNamesItsKindAndAHandshakeIsNeverProved(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Checks() {
		want, ok := wantKinds[c.ID]
		if !ok {
			t.Errorf("%s has no row in wantKinds: say whether it is a read or a handshake", c.ID)
			continue
		}
		seen[c.ID] = true
		if c.Kind != want {
			t.Errorf("%s: kind %s, want %s", c.ID, c.Kind, want)
		}
	}
	for id := range wantKinds {
		if !seen[id] {
			t.Errorf("wantKinds names %s, which is no check", id)
		}
	}
	// Results of handshake checks, read from a stand-in that answers as the
	// service does.
	for _, tt := range []struct {
		service string
		answer  []byte
	}{
		{"postgresql", hexFixture(t, "postgres")},
		{"smb", hexFixture(t, "smb")},
		{"amqp", hexFixture(t, "amqp")},
		{"mqtt", []byte{0x20, 2, 0, 0}},
		{"stomp", []byte("CONNECTED\nversion:1.2\n\n\x00")},
		{"socks5", []byte{5, 0}},
		{"rtsp", []byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS\r\n\r\n")},
		{"sip", []byte("SIP/2.0 200 OK\r\nServer: Asterisk PBX 20.5.0\r\n\r\n")},
		{"jdwp", []byte("JDWP-Handshake")},
		{"smart-install", hx("000000040000000000000003000000080000000100000000")},
		{"kafka", kafkaVersions()},
	} {
		f := listen(t, func([]byte) []byte { return tt.answer })
		r := runOne(t, advisory.Service{Service: tt.service}, f)
		if r.Kind != KindUnauthenticatedHandshake || r.Label != Handshake {
			t.Errorf("%s: kind %s, label %s, want a handshake", tt.service, r.Kind, r.Label)
		}
		line := r.Line()
		if !strings.HasPrefix(line, "verify: handshake on 127.0.0.1:") || strings.Contains(line, "observed") {
			t.Errorf("%s: row %q, want it to say handshake and never observed", tt.service, line)
		}
	}
	read := Result{Kind: KindUnauthenticatedRead, Label: Observed, Target: "127.0.0.1:6379"}
	if line := read.Line(); !strings.HasPrefix(line, "verify: observed unauthenticated-read on 127.0.0.1:6379") {
		t.Errorf("a read keeps its row: %q", line)
	}
}

// ports.md lists what each check's request does, one row for each check and
// no row for a request that does not exist.
func TestPortsDocSaysWhatEachRequestDoes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "commands", "ports.md"))
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "| `") {
			continue
		}
		cells := strings.Split(l, "|")
		id := strings.Trim(strings.TrimSpace(cells[1]), "`")
		if _, ok := wantKinds[id]; ok {
			rows[id] = l
		}
	}
	for _, c := range Checks() {
		row, ok := rows[c.ID]
		if !ok {
			t.Errorf("ports.md has no row for the check %s", c.ID)
			continue
		}
		for _, want := range []string{"writes nothing", "no login"} {
			if !strings.Contains(row, want) {
				t.Errorf("the row of %s does not say %q: %s", c.ID, want, row)
			}
		}
		if !strings.Contains(row, "closes") && !strings.Contains(row, "session") {
			t.Errorf("the row of %s does not say how the connection ends: %s", c.ID, row)
		}
	}
}
