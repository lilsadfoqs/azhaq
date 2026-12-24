package verify

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/types"
)

// serve answers each request by its exact bytes, with nil for any other.
func serve(answers map[string][]byte) func([]byte) []byte {
	return func(req []byte) []byte { return answers[string(req)] }
}

func bulk(s string) []byte { return []byte(fmt.Sprintf("$%d\r\n%s\r\n", len(s), s)) }

// ---- Redis ----

const redisServerInfo = "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"

// INFO keyspace is asked after INFO server answered, on the same connection;
// the evidence is the number of databases and entries, and no key or value.
func TestRedisKeyspaceIsReadAfterInfoServer(t *testing.T) {
	f := listen(t, serve(map[string][]byte{
		"INFO server\r\n":   bulk(redisServerInfo),
		"INFO keyspace\r\n": bulk("# Keyspace\r\ndb0:keys=10,expires=3,avg_ttl=0\r\ndb2:keys=3,expires=0,avg_ttl=0,subexpiry=0\r\n"),
	}))
	r := runOne(t, advisory.Service{Service: "redis", Product: "Redis"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead || r.Version != "7.2.4" {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{"redis_version 7.2.4", "2 databases hold 13 entries", "db0: 10 keys, 3 with an expiry", "db2: 3 keys"} {
		if !strings.Contains(r.Evidence, want) || !strings.Contains(r.Proof.Excerpt, want) {
			t.Errorf("evidence %q / proof %q lack %q", r.Evidence, r.Proof.Excerpt, want)
		}
	}
	if sent := f.requests(); len(sent) != 2 || string(sent[0]) != "INFO server\r\n" || string(sent[1]) != "INFO keyspace\r\n" {
		t.Fatalf("sent %q, want INFO server and then INFO keyspace", sent)
	}
	if r.Request != "INFO server, then INFO keyspace" || r.Proof.Method != r.Request || !strings.Contains(r.Proof.Reproduce, `INFO keyspace`) {
		t.Errorf("request %q proof %+v", r.Request, r.Proof)
	}
}

// A Redis that wants a password gets no second request, and one that answers
// INFO keyspace with an error stays what INFO server made it.
func TestRedisKeyspaceIsNotAskedOfAServiceThatAsksForACredential(t *testing.T) {
	f := listen(t, func([]byte) []byte { return []byte("-NOAUTH Authentication required.\r\n") })
	r := runOne(t, advisory.Service{Service: "redis", Version: "7.2.4"}, f)
	if r.Label != VersionOnly || len(f.requests()) != 1 || r.Request != "INFO server" {
		t.Errorf("%+v sent %q, want version-only and one request", r, f.requests())
	}
	f = listen(t, serve(map[string][]byte{
		"INFO server\r\n":   bulk(redisServerInfo),
		"INFO keyspace\r\n": []byte("-NOPERM this user has no permissions to run the 'info' command\r\n"),
	}))
	r = runOne(t, advisory.Service{Service: "redis"}, f)
	if r.Label != Observed || r.Request != "INFO server" || !strings.Contains(r.Evidence, "redis_version:7.2.4") {
		t.Errorf("a refused INFO keyspace: %+v", r)
	}
}

func TestRedisKeyspaceOfAnEmptyServer(t *testing.T) {
	f := listen(t, serve(map[string][]byte{"INFO server\r\n": bulk(redisServerInfo), "INFO keyspace\r\n": bulk("# Keyspace\r\n")}))
	r := runOne(t, advisory.Service{Service: "redis"}, f)
	if !strings.Contains(r.Evidence, "no database holds an entry") {
		t.Errorf("evidence %q", r.Evidence)
	}
}

// ---- Kafka ----

func framed(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func kafkaVersions() []byte {
	b := binary.BigEndian.AppendUint32(nil, 0x617a6871)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint32(b, 2)
	for _, k := range []uint16{0, 3} {
		b = binary.BigEndian.AppendUint16(b, k)
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint16(b, 9)
	}
	return framed(b)
}

func kafkaString(s string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
}

// kafkaMetadataAnswer is a Metadata v0 response: two brokers and the topics,
// each with one partition (leader 1, replicas 1 and 2, in-sync replica 1).
func kafkaMetadataAnswer(topics ...string) []byte {
	b := binary.BigEndian.AppendUint32(nil, 0x617a6872)
	b = binary.BigEndian.AppendUint32(b, 2)
	for i, h := range []string{"kafka-1.internal.example", "kafka-2.internal.example"} {
		b = binary.BigEndian.AppendUint32(b, uint32(i+1))
		b = append(b, kafkaString(h)...)
		b = binary.BigEndian.AppendUint32(b, 9092)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(topics)))
	for _, name := range topics {
		b = binary.BigEndian.AppendUint16(b, 0)
		b = append(b, kafkaString(name)...)
		b = binary.BigEndian.AppendUint32(b, 1)
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint32(b, 0)
		b = binary.BigEndian.AppendUint32(b, 1)
		b = binary.BigEndian.AppendUint32(b, 2)
		b = binary.BigEndian.AppendUint32(b, 1)
		b = binary.BigEndian.AppendUint32(b, 2)
		b = binary.BigEndian.AppendUint32(b, 1)
		b = binary.BigEndian.AppendUint32(b, 1)
	}
	return framed(b)
}

// The topic names come from a Metadata request with no topic names asked,
// after ApiVersions answered, and nothing else: no broker host is kept.
func TestKafkaTopicNamesAreReadByMetadataAfterApiVersions(t *testing.T) {
	meta := kafkaMetadataAnswer("orders", "payments.events", "__consumer_offsets")
	f := listen(t, func(req []byte) []byte {
		switch {
		case bytes.Equal(req, kafkaApiVersionsRequest(t)):
			return kafkaVersions()
		case bytes.Equal(req, kafkaMetadata()):
			return meta
		}
		return nil
	})
	r := runOne(t, advisory.Service{Service: "kafka", Product: "Kafka"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead {
		t.Fatalf("%+v, want a proved unauthenticated-read", r)
	}
	for _, want := range []string{"2 brokers", "3 topics", "__consumer_offsets, orders, payments.events"} {
		if !strings.Contains(r.Evidence, want) {
			t.Errorf("evidence %q lacks %q", r.Evidence, want)
		}
	}
	if strings.Contains(r.Evidence+r.Proof.Excerpt, "kafka-1") {
		t.Errorf("a broker host is kept: %q", r.Evidence)
	}
	if sent := f.requests(); len(sent) != 2 || !bytes.Equal(sent[1], kafkaMetadata()) {
		t.Fatalf("sent %d requests, want ApiVersions and Metadata", len(sent))
	}
	// Metadata v0, api key 3, and a topic array of length 0: it names none, so a broker creates none.
	if m := kafkaMetadata(); m[5] != 3 || m[7] != 0 || !bytes.HasSuffix(m, []byte{0, 0, 0, 0}) || len(m) != 4+2+2+4+2+5+4 {
		t.Errorf("metadata request %x", m)
	}
	if r.Request != "ApiVersions v0, then Metadata v0 with no topic names" {
		t.Errorf("request %q", r.Request)
	}
}

// A broker that closes on Metadata (a SASL listener) or answers what is not a
// Metadata answer stays the handshake, and says only the request it was read by.
func TestKafkaMetadataThatIsRefusedLeavesTheHandshake(t *testing.T) {
	for name, second := range map[string][]byte{"closed": nil, "junk": []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), "wrong id": framed(binary.BigEndian.AppendUint32(nil, 7))} {
		f := listen(t, func(req []byte) []byte {
			if bytes.Equal(req, kafkaMetadata()) {
				return second
			}
			return kafkaVersions()
		})
		r := runOne(t, advisory.Service{Service: "kafka"}, f)
		if r.Label != Handshake || r.Kind != KindUnauthenticatedHandshake || r.Request != "ApiVersions v0" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func kafkaApiVersionsRequest(t *testing.T) []byte {
	t.Helper()
	c, _ := ForService(advisory.Service{Service: "kafka"})
	req, _ := c.prepare(advisory.Service{Host: "127.0.0.1", Port: 9092})
	return req
}

// ---- SMTP ----

func TestSMTPExtensionsAreReadAfterTheGreeting(t *testing.T) {
	f := listenAfter(t, []byte("220 mail.example.com ESMTP Postfix\r\n"), serve(map[string][]byte{
		"EHLO azhaq.invalid\r\n": []byte("250-mail.example.com\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n"),
	}))
	r := runOne(t, advisory.Service{Service: "smtp", Product: "Postfix"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead {
		t.Fatalf("%+v", r)
	}
	if want := "EHLO answered 250: PIPELINING; SIZE 10240000; STARTTLS; AUTH PLAIN LOGIN; 8BITMIME"; r.Evidence != want {
		t.Errorf("evidence %q, want %q", r.Evidence, want)
	}
	if sent := f.requests(); len(sent) != 1 || string(sent[0]) != "EHLO azhaq.invalid\r\n" {
		t.Errorf("sent %q, want one EHLO and no mail command or QUIT", sent)
	}
}

func TestSMTPThatRefusesEHLOIsNotProved(t *testing.T) {
	for name, c := range map[string]struct {
		greeting, answer string
		label            string
		declined         bool
	}{
		"credential first": {"220 mx ESMTP\r\n", "530 5.7.0 Authentication required\r\n", "", true},
		"not implemented":  {"220 mx ESMTP\r\n", "502 5.5.1 Error: command not implemented\r\n", Conditional, false},
		"no service":       {"554 5.3.2 no SMTP service here\r\n", "", Conditional, false},
		"not smtp":         {"HTTP/1.1 400 Bad Request\r\n\r\n", "", Conditional, false},
	} {
		f := listenAfter(t, []byte(c.greeting), func([]byte) []byte {
			if c.answer == "" {
				return nil
			}
			return []byte(c.answer)
		})
		r := runOne(t, advisory.Service{Service: "smtp"}, f)
		if r.Label != c.label || r.Declined != c.declined || r.Label == Observed {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// ---- MySQL and TiDB ----

// mysqlGreeting is an Initial Handshake Packet of protocol 10.
func mysqlGreetingOf(version, plugin string) []byte {
	var p bytes.Buffer
	p.WriteByte(10)
	p.WriteString(version + "\x00")
	p.Write([]byte{9, 0, 0, 0})       // thread id
	p.WriteString("SALTSALT")         // challenge, first part
	p.WriteByte(0)                    // filler
	p.Write([]byte{0xff, 0xf7})       // capability flags, low half
	p.WriteByte(0xff)                 // character set
	p.Write([]byte{2, 0})             // status flags
	p.Write([]byte{0xff, 0x81})       // capability flags, high half (CLIENT_PLUGIN_AUTH)
	p.WriteByte(21)                   // challenge length
	p.Write(make([]byte, 10))         // reserved
	p.WriteString("PART2PART2PA\x00") // challenge, second part
	p.WriteString(plugin + "\x00")
	b := p.Bytes()
	return append([]byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), 0}, b...)
}

func TestMySQLGreetingNamesTheAuthenticationPluginAndSendsNothing(t *testing.T) {
	for _, c := range []struct{ version, plugin string }{
		{"8.0.36", "caching_sha2_password"},
		{"8.0.11-TiDB-v7.5.0", "mysql_native_password"},
		{"5.5.5-10.11.6-MariaDB", "mysql_native_password"},
	} {
		f := listenAfter(t, mysqlGreetingOf(c.version, c.plugin), func([]byte) []byte { return nil })
		r := runOne(t, advisory.Service{Service: "mysql", Product: "MySQL"}, f)
		want := fmt.Sprintf("greeting: server version %q, authentication plugin %q", c.version, c.plugin)
		if r.Label != Handshake || r.Kind != KindUnauthenticatedHandshake || r.Evidence != want {
			t.Errorf("%+v, want evidence %q", r, want)
		}
		time.Sleep(100 * time.Millisecond) // the stand-in notes the close
		for _, sent := range f.requests() {
			if len(sent) != 0 {
				t.Errorf("sent %q, want nothing", sent)
			}
		}
		if strings.Contains(r.Proof.Excerpt, "SALT") || strings.Contains(r.Proof.Excerpt, "PART2") {
			t.Errorf("the challenge is in the proof: %q", r.Proof.Excerpt)
		}
	}
}

func TestMySQLThatRefusesTheHostOrIsNotMySQLIsNotProved(t *testing.T) {
	msg := []byte("\xff\x6a\x04Host '127.0.0.1' is not allowed to connect to this MySQL server")
	refusal := append([]byte{byte(len(msg)), 0, 0, 0}, msg...)
	f := listenAfter(t, refusal, func([]byte) []byte { return nil })
	if r := runOne(t, advisory.Service{Service: "mysql"}, f); r.Label != "" || !r.Declined {
		t.Errorf("a refused host: %+v, want declined", r)
	}
	f = listenAfter(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), func([]byte) []byte { return nil })
	if r := runOne(t, advisory.Service{Service: "mysql"}, f); r.Label != Conditional {
		t.Errorf("a foreign answer: %+v", r)
	}
}

// ---- Beanstalkd ----

func TestBeanstalkdStatsListCountersAndNoJob(t *testing.T) {
	stats := "---\ncurrent-jobs-urgent: 0\ncurrent-jobs-ready: 4\ncurrent-jobs-reserved: 1\ncurrent-jobs-delayed: 0\ncurrent-jobs-buried: 2\n" +
		"cmd-put: 40\ncmd-peek: 0\ncmd-release: 3\ntotal-jobs: 40\ncurrent-tubes: 2\ncurrent-connections: 5\nversion: \"1.12\"\nhostname: \"queue-1\"\n"
	f := listen(t, serve(map[string][]byte{"stats\r\n": []byte(fmt.Sprintf("OK %d\r\n%s\r\n", len(stats), stats))}))
	r := runOne(t, advisory.Service{Service: "beanstalkd"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead || r.Version != "1.12" || r.Request != "stats" {
		t.Fatalf("%+v", r)
	}
	if want := "stats: version 1.12; current-jobs-ready 4; current-jobs-reserved 1; current-jobs-delayed 0; current-jobs-buried 2; current-tubes 2; current-connections 5; total-jobs 40"; r.Evidence != want {
		t.Errorf("evidence %q", r.Evidence)
	}
	if sent := f.requests(); len(sent) != 1 || string(sent[0]) != "stats\r\n" {
		t.Errorf("sent %q", sent)
	}
	f = listen(t, func([]byte) []byte { return []byte("UNKNOWN_COMMAND\r\n") })
	if r := runOne(t, advisory.Service{Service: "beanstalkd"}, f); r.Label != Conditional {
		t.Errorf("an unknown command: %+v", r)
	}
}

// ---- Android Debug Bridge ----

func adbMessage(cmd uint32, arg0, arg1 uint32, data string) []byte {
	sum := uint32(0)
	for _, c := range []byte(data) {
		sum += uint32(c)
	}
	b := binary.LittleEndian.AppendUint32(nil, cmd)
	b = binary.LittleEndian.AppendUint32(b, arg0)
	b = binary.LittleEndian.AppendUint32(b, arg1)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	b = binary.LittleEndian.AppendUint32(b, sum)
	b = binary.LittleEndian.AppendUint32(b, cmd^0xffffffff)
	return append(b, data...)
}

// The one message sent is the CNXN of nuclei's exposed-adb template, byte for
// byte; nothing follows it, so no shell is opened and no command is run.
func TestADBConnectSendsOnlyTheCNXNAndReadsTheBanner(t *testing.T) {
	const header = "434e584e0100000100001000ea000000445b0000bcb1a7b1"
	banner := "device::ro.product.name=sailfish;ro.product.model=Pixel;ro.product.device=sailfish;features=shell_v2,cmd,stat_v2"
	f := listen(t, func(req []byte) []byte { return adbMessage(adbCNXN, 0x01000001, 0x1000, banner) })
	r := runOne(t, advisory.Service{Service: "adb"}, f)
	sent := f.requests()
	if len(sent) != 1 || len(sent[0]) != 24+234 || hex.EncodeToString(sent[0][:24]) != header || !strings.HasPrefix(string(sent[0][24:]), "host::features=shell_v2,cmd,") {
		t.Fatalf("sent %x, want the CNXN of the template and no other message", sent)
	}
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead {
		t.Fatalf("%+v", r)
	}
	if want := "CNXN: device, ro.product.name=sailfish; ro.product.model=Pixel; ro.product.device=sailfish; 3 features"; r.Evidence != want {
		t.Errorf("evidence %q, want %q", r.Evidence, want)
	}
}

// A device that wants a key (AUTH) or TLS (STLS) is refused, and any other
// answer is not an ADB answer.
func TestADBThatAsksForAKeyIsNotProved(t *testing.T) {
	for name, resp := range map[string][]byte{
		"auth": adbMessage(adbAUTH, 1, 0, strings.Repeat("t", 20)),
		"tls":  adbMessage(adbSTLS, 0x01000000, 0, ""),
	} {
		f := listen(t, func([]byte) []byte { return resp })
		if r := runOne(t, advisory.Service{Service: "adb"}, f); r.Label != "" || !r.Declined {
			t.Errorf("%s: %+v, want declined", name, r)
		}
	}
	bad := adbMessage(adbCNXN, 1, 1, "device::x")
	bad[20] ^= 1 // the magic no longer matches
	f := listen(t, func([]byte) []byte { return bad })
	if r := runOne(t, advisory.Service{Service: "adb"}, f); r.Label != Conditional {
		t.Errorf("a wrong magic: %+v", r)
	}
}

// ---- Checkmk ----

func TestCheckmkAgentNamesItsVersionAndOSOnly(t *testing.T) {
	out := "<<<check_mk>>>\nVersion: 2.2.0p12\nAgentOS: linux\nHostname: db-7\nAgentDirectory: /etc/check_mk\n<<<df>>>\n/dev/sda1 ext4 100 50 50 50% /\n<<<ps>>>\n(root,1,1) init\n"
	f := listen(t, func([]byte) []byte { return []byte(out) })
	r := runOne(t, advisory.Service{Service: "checkmk"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead || r.Version != "2.2.0p12" {
		t.Fatalf("%+v", r)
	}
	if want := "<<<check_mk>>>: Version 2.2.0p12; AgentOS linux; 2 sections follow"; r.Evidence != want {
		t.Errorf("evidence %q", r.Evidence)
	}
	if strings.Contains(r.Evidence+r.Proof.Excerpt, "db-7") || strings.Contains(r.Proof.Excerpt, "ext4") {
		t.Errorf("the agent's data is kept: %q", r.Proof.Excerpt)
	}
	if sent := f.requests(); len(sent) != 1 || string(sent[0]) != "\n" {
		t.Errorf("sent %q", sent)
	}
	f = listen(t, func([]byte) []byte { return []byte("HTTP/1.1 400 Bad Request\r\n\r\n<<<check_mk>>>") })
	if r := runOne(t, advisory.Service{Service: "checkmk"}, f); r.Label != Conditional {
		t.Errorf("an HTTP answer: %+v", r)
	}
}

// ---- Cisco Smart Install ----

func TestSmartInstallHelloIsAnsweredWithItsFixedMessage(t *testing.T) {
	req, _ := hex.DecodeString("000000010000000100000004000000080000000100000000")
	ans, _ := hex.DecodeString("000000040000000000000003000000080000000100000000")
	f := listen(t, serve(map[string][]byte{string(req): ans}))
	r := runOne(t, advisory.Service{Service: "smart-install"}, f)
	if r.Label != Handshake || r.Kind != KindUnauthenticatedHandshake {
		t.Fatalf("%+v", r)
	}
	if sent := f.requests(); len(sent) != 1 || !bytes.Equal(sent[0], req) {
		t.Errorf("sent %x, want the 24 bytes of the template", sent)
	}
	other := append([]byte(nil), ans...)
	other[3] = 9
	f = listen(t, func([]byte) []byte { return other })
	if r := runOne(t, advisory.Service{Service: "smart-install"}, f); r.Label != Conditional {
		t.Errorf("another 24 bytes: %+v", r)
	}
}

// ---- ClamAV ----

func TestClamAVVersionIsRead(t *testing.T) {
	f := listen(t, serve(map[string][]byte{"VERSION\n": []byte("ClamAV 1.0.1/26789/Mon Dec  4 07:25:34 2023\n")}))
	r := runOne(t, advisory.Service{Service: "clamav"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead || r.Version != "1.0.1" || r.Evidence != "ClamAV 1.0.1/26789/Mon Dec 4 07:25:34 2023" {
		t.Errorf("%+v", r)
	}
	if sent := f.requests(); len(sent) != 1 || string(sent[0]) != "VERSION\n" {
		t.Errorf("sent %q, want VERSION and no SCAN or other command", sent)
	}
	f = listen(t, func([]byte) []byte { return []byte("UNKNOWN COMMAND\n") })
	if r := runOne(t, advisory.Service{Service: "clamav"}, f); r.Label != Conditional {
		t.Errorf("an unknown command: %+v", r)
	}
}

// ---- Ganglia ----

func TestGangliaXMLNamesItsVersionAndClusterNotItsHosts(t *testing.T) {
	xml := `<?xml version="1.0" encoding="ISO-8859-1" standalone="yes"?>` + "\n" +
		`<!DOCTYPE GANGLIA_XML [<!ELEMENT GANGLIA_XML (GRID|CLUSTER|HOST)*><!ATTLIST GANGLIA_XML VERSION CDATA #REQUIRED>]>` + "\n" +
		`<GANGLIA_XML VERSION="3.7.2" SOURCE="gmond">` + "\n" +
		`<CLUSTER NAME="web-cluster" LOCALTIME="1701676000" OWNER="unspecified">` + "\n" +
		`<HOST NAME="web-1.internal.example" IP="10.0.0.5" REPORTED="1701676000"></HOST></CLUSTER></GANGLIA_XML>`
	f := listen(t, func([]byte) []byte { return []byte(xml) })
	r := runOne(t, advisory.Service{Service: "ganglia"}, f)
	if r.Label != Observed || r.Kind != KindUnauthenticatedRead || r.Version != "3.7.2" || r.Evidence != `GANGLIA_XML version 3.7.2, source gmond; "web-cluster"` {
		t.Errorf("%+v", r)
	}
	if strings.Contains(r.Evidence+r.Proof.Excerpt, "web-1") {
		t.Errorf("a host name is kept: %q", r.Proof.Excerpt)
	}
	if sent := f.requests(); len(sent) != 1 || string(sent[0]) != "\r\n" {
		t.Errorf("sent %q", sent)
	}
	f = listen(t, func([]byte) []byte { return []byte("HTTP/1.1 400 Bad Request\r\n\r\n") })
	if r := runOne(t, advisory.Service{Service: "ganglia"}, f); r.Label != Conditional {
		t.Errorf("an HTTP answer: %+v", r)
	}
}

// ---- the services a check reads ----

// The services the scan names only by the number of a port are read when it
// gave the port the name (a guess, marked with a question mark), and a
// listener flagged as a honeypot is given to no check.
func TestOwnChecksAreFoundByTheNameTheScanGaveAndNeverForAHoneypot(t *testing.T) {
	names := []string{"smtp", "mysql", "beanstalkd", "adb", "checkmk", "smart-install", "clamav", "ganglia"}
	var services []map[string]any
	for i, n := range names {
		if _, ok := ForService(advisory.Service{Service: n + "?", Proto: "tcp"}); !ok {
			t.Errorf("no check for the guessed name %s?", n)
		}
		services = append(services, map[string]any{"port": 1000 + i, "service": n + "?", "honeypot": "a decoy"})
	}
	raw, _ := json.Marshal(map[string]any{"host": "app.test", "ip": "10.0.0.5", "services": services})
	obs := []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw}}}
	if got := advisory.ServicesAnyVersion(obs); len(got) != 0 {
		t.Errorf("a honeypot's services are read: %+v", got)
	}
}

// Every second request of a check is a read: it names a listing, not a
// credential, a key, a write or a subscription.
func TestSecondRequestsAreReads(t *testing.T) {
	n := 0
	for _, c := range Checks() {
		if c.then == nil {
			if c.Then != "" {
				t.Errorf("%s prints a second request it does not send", c.ID)
			}
			continue
		}
		n++
		req, read := c.then()
		if len(req) == 0 || read == nil || c.Then == "" {
			t.Errorf("%s: second request %q printed %q", c.ID, req, c.Then)
		}
		low := strings.ToLower(string(req))
		for _, bad := range []string{"auth", "set ", "del", "flush", "config", "get ", "scan"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s: the second request holds %q", c.ID, bad)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d checks have a second request, want Redis and Kafka", n)
	}
}

// The reads nuclei's templates make that can do more than read are not
// checks: no Lantronix setup menu, no PJL command to a print port, no ClamAV
// SCAN, and no check sends a command word that changes state.
func TestReadsThatCouldDoMoreThanReadAreNotChecks(t *testing.T) {
	for _, name := range []string{"lantronix", "printer", "pjl", "jetdirect"} {
		if _, ok := ForService(advisory.Service{Service: name, Proto: "tcp"}); ok {
			t.Errorf("%s has a check", name)
		}
	}
	for _, c := range Checks() {
		req, _ := c.prepare(advisory.Service{Host: "127.0.0.1", Port: 1})
		if s := strings.ToUpper(string(req)); strings.Contains(s, "@PJL") || strings.Contains(s, "SCAN") || strings.Contains(s, "SHUTDOWN") {
			t.Errorf("%s sends %q", c.ID, req)
		}
	}
}
