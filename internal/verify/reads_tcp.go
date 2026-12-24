package verify

// The plain reads of -verify over a raw TCP connection that no identification
// of the scan sends: what a service states to a client that has proved
// nothing, read once, as nuclei's network templates and nmap's scripts read
// it. Each reads and never writes: the answer is a listing, a banner or a
// version, and a service that asks for a credential is version-only, with no
// second request. The services the scan names only by the usual port of the
// protocol (Own checks) are read when the scan gave the port that name.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
)

// ownCheck is a Check whose request is its own: fixed bytes that do not
// depend on the service, and a reader of the answer.
func ownCheck(id, service, kind, request, what string, req []byte, parse func(resp []byte, r *Result)) Check {
	return Check{
		ID: id, Service: service, Kind: kind, Request: request, Own: true,
		Precondition: "the service answers " + what + " with no credential sent",
		prepare: fixed(func() []byte { return req }, func(resp []byte, _ advisory.Service, r *Result) {
			parse(resp, r)
		}),
	}
}

// foreign marks an answer that is not the protocol's.
func foreign(r *Result, service string) {
	r.Label = Conditional
	r.Precondition = "the answer is not a " + service + " answer the check can read"
}

// lines of an answer, split at LF with the CR dropped.
func lines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		out = append(out, strings.TrimRight(l, "\r"))
	}
	return out
}

// ---- Redis: INFO keyspace, after INFO server answered ----

var redisDB = lazyre.New(`(?m)^db(\d+):keys=(\d+),expires=(\d+)`)

// maxRedisDBs bounds the databases one answer is read for.
const maxRedisDBs = 64

// readRedisKeyspace reads the answer to INFO keyspace: how many databases
// hold entries and how many entries each has, and never a key or a value,
// which the command does not give.
func readRedisKeyspace(resp []byte, r *Result) bool {
	s := string(resp)
	if !strings.HasPrefix(s, "$") || !strings.Contains(s, "# Keyspace") {
		return false
	}
	dbs := redisDB.FindAllStringSubmatch(s, maxRedisDBs)
	var parts []string
	keys := 0
	for _, m := range dbs {
		k, _ := strconv.Atoi(m[2])
		keys += k
		parts = append(parts, fmt.Sprintf("db%s: %s keys, %s with an expiry", m[1], m[2], m[3]))
	}
	what := "INFO keyspace: no database holds an entry"
	if len(dbs) > 0 {
		what = fmt.Sprintf("INFO keyspace: %d databases hold %d entries (%s)", len(dbs), keys, strings.Join(parts, "; "))
	}
	if r.Version != "" {
		what = "redis_version " + r.Version + "; " + what
	}
	shown(r, what)
	return true
}

// ---- Kafka: the topic names, after ApiVersions answered ----

// kafkaMetadata is a Metadata v0 request with an empty topic list, which asks
// for every topic's name and creates none (a broker creates a topic only for
// a name it is asked for).
func kafkaMetadata() []byte {
	b := make([]byte, 4, 24)
	b = append(b, 0, 3, 0, 0, 0x61, 0x7a, 0x68, 0x72) // api key 3, version 0, correlation id
	b = append(b, 0, 5)
	b = append(b, "azhaq"...)
	b = append(b, 0, 0, 0, 0) // no topic names: all of them
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	return b
}

// maxKafkaTopics bounds the topic names one answer is read for.
const maxKafkaTopics = 1024

// readKafkaTopics reads a Metadata v0 answer: the broker count (never their
// names) and the names of the topics the broker lists, without their
// partitions.
func readKafkaTopics(resp []byte, r *Result) bool {
	d := &wire{b: resp}
	if n := int(d.u32()); d.bad || n < 8 || d.u32() != 0x617a6872 {
		return false
	}
	brokers := int(d.u32())
	if d.bad || brokers < 0 || brokers > 1024 {
		return false
	}
	for i := 0; i < brokers; i++ {
		d.skip(4)
		d.utf(512)
		d.skip(4)
	}
	topics := int(d.u32())
	if d.bad || topics < 0 || topics > 1<<20 {
		return false
	}
	var names []string
	seen := 0
	for seen < topics && !d.bad && len(names) < maxKafkaTopics {
		code := d.u16()
		name := d.utf(249)
		parts := int(d.u32())
		if d.bad || parts < 0 || parts > 1<<16 {
			break
		}
		for j := 0; j < parts && !d.bad; j++ {
			d.skip(2 + 4 + 4)
			d.skip(4 * int(d.u32()))
			d.skip(4 * int(d.u32()))
		}
		if d.bad {
			break
		}
		seen++
		if code == 0 {
			names = append(names, name)
		}
	}
	if seen == 0 && topics > 0 {
		return false
	}
	sort.Strings(names)
	list := "none"
	if len(names) > 0 {
		list = strings.Join(names, ", ")
	}
	cut := ""
	if seen < topics {
		cut = fmt.Sprintf(" (the answer ended after %d of %d topics)", seen, topics)
	}
	r.Kind = KindUnauthenticatedRead
	shown(r, fmt.Sprintf("Metadata: %d brokers, %d topics%s: %s", brokers, len(names), cut, list))
	return true
}

// kafkaTopics gives c, Kafka's ApiVersions, its second request: Metadata.
func kafkaTopics(c Check) Check {
	c.Then = "Metadata v0 with no topic names"
	c.Precondition += "; Metadata, which lists the topic names, is asked only after it did"
	c.then = func() ([]byte, func([]byte, *Result) bool) { return kafkaMetadata(), readKafkaTopics }
	return c
}

// ---- SMTP: the extensions EHLO lists ----

var smtpEHLO = Check{
	ID: "smtp-ehlo", Service: "smtp", Kind: KindUnauthenticatedRead, Wait: true, Own: true,
	Request:      "EHLO azhaq.invalid, after the greeting",
	Precondition: "the service answers EHLO, the greeting of every client, with its list of extensions, with no credential sent",
	prepare: fixed(func() []byte { return []byte("EHLO azhaq.invalid\r\n") }, func(resp []byte, _ advisory.Service, r *Result) {
		ls := lines(resp)
		if len(ls) == 0 || !strings.HasPrefix(ls[0], "220") {
			foreign(r, "SMTP greeting")
			return
		}
		i := 0
		for i < len(ls) && strings.HasPrefix(ls[i], "220") {
			i++
		}
		var ext []string
		code := ""
		for first := true; i < len(ls); i++ {
			l := ls[i]
			if len(l) < 3 {
				continue
			}
			if code == "" {
				code = l[:3]
			}
			if l[:3] != "250" {
				break
			}
			if first { // the server's own name and greeting
				first = false
				continue
			}
			if len(l) > 4 {
				ext = append(ext, l[4:])
			}
		}
		switch code {
		case "250":
			r.Label = Observed
			list := "no extension"
			if len(ext) > 0 {
				list = strings.Join(ext, "; ")
			}
			shown(r, "EHLO answered 250: "+list)
		case "530", "535":
			r.Label = VersionOnly // asks for a credential
		default:
			r.Label = Conditional
			r.Precondition = "the server did not answer EHLO with 250 and its extensions"
			if code != "" {
				r.Precondition += " (it said " + code + ")"
			}
		}
	}),
}

// ---- MySQL and TiDB: the authentication plugin the greeting names ----

// mysqlGreeting reads the greeting the server sends on connect, and sends
// nothing: the version and the name of the authentication plugin the server
// offers (MySQL's connection phase, Initial Handshake Packet, protocol 10).
var mysqlGreeting = Check{
	// Every server sends this to anyone: it opens the protocol and reads no data.
	ID: "mysql-greeting", Service: "mysql", Kind: KindUnauthenticatedHandshake, Wait: true, Own: true,
	Request:      "none: the greeting the server sends on connect",
	Precondition: "the service sends its greeting, which names its authentication plugin, on connect, with nothing sent to it",
	prepare: fixed(func() []byte { return []byte{} }, func(resp []byte, _ advisory.Service, r *Result) {
		if len(resp) > 5 && resp[4] == 0xff { // an error packet instead of a greeting
			r.Label = VersionOnly
			return
		}
		version, plugin, ok := mysqlHandshake(resp)
		if !ok {
			foreign(r, "MySQL greeting")
			return
		}
		r.Label = Observed
		if plugin == "" {
			plugin = "not stated"
		}
		shown(r, fmt.Sprintf("greeting: server version %q, authentication plugin %q", version, plugin))
	}),
}

// ReadsNoData says a stored read's request is the MySQL greeting's: an older
// workspace holds it as an unauthenticated read.
func ReadsNoData(request string) bool { return request == mysqlGreeting.Request }

// mysqlHandshake reads an Initial Handshake Packet of protocol 10: the server
// version, and the plugin name when the server sends one (capability flag
// CLIENT_PLUGIN_AUTH). The challenge bytes are skipped, never kept.
func mysqlHandshake(b []byte) (version, plugin string, ok bool) {
	version, plugin, _, ok = mysqlGreetingFields(b)
	return
}

// mysqlGreetingFields is mysqlHandshake and the capability flags the server
// offers (zero when the packet is cut before them).
func mysqlGreetingFields(b []byte) (version, plugin string, caps uint32, ok bool) {
	if len(b) < 8 || b[3] != 0 || b[4] != 10 {
		return "", "", 0, false
	}
	if n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16; n < 2 || n > len(b)-4 {
		return "", "", 0, false
	}
	p := b[5:]
	end := bytes.IndexByte(p, 0)
	if end < 1 || end > 80 {
		return "", "", 0, false
	}
	for _, c := range p[:end] {
		if c < 0x20 || c >= 0x7f {
			return "", "", 0, false
		}
	}
	version = string(p[:end])
	p = p[end+1:]
	// thread id 4, challenge part 1 8, filler 1, capability flags (low half) 2
	if len(p) < 4+8+1+2 {
		return version, "", 0, true
	}
	p = p[4+8+1:]
	caps = uint32(binary.LittleEndian.Uint16(p))
	p = p[2:]
	// charset 1, status 2, capability flags (high half) 2, challenge length 1, 10 reserved
	if len(p) < 1+2+2+1+10 {
		return version, "", caps, true
	}
	caps |= uint32(binary.LittleEndian.Uint16(p[3:])) << 16
	// CLIENT_PLUGIN_AUTH is bit 19 of the flags: bit 3 of the high half.
	if caps&mysqlPluginAuth == 0 {
		return version, "", caps, true
	}
	n := int(p[5])
	p = p[1+2+2+1+10:]
	skip := max(13, n-8)
	if len(p) < skip {
		return version, "", caps, true
	}
	p = p[skip:]
	if i := bytes.IndexByte(p, 0); i > 0 && i <= 64 {
		for _, c := range p[:i] {
			if c < 0x20 || c >= 0x7f {
				return version, "", caps, true
			}
		}
		plugin = string(p[:i])
	} else if len(p) > 0 && len(p) <= 64 {
		// The plugin name's NUL may be cut off with the packet.
		plugin = strings.TrimRight(string(p), "\x00")
	}
	return version, plugin, caps, true
}

// MySQL capability flags (connection phase) the empty-user login uses.
const (
	mysqlProtocol41      = 1 << 9
	mysqlSecureConn      = 1 << 15
	mysqlPluginAuth      = 1 << 19
	mysqlLongPassword    = 1 << 0
	mysqlDefaultCapFlags = mysqlLongPassword | mysqlProtocol41 | mysqlSecureConn | mysqlPluginAuth
)

// ---- Beanstalkd: stats ----

var beanstalkKeys = []string{"version", "current-jobs-ready", "current-jobs-reserved", "current-jobs-delayed", "current-jobs-buried", "current-tubes", "current-connections", "total-jobs"}

var beanstalkdStats = ownCheck("beanstalkd-stats", "beanstalkd", KindUnauthenticatedRead,
	"stats", "stats, which lists the server's counters and no job", []byte("stats\r\n"),
	func(resp []byte, r *Result) {
		ls := lines(resp)
		if len(ls) < 3 || !strings.HasPrefix(ls[0], "OK ") || ls[1] != "---" {
			foreign(r, "beanstalkd stats")
			return
		}
		kv := map[string]string{}
		for _, l := range ls[2:] {
			if k, v, ok := strings.Cut(l, ": "); ok {
				kv[k] = strings.Trim(v, `"`)
			}
		}
		if _, ok := kv["cmd-peek"]; !ok && kv["current-jobs-ready"] == "" {
			foreign(r, "beanstalkd stats")
			return
		}
		var parts []string
		for _, k := range beanstalkKeys {
			if v, ok := kv[k]; ok {
				parts = append(parts, k+" "+v)
			}
		}
		r.Label = Observed
		r.Version = kv["version"]
		shown(r, "stats: "+strings.Join(parts, "; "))
	})

// ---- Android Debug Bridge: the CNXN banner ----

// adbConnect is the CONNECT message of the ADB protocol (version 0x01000001,
// maximum data 1 MiB) with the host banner the adb client sends, and nothing
// after it: no shell is opened and no command is sent.
var adbConnect = ownCheck("adb-connect", "adb", KindUnauthenticatedRead,
	"the ADB CNXN message with the host banner, nothing after it",
	"the CNXN message, the first of every adb client, with the device banner", adbConnectMessage(),
	func(resp []byte, r *Result) {
		if len(resp) < 24 {
			foreign(r, "ADB")
			return
		}
		cmd, n, magic := binary.LittleEndian.Uint32(resp), int(binary.LittleEndian.Uint32(resp[12:])), binary.LittleEndian.Uint32(resp[20:])
		if magic != cmd^0xffffffff || n < 0 || n > 4096 || len(resp) < 24+n {
			foreign(r, "ADB")
			return
		}
		switch cmd {
		case adbCNXN:
			banner := string(resp[24 : 24+n])
			kind, props, ok := strings.Cut(strings.TrimRight(banner, "\x00"), "::")
			if !ok || kind == "" {
				foreign(r, "ADB")
				return
			}
			var parts []string
			features := 0
			for _, kv := range strings.Split(props, ";") {
				k, v, _ := strings.Cut(kv, "=")
				if k == "features" {
					features = len(strings.Split(v, ","))
				} else if k != "" {
					parts = append(parts, kv)
				}
			}
			s := "CNXN: " + kind
			if len(parts) > 0 {
				s += ", " + strings.Join(parts, "; ")
			}
			if features > 0 {
				s += fmt.Sprintf("; %d features", features)
			}
			r.Label = Observed
			shown(r, s)
		case adbAUTH, adbSTLS: // the device asks for a key, or for TLS
			r.Label = VersionOnly
		default:
			foreign(r, "ADB")
		}
	})

// The ADB commands (system/adb/protocol.txt): four ASCII letters, read as a
// little-endian integer.
const (
	adbCNXN = 0x4e584e43
	adbAUTH = 0x48545541
	adbSTLS = 0x534c5453
)

// adbBanner is the host banner of the adb client's CNXN.
const adbBanner = "host::features=shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir,apex,abb,fixed_push_symlink_timestamp,abb_exec,remount_shell,track_app,sendrecv_v2,sendrecv_v2_brotli,sendrecv_v2_lz4,sendrecv_v2_zstd,sendrecv_v2_dry_run_send,openscreen_mdns"

func adbConnectMessage() []byte {
	sum := uint32(0)
	for _, c := range []byte(adbBanner) {
		sum += uint32(c)
	}
	b := binary.LittleEndian.AppendUint32(nil, adbCNXN)
	b = binary.LittleEndian.AppendUint32(b, 0x01000001)
	b = binary.LittleEndian.AppendUint32(b, 0x00100000)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(adbBanner)))
	b = binary.LittleEndian.AppendUint32(b, sum)
	b = binary.LittleEndian.AppendUint32(b, adbCNXN^0xffffffff)
	return append(b, adbBanner...)
}

// ---- Checkmk agent: the first lines of its output ----

var checkmkAgent = ownCheck("checkmk-agent", "checkmk", KindUnauthenticatedRead,
	"a line feed", "a line feed with the agent's output, whose first lines name its version and operating system", []byte("\n"),
	func(resp []byte, r *Result) {
		s := string(resp)
		if !strings.HasPrefix(s, "<<<check_mk>>>") {
			foreign(r, "Checkmk agent")
			return
		}
		var version, os string
		sections := 0
		for _, l := range lines(resp) {
			switch {
			case strings.HasPrefix(l, "Version:"):
				version = strings.TrimSpace(strings.TrimPrefix(l, "Version:"))
			case strings.HasPrefix(l, "AgentOS:"):
				os = strings.TrimSpace(strings.TrimPrefix(l, "AgentOS:"))
			case strings.HasPrefix(l, "<<<") && strings.HasSuffix(l, ">>>"):
				sections++
			}
		}
		if version == "" && os == "" {
			foreign(r, "Checkmk agent")
			return
		}
		r.Label, r.Version = Observed, version
		shown(r, fmt.Sprintf("<<<check_mk>>>: Version %s; AgentOS %s; %d sections follow", version, os, sections-1))
	})

// ---- Cisco Smart Install: the hello ----

// smartInstallHello is the 24-byte message nuclei's template sends to port
// 4786, one request, and the 24 bytes it matches as the answer. It carries no
// file name and no configuration, and nothing follows it.
var (
	smartInstallRequest = []byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0}
	smartInstallAnswer  = []byte{0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0}
)

var smartInstallHello = ownCheck("smart-install-hello", "smart-install", KindUnauthenticatedHandshake,
	"the 24-byte Smart Install detection message, nothing after it",
	"the Smart Install detection message, which a device with the feature on answers with a fixed 24 bytes", smartInstallRequest,
	func(resp []byte, r *Result) {
		if !bytes.Equal(resp, smartInstallAnswer) {
			foreign(r, "Smart Install")
			return
		}
		r.Label = Observed
		shown(r, "the detection message was answered with the fixed 24 bytes of a Smart Install device")
	})

// ---- ClamAV: the version ----

var clamavVersionRe = lazyre.New(`^ClamAV (\d[\w.\-]*)(?:/(\d+)/(.*))?$`)

var clamavVersion = ownCheck("clamav-version", "clamav", KindUnauthenticatedRead,
	"VERSION", "VERSION, a command that gives the daemon's version and the date of its signatures", []byte("VERSION\n"),
	func(resp []byte, r *Result) {
		line := strings.TrimSpace(strings.SplitN(string(resp), "\n", 2)[0])
		m := clamavVersionRe.FindStringSubmatch(line)
		if m == nil {
			foreign(r, "ClamAV")
			return
		}
		r.Label, r.Version = Observed, m[1]
		shown(r, strings.Join(strings.Fields(line), " "))
	})

// ---- Ganglia: the XML its daemon sends ----

var (
	gangliaRoot    = lazyre.New(`<GANGLIA_XML\s+VERSION="([^"]{1,32})"\s+SOURCE="([^"]{1,32})"`)
	gangliaCluster = lazyre.New(`<(?:CLUSTER|GRID)\s+NAME="([^"]{1,64})"`)
)

var gangliaXML = ownCheck("ganglia-xml", "ganglia", KindUnauthenticatedRead,
	"a line feed", "a line feed with the XML of the cluster's state, whose root names the Ganglia version", []byte("\r\n"),
	func(resp []byte, r *Result) {
		s := string(resp)
		m := gangliaRoot.FindStringSubmatch(s)
		if m == nil || !strings.Contains(s, "GANGLIA_XML") {
			foreign(r, "Ganglia")
			return
		}
		r.Label, r.Version = Observed, m[1]
		what := fmt.Sprintf("GANGLIA_XML version %s, source %s", m[1], m[2])
		if c := gangliaCluster.FindStringSubmatch(s); c != nil {
			what += fmt.Sprintf("; %q", c[1])
		}
		shown(r, what)
	})
