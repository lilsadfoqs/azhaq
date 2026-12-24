// Package verify turns what a service already exposes into labelled
// results. Behind -verify, each enumerated check sends only what a
// client with no credentials would send to read information the
// service already gives anyone: a protocol info or hello command, or
// the one benign read an advisory names. Never a payload, never a
// write or state-changing command, never a credential or a guessed
// password, never a request that tries to trigger a flaw.
//
// A result has one of two kinds. unauthenticated-read: the answer holds
// state or information the service exposes to anyone. unauthenticated-
// handshake: the service answers its protocol's opening with no
// credential, and the answer reads no data. Each check names its own.
//
// Every result is labelled exactly one of proved, observed, handshake,
// version-read, version-only or conditional, and carries the exact request
// sent and an excerpt of the response as its evidence:
//
//   - proved: a sign-in with a published default worked and its two controls
//     did not; the proof holds them. Only a result compared with a control is
//     proved, and it names what was compared, never exploitability, which is
//     not tested.
//   - observed: one answer shows the thing named (a read with no credential,
//     an accepted sign-in with nothing to compare it with).
//   - handshake: the answer of a check of kind unauthenticated-handshake:
//     the service opened its protocol with no credential and no data was
//     read. It is never observed, which is a read.
//   - version-read: a service stated a version inside an advisory's range
//     and the advisory names no other precondition. The read only re-stated
//     the version; whether the flaw is there or can be reached is not shown.
//   - version-only: only the product and version identification stands
//     (the service asked for authentication, or no confirmation read
//     settled more); no unauthenticated read is claimed. A refusal that
//     leaves no version is not a result: it is declined and counted apart.
//   - conditional: the result depends on a precondition the read did
//     not show, which the result names.
package verify

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/internal/productname"
	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// Labels of a verification result.
const (
	Proved      = "proved"
	Observed    = "observed"
	Handshake   = "handshake"
	VersionRead = advisory.WordVersionRead
	VersionOnly = advisory.WordVersionOnly
	Conditional = "conditional"
	Named       = advisory.WordNamed // an identification with no advisory matched
)

// Kinds of result.
const (
	// KindUnauthenticatedRead: the answer holds state or information the
	// service exposes to anyone (a data store's INFO, a root DSE, a version).
	KindUnauthenticatedRead = "unauthenticated-read"
	// KindUnauthenticatedHandshake: the service answers its protocol's
	// opening with no credential; the answer reads no data.
	KindUnauthenticatedHandshake = "unauthenticated-handshake"
	KindAdvisoryPrecond          = "advisory-precondition"
)

// Result is one labelled verification result, stored as one
// observation and printed as one row.
type Result struct {
	Kind         string `json:"kind"`
	Label        string `json:"label"` // proved, observed, handshake, version-read, version-only or conditional
	Severity     string `json:"severity"`
	Host         string `json:"host"`
	Port         int    `json:"port,omitempty"`
	Target       string `json:"target"`
	URL          string `json:"url,omitempty"`
	Service      string `json:"service,omitempty"`
	Product      string `json:"product,omitempty"`
	Version      string `json:"version,omitempty"`
	AdvisoryID   string `json:"advisory_id,omitempty"`
	AdvisoryURL  string `json:"advisory_url,omitempty"`
	Precondition string `json:"precondition,omitempty"`
	Request      string `json:"request"`
	Evidence     string `json:"evidence"`
	// Declined: the service refused the read and nothing was identified, so
	// there is no result row; the run counts it apart.
	Declined bool   `json:"declined,omitempty"`
	Command  string `json:"command,omitempty"`
	// Proof is what was sent and what came back, bounded, with the command
	// that shows it without azhaq. A result stored before it existed has none.
	Proof *proof.Proof `json:"proof,omitempty"`
	// VersionRange is a range the answer allows, inferred and never matched
	// against advisories; VersionBasis is the evidence it came from.
	VersionRange string `json:"version_range,omitempty"`
	VersionBasis string `json:"version_range_basis,omitempty"`
	// Names are the host strings whose own scan row named this service and
	// product and agreed on the version (a name, its address): the one read
	// stands for each of them. Host is the first.
	Names []string `json:"names,omitempty"`
}

// Line is the result as one line of text output.
func (r Result) Line() string {
	s := fmt.Sprintf("verify: %s %s on %s", r.Label, r.Kind, r.Target)
	if r.Label == Handshake {
		s = fmt.Sprintf("verify: handshake on %s", r.Target) // the kind says no more
	}
	if r.Product != "" {
		s += " (" + r.Product
		if r.Version != "" {
			s += " " + r.Version
		}
		s += ")"
	}
	if r.VersionRange != "" {
		s += " [version range " + r.VersionRange + ", inferred]"
	}
	if r.AdvisoryID != "" {
		s += " — " + r.AdvisoryID
	}
	if r.Precondition != "" {
		s += "; precondition: " + r.Precondition
	}
	s += "; request: " + r.Request + "; evidence: " + r.Evidence
	return s
}

// Check is one enumerated verification: the exact request it sends
// and the precondition it prints in plan and in the docs. Only the
// checks listed by Checks exist; there is no way to name another
// request.
type Check struct {
	ID           string `json:"id"`
	Service      string `json:"service"`
	Request      string `json:"request"` // as printed: the exact bytes, escapes shown
	Precondition string `json:"precondition"`

	// Kind is the kind of a result of this check: a read when the answer
	// holds what the service exposes, a handshake when it only opens the
	// protocol.
	Kind string `json:"kind"`

	// Then, when set, is the second request of the check, printed as it is
	// sent: it goes on the same connection and only when the first answer was
	// read, so a service that asked for a credential gets no second one.
	Then string `json:"then,omitempty"`

	// Wait says the service speaks first: its greeting is read before the
	// request, and a check with no request reads the greeting alone.
	Wait bool `json:"wait,omitempty"`

	// Own says the request is the check's own: the scan sends none to this
	// service, which it names from its greeting or by the port's number.
	Own bool `json:"own,omitempty"`

	// prepare is the request for svc and the reader of its answer.
	prepare func(svc advisory.Service) (req []byte, parse func(resp []byte, r *Result))

	// then is the second request and the reader of its answer; the reader
	// says whether the answer was one it could read, and when it was not the
	// result stays what the first answer made it.
	then func() (req []byte, read func(resp []byte, r *Result) bool)
}

// Checks lists every verification, in the order they run.
func Checks() []Check { return append([]Check(nil), checks...) }

// fixed is a prepare for a check whose request does not depend on the
// service.
func fixed(req func() []byte, parse func(resp []byte, svc advisory.Service, r *Result)) func(advisory.Service) ([]byte, func([]byte, *Result)) {
	return func(svc advisory.Service) ([]byte, func([]byte, *Result)) {
		return req(), func(resp []byte, r *Result) { parse(resp, svc, r) }
	}
}

var checks = []Check{
	{
		ID: "redis-info", Service: "redis", Kind: KindUnauthenticatedRead, Request: "INFO server",
		Then:         "INFO keyspace",
		Precondition: "the service answers INFO server, a read of what it already exposes, with no credential sent; INFO keyspace, which gives the databases and their entry counts and never a key or a value, is asked only after it did",
		prepare:      fixed(func() []byte { return []byte("INFO server\r\n") }, parseRedis),
		then:         func() ([]byte, func([]byte, *Result) bool) { return []byte("INFO keyspace\r\n"), readRedisKeyspace },
	},
	{
		ID: "mongodb-isMaster", Service: "mongodb", Kind: KindUnauthenticatedRead, Request: "isMaster (OP_MSG, $db admin)",
		Precondition: "the service answers isMaster, its hello, with no credential sent",
		prepare:      fixed(func() []byte { return mongoCommand("isMaster") }, parseMongo),
	},
	{
		ID: "memcached-version", Service: "memcached", Kind: KindUnauthenticatedRead, Request: "version",
		Precondition: "the service answers version, a read of what it already exposes, with no credential sent",
		prepare:      fixed(func() []byte { return []byte("version\r\n") }, parseMemcached),
	},
	probeCheck("zookeeper-srvr", "zookeeper", KindUnauthenticatedRead, "srvr (the four-letter command)", "its own state command srvr", nil),
	probeCheck("postgresql-startup", "postgresql", KindUnauthenticatedHandshake, "a StartupMessage of protocol version 1.0 with no user", "a startup message of a protocol version that does not exist, whose error names the versions it speaks", nil),
	kafkaTopics(probeCheck("kafka-apiversions", "kafka", KindUnauthenticatedHandshake, "ApiVersions v0", "ApiVersions, the first request of every client", nil)),
	probeCheck("mssql-prelogin", "mssql", KindUnauthenticatedHandshake, "a TDS PRELOGIN", "a TDS prelogin, the first packet of every client, whose answer holds the version", nil),
	probeCheck("cassandra-options", "cassandra", KindUnauthenticatedHandshake, "an OPTIONS frame (CQL native protocol v4)", "OPTIONS, which lists what the server supports", nil),
	probeCheck("oracle-tns-ping", "oracle-tns", KindUnauthenticatedHandshake, "a TNS Connect with (COMMAND=ping)", "the listener ping tnsping sends, whose answer holds the version", nil),
	probeCheck("ldap-rootdse", "ldap", KindUnauthenticatedRead, "an anonymous search of the root DSE, no bind", "an anonymous search of the root DSE, which RFC 4512 has every server answer", nil),
	dnsRefusal(probeCheck("dns-version-bind", "dns", KindUnauthenticatedRead, "version.bind CHAOS TXT, length-prefixed over TCP", "a CHAOS TXT query for version.bind", nil)),
	probeCheck("rtsp-options", "rtsp", KindUnauthenticatedHandshake, "OPTIONS * RTSP/1.0", "OPTIONS, which lists the methods it supports", refusedStatus),
	probeCheck("sip-options", "sip", KindUnauthenticatedHandshake, "an OPTIONS request over TCP", "OPTIONS, which a SIP server answers with what it supports", refusedStatus),
	probeCheck("socks5-methods", "socks5", KindUnauthenticatedHandshake, "the method selection: version 5, one method, no authentication", "the method selection, which names the method it accepts", refusedSocks),
	probeCheck("smb-negotiate", "smb", KindUnauthenticatedHandshake, "an SMB2 NEGOTIATE, no session", "a NEGOTIATE, which lists the dialect and the signing it requires", nil),
	probeCheck("netbios-ssn-request", "netbios-ssn", KindUnauthenticatedHandshake, "a NetBIOS session request to *SMBSERVER", "a session request, which the service answers positively or not", nil),
	probeCheck("rdp-x224", "rdp", KindUnauthenticatedHandshake, "an X.224 connection request with a negotiation request", "the X.224 connection request, which names the protocol it selects", nil),
	probeCheck("x11-setup", "x11", KindUnauthenticatedHandshake, "a connection setup with no authorization", "a connection setup, which an X server answers with its vendor and release, or with a refusal", refusedX11),
	withRead(probeCheck("jdwp-version", "jdwp", KindUnauthenticatedHandshake, "JDWP-Handshake, then VirtualMachine.Version (command set 1, command 1)", "the handshake, which a debug port answers with itself, and VirtualMachine.Version, a read of the VM description and version", nil),
		jdwpVersionRequest, jdwpHead, readJDWPVersion),
	withRead(probeCheck("java-rmi-list", "java-rmi", KindUnauthenticatedHandshake, "the stream header JRMI, version 2, StreamProtocol, then the registry's list() call (Call, ObjID 0, operation 1)", "the stream header, which a registry acknowledges, and list(), the names bound in the registry", nil),
		rmiListCall, rmiHead, readRMINames),
	probeCheck("elasticsearch-transport-ping", "elasticsearch-transport", KindUnauthenticatedHandshake, "the keep-alive ping (ES and a length of -1)", "the keep-alive ping, which a node of 7.x or later returns", nil),
	probeCheck("afp-getstatus", "afp", KindUnauthenticatedRead, "a DSI GetStatus, no login", "DSIGetStatus, which an AFP server answers before any login", nil),
	probeCheck("minecraft-status", "minecraft", KindUnauthenticatedRead, "a handshake and a status request (Server List Ping)", "the status request every game client sends to list a server", nil),
	probeCheck("mqtt-connect", "mqtt", KindUnauthenticatedHandshake, "a CONNECT without user name or password", "a CONNECT, which the broker accepts or refuses in its CONNACK", refusedMQTT),
	probeCheck("amqp-header", "amqp", KindUnauthenticatedHandshake, "the protocol header AMQP 0-9-1", "the protocol header, which a broker answers with its Connection.Start", nil),
	probeCheck("stomp-connect", "stomp", KindUnauthenticatedHandshake, "a CONNECT frame without credentials", "a CONNECT, which the broker accepts or refuses", refusedSTOMP),
	probeCheck("xmpp-stream", "xmpp", KindUnauthenticatedHandshake, "the opening of a stream", "the opening of a stream, which a server answers with its own", nil),
	smtpEHLO, mysqlGreeting, beanstalkdStats, adbConnect, checkmkAgent, smartInstallHello, clamavVersion, gangliaXML,
}

// probeCheck is a check whose request and reader are the identification's
// own for the protocol (portscan.ProbeFor): it sends nothing the scan does
// not already send to a port that waits. refused says an answer is the
// service asking for a credential, which stands as version-only.
func probeCheck(id, service, kind, request, what string, refused func(resp []byte) bool) Check {
	return Check{
		ID: id, Service: service, Kind: kind, Request: request,
		Precondition: "the service answers " + what + " with no credential sent",
		prepare: func(svc advisory.Service) ([]byte, func([]byte, *Result)) {
			host := firstNonEmpty(svc.Host, svc.IP)
			pr, ok := portscan.ProbeFor(service, host, svc.Port)
			if !ok {
				return nil, nil
			}
			return pr.Request, func(resp []byte, r *Result) {
				a, ok := pr.Read(resp)
				switch {
				case !ok:
					r.Label = Conditional
					r.Precondition = "the answer is not a " + service + " answer the check can read"
				case refused != nil && refused(resp):
					r.Label = VersionOnly
				default:
					r.Label = Observed
					if svc.Product == "" && a.Product != "" {
						r.Product = a.Product
					}
					if a.Version != "" {
						r.Version = a.Version
					}
					r.VersionRange, r.VersionBasis = a.VersionRange, a.VersionBasis
				}
			}
		},
	}
}

// dnsRcodes name the rcodes (RFC 1035, 2136) a refusal shows.
var dnsRcodes = map[byte]string{1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

// dnsRefusal reads a DNS answer that says no (the evidence is the rcode, not
// the reply's bytes): an error rcode, or NOERROR with no answer record, is a
// server declining to state a version, which Execute counts as declined.
func dnsRefusal(c Check) Check {
	inner := c.prepare
	c.prepare = func(svc advisory.Service) ([]byte, func([]byte, *Result)) {
		req, parse := inner(svc)
		if req == nil {
			return nil, nil
		}
		return req, func(resp []byte, r *Result) {
			// resp is the TCP frame: a length, then the 12-byte header.
			if len(resp) >= 14 && int(binary.BigEndian.Uint16(resp)) == len(resp)-2 && resp[4]&0x80 != 0 {
				rc := resp[5] & 0x0f
				switch {
				case rc != 0:
					name, ok := dnsRcodes[rc]
					if !ok {
						name = fmt.Sprint(rc)
					}
					r.Label, r.Evidence = VersionOnly, "rcode "+name
					return
				case binary.BigEndian.Uint16(resp[8:]) == 0:
					r.Label, r.Evidence = VersionOnly, "rcode NOERROR, no TXT answer"
					return
				}
			}
			parse(resp, r)
		}
	}
	return c
}

// refusedStatus: an RTSP or SIP status line that asks for a credential.
func refusedStatus(resp []byte) bool {
	f := strings.Fields(string(resp))
	return len(f) > 1 && (f[1] == "401" || f[1] == "403" || f[1] == "407")
}

func refusedSocks(resp []byte) bool { return len(resp) == 2 && resp[1] == 0xff }

func refusedMQTT(resp []byte) bool { return len(resp) >= 4 && resp[3] != 0 }

func refusedSTOMP(resp []byte) bool { return bytes.HasPrefix(resp, []byte("ERROR")) }

// refusedX11: a setup the server refused (0) or wants authorization for (2).
func refusedX11(resp []byte) bool { return len(resp) > 0 && resp[0] != 1 }

// byService maps the name a scan gives a service to its check.
var byService = func() map[string]int {
	m := map[string]int{}
	for i, c := range checks {
		m[c.Service] = i
	}
	m["mongo"] = m["mongodb"]
	return m
}()

// ForService is the check for a confirmed TCP service, by the service or
// product the scan named. A service seen over UDP has none: the scan's own
// datagram is its read.
func ForService(svc advisory.Service) (Check, bool) {
	if svc.Proto == "udp" {
		return Check{}, false
	}
	name := strings.ToLower(strings.TrimSuffix(firstNonEmpty(svc.Service, svc.Product), "?"))
	if i, ok := byService[name]; ok {
		return checks[i], true
	}
	return Check{}, false
}

// NoCheck lists every TCP service a scan names that has no check, with the
// reason it has none. Every service the scan names is in Checks or here
// (a test holds that), so no service is left out unsaid.
var NoCheck = map[string]string{
	"ssh":         "states its software and version in its first line, which the scan reads: there is no further no-credential read",
	"ftp":         "states its software in its greeting, which the scan reads; SYST and FEAT are asked only by -detect all, where the greeting names no product",
	"ftp-or-smtp": "only a 220 greeting that names neither: there is nothing to read that the greeting did not say",
	"pop3":        "states its software in its greeting, which the scan reads",
	"imap":        "states its software in its greeting, which the scan reads",
	"telnet":      "opens with its option negotiation, which the scan reads; the next thing it wants is a login",
	"vnc":         "states its protocol version in its first line, which the scan reads; the next message is a security handshake",
	"irc":         "opens with its notice, which the scan reads; its version is read after a registration with a nick",
	"nntp":        "states its software in its greeting, which the scan reads",
	"sieve":       "sends its capability list, with its implementation, on connect, which the scan reads",
	"icy":         "states its server in its first line, which the scan reads",
	"nping-echo":  "opens with its binary handshake, which the scan reads; the next message is a client handshake that starts an echo session",
	"kerberos":    "the only request without a credential is an AS-REQ that names an account, which asks the KDC about a principal; it states no version",
	"finger":      "its only request lists a user or the logged-in users, data of the host rather than a version or info of the service",
	"gopher":      "its only request lists the menu it serves, its content rather than a version or info of the service",
	"weblogic-t3": "states its version in the answer to the T3 hello, which the scan reads; every other T3 message is a request to a server's services",
	"iiop":        "the scan's LocateRequest says only that a GIOP server is there; every other message is a call on an object",
	"rocketmq":    "the scan's runtime-info request states the version where a broker answers it; the other requests list topics, register clients or publish",
	"dubbo":       "its heartbeat names the protocol and nothing more; every other message invokes a service, as the telnet commands on the same port do",
	"clickhouse":  "the first message of its native protocol carries a user name and a password, which is a sign-in; the scan names it from the text its native port answers to an HTTP request",
	"riak":        "the scan's ping and server-info request state the node and the version; every other request reads or writes data",
	"hadoop-ipc":  "the text its port answers to an HTTP request, or its version mismatch, is all it says without a call; every call is an RPC to a service of the cluster",
	"rsync":       "states its protocol version in its greeting, which the scan reads; the next message is the client's module request, which names a module",
	"bgp":         "states its message (an OPEN, or a NOTIFICATION to a peer it is not configured for) on its own, which the scan reads; the only request is an OPEN, which is a peering attempt",
	"ajp13":       "answers the scan's CPing with a CPong, which says the connector is there and nothing more; every other packet is a request to a servlet container",
	"epmd":        "the scan's NAMES_REQ already lists the nodes registered; every other request registers, kills or asks about a node",
	"ipp":         "the scan's own GET / already reads its Server header; an IPP operation is a POST that asks the printer or CUPS for its attributes or a job",
	"printer":     "the scan's short queue state of the default queue is its read; the other commands print, remove or list jobs",
	"ident":       "the scan's own query for its connection's port pair is its read; any other query asks for the owner of another connection",
	"pptp":        "the scan's Start-Control-Connection-Request is its read, and states the vendor and firmware; the next message sets up a call",
	"login":       "says nothing until a client sends user names, which is a sign-in attempt; the scan names it only from an error line it sends unasked",
	"shell":       "says nothing until a client sends user names and a command, which is a sign-in attempt; the scan names it only from an error line it sends unasked",
	"rpcbind":     "the scan's DUMP already lists every program registered with its versions and ports; the other procedures look up a port or call a program through the portmapper",
	"nfs":         "the scan's NULL call, which does nothing, is its read and states no version; every other procedure reads or writes files",
	"mountd":      "named from the portmapper's dump of the same address, which lists its port; the scan sends it nothing, and MNT mounts a share and EXPORT lists its paths, which the scan does not ask",
	"msrpc":       "the scan's bind to the endpoint mapper is its read; ept_lookup lists the RPC endpoints of the host, which are data of the host rather than a version of the service",
	"iscsi":       "answers only a login, which the scan has sent once with no authentication and without leaving the security phase; the next PDU would open a session or ask for targets",
	"ndmp":        "sends its connection status, with the protocol version, on connect, which the scan reads; the next message is a connect to open a backup session",
	"http":        "the scan's own HEAD and GET already read its Server header and page; a version or info path belongs to a product, not to the protocol",
	"https":       "the scan's own HEAD and GET already read its Server header and page; a version or info path belongs to a product, not to the protocol",
	"tls":         "a handshake is the whole of what a client with no credentials says, and the scan reads its version, suite and certificate",
	"tcpwrapped":  "closes the connection without a word: it answers nothing to read",
}

// DialFunc opens one connection to a service. The caller holds it to
// the scope, the request budget, the pace and the ledger (in the CLI
// it is egress, with the collector azhaq-verify); this package dials
// nothing on its own authority.
type DialFunc func(ctx context.Context, host, ip string, port int) (net.Conn, error)

// ErrNoAnswer is what a read's error is when the service took the connection
// and said nothing (no greeting, an empty answer): the read may be asked again,
// where a refusal or a stop is the answer.
var ErrNoAnswer = errors.New("no answer")

type noAnswerError struct{ msg string }

func (e *noAnswerError) Error() string        { return e.msg }
func (e *noAnswerError) Is(target error) bool { return target == ErrNoAnswer }

// Execute makes the check's one read of svc and labels the answer.
// An error is a read that got no answer at all (a refusal, a timeout):
// the caller counts it as a degraded result, as a confirmation read
// that fails is counted. A silent service gives an error that is ErrNoAnswer.
func (c Check) Execute(ctx context.Context, svc advisory.Service, dial DialFunc) (Result, error) {
	host := firstNonEmpty(svc.Host, svc.IP)
	r := Result{
		Kind: c.Kind, Host: host, Port: svc.Port,
		Target: svc.Target(), Service: strings.TrimSuffix(svc.Service, "?"),
		Product: firstNonEmpty(svc.Product, c.Service), Version: svc.Version, Request: c.Request,
		Precondition: c.Precondition,
	}
	if dial == nil {
		return r, fmt.Errorf("verification of %s has no dialer: ask egress for one", r.Target)
	}
	req, parse := c.prepare(svc)
	if req == nil {
		return r, fmt.Errorf("check %s has no request for %s", c.ID, r.Target)
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dial(dctx, host, svc.IP, svc.Port)
	if err != nil {
		return r, err
	}
	defer conn.Close() //nolint:errcheck // Best-effort resource teardown.
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if l, ok := conn.(interface{ Label(proto string) }); ok {
		l.Label(c.Service) // the ledger's probe line names the protocol
	}
	var greeting []byte
	if c.Wait {
		if greeting = readAnswer(conn); len(greeting) == 0 {
			return r, &noAnswerError{"no greeting from " + r.Target}
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if len(req) > 0 {
		if _, err := conn.Write(req); err != nil {
			return r, err
		}
	}
	answer := greeting
	if len(req) > 0 || !c.Wait {
		answer = append(answer, readAnswer(conn)...)
	}
	if len(answer) == 0 {
		return r, &noAnswerError{"no answer from " + r.Target}
	}
	r.Evidence = excerpt(answer)
	if r.Evidence == "" { // only whitespace: its first bytes
		r.Evidence = "(binary) " + hex.EncodeToString(answer[:min(len(answer), 24)])
	}
	r.Proof = &proof.Proof{
		ObservedAt: time.Now().UTC().Format(time.RFC3339), Method: c.Request, Target: r.Target,
		RequestBytes: proof.EscapeBytes(req), Excerpt: proof.Printable(answer, proof.MaxExcerpt),
		ExcerptPart: "response", ExcerptOffset: proof.Offset(0), How: "azhaq-verify", Reproduce: proof.NC(host, svc.Port, req),
	}
	if svc.TLS {
		r.Proof.Reproduce = proof.OpenSSL(host, svc.Port, req)
	}
	parse(answer, &r)
	if r.Label == Observed && c.then != nil {
		c.second(conn, host, svc, req, &r)
	}
	if r.Label == Observed && r.Kind == KindUnauthenticatedHandshake {
		// An opening that read no data is not a read.
		r.Label = Handshake
	}
	if r.Label == VersionOnly && r.Version == "" {
		// A refusal that names no version identifies nothing.
		r.Label, r.Declined = "", true
		return r, nil
	}
	r.Severity = severityOf(r)
	return r, nil
}

// second sends the check's second request on the connection of the first,
// whose answer was read, and reads what it answers. The result names the
// second request only when its answer was read: Request is what the evidence
// comes from.
func (c Check) second(conn net.Conn, host string, svc advisory.Service, first []byte, r *Result) {
	req, read := c.then()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(req); err != nil {
		return
	}
	resp := readAnswer(conn)
	if len(resp) == 0 || !read(resp, r) {
		return
	}
	r.Request = c.Request + ", then " + c.Then
	if r.Proof != nil {
		both := append(append([]byte(nil), first...), req...)
		r.Proof.Method, r.Proof.RequestBytes = r.Request, proof.EscapeBytes(both)
		r.Proof.Reproduce = proof.NC(host, svc.Port, both)
		if svc.TLS {
			r.Proof.Reproduce = proof.OpenSSL(host, svc.Port, both)
		}
	}
}

// readAnswer reads one answer: until the first pause after bytes, the end of
// the connection or 64 KiB.
func readAnswer(conn net.Conn) []byte {
	var buf bytes.Buffer
	tmp := make([]byte, 4096)
	for buf.Len() < 64<<10 {
		n, err := conn.Read(tmp)
		buf.Write(tmp[:n])
		if err != nil || n == 0 {
			break
		}
		// One answer is enough: stop at the first pause after bytes.
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	}
	return buf.Bytes()
}

func parseRedis(resp []byte, svc advisory.Service, r *Result) {
	s := string(resp)
	switch {
	case strings.HasPrefix(s, "-NOAUTH") || strings.HasPrefix(s, "-DENIED") || strings.Contains(s, "Authentication required"):
		// The service asks for a credential azhaq does not have and
		// does not guess: only the identification stands.
		r.Label = VersionOnly
		if v := redisVersion(s); v != "" {
			r.Version = v
		}
	case strings.HasPrefix(s, "$") || strings.HasPrefix(s, "+"):
		if v := redisVersion(s); v != "" || strings.Contains(s, "# Server") || strings.Contains(s, "redis_version:") {
			r.Label = Observed
			if v := redisVersion(s); v != "" {
				r.Version = v
			}
			return
		}
		r.Label = Conditional
		r.Precondition = "the answer names no version or server section the check can read"
	default:
		r.Label = Conditional
		r.Precondition = "the answer is not a Redis INFO answer the check can read"
	}
}

var redisVersionRe = lazyre.New(`(?m)^redis_version:(\S+)`)

func redisVersion(s string) string {
	if m := redisVersionRe.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func parseMongo(resp []byte, svc advisory.Service, r *Result) {
	s := string(resp)
	switch {
	case strings.Contains(s, "Authentication failed") || strings.Contains(s, "authentication failed") ||
		strings.Contains(s, "Unauthorized") || strings.Contains(s, "unauthorized"):
		r.Label = VersionOnly
	case len(resp) > 21 && binary.LittleEndian.Uint32(resp[12:]) == 2013 &&
		(strings.Contains(s, "ismaster") || strings.Contains(s, "isWritablePrimary") || strings.Contains(s, "maxWireVersion")):
		r.Label = Observed
		if v := bsonString(resp[21:], "version"); v != "" {
			r.Version = v
		}
	default:
		r.Label = Conditional
		r.Precondition = "the answer is not a MongoDB hello the check can read"
	}
}

func parseMemcached(resp []byte, svc advisory.Service, r *Result) {
	s := strings.TrimSpace(string(resp))
	switch {
	case strings.HasPrefix(s, "VERSION "):
		r.Label = Observed
		if f := strings.Fields(s); len(f) > 1 {
			r.Version = f[1]
		}
	case strings.Contains(s, "Authentication") || strings.Contains(s, "authentication"):
		r.Label = VersionOnly
	default:
		r.Label = Conditional
		r.Precondition = "the answer is not a memcached VERSION answer the check can read"
	}
}

// AdvisoryResult labels one advisory lead as a verification result.
// request is the exact request the confirmation read sent ("GET
// /version"), or "" when none was sent. A lead the version places
// outside the range is no result.
func AdvisoryResult(lead advisory.Lead, request string) (Result, bool) {
	if lead.Label == advisory.LabelNotAffected {
		return Result{}, false
	}
	host := lead.Host
	r := Result{
		Kind: KindAdvisoryPrecond, Host: host, Port: lead.Port, Target: lead.Target,
		Service: lead.Service, Product: lead.Product, Version: lead.VersionSeen,
		AdvisoryID: lead.AdvisoryID, AdvisoryURL: lead.URL,
		Precondition: lead.Precondition, Request: request,
	}
	if lead.Origin != "" {
		r.URL = lead.Origin
	}
	switch {
	case lead.Label == advisory.LabelConditional || lead.Confidence == advisory.Inferred:
		r.Label = Conditional
		if r.Precondition == "" {
			r.Precondition = "the confirmation read narrows the match but leaves a precondition open"
		}
	case lead.Confidence == advisory.Observed:
		r.Label = VersionRead
	case request == "" && lead.Confidence == "":
		r.Label = VersionOnly
		r.Request = "not sent: a version-range match only (give -advisories-confirm with -verify for the one benign read)"
	default:
		// Claimed, or a read that settled nothing: the version stands alone.
		r.Label = VersionOnly
		if r.Request == "" {
			r.Request = "not sent: a version-range match only"
		}
	}
	ev := lead.Read
	if ev == "" {
		ev = "version " + lead.VersionSeen + " is in range " + lead.AffectedRange + " of " + lead.AdvisoryID
	}
	if n := len(lead.Advisories); n > 1 {
		// One result for the service: the top advisory's, and how many more
		// the same version has (all of them are in the run's advisory lead).
		ev += fmt.Sprintf("; %d advisories in all match this version (%s)", n, lead.CountsText())
	}
	r.Evidence = excerpt([]byte(ev))
	r.Severity = severityOf(r)
	return r, true
}

// severityOf is the stated ranking of a result, by its kind and
// label, printed wherever the result is: it ranks how directly the
// read itself shows the fact, and is not a CVSS score (azhaq holds
// no data to rate one). An unauthenticated read ranks info: it showed a
// version or a banner, and what more access might allow is a lead, not a rank.
func severityOf(r Result) string {
	switch {
	case r.Kind == KindDefaultLogin && (r.Label == Proved || r.Label == Observed):
		return "critical" // a published default credential pair signed in
	case r.Kind == KindUnauthenticatedBypass && (r.Label == Proved || r.Label == Observed):
		return "high" // a sign-in-gated resource answered with no credential
	case r.Label == Conditional:
		return "low"
	default:
		return "info"
	}
}

// SeverityOf is severityOf for the callers that rebuild a result
// from a stored lead.
func SeverityOf(r Result) string { return severityOf(r) }

// excerpt is the first printable lines of an answer, at most 200
// characters, whitespace folded: the evidence a result carries. A byte
// that is not printable text (a binary protocol's framing, invalid UTF-8)
// is written as \xNN, never as the raw byte.
func excerpt(b []byte) string {
	var sb strings.Builder
	n := 0
	for len(b) > 0 {
		c, size := utf8.DecodeRune(b)
		var piece string
		switch {
		case c == '\r' || c == '\n' || c == '\t':
			piece = " "
		case c == utf8.RuneError, !unicode.IsPrint(c) && !unicode.IsSpace(c):
			for _, x := range b[:size] {
				piece += fmt.Sprintf("\\x%02x", x)
			}
		default:
			piece = string(c)
		}
		w := utf8.RuneCountInString(piece)
		if n+w > 200 {
			break
		}
		sb.WriteString(piece)
		n += w
		b = b[size:]
	}
	return strings.Join(strings.Fields(sb.String()), " ")
}

// mongoCommand is an OP_MSG carrying {name: 1, $db: "admin"}, the
// hello a MongoDB client sends before authentication (the same bytes
// the port scan's identification sends).
func mongoCommand(name string) []byte {
	var doc bytes.Buffer
	doc.Write([]byte{0, 0, 0, 0, 0x10})
	doc.WriteString(name + "\x00")
	doc.Write([]byte{1, 0, 0, 0, 0x02})
	doc.WriteString("$db\x00")
	doc.Write([]byte{6, 0, 0, 0})
	doc.WriteString("admin\x00")
	doc.WriteByte(0)
	d := doc.Bytes()
	binary.LittleEndian.PutUint32(d, uint32(len(d)))
	msg := make([]byte, 16, 21+len(d))
	binary.LittleEndian.PutUint32(msg[0:], uint32(21+len(d)))
	binary.LittleEndian.PutUint32(msg[4:], 1)
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(msg, 0, 0, 0, 0, 0) // flag bits, section kind 0
	return append(msg, d...)
}

// bsonString finds a string element of a top-level BSON document.
func bsonString(doc []byte, key string) string {
	if len(doc) < 5 {
		return ""
	}
	for el := doc[4:]; len(el) > 1; {
		typ := el[0]
		end := bytes.IndexByte(el[1:], 0)
		if end < 0 {
			return ""
		}
		name, val := string(el[1:1+end]), el[2+end:]
		var size int
		switch typ {
		case 0x01, 0x09, 0x11, 0x12:
			size = 8
		case 0x02:
			if len(val) < 4 {
				return ""
			}
			n := int(binary.LittleEndian.Uint32(val))
			if n < 1 || len(val) < 4+n {
				return ""
			}
			if name == key {
				return string(val[4 : 4+n-1])
			}
			size = 4 + n
		case 0x03, 0x04:
			if len(val) < 4 {
				return ""
			}
			size = int(binary.LittleEndian.Uint32(val))
		case 0x05:
			if len(val) < 4 {
				return ""
			}
			size = 5 + int(binary.LittleEndian.Uint32(val))
		case 0x07:
			size = 12
		case 0x08:
			size = 1
		case 0x0a:
		case 0x10:
			size = 4
		case 0x13:
			size = 16
		default:
			return ""
		}
		if size < 0 || len(val) < size {
			return ""
		}
		el = val[size:]
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// RequestFor is the bytes the one read of svc's check sends, nil when the
// service has no check: what a reader sends to see the service's own answer.
func RequestFor(svc advisory.Service) []byte {
	c, ok := ForService(svc)
	if !ok {
		return nil
	}
	req, _ := c.prepare(svc)
	return req
}

// Read is one verification read: the check, the service it is sent to, and
// the host strings it stands for.
type Read struct {
	Check Check
	Svc   advisory.Service
	Names []string
}

// Reads makes one read of each listener (address, port) and check, whatever it
// was reached as: a name and its address are one listener, and a read that
// does not depend on the name (the same bytes, outside TLS, where the name is
// the SNI) is sent once, to the first of the names, which lists the others. A
// name whose own scan row named another product, or another version, is a
// listener answer of its own and stays a read of its own. addrs is the
// address each name resolved to (advisory.NameAddrs).
func Reads(svcs []advisory.Service, addrs map[string]string) []Read {
	return readsOf(svcs, addrs, ForService)
}

// readsOf is Reads for the checks pick names.
func readsOf(svcs []advisory.Service, addrs map[string]string, pick func(advisory.Service) (Check, bool)) []Read {
	var out []Read
	at := map[string][]int{} // key → reads of it, by version compatibility
	for _, svc := range svcs {
		c, ok := pick(svc)
		if !ok {
			continue
		}
		host := firstNonEmpty(svc.Host, svc.IP)
		key, _ := ReadKey(svc, addrs)
		joined := false
		for _, i := range at[key] {
			if v := out[i].Svc.Version; VersionsAgree(v, svc.Version) {
				if svc.Version != "" && (v == "" || advisory.Refines(svc.Version, v)) {
					out[i].Svc.Version = svc.Version
				}
				if !containsFold(out[i].Names, host) {
					out[i].Names = append(out[i].Names, host)
				}
				joined = true
				break
			}
		}
		if !joined {
			at[key] = append(at[key], len(out))
			out = append(out, Read{Check: c, Svc: svc, Names: []string{host}})
		}
	}
	for i := range out {
		sort.Strings(out[i].Names)
		if len(out[i].Names) < 2 {
			continue
		}
		// The read is sent to the first name; the scan row of that name is the
		// one whose host, address and flags the read carries.
		first := advisory.FirstName(out[i].Names)
		for _, svc := range svcs {
			if strings.EqualFold(firstNonEmpty(svc.Host, svc.IP), first) && listenerOf(svc, addrs) == listenerOf(out[i].Svc, addrs) {
				v := out[i].Svc.Version
				out[i].Svc = svc
				out[i].Svc.Version = v
				break
			}
		}
	}
	return out
}

// ReadKey is what makes two services one read in Reads: the check, the
// listener, the product, and the request, or the name when the name is part of
// what is asked. ok is false for a service with no check. Versions that agree
// (VersionsAgree) under one key are one read.
func ReadKey(svc advisory.Service, addrs map[string]string) (key string, ok bool) {
	c, ok := ForService(svc)
	if !ok {
		return "", false
	}
	req, _ := c.prepare(svc)
	key = c.ID + "|" + listenerOf(svc, addrs) + "|" + productname.Canon(svc.Product)
	if req == nil || svc.TLS {
		key += "|" + strings.ToLower(firstNonEmpty(svc.Host, svc.IP)) // the name is part of what is asked
	} else {
		key += "|" + hex.EncodeToString(req)
	}
	return key, true
}

// VersionsAgree says two versions seen of one listener are one release named
// more or less exactly (or one is not stated).
func VersionsAgree(a, b string) bool {
	return a == "" || b == "" || advisory.Refines(a, b) || advisory.Refines(b, a)
}

func containsFold(ss []string, s string) bool {
	for _, x := range ss {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// listenerOf is the address and port a service is read at: the address of its
// row, or the one its name resolved to, else the name.
func listenerOf(svc advisory.Service, addrs map[string]string) string {
	h := ""
	for _, c := range []string{svc.IP, svc.Host, addrs[strings.ToLower(svc.Host)]} {
		if a, err := netip.ParseAddr(strings.TrimSpace(c)); err == nil {
			h = a.Unmap().String()
			break
		}
	}
	if h == "" {
		h = strings.ToLower(svc.Host)
	}
	return net.JoinHostPort(h, strconv.Itoa(svc.Port))
}
