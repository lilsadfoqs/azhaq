package hosts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Service is what runs behind an open port.
type Service struct {
	Name    string // http, ssh, redis...; "" when it says nothing known
	TLS     bool
	Names   []string // in its certificate
	Product string
	Version string
	Said    string // its first words, when they are text
}

// A voice is how a service makes itself known: what it sends to anyone who
// calls, or answers to what is sent.
type voice struct {
	send    string
	want    *regexp.Regexp // group 1: version
	name    string
	product string // $1: group 1, and the version is group 2
	more    string // a second question on the same line, after the first was answered
	then    *regexp.Regexp
}

func re(s string) *regexp.Regexp { return regexp.MustCompile("(?s)" + s) }

// Those that speak first.
var greets = []voice{
	{want: re(`^SSH-[\d.]+-OpenSSH[_-]([\w.]+)`), name: "ssh", product: "OpenSSH"},
	{want: re(`^SSH-[\d.]+-libssh[_-]([\w.]+)`), name: "ssh", product: "libssh"},
	{want: re(`^SSH-[\d.]+-dropbear_([\w.]+)`), name: "ssh", product: "Dropbear"},
	{want: re(`^SSH-[\d.]+-([A-Za-z][A-Za-z.]*(?:[-_][A-Za-z]+)*)[-_ /]?v?(\d[\w.]*)?`), name: "ssh", product: "$1"},
	{want: re(`^.{3}\x00\x0a(?:5\.5\.5-)?([\d.]+)-MariaDB`), name: "mysql", product: "MariaDB"},
	{want: re(`^.{3}\x00\x0a([\d.]+)[^\x00]*\x00`), name: "mysql", product: "MySQL"},
	{want: re(`^.{3}\x00\xff..(?:#HY000)?Host .*(?:MariaDB)`), name: "mysql", product: "MariaDB"},
	{want: re(`^.{3}\x00\xff..(?:#HY000)?Host `), name: "mysql", product: "MySQL"},
	{want: re(`ActiveMQ.*ProviderVersion.{1,4}?([\d.]+)`), name: "openwire", product: "ActiveMQ"},
	{want: re(`ActiveMQ`), name: "openwire", product: "ActiveMQ"},
	{want: re(`^220[ -].*?ESMTP (Postfix|Exim|Sendmail|OpenSMTPD)[ /]?([\d.]*)`), name: "smtp", product: "$1"},
	{want: re(`^220[ -].*SMTP`), name: "smtp"},
	{want: re(`^220[ -].*?(ProFTPD|vsFTPd|Pure-FTPd|FileZilla Server|Microsoft FTP Service)[ /]?([\d.]*\w*)`), name: "ftp", product: "$1"},
	{want: re(`^220[ -].*FTP`), name: "ftp"},
	{want: re(`^101 (imqbroker) (\d+)`), name: "jms", product: "$1"},
	{want: re(`^.{3}\x00\x0b\x08\x05\x1a\x00`), name: "mysqlx", product: "MySQL X Protocol"},
	{want: re(`^\xac\xed\x00\x05`), name: "java-object", product: "Java Object Serialization"},
	{want: re(`^RFB (\d{3}\.\d{3})`), name: "vnc"},
	{want: re(`^\+OK (Dovecot)?`), name: "pop3", product: "$1"},
	{want: re(`^\* OK .*?(Dovecot|Cyrus IMAP)?`), name: "imap", product: "$1"},
	{want: re(`^@RSYNCD: ([\d.]+)`), name: "rsync", product: "rsync"},
	{want: re(`^\xff[\xfb-\xfe]`), name: "telnet"},
}

func mongo(op string) string {
	doc := "\x10buildInfo\x00\x01\x00\x00\x00"
	if op == "msg" {
		doc += "\x02$db\x00\x06\x00\x00\x00admin\x00"
	}
	doc = le(len(doc)+5) + doc + "\x00"
	body := "\x00\x00\x00\x00\x00" + doc
	code := le(2013)
	if op == "query" {
		body, code = "\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff"+doc, le(2004)
	}
	return le(len(body)+16) + le(1) + le(0) + code + body
}

func le(n int) string { return string([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}) }

var mongoSays = re(`\x02version\x00.\x00\x00\x00([\d.]+[\w-]*)\x00`)

// Those that wait for a question, the common ones first.
var answers = []voice{
	{send: "*1\r\n$4\r\nINFO\r\n", want: re(`redis_version:([\d.]+)`), name: "redis", product: "Redis"},
	{send: "*1\r\n$4\r\nINFO\r\n", want: re(`^-(?:NOAUTH|DENIED|ERR operation not permitted)`), name: "redis", product: "Redis"},
	{send: mongo("query"), want: mongoSays, name: "mongodb", product: "MongoDB"},
	{send: mongo("msg"), want: mongoSays, name: "mongodb", product: "MongoDB"},
	{send: "\x00\x00\x00\x08\x04\xd2\x16\x2f", want: re(`^[SN]$`), name: "postgresql", product: "PostgreSQL"},
	{send: "version\r\n", want: re(`^VERSION ([\d.]+)`), name: "memcached", product: "Memcached"},
	{send: "JDWP-Handshake", want: re(`^JDWP-Handshake`), name: "jdwp", product: "Java Debug Wire Protocol",
		more: "\x00\x00\x00\x0b\x00\x00\x00\x01\x00\x01\x01", then: re(`JVM version (\d+[\d._]*)`)},
	{send: "JRMI\x00\x02\x4b", want: re(`^\x4e\x00`), name: "java-rmi", product: "Java RMI"},
	{send: "\x12\x34\x00\x01\x0a", want: re(`^AB\x00\x01\x09`), name: "ajp13", product: "Apache JServ Protocol"},
	{send: "\x00\x01\x6e", want: re(`^\x00\x00\x11\x11`), name: "epmd", product: "Erlang Port Mapper Daemon"},
	{send: "\x60\x60\xb0\x17\x00\x00\x04\x04\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00\x02", want: re(`^\x00\x00[\x00-\x09][\x01-\x05]$`), name: "bolt", product: "Neo4j"},
	{send: "srvr\n", want: re(`^Zookeeper version: ([\d.]+)`), name: "zookeeper", product: "ZooKeeper"},
	{send: "\x00\x00\x00\x85\xffSMBr\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xfe\x00\x00\x00\x00\x00b\x00\x02PC NETWORK PROGRAM 1.0\x00\x02LANMAN1.0\x00\x02Windows for Workgroups 3.1a\x00\x02LM1.2X002\x00\x02LANMAN2.1\x00\x02NT LM 0.12\x00",
		want: re(`^\x00...[\xfe\xff]SMB`), name: "smb",
		more: session, then: re(`(Samba) ([\d.]+)`)},
	{send: "\x00\x1e\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03", want: re(`version\x04bind.*?\x00\x10\x00\x03.*\x00\x10\x00\x03.{7}(?:[^\d]*?)([\d]+\.[\d.]+[\w.-]*)`), name: "dns", product: "BIND"},
	{send: "\x00\x1e\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03", want: re(`^..\x12\x34[\x80-\x8f]`), name: "dns"},
	{send: "\x01\x09\x00\x00\x00\x11\x00\x00\x0f\x00FCGI_MPXS_CONNS", want: re(`^\x01\x0a`), name: "fastcgi", product: "FastCGI"},
	{send: "ZBXD\x01\x19\x00\x00\x00\x00\x00\x00\x00{\"request\":\"queue.get\"}  ", want: re(`^ZBXD`), name: "zabbix-trapper", product: "Zabbix"},
	{send: "\x10\x0c\x00\x04MQTT\x04\x02\x00\x3c\x00\x00", want: re(`^\x20\x02\x00`), name: "mqtt", product: "MQTT"},
	{send: "0\x0c\x02\x01\x01`\x07\x02\x01\x03\x04\x00\x80\x00", want: re(`^0.*a\x07\x0a\x01`), name: "ldap", product: "LDAP"},
	{send: "\x04\x00\x00\x00\x05\x00\x00\x00\x00", want: re(`^\x84\x00.*CQL_VERSION`), name: "cassandra", product: "Cassandra"},
}

// session is the second step with a file server of the old kind: it then says
// what it is.
const session = "\x00\x00\x00\x4b\xffSMBs\x00\x00\x00\x00\x18\x01\x28\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x40\x00" +
	"\x0d\xff\x00\x00\x00\xff\xff\x02\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x0e\x00\x00\x00\x00UNIX\x00Samba\x00\x00"

// What some say when they are taken for a web server.
var mistaken = []voice{
	{want: re(`^It looks like you are trying to access MongoDB`), name: "mongodb", product: "MongoDB"},
	{want: re(`^This is not an? HTTP port`), name: "elasticsearch", product: "Elasticsearch"},
	{want: re(`^-ERR (?:wrong number|unknown command)`), name: "redis", product: "Redis"},
}

func hear(b []byte, voices []voice) (s Service, v *voice, ok bool) {
	// Bytes, not letters: \xff in a pattern is one byte.
	t := latin(b)
	for i := range voices {
		v = &voices[i]
		m := v.want.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		s = Service{Name: v.name, Product: v.product}
		if v.product == "$1" {
			if s.Product = m[1]; len(m) > 2 {
				s.Version = m[2]
			}
		} else if len(m) > 1 && v.product != "" {
			s.Version = m[1]
		}
		s.Version = strings.TrimRight(s.Version, ".")
		return s, v, true
	}
	return s, nil, false
}

func latin(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// Teller asks a port what it is.
type Teller struct {
	// Known tells the product by what a service of a kind says; nil: do not.
	Known func(kind, said string) (product, version string)
	Wait  time.Duration // for an answer
	Dial  func(ctx context.Context, to string) (net.Conn, error)
}

func NewTeller() *Teller {
	d := net.Dialer{Timeout: 5 * time.Second}
	return &Teller{Wait: 2500 * time.Millisecond, Dial: func(ctx context.Context, to string) (net.Conn, error) { return d.DialContext(ctx, "tcp", to) }}
}

// say calls, sends, and gives what comes back until it is quiet.
func (t *Teller) say(ctx context.Context, to, send string, secure bool) []byte {
	c, err := t.Dial(ctx, to)
	if err != nil {
		return nil
	}
	defer c.Close()
	if secure {
		c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	}
	if send != "" {
		c.SetDeadline(time.Now().Add(t.Wait))
		if _, err := io.WriteString(c, send); err != nil {
			return nil
		}
	}
	return t.listen(c)
}

func (t *Teller) listen(c net.Conn) []byte {
	var got []byte
	b := make([]byte, 1<<16)
	c.SetReadDeadline(time.Now().Add(t.Wait))
	for len(got) < 1<<18 {
		n, err := c.Read(b)
		got = append(got, b[:n]...)
		if err != nil {
			break
		}
		c.SetReadDeadline(time.Now().Add(t.Wait / 8))
	}
	return got
}

// Tell finds out what runs behind an open port.
func (t *Teller) Tell(ctx context.Context, at netip.AddrPort) Service {
	to := at.String()
	first := t.say(ctx, to, "", false)
	if len(first) > 0 {
		return t.greeted(first)
	}
	const get = "GET / HTTP/1.0\r\n\r\n"
	got := t.say(ctx, to, get, false)
	web, body := bytes.HasPrefix(got, []byte("HTTP/")), got
	if _, b, ok := bytes.Cut(got, []byte("\r\n\r\n")); web && ok {
		body = b
	}
	s, _, other := hear(body, mistaken) // some say it as a web page
	if web && !other {
		if wantsTLS(got) {
			if s, ok := t.secure(ctx, to, get); ok {
				return s
			}
		}
		return Service{Name: "http"}
	}
	if other {
		if v := t.ask(ctx, to, s.Name, false); v.Version != "" {
			return v
		}
		return s
	}
	if s, ok := t.secure(ctx, to, get); ok {
		return s
	}
	if s := t.ask(ctx, to, "", false); s.Name != "" {
		return s
	}
	return Service{Said: plain(got)}
}

var reVersionOf = map[string]*regexp.Regexp{
	"ssh":    re(`^SSH-[\d.]+-([^\r\n]+)`),
	"ftp":    re(`^220[ -]([^\r\n]+)`),
	"smtp":   re(`^220[ -]([^\r\n]+)`),
	"pop3":   re(`^\+OK ([^\r\n]+)`),
	"imap":   re(`^\* OK ([^\r\n]+)`),
	"mysql":  re(`^.{3}\x00\x0a([^\x00]+)\x00`),
	"telnet": re(`([\x20-\x7e][\x20-\x7e\s]{3,})`),
}

// greeted reads a service that speaks first.
func (t *Teller) greeted(first []byte) Service {
	s, _, _ := hear(first, greets)
	s.Said = plain(first)
	if t.Known == nil || s.Version != "" {
		return s
	}
	kinds := []string{s.Name}
	if s.Name == "" || s.Name == "ftp" || s.Name == "smtp" { // both begin with 220
		kinds = []string{"ftp", "smtp", "telnet"}
	}
	for _, k := range kinds {
		if x := reVersionOf[k]; x != nil {
			if m := x.FindStringSubmatch(latin(first)); m != nil {
				if p, v := t.Known(k, m[1]); p != "" && (s.Product == "" || v != "") {
					s.Name, s.Product, s.Version = k, p, v
					break
				}
			}
		}
	}
	return s
}

var reTLS = regexp.MustCompile(`(?i)\b(?:https|ssl|tls)\b`)

// wantsTLS: a server may answer a plain question only to say, with any status,
// that it is to be asked over TLS. That a short answer speaks of it is reason
// enough to try.
func wantsTLS(b []byte) bool {
	r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	return r.StatusCode == 400 || len(body) < 4096 && reTLS.Match(body) || strings.HasPrefix(r.Header.Get("Location"), "https://")
}

func (t *Teller) secure(ctx context.Context, to, get string) (s Service, ok bool) {
	c, err := t.Dial(ctx, to)
	if err != nil {
		return s, false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * t.Wait))
	x := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if x.HandshakeContext(ctx) != nil {
		return s, false
	}
	if certs := x.ConnectionState().PeerCertificates; len(certs) > 0 {
		s.Names = certs[0].DNSNames
		if len(s.Names) == 0 && certs[0].Subject.CommonName != "" {
			s.Names = []string{certs[0].Subject.CommonName}
		}
	}
	s.TLS = true
	if bytes.HasPrefix(t.say(ctx, to, get, true), []byte("HTTP/")) {
		s.Name = "http"
		return s, true
	}
	if first := t.say(ctx, to, "", true); len(first) > 0 {
		h := t.greeted(first)
		h.TLS, h.Names = true, s.Names
		return h, true
	}
	if h := t.ask(ctx, to, "", true); h.Name != "" {
		h.TLS, h.Names = true, s.Names
		return h, true
	}
	s.Name = "tls"
	return s, true
}

// ask puts the questions one after the other, each on a line of its own; only
// those of one service when it is named.
func (t *Teller) ask(ctx context.Context, to, name string, secure bool) (best Service) {
	last, got := "", []byte(nil)
	for i := range answers {
		v := &answers[i]
		if name != "" && v.name != name {
			continue
		}
		if v.send != last {
			last, got = v.send, nil
			c, err := t.Dial(ctx, to)
			if err != nil {
				return best
			}
			if secure {
				c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
			}
			c.SetWriteDeadline(time.Now().Add(t.Wait))
			io.WriteString(c, v.send)
			got = t.listen(c)
			if v.more != "" && v.want.MatchString(latin(got)) {
				io.WriteString(c, v.more)
				got = append(got, t.listen(c)...)
			}
			c.Close()
		}
		s, _, ok := hear(got, answers[i:i+1])
		if !ok {
			continue
		}
		if v.then != nil {
			if m := v.then.FindStringSubmatch(latin(got)); m != nil {
				if s.Product == "" { // the second answer names it
					s.Product, s.Version = m[1], m[2]
				} else {
					s.Version = m[1]
				}
			}
		}
		return s
	}
	return best
}

// plain gives the first line of a greeting when it is text.
func plain(b []byte) string {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	line = bytes.TrimSpace(line)
	if len(line) == 0 || len(line) > 300 {
		return ""
	}
	for _, c := range line {
		if c < 32 || c > 126 {
			return ""
		}
	}
	return string(line)
}
