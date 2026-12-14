// Package ledger keeps a tamper-evident record of every request and
// connection a run sends: when, to what, under which scope rule, and in
// which class (to a target, to a third-party source, to a DNS resolver). Each line of the file holds the hash of the one before it, so an
// edited, removed or reordered line breaks the chain from there on. A run
// that ends closes the file with a seal line, so lines cut from the end
// show too.
package ledger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// Kind3 is what Tally counts lines by: the class an entry was sent to, its
// kind and the collector that sent it.
type Kind3 struct{ Class, Kind, Collector string }

// Entry is one request or connection. Hash covers Prev and every other field.
type Entry struct {
	Seq       int64     `json:"seq"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`            // http, tcp, udp, probe, dns, chrome, or seal: the end of a run
	Class     string    `json:"class,omitempty"` // target, source, dns, own or proxy; empty in a ledger from before classes: a target
	Method    string    `json:"method,omitempty"`
	Proto     string    `json:"proto,omitempty"` // probe: the protocol of the bytes sent (http, https, redis, ...)
	Target    string    `json:"target"`          // the URL (http, chrome, and a probe's HTTP request), ip:port (tcp, udp, a probe of another protocol) or the resolver (dns)
	Host      string    `json:"host,omitempty"`  // for dns, the name asked
	VHost     string    `json:"vhost,omitempty"` // the Host header sent, when it is not the URL's
	Body      string    `json:"body,omitempty"`  // the start of the sha256 of the request body, when it has one
	Sent      string    `json:"sent,omitempty"`  // probe: the bytes written, in hex, up to MaxSent bytes
	Rule      string    `json:"rule,omitempty"`  // the scope rule that allowed it
	Collector string    `json:"collector,omitempty"`
	Purpose   string    `json:"purpose,omitempty"` // what a request to a target was for: pages, scripts, controls, description checks…
	// Conn: whether an http line's request opened a connection (ConnNew) or
	// went on one already open (ConnReused). Through a -proxy it is the
	// connection to the proxy. Empty when the transport did not say, and in a
	// ledger from before it.
	Conn string `json:"conn,omitempty"`
	// Attempt: 2, 3, … for a request sent again after it got no answer or a
	// 429/503; empty for the first try, and in a ledger from before it.
	Attempt int `json:"attempt,omitempty"`
	// NotSent: the transport failed before any byte of the request left (the
	// -proxy could not be reached). The line says it was tried; no count of
	// requests sent holds it.
	NotSent bool   `json:"not_sent,omitempty"`
	Prev    string `json:"prev,omitempty"`
	Hash    string `json:"hash,omitempty"`
}

// What Conn says about an http line.
const (
	ConnNew    = "new"    // the request opened a connection
	ConnReused = "reused" // the request went on a connection an earlier one opened
)

// BytesPerConnect is what the ledger holds for one port connect, for the
// plan's size estimate: the mean length of the tcp lines (newline included) of
// a loopback scan of closed ports (332 with a 16-character rule; the names a
// real rule and host carry make it about 350), written with a collector as a
// run writes them
// as a run writes them (TestLedgerBytesPerConnect measures it). The two
// 64-digit hashes are 130 of it, so the rest barely moves it.
const BytesPerConnect = 350

// What a request or connection is sent to. A ledger written before classes
// has none on its lines: they were all sent to targets.
const (
	ClassTarget = "target" // a host the run was pointed at
	ClassSource = "source" // a third party asked about the targets: archives, RDAP, search, a notification
	ClassDNS    = "dns"    // a resolver
	ClassOwn    = "own"    // an endpoint of the user's own: a replay proxy, a worker's link to its run
	ClassProxy  = "proxy"  // the run's -proxy, asked once for its own answer; counted like a target's
)

// IsTarget says the entry was sent to a target.
func (e Entry) IsTarget() bool { return e.Class == "" || e.Class == ClassTarget }

// Counted says the summary's requests count the entry: a request or a
// connection to a target, or the ask of the -proxy, which the proxy may
// forward to the target. A probe is listed apart, as bytes sent on a
// connection that is counted itself.
func (e Entry) Counted() bool {
	return (e.IsTarget() || e.Class == ClassProxy) && e.Kind != KindProbe && e.Kind != KindSeal && !e.NotSent
}

// sum is the entry's hash: sha256 over Prev and the JSON of the entry
// without its Hash.
func (e Entry) sum() string {
	e.Hash = ""
	return sumOf(e.Prev, marshal(e))
}

// marshal is json.Marshal(e), byte for byte. A line made only of plain
// ASCII (nearly every one) is written by hand: marshalling was a fifth of
// the CPU a full-range port scan spent on its ledger.
func marshal(e Entry) []byte { return appendMarshal(make([]byte, 0, 512), e) }

// appendMarshal is marshal that appends to dst, whose bytes it leaves alone.
func appendMarshal(dst []byte, e Entry) []byte {
	if raw, ok := appendPlain(dst, e); ok {
		return raw
	}
	raw, _ := json.Marshal(e)
	return append(dst, raw...)
}

// plain says s needs no escaping in JSON: printable ASCII without the
// characters encoding/json escapes (quote, backslash, <, >, &).
func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

// appendPlain writes e as json.Marshal does when every string is plain and
// the time is a year encoding/json accepts; it says false otherwise.
func appendPlain(b []byte, e Entry) ([]byte, bool) {
	if y := e.Time.Year(); y < 0 || y > 9999 {
		return nil, false
	}
	for _, s := range [...]string{e.Kind, e.Class, e.Method, e.Proto, e.Target, e.Host, e.VHost, e.Body, e.Sent, e.Rule, e.Collector, e.Purpose, e.Conn, e.Prev, e.Hash} {
		if !plain(s) {
			return nil, false
		}
	}
	b = append(b, `{"seq":`...)
	b = strconv.AppendInt(b, e.Seq, 10)
	b = append(b, `,"time":"`...)
	b = e.Time.AppendFormat(b, time.RFC3339Nano)
	b = append(b, `","kind":"`...)
	b = append(b, e.Kind...)
	b = append(b, '"')
	for _, f := range [...]struct{ name, val string }{{"class", e.Class}, {"method", e.Method}, {"proto", e.Proto}} {
		if f.val != "" {
			b = append(append(append(b, `,"`...), f.name...), `":"`...)
			b = append(append(b, f.val...), '"')
		}
	}
	b = append(b, `,"target":"`...)
	b = append(append(b, e.Target...), '"')
	str := func(name, val string) {
		if val != "" {
			b = append(append(append(b, `,"`...), name...), `":"`...)
			b = append(append(b, val...), '"')
		}
	}
	for _, f := range [...]struct{ name, val string }{{"host", e.Host}, {"vhost", e.VHost}, {"body", e.Body}, {"sent", e.Sent}, {"rule", e.Rule}, {"collector", e.Collector}, {"purpose", e.Purpose}, {"conn", e.Conn}} {
		str(f.name, f.val)
	}
	if e.Attempt != 0 {
		b = strconv.AppendInt(append(b, `,"attempt":`...), int64(e.Attempt), 10)
	}
	if e.NotSent {
		b = append(b, `,"not_sent":true`...)
	}
	str("prev", e.Prev)
	str("hash", e.Hash)
	return append(b, '}'), true
}

// sumOf is the hash of an entry's JSON without its Hash after prev.
func sumOf(prev string, raw []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// chain is the hash of an entry like sumOf, made with the ledger's own
// scratch (the caller holds the lock): a line of a full-range scan cost
// seven allocations before.
func (l *Ledger) chain(prev string, raw []byte) string {
	if l.h == nil {
		l.h = sha256.New()
	}
	l.h.Reset()
	l.pre = append(l.pre[:0], prev...)
	l.h.Write(l.pre)
	l.h.Write(raw)
	l.hex = hex.AppendEncode(l.hex[:0], l.h.Sum(l.sum[:0]))
	return string(l.hex)
}

// Ledger appends entries to a file. It is safe for concurrent use.
type Ledger struct {
	// Match names the scope rule that allows host, "" when none does or the
	// run has no rules.
	Match func(host string) string

	// OnFail is called once, with the first error that stops the ledger from
	// recording (a lock refused, a torn tail, a failed write). It runs under
	// the ledger's lock: it must not call the ledger.
	OnFail func(err error)

	mu       sync.Mutex
	f        *os.File
	path     string
	w        *bufio.Writer
	seq      int64
	prev     string
	size     int64 // bytes the file held when this ledger last wrote or read its tail
	lastSeal bool  // the last line is a seal: nothing to seal again
	err      error

	buf []byte    // the line being made, kept between lines
	h   hash.Hash // its hash, and the scratch the hash is made with
	pre []byte
	sum [sha256.Size]byte
	hex []byte

	flushes int64         // writes of lines to the file since it was opened
	opened  int64         // lines the file held when it was opened
	tally   map[Kind3]int // lines recorded since, by class, kind and collector
	notSent int           // not_sent lines recorded since: tried, never left
	newConn int           // http lines to targets recorded since that opened a connection (conn new)

	tail    []Entry         // what follows the last seal when the file was opened
	held    map[string]bool // writes of the run that was killed: method, target and body
	heldAny map[string]bool // the same without the body (Chrome's)
	pending map[string]bool // reads and connects of that run, until one is asked again
	again   int             // reads asked again
	againTC int             // connects asked again

	rates map[string]*RateCount // connect times since opened, by collector (rate.go)
}

// Open appends to the file at path, creating it, and continues the chain
// of what it already holds.
func Open(path string) (*Ledger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	l := &Ledger{f: f, path: path, w: bufio.NewWriter(f), tally: map[Kind3]int{}, rates: map[string]*RateCount{}}
	// Taking the lock here shows a file that cannot be locked before the run
	// sends anything.
	if err := lockFn(f); err != nil {
		err = errors.Join(err, f.Close())
		return nil, fmt.Errorf("ledger %s: cannot be locked for appending (%v): use a path on a local disk", path, err)
	}
	err = l.readTail()
	unlockFile(f)
	if err != nil {
		err = errors.Join(err, f.Close())
		return nil, fmt.Errorf("ledger %s: the last line is not an entry (%v): azhaq ledger -verify %s", path, err, path)
	}
	l.opened = l.seq
	if l.seq > 0 && !l.lastSeal {
		l.tail = unsealed(path)
	}
	return l, nil
}

// lockFn takes the file lock; a test replaces it.
var lockFn = lockFile

// readTail takes seq, prev and size from the file's last line; the caller
// holds the file lock. Nothing changes when it fails: the next try meets
// the same file, not a stale tail.
func (l *Ledger) readTail() error {
	st, err := l.f.Stat()
	if err != nil {
		return err
	}
	last, err := lastLine(l.f)
	if err != nil {
		return err
	}
	seq, prev, sealed := l.seq, l.prev, l.lastSeal
	if len(last) > 0 {
		var e Entry
		if err := json.Unmarshal(last, &e); err != nil {
			return err
		}
		seq, prev, sealed = e.Seq, e.Hash, e.Kind == KindSeal
	}
	l.seq, l.prev, l.lastSeal, l.size = seq, prev, sealed, st.Size()
	return nil
}

// begin locks the file for one write of lines. Another process may have
// appended since this one last wrote, so a file that is longer than left
// is read again from its tail: the chain goes on from that line, not from
// ours. It says false when the lines cannot be written: the first error
// stays and every later write is refused too, so a chain is never continued
// from a tail that was not read. The caller holds l.mu and calls end after.
func (l *Ledger) begin() bool {
	if l.err != nil {
		return false
	}
	if err := lockFn(l.f); err != nil {
		l.note(fmt.Errorf("cannot lock %s for appending (%v): use a path on a local disk", l.path, err))
		return false
	}
	st, err := l.f.Stat()
	if err == nil && st.Size() != l.size {
		if !hasLock {
			err = errors.New("another process is writing to it and this platform has no file lock")
		} else {
			err = l.readTail()
		}
	}
	if err != nil {
		unlockFile(l.f)
		l.note(fmt.Errorf("cannot append to %s: %w", l.path, err))
		return false
	}
	return true
}

func (l *Ledger) end() { unlockFile(l.f) }

// unsealed is the entries after the last seal of the file at path.
func unsealed(path string) []Entry {
	var out []Entry
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	r := bufio.NewReaderSize(f, 1<<16)
	for {
		raw, err := r.ReadBytes('\n')
		var e Entry
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &e) == nil {
			if e.Kind == KindSeal {
				out = out[:0]
			} else {
				out = append(out, e)
			}
		}
		if err != nil {
			return out
		}
	}
}

// Unsealed is what the file held after its last seal when it was opened:
// the requests of a run that was killed before it could end.
func (l *Ledger) Unsealed() []Entry { return l.tail }

// Safe says a method only reads: asking again does no harm.
func Safe(method string) bool {
	switch method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

func key(method, target, body string) string { return method + "\x00" + target + "\x00" + body }

// Guard holds back the writes of the run that was killed (Unsealed, and
// those in more) from here on, and returns them without repeats. Its
// reads stay allowed: Again counts the ones that are asked again.
func (l *Ledger) Guard(more []Entry) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held, l.heldAny, l.pending = map[string]bool{}, map[string]bool{}, map[string]bool{}
	var writes []Entry
	for _, e := range append(append([]Entry(nil), more...), l.tail...) {
		if e.NotSent {
			continue // nothing left: a resume may send it
		}
		if e.Kind == "tcp" && e.IsTarget() {
			l.pending[key("tcp", e.Target, "")] = true // a connect has no answer to lose, but it is asked again
			continue
		}
		if (e.Kind != "http" && e.Kind != "chrome") || !e.IsTarget() {
			continue
		}
		if Safe(e.Method) {
			l.pending[key(e.Method, e.Target, "")] = true
			continue
		}
		k := key(e.Method, e.Target, e.Body)
		if !l.held[k] {
			writes = append(writes, e)
		}
		l.held[k] = true
		l.heldAny[key(e.Method, e.Target, "")] = true
	}
	return writes
}

// AgainConns is how many connects of the killed run (a port scan's) this run
// made again to the same address and port.
func (l *Ledger) AgainConns() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.againTC
}

// Again is how many reads of the killed run, which had no stored answer,
// this run asked again.
func (l *Ledger) Again() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.again
}

func (l *Ledger) refused(method, target, body string, loose bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if loose {
		return l.heldAny[key(method, target, "")]
	}
	return l.held[key(method, target, body)]
}

// Held says the active ledger holds back this write: the run that was
// killed sent it. Chrome's requests are asked by method and URL, since
// their body is not in the ledger.
func Held(method, raw string) bool {
	l := Active()
	if l == nil || Safe(method) {
		return false
	}
	if u, err := url.Parse(raw); err == nil {
		raw = u.Redacted()
	}
	return l.refused(method, raw, "", true)
}

// lastLine is the final line of f, without its newline; none for an empty file.
func lastLine(f *os.File) ([]byte, error) {
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return nil, err
	}
	size := st.Size()
	for n := int64(4096); ; n *= 4 {
		n = min(n, size)
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, size-n); err != nil && err != io.EOF {
			return nil, err
		}
		if buf[len(buf)-1] != '\n' {
			return nil, errors.New("no newline at the end")
		}
		buf = buf[:len(buf)-1]
		if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
			return buf[i+1:], nil
		}
		if n == size {
			return buf, nil
		}
	}
}

// Record adds e to the chain: it takes its Seq, Prev and Hash, and its
// time unless e has one. The line is flushed before Record returns, so a
// crash loses nothing that was sent.
func (l *Ledger) Record(e Entry) { l.RecordMany([]Entry{e}) }

// RecordMany is Record for entries made together: each takes its place in
// the chain and the lines are flushed once, before it returns. A batch of
// connects that go out one after the other costs one write, not one each.
func (l *Ledger) RecordMany(es []Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	if !l.begin() {
		return
	}
	defer l.end()
	for _, e := range es {
		l.add(e)
	}
	l.note(l.w.Flush())
	l.flushes++
}

// recordEach is RecordMany for n entries that entry(i) returns one by one,
// under the lock, so that no slice of them is made.
func (l *Ledger) recordEach(n int, entry func(i int) Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	if !l.begin() {
		return
	}
	defer l.end()
	for i := 0; i < n; i++ {
		l.add(entry(i))
	}
	l.note(l.w.Flush())
	l.flushes++
}

// Flushes is how many times the ledger wrote lines to its file since it was
// opened: a batch of lines made together is one.
func (l *Ledger) Flushes() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flushes
}

// add chains e and buffers its line; the caller holds the lock and flushes.
func (l *Ledger) add(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	if e.Class == "" && e.Kind != KindSeal {
		e.Class = ClassTarget
	}
	l.seq++
	e.Seq, e.Prev = l.seq, l.prev
	// Hash is the entry's last field: the line is the JSON that is hashed
	// with the hash added, so the entry is marshalled once, not twice.
	raw := appendMarshal(l.buf[:0], e)
	e.Hash = l.chain(e.Prev, raw)
	raw = append(raw[:len(raw)-1], `,"hash":"`...)
	raw = append(raw, e.Hash...)
	raw = append(raw, '"', '}', '\n')
	_, err := l.w.Write(raw)
	l.size += int64(len(raw))
	l.buf = raw[:0]
	l.note(err)
	l.prev, l.lastSeal = e.Hash, e.Kind == KindSeal
	if e.NotSent {
		l.notSent++
	} else if e.Kind != KindSeal {
		l.tally[Kind3{e.Class, e.Kind, e.Collector}]++
		if e.Kind == "http" && e.Class == ClassTarget && e.Conn == ConnNew {
			l.newConn++
		}
		if e.Kind == "tcp" && e.IsTarget() {
			t := l.rates[e.Collector]
			if t == nil {
				t = &RateCount{}
				l.rates[e.Collector] = t
			}
			t.Add(e.Time)
		}
	}
	if e.NotSent {
		return
	}
	if k := key(e.Method, e.Target, ""); l.pending[k] && (e.Kind == "http" || e.Kind == "chrome") && e.IsTarget() {
		delete(l.pending, k)
		l.again++
	} else if k := key("tcp", e.Target, ""); e.Kind == "tcp" && l.pending[k] && e.IsTarget() {
		delete(l.pending, k)
		l.againTC++
	}
}

func (l *Ledger) note(err error) {
	if err != nil && l.err == nil {
		l.err = err
		if l.OnFail != nil {
			l.OnFail(err)
		}
	}
}

// FailReason says why a run stopped sending when the ledger at path failed.
func FailReason(path string, err error) string {
	return fmt.Sprintf("ledger %s cannot be written (%v): nothing is sent that it cannot record", path, err)
}

// refusal is the error a send is refused with once the ledger has failed, nil
// while it records: the line a send made was written, or the send does not go.
func (l *Ledger) refusal() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err == nil {
		return nil
	}
	return &neterr.Killed{Reason: FailReason(l.path, l.err)}
}

// Ready is nil when the next lines can be written: the file locks and its
// tail is the one this ledger continues. It is the refusal when they cannot.
func (l *Ledger) Ready() error {
	l.mu.Lock()
	if l.f != nil && l.begin() {
		l.end()
	}
	l.mu.Unlock()
	return l.refusal()
}

// Ready is Active().Ready(), nil without a ledger.
func Ready() error {
	if l := Active(); l != nil {
		return l.Ready()
	}
	return nil
}

// Failed is the first error that stopped the ledger from recording, nil
// while it records: every line after it is not in the file.
func (l *Ledger) Failed() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Count is how many lines the file holds, those of earlier runs and their
// seals included.
func (l *Ledger) Count() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

// Tally is the lines this ledger recorded since it was opened, seals left
// out, by class, kind and collector: what a summary says about them without
// reading the file again. Opened is the lines the file held before them.
func (l *Ledger) Tally() (lines map[Kind3]int, opened int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[Kind3]int, len(l.tally))
	for k, n := range l.tally {
		out[k] = n
	}
	return out, l.opened
}

// NotSent is how many lines this ledger recorded since it was opened for a
// request that failed before any byte left: Tally leaves them out.
func (l *Ledger) NotSent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.notSent
}

// NewConns is how many http lines to targets this ledger recorded since it was
// opened say conn new: the HTTP connections that carried a request.
func (l *Ledger) NewConns() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.newConn
}

// Last is the hash of the last line written: after Close, the seal's.
func (l *Ledger) Last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prev
}

// Path is the file the ledger writes.
func (l *Ledger) Path() string { return l.path }

// KindSeal is the line a run ends the file with.
const KindSeal = "seal"

// KindProbe is a line for bytes a port identification sent on a connection
// it had already opened: the connection has its own tcp line.
const KindProbe = "probe"

// Close seals the file, flushes and syncs it, and returns the first write
// error.
func (l *Ledger) Close() error {
	l.mu.Lock()
	if l.f == nil {
		l.mu.Unlock()
		return l.err
	}
	sealed := l.lastSeal
	l.mu.Unlock()
	if !sealed {
		l.Record(Entry{Kind: KindSeal})
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.note(l.w.Flush())
	l.note(l.f.Sync())
	l.note(l.f.Close())
	l.f = nil
	return l.err
}

// Read calls fn with each request and connection of the file in order,
// without checking the chain; seals are left out.
func Read(path string, fn func(e Entry) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	r := bufio.NewReaderSize(f, 1<<16)
	for line := 1; ; line++ {
		raw, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(raw)) > 0 {
			var e Entry
			if jerr := json.Unmarshal(raw, &e); jerr != nil {
				return fmt.Errorf("%s line %d: %w", path, line, jerr)
			}
			if e.Kind == KindSeal {
				continue
			}
			if ferr := fn(e); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Check is what Verify found.
type Check struct {
	Entries  int    // requests and connections that are intact, seals not counted
	Seals    int    // runs that closed the file
	BadLine  int    // the first line that is not intact (1 is the first); 0 when none
	Unsealed int    // entries after the last seal: a run that did not end, or lines cut from the end
	Seal     string // the hash of the last seal
}

// Verify recomputes the chain of the file at path. err says what is wrong
// with c.BadLine, or why the file could not be read.
func Verify(path string) (c Check, err error) {
	return verifyChain(path, nil)
}

// verifyChain is Verify, calling onSeal with every seal line it finds
// intact, in order, so a caller can check more than only the last one.
func verifyChain(path string, onSeal func(Entry)) (c Check, err error) {
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	r := bufio.NewReaderSize(f, 1<<16)
	prev := ""
	var n int64
	for line := 1; ; line++ {
		raw, rerr := r.ReadBytes('\n')
		if len(raw) == 0 && rerr == io.EOF {
			return c, nil
		}
		if rerr != nil && rerr != io.EOF {
			return c, rerr
		}
		bad := func(format string, a ...any) (Check, error) {
			c.BadLine = line
			return c, fmt.Errorf("line %d: "+format, append([]any{line}, a...)...)
		}
		if rerr == io.EOF {
			return bad("cut short: no newline at the end")
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var e Entry
		if jerr := dec.Decode(&e); jerr != nil {
			return bad("not an entry: %v", jerr)
		}
		switch {
		case e.Seq != n+1:
			return bad("seq %d, want %d (a line was removed, added or moved)", e.Seq, n+1)
		case e.Prev != prev:
			return bad("prev does not match the hash of the line before")
		case e.Hash != e.sum():
			return bad("hash does not match the content: the line was edited")
		}
		prev = e.Hash
		n++
		if e.Kind == KindSeal {
			c.Seals++
			c.Seal, c.Unsealed = e.Hash, 0
			if onSeal != nil {
				onSeal(e)
			}
		} else {
			c.Entries++
			c.Unsealed++
		}
	}
}

// VerifySeal is Verify, and also requires that one of want is the hash of
// one of the file's seals: proof that no line was removed with the rest
// re-chained from there, which recomputing the chain alone cannot show (a
// rebuilt chain is internally consistent too, it is just not the one the
// run wrote). matched is the member of want that was found, "" when
// Verify itself already failed or none of want was there.
func VerifySeal(path string, want []string) (c Check, matched string, err error) {
	have := map[string]bool{}
	for _, w := range want {
		have[w] = true
	}
	c, err = verifyChain(path, func(e Entry) {
		if matched == "" && have[e.Hash] {
			matched = e.Hash
		}
	})
	return c, matched, err
}

var active atomic.Pointer[Ledger]

// Use makes l the ledger the hooks write to; nil turns them off.
func Use(l *Ledger) { active.Store(l) }

// Active is the ledger in use, or nil.
func Active() *Ledger { return active.Load() }

func (l *Ledger) rule(host string) string {
	if l.Match == nil || host == "" {
		return ""
	}
	return l.Match(host)
}
