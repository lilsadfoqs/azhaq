package neterr

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
)

// ErrDenied is returned instead of requesting a URL whose path a
// -deny-path rule keeps out. Denied carries the rule.
var ErrDenied = errors.New("not requested: -deny-path")

// Denied is ErrDenied naming the rule that matched. A rule made by
// HeldRule stands for a GET held back because its own name declares a
// state change, not for a -deny-path rule.
type Denied struct{ Rule string }

func (e *Denied) Error() string {
	if w, ok := HeldWord(e.Rule); ok {
		return "not requested: " + HeldReason(w)
	}
	return "not requested: -deny-path " + e.Rule
}

// heldMark starts the rule of a held GET: no -deny-path rule a user types
// starts with a control character.
const heldMark = "\x01held:"

// SendFlag is the flag that sends the GETs held back as state-changing.
const SendFlag = "-send-state-changing"

// HeldRule is the Denied rule of a GET held back for the word its own name
// declares.
func HeldRule(word string) string { return heldMark + word }

// HeldWord is the word of a rule made by HeldRule.
func HeldWord(rule string) (string, bool) {
	w, ok := strings.CutPrefix(rule, heldMark)
	return w, ok
}

// HeldReason is how a held GET is named in a list of what was not requested.
func HeldReason(word string) string {
	return fmt.Sprintf("a GET whose own name declares a state change (the word %q); %s sends it", word, SendFlag)
}

func (e *Denied) Is(target error) bool { return target == ErrDenied }

// ErrSessionLost is what a signed-in run refuses its requests with when its
// session ended and it cannot sign in again: it never goes on as an
// anonymous run. SessionLost carries the message.
var ErrSessionLost = errors.New("the session ended")

// SessionLost is ErrSessionLost saying how the session ended.
type SessionLost struct {
	Msg string
	// Answer is the URL of the first answer that looked like the end of the
	// session, empty when none did and a check found it.
	Answer string
	// InFlight are the GETs answered after that answer: they were already in
	// the air when it was read, and may have been answered without the session.
	// With no such answer it is empty.
	InFlight []string
	// Asked is how many GETs were asked since the last check that held.
	Asked int
}

func (e *SessionLost) Error() string { return e.Msg }

func (e *SessionLost) Is(target error) bool { return target == ErrSessionLost }

// ErrOutOfScope is returned instead of requesting a host the run's scope
// (-allow, -deny, -scope) excludes.
var ErrOutOfScope = errors.New("not requested: outside the scope")

// ErrOutOfPort is ErrOutOfScope for a host that is in scope on another port
// only: -allow HOST:PORT names it with a port that is not this one.
var ErrOutOfPort = fmt.Errorf("%w: %s", ErrOutOfScope, OutOfPortReason)

// OutOfPortReason is how a run's summary lists what ErrOutOfPort kept out.
const OutOfPortReason = "outside the scope: -allow lists this host with another port only"

// ErrOutOfTargetPort is ErrOutOfPort for a run with no rule, where the URL
// targets name the host with another port only.
var ErrOutOfTargetPort = &targetPort{msg: "not requested: " + OutOfTargetPortReason}

// OutOfTargetPortReason is how a run's summary lists what ErrOutOfTargetPort
// kept out.
const OutOfTargetPortReason = "outside the scope: the targets name this host with another port only"

type targetPort struct{ msg string }

func (e *targetPort) Error() string { return e.msg }

func (*targetPort) Is(target error) bool { return target == ErrOutOfPort || target == ErrOutOfScope }

// ErrNotRepeated is returned instead of sending a write again that a run
// sent before it was killed: the ledger holds the request, nothing holds
// its answer, and sending it twice could do its work twice.
var ErrNotRepeated = errors.New("not sent again: sent before the run was killed, its answer was not stored")

// ErrBudget is returned instead of sending a request once the run's
// request budget (-max-requests, a program's daily budget) is spent. The
// work is left for azhaq resume.
var ErrBudget = errors.New("not requested: the request budget is spent")

// ErrGuessCap is ErrBudget for a guess a host was sent its share of
// (-host-guesses): it says which limit refused, and is an ErrBudget too.
var ErrGuessCap error = guessCap{}

type guessCap struct{}

func (guessCap) Error() string        { return "not requested: -host-guesses reached for this host" }
func (guessCap) Is(target error) bool { return target == ErrBudget }

// ErrSweepShare is ErrBudget for a check of the built-in sweep once the sweep
// has sent its share of the request budget: the rest is held for what the
// answers lead to.
var ErrSweepShare error = sweepShare{}

type sweepShare struct{}

func (sweepShare) Error() string {
	return "not requested: the sweep's share of the request budget is spent"
}
func (sweepShare) Is(target error) bool { return target == ErrBudget }

// ErrKilled is what a kill file refuses with: a file named by -kill-file
// (default DB.stop) exists, so nothing more is sent. Killed carries the
// path; like ErrBudget it leaves the work for azhaq resume, once the file
// is removed.
var ErrKilled = errors.New("stopped: kill file exists")

// Killed is ErrKilled naming the file. It is also ErrBudget: every place
// that stops on a spent budget stops on this.
type Killed struct {
	Path   string
	Reason string // when the stop is not a kill file: what stopped the run (a ledger that failed)
}

// Switch says what stopped the run, as a summary words it.
func (e *Killed) Switch() string {
	if e.Reason != "" {
		return e.Reason
	}
	return "the kill switch: kill file " + e.Path + " exists"
}

func (e *Killed) Error() string {
	if e.Reason != "" {
		return "stopped: " + e.Reason
	}
	return "stopped: kill file " + e.Path + " exists"
}

func (e *Killed) Is(target error) bool { return target == ErrKilled || target == ErrBudget }

// ErrOriginDown is returned instead of requesting an origin that stopped
// answering: connects or timeouts in a row with no answer between them.
// The work is left for azhaq resume.
var ErrOriginDown = errors.New("not requested: the origin stopped answering")

// OriginDown is ErrOriginDown naming the origin and how often it was
// silent.
type OriginDown struct {
	Origin   string
	Failures int
}

func (e *OriginDown) Error() string {
	return fmt.Sprintf("not requested: %s stopped answering after %d timeouts", e.Origin, e.Failures)
}

func (e *OriginDown) Is(target error) bool { return target == ErrOriginDown }

// Quiet errors are not failures of the run: a name that does not exist,
// or a request Azhaq chose not to send.
func Quiet(err error) bool {
	return UnknownHost(err) || errors.Is(err, ErrDenied) || errors.Is(err, ErrOutOfScope) || errors.Is(err, ErrOriginDown) || errors.Is(err, ErrNotRepeated)
}

func UnknownHost(err error) bool {
	if err == nil {
		return false
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && (dns.IsNotFound || dns.IsTimeout) {
		return dns.IsNotFound
	}
	return strings.Contains(err.Error(), "no such host")
}

// Refused: the host answered the connect with a refusal, so it is up and
// nothing listens on that port.
func Refused(err error) bool {
	var pe *ProxyUnreachable
	return !errors.As(err, &pe) && errors.Is(err, syscall.ECONNREFUSED)
}

// ProxyUnreachable is a request whose connection to its -proxy failed: no
// byte of it left, and the target said nothing. Refused does not take it
// for the target's refusal.
type ProxyUnreachable struct {
	Proxy string // host:port
	Err   error
}

func (e *ProxyUnreachable) Error() string { return "proxy " + e.Proxy + ": " + e.Reason() }
func (e *ProxyUnreachable) Unwrap() error { return e.Err }

// Reason is what went wrong at the proxy without the layers of net's
// wrapping: "connection refused", "i/o timeout".
func (e *ProxyUnreachable) Reason() string {
	err := e.Err
	for {
		var oe *net.OpError
		var se *os.SyscallError
		switch {
		case errors.As(err, &oe) && oe.Err != nil:
			err = oe.Err
		case errors.As(err, &se) && se.Err != nil:
			err = se.Err
		default:
			return err.Error()
		}
	}
}

// Unanswered: the origin gave no answer at all (a connect refused or
// without a route, a timeout), as opposed to an answer that was not
// wanted, or a request the run chose not to send or gave up on.
func Unanswered(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, ErrBudget) || Quiet(err) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	for _, no := range []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN} {
		if errors.Is(err, no) {
			return true
		}
	}
	return false
}

// NotHTTP: the peer answered, and what it sent is not HTTP (an FTP or SSH
// banner, binary bytes) or, to a TLS handshake, not TLS. The port is open
// and speaks something else; that is not a failure of the request.
func NotHTTP(err error) bool {
	if err == nil {
		return false
	}
	var rec tls.RecordHeaderError
	if errors.As(err, &rec) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "malformed HTTP") || // status line or response
		strings.Contains(s, "readLoopPeekFailLocked") || // bytes before any request
		strings.Contains(s, "first record does not look like a TLS handshake") ||
		strings.Contains(s, "tls: oversized record")
}

// ClosedAtOnce: the peer closed or reset the connection before it said
// anything (EOF, a reset), as a TCP wrapper or a port that speaks another
// protocol does. A timeout, a refusal and a TLS alert are not this.
func ClosedAtOnce(err error) bool {
	if err == nil || Unanswered(err) {
		return false
	}
	var al tls.AlertError
	if errors.As(err, &al) {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		strings.Contains(err.Error(), "connection reset by peer")
}

// NotTLS: err came from a plain-HTTP request, and the peer's reply is not
// HTTP and does not look like a TLS record either, so a TLS handshake has
// nothing to answer on that port. A TLS server that is sent plain text
// replies with an alert record (0x15 or 0x16, then 0x03), or closes.
func NotTLS(err error) bool {
	if !NotHTTP(err) {
		return false
	}
	s := err.Error()
	return !strings.Contains(s, `\x15\x03`) && !strings.Contains(s, `\x16\x03`)
}

// tlsHinted is err with what a plain request to a TLS port shows, said.
type tlsHinted struct {
	err  error
	hint string
}

func (e *tlsHinted) Error() string { return e.err.Error() + "; " + e.hint }
func (e *tlsHinted) Unwrap() error { return e.err }

// TLSHint adds to err, the failure of a request to raw, that the port seems to
// speak TLS: the answer to a plain http:// request began with a TLS record (an
// alert, 0x15 or 0x16, then 0x03), which is certain, or was a bare reset or a
// close with no answer, which only may be (Go's own TLS server closes on plain
// bytes with no alert). Any other error, and a request over https, come back
// as they were.
func TLSHint(raw string, err error) error {
	rest, ok := strings.CutPrefix(raw, "http://")
	if err == nil || !ok {
		return err
	}
	hostport, _, _ := strings.Cut(rest, "/")
	if i := strings.LastIndex(hostport, "@"); i >= 0 {
		hostport = hostport[i+1:]
	}
	if _, _, e := net.SplitHostPort(hostport); e != nil {
		hostport = net.JoinHostPort(strings.Trim(hostport, "[]"), "80")
	}
	switch s := err.Error(); {
	case NotHTTP(err) && (strings.Contains(s, `\x15\x03`) || strings.Contains(s, `\x16\x03`)):
		return &tlsHinted{err, "this port speaks TLS; try https://" + hostport}
	case errors.Is(err, syscall.ECONNRESET) || strings.Contains(s, "connection reset by peer") || closedBare(err):
		return &tlsHinted{err, "this port may speak TLS; try https://" + hostport}
	}
	return err
}

// closedBare: the transport's own error is EOF, so the peer closed before
// any byte of an answer. An EOF in the middle of a body is not this.
func closedBare(err error) bool {
	var ue *url.Error
	return errors.As(err, &ue) && ue.Err == io.EOF
}
