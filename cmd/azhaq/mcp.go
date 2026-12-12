package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/scope"
	"github.com/lilsadfoqs/azhaq/store"
)

// The MCP server speaks JSON-RPC over stdin and stdout, one message per
// line. Each tool runs azhaq itself with -json and hands back the summary
// and the rows, so a tool call behaves exactly like the command line.
// The scope, the request budget and the pace are fixed when the server
// starts: no tool argument can widen them.

var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

type mcpServer struct {
	exe     string
	dir     string   // where workspaces live
	lock    []string // scope flags added to every command that touches targets
	locked  bool     // a scope was given: active techniques may run
	held    heldRun  // run options fixed at start, added to every command that takes them
	rate    float64
	budget  int64 // requests to targets over the server's life; 0: none
	mu      sync.Mutex
	used    int64          // requests of the calls that ended: a running call adds its own when it ends
	flying  map[int]flight // the calls running now, which hold the sending slot
	flyID   int
	runs    map[string]runRecord // workspace → its latest command that failed, for azhaq_status
	sending chan struct{}        // one command that touches targets at a time
	ledgerS chan struct{}        // one command at a time writes the server's ledger
	out     *json.Encoder
	outMu   sync.Mutex
	running map[string]context.CancelFunc // request id → its command
	dropped map[string]bool               // requests the client cancelled: no response
	calls   sync.WaitGroup                // requests in flight
	stopped bool                          // a stop signal came: no request starts
	started bool                          // initialize was answered: other requests may come
}

// heldRun are the run options a server start fixes like its scope: what the
// tools ask besides the targets, and who resolves. A client cannot set or
// change them.
type heldRun struct {
	Resolvers string `json:"resolvers,omitempty"` // -resolvers: a list or a file, as given
	Proxy     string `json:"proxy,omitempty"`     // -proxy: every tool's requests go through it (http, https or socks5 URL)
	// ChromeProxy is -chrome-proxy: the proxy of Chrome's own connections, where it is not -proxy.
	ChromeProxy string `json:"chrome_proxy,omitempty"`
	Sources     string `json:"sources,omitempty"`     // -sources: the sources named at start; "" means none
	Skip        string `json:"skip,omitempty"`        // -skip: collectors never run
	NoTakeover  bool   `json:"no_takeover,omitempty"` // -no-takeover
	// ChromeNoSandbox is -chrome-no-sandbox: Chrome may run without its sandbox.
	ChromeNoSandbox bool `json:"chrome_no_sandbox,omitempty"`
	// History is -history at start: the name history is read and
	// written. Without it no tool reads or writes it.
	History bool `json:"history,omitempty"`
	// AllowWrites is -allow-writes at start: tools may send writes
	// (azhaq_params with a body method, azhaq_roles_writes). Without
	// it those calls are refused before anything is sent.
	AllowWrites bool `json:"allow_writes,omitempty"`
	// SendStateChanging is -send-state-changing at start: the GETs a tool
	// finds on the way whose own path or operation declares a state change are
	// sent. Without it they are held back and listed as skipped.
	SendStateChanging bool `json:"send_state_changing,omitempty"`
}

// sources is the effective -sources of every call: none, unless the
// server was started with -sources naming the ones to ask. A locked-
// down start asks no third party and reads no name history.
func (h heldRun) sources() string {
	if h.Sources == "" {
		return "none"
	}
	return h.Sources
}

// serverLedgerName is the ledger of the calls that name no workspace, in -dir.
const serverLedgerName = "server.ledger.jsonl"

func (s *mcpServer) serverLedger() string { return filepath.Join(s.dir, serverLedgerName) }

// serverLedgerPath is where azhaq_status says it is: absolute, as a client
// on another machine reads it from the server's.
func (s *mcpServer) serverLedgerPath() string {
	p, err := filepath.Abs(s.serverLedger())
	if err != nil {
		return s.serverLedger()
	}
	return p
}

// runLedgered runs a command that sends and names no workspace, with the
// server's ledger: one file, which each such command appends to and seals
// as a workspace's is. The chain has one writer at a time, so these wait
// for each other.
func (s *mcpServer) runLedgered(ctx context.Context, progress any, touches bool, args ...string) (cmdResult, error) {
	s.mu.Lock()
	if s.ledgerS == nil {
		s.ledgerS = make(chan struct{}, 1)
	}
	sem := s.ledgerS
	s.mu.Unlock()
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return cmdResult{}, ctx.Err()
	}
	defer func() { <-sem }()
	return s.run(ctx, progress, touches, append(args, "-ledger", s.serverLedger())...)
}

// runOptions are the options for a command that maps (run, plan, resume,
// roles' runs); the other commands take what they have of them.
func (h heldRun) options(command string) []string {
	var out []string
	switch command {
	case "run", "plan", "resume", "roles":
		out = append(out, "-sources", h.sources())
		if !h.History {
			out = append(out, "-no-history")
		}
		if h.Skip != "" {
			out = append(out, "-skip", h.Skip)
		}
		if h.NoTakeover {
			out = append(out, "-no-takeover")
		}
		if h.ChromeNoSandbox {
			out = append(out, "-chrome-no-sandbox")
		}
		if h.SendStateChanging {
			out = append(out, "-send-state-changing")
		}
		fallthrough
	case "probe", "ports", "dirs", "params", "dns":
		if h.SendStateChanging && (command == "dirs" || command == "params") {
			out = append(out, "-send-state-changing")
		}
		if h.Resolvers != "" {
			out = append(out, "-resolvers", h.Resolvers)
		}
	case "subs":
		if h.sources() != "none" {
			out = append(out, "-sources", h.sources())
		}
		if !h.History {
			out = append(out, "-no-history")
		}
		if h.Resolvers != "" {
			out = append(out, "-resolvers", h.Resolvers)
		}
	}
	return append(out, h.proxyOptions(command)...)
}

// proxyOptions are the proxy flags a command takes for the server's -proxy
// and -chrome-proxy: each command names them its own way.
func (h heldRun) proxyOptions(command string) []string {
	if h.Proxy == "" && h.ChromeProxy == "" {
		return nil
	}
	var out []string
	switch command {
	case "run", "plan", "resume":
		if h.Proxy != "" {
			out = append(out, "-proxy", h.Proxy)
			if h.sources() != "none" {
				out = append(out, "-source-proxy", h.Proxy)
			}
			if hp, auth := h.socksHostPort(); hp != "" {
				out = append(out, "-port-proxy", hp)
				if auth != "" {
					out = append(out, "-port-proxy-auth", auth)
				}
			}
		}
		if h.ChromeProxy != "" {
			out = append(out, "-chrome-proxy", h.ChromeProxy)
		}
	case "roles", "probe", "dirs", "params":
		if h.Proxy != "" {
			out = append(out, "-proxy", h.Proxy)
		}
	case "subs":
		if h.Proxy != "" {
			out = append(out, "-proxy", h.Proxy, "-http-proxy", h.Proxy) // its sources, and the names it looks up with -live
		}
	case "ports":
		if hp, auth := h.socksHostPort(); hp != "" {
			out = append(out, "-proxy", hp)
			if auth != "" {
				out = append(out, "-proxy-auth", auth)
			}
		}
	case "dns":
		if hp, _ := h.socksHostPort(); hp != "" {
			out = append(out, "-proxy", h.Proxy)
		}
	}
	return out
}

// socksHostPort is the -proxy as ports takes it (host:port, and user:password
// apart), "" when it is not a socks5 proxy.
func (h heldRun) socksHostPort() (hostPort, auth string) {
	u, err := url.Parse(h.Proxy)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return "", ""
	}
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = u.User.Username() + ":" + pw
	}
	return u.Host, auth
}

// proxyRefusal says why a command cannot go through the server's -proxy: a
// port scan and a DNS lookup are no HTTP, and an http proxy carries neither.
// Sent anyway they would go around the proxy the server was told to use.
func (h heldRun) proxyRefusal(command string) error {
	if h.Proxy == "" || (command != "ports" && command != "dns") {
		return nil
	}
	if hp, _ := h.socksHostPort(); hp == "" {
		return fmt.Errorf("azhaq %s sends no HTTP and this server's -proxy (%s) is not a socks5 proxy: it carries only HTTP, so the call is refused rather than sent around it (restart azhaq mcp with a socks5:// -proxy, or without -proxy)", command, withoutUserinfo(h.Proxy))
	}
	return nil
}

// view is the held options as azhaq_scope and azhaq_status show them, with
// what an option left unset means.
func (h heldRun) view() map[string]any {
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	return map[string]any{
		"resolvers":           or(h.Resolvers, "default public resolvers"),
		"proxy":               h.proxyView(),
		"sources":             h.sources(),
		"skip":                splitList(h.Skip),
		"no_takeover":         h.NoTakeover,
		"history":             h.History,
		"allow_writes":        h.AllowWrites,
		"writes":              map[bool]string{false: "refused before anything is sent: azhaq_params with a body method, azhaq_roles_writes and graphql (an introspection POST) need -allow-writes at start; the one POST a call may send is the sign-in of login", true: "allowed (-allow-writes): azhaq_params with a body method, azhaq_roles_writes and graphql"}[h.AllowWrites],
		"state_changing_gets": map[bool]string{false: "held back: a GET whose own path, query or API operation declares a state change (a target a call names, found on the way, or a word of a wordlist) is listed as skipped, not sent (-send-state-changing at start sends them)", true: "sent (-send-state-changing)"}[h.SendStateChanging],
		"chrome":              map[bool]string{false: "needs its sandbox: where the system gives none, Chrome does not start (-chrome-no-sandbox at start allows it)", true: "may run without its sandbox (-chrome-no-sandbox)"}[h.ChromeNoSandbox],
	}
}

// proxyView is the proxy as azhaq_status shows it, without a password.
func (h heldRun) proxyView() string {
	switch {
	case h.Proxy == "" && h.ChromeProxy == "":
		return "none: requests go direct (the environment's HTTP_PROXY and HTTPS_PROXY apply, except to loopback targets, which stay direct)"
	case h.Proxy == "":
		return "Chrome's connections through " + withoutUserinfo(h.ChromeProxy) + " (-chrome-proxy); other requests direct"
	}
	out := "every tool's requests through " + withoutUserinfo(h.Proxy) + " (-proxy)"
	if hp, _ := h.socksHostPort(); hp == "" {
		out += "; azhaq_ports and azhaq_dns are refused: an http proxy carries no TCP or DNS"
	}
	if h.ChromeProxy != "" {
		out += "; Chrome's connections through " + withoutUserinfo(h.ChromeProxy) + " (-chrome-proxy)"
	}
	return out
}

// text is the held options as the server says them at start.
func (h heldRun) text() string {
	var out []string
	if h.Resolvers != "" {
		out = append(out, "resolvers "+h.Resolvers)
	}
	if h.Proxy != "" {
		out = append(out, "proxy "+withoutUserinfo(h.Proxy))
	}
	if h.ChromeProxy != "" {
		out = append(out, "chrome proxy "+withoutUserinfo(h.ChromeProxy))
	}
	out = append(out, "sources "+h.sources())
	if h.History {
		out = append(out, "name history read and written")
	} else {
		out = append(out, "no name history")
	}
	if h.Skip != "" {
		out = append(out, "skip "+h.Skip)
	}
	if h.NoTakeover {
		out = append(out, "no takeover check")
	}
	if h.ChromeNoSandbox {
		out = append(out, "Chrome may run without its sandbox")
	}
	if h.AllowWrites {
		out = append(out, "writes allowed (-allow-writes)")
	}
	if h.SendStateChanging {
		out = append(out, "state-changing GETs found on the way are sent (-send-state-changing)")
	}
	return strings.Join(out, ", ")
}

func cmdMCP(args []string) error {
	fs := newFlags("mcp")
	var allow, deny, denyPath stringsFlag
	scopeSpec := fs.String("scope", "", "a program's scope every tool is held to: a file, or hackerone, bugcrowd, intigriti, yeswehack with -program")
	program := fs.String("program", "", "the program to take from -scope")
	fs.Var(&allow, "allow", "a domain or host the tools may touch; HOST:PORT allows that host on that port only (repeatable); with -scope, added to it")
	fs.Var(&deny, "deny", "a domain or host the tools must not touch (repeatable)")
	fs.Var(&denyPath, "deny-path", "a regular expression on a URL's path and query: a URL it matches is never requested by any tool (repeatable)")
	budget := fs.Int64("max-requests", 0, "requests to targets all tool calls together may send (0: no cap)")
	rate := fs.Float64("rate", 0, "requests per second to targets in every tool call (0: no pace)")
	dir := fs.String("dir", "azhaq-mcp", "directory for the workspaces the tools write")
	resolvers := fs.String("resolvers", "", "DNS resolvers every tool uses (a comma list or a file, as run -resolvers): fixed at start, no tool argument sets them")
	proxyFlag := fs.String("proxy", "", "send every tool's requests through this proxy (http://, https:// or socks5://; loopback targets too, which the environment's proxy never carries): fixed at start, no tool argument sets it. azhaq_ports and azhaq_dns go through it only when it is socks5, and are refused otherwise")
	chromeProxy := fs.String("chrome-proxy", "", "send Chrome's own connections through this http or socks5 proxy (default: -proxy, else the environment's): fixed at start")
	sources := fs.String("sources", "", "subdomain sources every tool may ask, comma-separated (default none: no third party at all — no source, archive, RDAP or search engine — only the resolvers and the targets are asked; name the sources at start to ask them); fixed at start")
	history := fs.Bool("history", false, "read and write the name history (names earlier runs found): without it no tool reads or writes it; fixed at start")
	allowWrites := fs.Bool("allow-writes", false, "let tools send writes: azhaq_params with a body method (POST, JSON or XML), azhaq_roles_writes and graphql (the introspection POST of azhaq_map and azhaq_plan); without it those calls are refused before anything is sent; the sign-in POST of login is not one of them; fixed at start")
	skip := fs.String("skip", "", "collectors no tool runs, comma-separated (azhaq plan lists them): fixed at start")
	noTakeover := fs.Bool("no-takeover", false, "no tool checks CNAMEs for a takeover: fixed at start")
	chromeNoSandbox := fs.Bool("chrome-no-sandbox", false, "let Chrome run without its sandbox where the system gives it none (the tools that load pages in Chrome, such as azhaq_map with browser, and sign in with it): fixed at start. The pages are the targets' and untrusted: use a throwaway environment. By default Chrome does not start then")
	sendState := fs.Bool("send-state-changing", false, "let the tools send the GETs that are held back because their own name declares a state change, a target a call names included (azhaq docs concepts: State-changing requests); fixed at start, no tool argument sets it")
	unlocked := fs.Bool("unlocked", false, "serve without a scope: any target a tool is given may be touched (port scans stay refused)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := scope.CompilePaths(denyPath); err != nil {
		return usagef("%v", err)
	}
	if *scopeSpec == "" && len(allow) == 0 && !*unlocked {
		// An assistant names its own targets: without a scope, nothing
		// holds it to the program.
		return usagef("azhaq mcp holds an assistant to a scope: give -allow DOMAIN (repeatable) or -scope, or -unlocked to let it touch any target it names")
	}
	held, err := checkHeld(*resolvers, *sources, *skip, *noTakeover)
	if err != nil {
		return err
	}
	if *proxyFlag != "" {
		if _, err := parseProxy(*proxyFlag); err != nil {
			return err
		}
		held.Proxy = *proxyFlag
	}
	if *chromeProxy != "" {
		if u, err := url.Parse(*chromeProxy); err != nil || u.Host == "" {
			return usagef("-chrome-proxy wants a URL such as http://127.0.0.1:8080 or socks5://127.0.0.1:9050, got %q", *chromeProxy)
		}
		held.ChromeProxy = *chromeProxy
	}
	held.ChromeNoSandbox = *chromeNoSandbox
	held.History = *history
	held.AllowWrites = *allowWrites
	held.SendStateChanging = *sendState
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	s := &mcpServer{exe: exe, dir: *dir, rate: *rate, budget: *budget, held: held}
	if *scopeSpec != "" {
		sc, err := loadScope(*scopeSpec, *program)
		if err != nil {
			return err
		}
		allow = append(allow, sc.Allow...)
		deny = append(deny, sc.Deny...)
	}
	for _, a := range allow {
		s.lock = append(s.lock, "-allow", a)
	}
	for _, d := range deny {
		s.lock = append(s.lock, "-deny", d)
	}
	for _, d := range denyPath {
		s.lock = append(s.lock, "-deny-path", d)
	}
	s.locked = len(allow) > 0
	fmt.Fprintf(os.Stderr, "azhaq mcp %s: %d allow, %d deny and %d deny-path rules, budget %s, %s, workspaces in %s\n", version, len(allow), len(deny), len(denyPath), budgetText(*budget), held.text(), *dir)
	ctx, stop := stopContext()
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.serve(os.Stdin, os.Stdout) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		// As Ctrl-C ends a run: each command in flight is interrupted, so it
		// stops sending, seals its ledger and answers with its summary.
		s.cancelAll()
		s.calls.Wait()
		return nil
	}
}

// checkHeld refuses a held option no run would accept, at start rather than
// in each call, and keeps a resolvers file as the resolvers it holds, as
// resume does: a file that changes or goes away later must not change what
// a held run asks.
func checkHeld(resolvers, sources, skip string, noTakeover bool) (heldRun, error) {
	h := heldRun{Resolvers: resolvers, Sources: sources, Skip: skip, NoTakeover: noTakeover}
	if resolvers != "" {
		keys, err := dnsr.ParseResolvers(resolvers)
		if err != nil {
			return h, usagef("-resolvers: %v", err)
		}
		if isFile(resolvers) {
			h.Resolvers = strings.Join(keys, ",")
		}
	}
	if sources != "" && sources != "none" {
		if unknown := subcol.Unknown(splitList(sources)); len(unknown) > 0 {
			return h, usagef("-sources: no source named %s (azhaq subs -ls lists them)", strings.Join(unknown, ", "))
		}
	}
	if _, err := resolveSkip(splitList(skip)); err != nil {
		return h, usagef("-skip: %v", err)
	}
	return h, nil
}

// cancelAll interrupts every request in flight and starts no other.
func (s *mcpServer) cancelAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	for _, cancel := range s.running {
		cancel()
	}
}

func budgetText(n int64) string {
	if n <= 0 {
		return "none"
	}
	return fmt.Sprintf("%d requests", n)
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *mcpServer) serve(in io.Reader, out io.Writer) error {
	s.out = json.NewEncoder(out)
	s.mu.Lock()
	s.running, s.dropped = map[string]context.CancelFunc{}, map[string]bool{}
	s.mu.Unlock()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var m rpcMsg
		if err := json.Unmarshal(line, &m); err != nil {
			s.send(rpcMsg{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error: " + err.Error()}})
			continue
		}
		if m.Method == "" {
			continue // a response to something the server never asks
		}
		if len(m.ID) == 0 {
			s.notification(m)
			continue
		}
		// The lifecycle: initialize first, once, and answered before the next
		// line is read; until then only ping is answered.
		if m.Method == "initialize" {
			s.initialize(m)
			continue
		}
		if m.Method != "ping" && !s.isStarted() {
			s.fail(m.ID, -32600, "invalid request: the server is not initialized; send initialize first, then notifications/initialized")
			continue
		}
		// Only a tool call takes time: everything else is answered here, in
		// the order it was sent.
		if m.Method != "tools/call" {
			s.mu.Lock()
			stopped := s.stopped
			s.mu.Unlock()
			if stopped {
				break
			}
			s.request(context.Background(), m)
			continue
		}
		// Known before it starts, so a cancellation sent right after the
		// request finds it.
		id := idKey(m.ID)
		ctx, cancel := context.WithCancel(context.Background())
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			cancel()
			break
		}
		s.running[id] = cancel
		s.calls.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.calls.Done()
			defer func() {
				cancel()
				s.mu.Lock()
				delete(s.running, id)
				delete(s.dropped, id)
				s.mu.Unlock()
			}()
			defer func() {
				// A bug in one tool call ends that call, not the server.
				if r := recover(); r != nil {
					s.fail(m.ID, -32603, fmt.Sprintf("internal error: %v", r))
				}
			}()
			s.request(ctx, m)
		}()
	}
	s.calls.Wait()
	return sc.Err()
}

// idKey is a request id as a map key: 7 and 7.0 or "a" written with
// other spacing are the same request.
func idKey(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (s *mcpServer) send(m rpcMsg) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	m.JSONRPC = "2.0"
	_ = s.out.Encode(m)
}

// answer sends the response to a request, unless the client cancelled
// it: it does not expect one then.
func (s *mcpServer) answer(m rpcMsg) {
	s.mu.Lock()
	dropped := s.dropped[idKey(m.ID)]
	s.mu.Unlock()
	if !dropped {
		s.send(m)
	}
}

func (s *mcpServer) reply(id json.RawMessage, result any) {
	s.answer(rpcMsg{ID: id, Result: result})
}

func (s *mcpServer) fail(id json.RawMessage, code int, msg string) {
	s.answer(rpcMsg{ID: id, Error: &rpcError{code, msg}})
}

func (s *mcpServer) notification(m rpcMsg) {
	switch m.Method {
	case "notifications/cancelled":
		var p struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(m.Params, &p) != nil || len(p.RequestID) == 0 {
			return
		}
		// The command is stopped and keeps what it found; the request
		// gets no response.
		id := idKey(p.RequestID)
		s.mu.Lock()
		cancel := s.running[id]
		if cancel != nil {
			s.dropped[id] = true
		}
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
}

func (s *mcpServer) isStarted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// initialize answers the first initialize of a connection with the server's
// version, capabilities and instructions; a second one is an error.
func (s *mcpServer) initialize(m rpcMsg) {
	s.mu.Lock()
	again := s.started
	s.started = true
	s.mu.Unlock()
	if again {
		s.fail(m.ID, -32600, "invalid request: the server is already initialized")
		return
	}
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(m.Params, &p)
	v := mcpVersions[1]
	for _, x := range mcpVersions {
		if x == p.ProtocolVersion {
			v = x
		}
	}
	s.reply(m.ID, map[string]any{
		"protocolVersion": v,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "azhaq", "title": "Azhaq recon", "version": version},
		"instructions":    s.instructions(),
	})
}

func (s *mcpServer) request(ctx context.Context, m rpcMsg) {
	switch m.Method {
	case "ping":
		s.reply(m.ID, map[string]any{})
	case "shutdown":
		// Not MCP's (the client closes stdin), but clients built on the
		// language-server pattern send it: answered, and the server ends
		// when stdin does.
		s.reply(m.ID, map[string]any{})
	case "tools/list":
		s.reply(m.ID, map[string]any{"tools": mcpTools()})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      struct {
				ProgressToken any `json:"progressToken"`
			} `json:"_meta"`
		}
		// Read as any: arguments that are not an object are refused by the
		// schema, which says what they should be.
		var args any
		err := json.Unmarshal(m.Params, &p)
		if err == nil && len(p.Arguments) > 0 {
			err = json.Unmarshal(p.Arguments, &args)
		}
		if err != nil {
			s.fail(m.ID, -32602, "invalid params: "+err.Error())
			return
		}
		if err := checkArgs(p.Name, args); err != nil {
			s.fail(m.ID, -32602, err.Error())
			return
		}
		a, _ := args.(map[string]any)
		res, err := s.call(ctx, p.Name, a, p.Meta.ProgressToken)
		if err != nil {
			s.reply(m.ID, toolText(err.Error(), true))
			return
		}
		s.reply(m.ID, res)
	default:
		s.fail(m.ID, -32601, "method not found: "+m.Method)
	}
}

func (s *mcpServer) instructions() string {
	lock := "No scope is locked: every target an argument names may be touched. Start the server with -allow or -scope to hold the tools to a program."
	if s.locked {
		lock = "The tools are held to a scope fixed at start; targets outside it are skipped and listed in each summary, never requested."
	}
	var held string
	if h := s.held; h != (heldRun{}) {
		held = "Fixed at start too, and not settable by a call: " + h.text() + "."
	}
	return strings.Join(slices.DeleteFunc([]string{
		"Azhaq maps targets for security research: names, web services, pages, JavaScript routes, API operations, forms, parameters and access by role, in one graph per workspace. It never sends attack payloads.",
		lock,
		held,
		"Budget: " + budgetText(s.budget) + " for all calls together. Every result has a summary: results, failures (retryable or not), what was skipped and why, the limit that stopped the work; azhaq_resume continues a run a limit or a cancellation stopped.",
		"Typical flow: azhaq_plan to see what a run would send, azhaq_map to map a URL or domain into a workspace, azhaq_query and azhaq_show to read it, azhaq_roles to compare sessions, azhaq_export for Burp, Postman or ZAP.",
	}, func(x string) bool { return x == "" }), " ")
}

// toolText is a tool result: one text block, compact JSON for data. The
// same data is not sent again as structuredContent: a client that reads
// both would pay for it twice.
func toolText(text string, isError bool) map[string]any {
	res := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
	if isError {
		res["isError"] = true
	}
	return res
}

// flight is a call that is running and sends requests to targets: the
// command and the -max-requests it was handed, the most it can add to used
// when it ends (0: the server has no budget, so none was handed).
type flight struct {
	command string
	max     int64
	since   time.Time
}

// takeOff notes a running call; landed removes it, with the requests it sent
// charged to used in the same step, so that no status sees both or neither.
func (s *mcpServer) takeOff(command string, max int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flying == nil {
		s.flying = map[int]flight{}
	}
	s.flyID++
	s.flying[s.flyID] = flight{command, max, time.Now()}
	return s.flyID
}

func (s *mcpServer) landed(id int, sent int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used += sent
	delete(s.flying, id)
}

// run executes azhaq with args, with the server's limits, and returns its
// stdout lines and its JSON summary.
type cmdResult struct {
	lines   []string
	summary map[string]any
	stderr  string
}

// progressFirst and progressEvery pace the progress notifications of a
// call: the first early, so a client sees the call is alive, then
// regularly (some clients reset their timeout on each).
var progressFirst, progressEvery = time.Second, 5 * time.Second

func (s *mcpServer) run(ctx context.Context, progress any, touches bool, args ...string) (cmdResult, error) {
	if err := s.held.proxyRefusal(args[0]); err != nil {
		return cmdResult{}, err
	}
	flightID, handed := 0, int64(0)
	if touches {
		// One at a time: calls made at once would each see the whole
		// budget left and each keep the pace, together exceeding both.
		s.mu.Lock()
		if s.sending == nil {
			s.sending = make(chan struct{}, 1)
		}
		sem := s.sending
		s.mu.Unlock()
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return cmdResult{}, ctx.Err()
		}
		defer func() { <-sem }()
		args = append(args, s.lockFor(args[0])...)
		if s.rate > 0 {
			args = append(args, "-rate", fmt.Sprint(s.rate))
		}
		if s.budget > 0 {
			s.mu.Lock()
			left := s.budget - s.used
			s.mu.Unlock()
			if left <= 0 {
				return cmdResult{}, fmt.Errorf("the request budget of this server (%d) is spent; restart azhaq mcp with a larger -max-requests", s.budget)
			}
			args = append(args, "-max-requests", fmt.Sprint(left))
			handed = left
		}
		// Running from here: azhaq_status lists it, as its requests are not
		// in used until it ends.
		flightID = s.takeOff(args[0], handed)
		defer func() { s.landed(flightID, 0) }()
	}
	args = append(args, s.held.options(args[0])...)
	cmd := exec.Command(s.exe, args...)
	// The targets are the client's: a state-changing GET among them is held
	// back like a found one (see holdGivenTargets).
	cmd.Env = append(os.Environ(), holdGivenEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return cmdResult{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t0 := time.Now()
	tick := time.NewTimer(progressFirst)
	defer tick.Stop()
	var waitErr error
wait:
	for {
		select {
		case waitErr = <-done:
			break wait
		case <-ctx.Done():
			// Interrupted, a run keeps what it found and says so.
			_ = cmd.Process.Signal(syscall.SIGINT)
			select {
			case waitErr = <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				waitErr = <-done
			}
			break wait
		case <-tick.C:
			tick.Reset(progressEvery)
			if progress != nil {
				took := time.Since(t0)
				s.send(rpcMsg{Method: "notifications/progress", Params: mustJSON(map[string]any{
					"progressToken": progress, "progress": took.Round(100 * time.Millisecond).Seconds(),
					"message": fmt.Sprintf("azhaq %s: working, %s", args[0], took.Round(time.Second)),
				})})
			}
		}
	}
	res := cmdResult{stderr: stderr.String()}
	for _, l := range strings.Split(stdout.String(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			res.lines = append(res.lines, l)
		}
	}
	for _, l := range strings.Split(res.stderr, "\n") {
		var sum map[string]any
		if strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &sum) == nil && sum["type"] == "summary" {
			res.summary = sum
		}
	}
	var runErr error
	switch {
	case res.summary != nil:
		if n, ok := res.summary["requests"].(float64); ok {
			s.landed(flightID, int64(n))
		}
		if msg, _ := res.summary["error"].(string); msg != "" {
			runErr = stderrError(msg, nil) // the command could not do its job
		}
		// else: the summary says how it went, exit code included
	case waitErr != nil:
		runErr = stderrError(res.stderr, waitErr)
	}
	s.noteRun(args[0], res, runErr)
	return res, runErr
}

// runRecord is a workspace's latest command that failed outright in this
// server's session: a call's own outcome, which nothing on disk records (a
// database cannot say a call failed, only what work is left).
type runRecord struct {
	tool   string
	detail string
}

// noteRun keeps the failure of a command that runs work in a workspace.
// Where a workspace stands, complete or not, is read from its database by
// azhaq_status: a call's summary says it of that call alone (a query of
// the workspace has a summary too, with nothing stopped in it).
func (s *mcpServer) noteRun(tool string, r cmdResult, callErr error) {
	if tool != "run" && tool != "resume" && tool != "roles" {
		return
	}
	db, _ := r.summary["db"].(string)
	if db == "" {
		return // named no workspace
	}
	ws := strings.TrimSuffix(filepath.Base(db), ".db")
	s.mu.Lock()
	defer s.mu.Unlock()
	if callErr == nil {
		delete(s.runs, ws)
		return
	}
	if s.runs == nil {
		s.runs = map[string]runRecord{}
	}
	s.runs[ws] = runRecord{tool: tool, detail: callErr.Error()}
}

// output runs a command that reads a workspace and returns its stdout as
// it is: an export is not lines to trim.
func (s *mcpServer) output(ctx context.Context, args ...string) ([]byte, error) {
	raw, _, err := s.outputNotes(ctx, args...)
	return raw, err
}

// outputNotes is output that also gives what the command said on stderr
// when it succeeded: notes about what the output holds.
func (s *mcpServer) outputNotes(ctx context.Context, args ...string) ([]byte, string, error) {
	cmd := exec.CommandContext(ctx, s.exe, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, "", stderrError(stderr.String(), err)
	}
	return raw, strings.TrimSpace(stderr.String()), nil
}

// stderrError is the error a command printed, without what only makes
// sense on a command line: the "azhaq:" prefix and the pointer to its
// help.
func stderrError(stderr string, fallback error) error {
	var msg []string
	for _, l := range strings.Split(stderr, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "{") {
			// A summary with -json: its error.
			var sum struct {
				Error string `json:"error"`
			}
			if json.Unmarshal([]byte(l), &sum) != nil {
				continue
			}
			l = sum.Error
		}
		if l == "" || strings.Contains(l, "azhaq help ") {
			continue
		}
		msg = append(msg, strings.TrimPrefix(l, "azhaq: "))
	}
	if len(msg) == 0 {
		if fallback == nil {
			fallback = errors.New("the command failed without saying why")
		}
		return fallback
	}
	return errors.New(strings.Join(msg, "\n"))
}

func mustJSON(v any) json.RawMessage {
	raw, _ := json.Marshal(v)
	return raw
}

// workspace is the database a tool call reads or writes: a name inside
// the server's directory, never a path elsewhere.
var workspaceName = lazyre.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (s *mcpServer) workspace(a map[string]any) (string, error) {
	name := wsName(a)
	if !workspaceName.MatchString(name) {
		return "", fmt.Errorf("workspace %q: letters, digits, dot, dash and underscore only", name)
	}
	return filepath.Join(s.dir, name+".db"), nil
}

// existing is the database of a workspace a tool reads: it must exist.
func (s *mcpServer) existing(a map[string]any) (string, error) {
	db, err := s.workspace(a)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(db); err != nil {
		return "", fmt.Errorf("there is no workspace %q; azhaq_workspaces lists them", wsName(a))
	}
	return db, nil
}

// wsName is the workspace an argument names, "default" when none.
func wsName(a map[string]any) string {
	name := strings.TrimSuffix(str(a, "workspace"), ".db")
	if name == "" {
		name = "default"
	}
	return name
}

func str(a map[string]any, k string) string {
	v, _ := a[k].(string)
	return strings.TrimSpace(v)
}

func strList(a map[string]any, k string) []string {
	switch v := a[k].(type) {
	case string:
		if v = strings.TrimSpace(v); v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

// num is a positive whole-number argument, at most 1<<30; anything else
// (absent, negative, a fraction, 1e19) is def.
func num(a map[string]any, k string, def int) int {
	if v, ok := a[k].(float64); ok && v > 0 && v == math.Trunc(v) {
		return int(min(v, 1<<30)) // past the end of anything: an offset beyond it is past its end, not the start
	}
	return def
}

func boolean(a map[string]any, k string) bool {
	v, _ := a[k].(bool)
	return v
}

// rows parses JSON lines, keeping at most limit.
func rows(lines []string, limit int) ([]any, bool) {
	var out []any
	for _, l := range lines {
		if len(out) == limit {
			return out, true
		}
		var v any
		if json.Unmarshal([]byte(l), &v) == nil {
			out = append(out, v)
		}
	}
	return out, false
}

// maxLimit caps the rows of one result, whatever limit asks: a larger
// answer fills a client's context instead of answering its question.
const maxLimit = 1000

// queryFields are the columns azhaq_query returns when fields names none:
// enough to pick the next question, without a full row's proof, scope and
// first_seen (100 rows of Juice Shop: 16 KB instead of 27).
const queryFields = "key,type,role,coverage,status,title,methods,params,count"

// listPrefix starts the name of a target list the server writes for a
// command: removed when the command is done, kept while the run it
// started can be resumed (azhaq resume reads it again).
const listPrefix = ".targets-"

func (s *mcpServer) call(ctx context.Context, name string, a map[string]any, progress any) (map[string]any, error) {
	if a == nil {
		a = map[string]any{}
	}
	limit := min(num(a, "limit", 100), maxLimit)
	ws := wsName(a)
	// A header that names a host is held to the lock as the CLI holds it
	// (hostHeadersFrom): in scope it is sent, outside it is refused here,
	// before any command starts. Without a lock the command decides.
	if err := s.hostHeadersInScope(a); err != nil {
		return nil, err
	}
	result := func(r cmdResult, extra map[string]any) (map[string]any, error) {
		s.forMCP(r.summary, ws)
		data := map[string]any{"summary": r.summary}
		for k, v := range extra {
			data[k] = v
		}
		raw, _ := json.Marshal(data)
		return toolText(string(raw), false), nil
	}
	listed := func(r cmdResult) (map[string]any, error) {
		got, cut := rows(r.lines, limit)
		extra := map[string]any{"rows": got}
		if cut {
			extra["truncated"] = fmt.Sprintf("%d rows, the first %d shown; narrow the question, or raise limit (at most %d)", len(r.lines), limit, maxLimit)
		}
		return result(r, extra)
	}
	// targets, session and runFlags are the shared helpers below: a plan
	// and the call it plans are built by the one code path (mapCallArgs).
	targets := func() (args []string, list string, err error) { return s.targetArgs(a) }
	session := func() []string { return sessionArgs(a) }
	runFlags := func() []string { return mapFlags(a) }
	switch name {
	case "azhaq_scope":
		s.mu.Lock()
		used := s.used
		s.mu.Unlock()
		raw, _ := json.Marshal(map[string]any{"about": s.instructions(), "locked": s.locked, "rules": s.lock, "run_options": s.held.view(), "budget": s.budget, "used": used, "rate": s.rate})
		return toolText(string(raw), false), nil
	case "azhaq_plan":
		args, list, err := s.mapCallArgs(a, "plan", "")
		if err != nil {
			return nil, err
		}
		if list != "" {
			defer os.Remove(list) //nolint:errcheck // Best-effort cleanup of temporary data.
		}
		r, err := s.run(ctx, progress, true, args...)
		if err != nil {
			return nil, err
		}
		got, _ := rows(r.lines, 1)
		return result(r, map[string]any{"plan": got})
	case "azhaq_map":
		db, err := s.workspace(a)
		if err != nil {
			return nil, err
		}
		args, list, err := s.mapCallArgs(a, "run", db)
		if err != nil {
			return nil, err
		}
		r, err := s.run(ctx, progress, true, args...)
		if list != "" && (err != nil || r.summary["resume"] == nil) {
			os.Remove(list) //nolint:errcheck // Best-effort cleanup of temporary data. nothing will read it again
		}
		if err != nil {
			return nil, err
		}
		return s.mapped(ctx, r, db, limit, result)
	case "azhaq_resume":
		db, err := s.existing(a)
		if err != nil {
			return nil, err
		}
		list, err := s.resumable(db)
		if err != nil {
			return nil, err
		}
		r, err := s.run(ctx, progress, true, append([]string{"resume", "-db", db, "-quiet", "-json"}, session()...)...)
		if err != nil {
			return nil, err
		}
		if list != "" && r.summary["resume"] == nil {
			os.Remove(list) //nolint:errcheck // Best-effort cleanup of temporary data. the run is complete
		}
		return s.mapped(ctx, r, db, limit, result)
	case "azhaq_subdomains":
		ds := strList(a, "domain")
		if len(ds) == 0 {
			return nil, errors.New("give domain")
		}
		args := []string{"subs", "-json", "-silent"}
		for _, d := range ds {
			// Passive, but the sources learn what the assistant asks about:
			// the scope holds here too.
			if !s.allows(d) {
				return nil, fmt.Errorf("%s is outside the scope this server was started with", d)
			}
			args = append(args, "-d", d)
		}
		if s.held.sources() == "none" {
			return nil, errors.New("this server asks no third party (it was not started with -sources naming any): every subdomain source is one")
		}
		if boolean(a, "live") {
			args = append(args, "-live")
		}
		if a["workspace"] != nil {
			db, err := s.workspace(a)
			if err != nil {
				return nil, err
			}
			args = append(args, "-db", db)
		}
		run := s.runLedgered
		if a["workspace"] != nil {
			run = s.run // the workspace's own ledger
		}
		r, err := run(ctx, progress, false, args...)
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_probe":
		ts := strList(a, "targets")
		if len(ts) == 0 {
			return nil, errors.New("give targets: URLs, hosts, host:port or addresses")
		}
		f, err := os.CreateTemp(s.dir, listPrefix+"*.txt")
		if err != nil {
			return nil, err
		}
		_, err = f.WriteString(strings.Join(ts, "\n") + "\n")
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, errors.Join(err, os.Remove(f.Name()))
		}
		defer os.Remove(f.Name()) //nolint:errcheck // Best-effort cleanup of temporary data.
		r, err := s.runLedgered(ctx, progress, true, "probe", "-json", "-silent", "-l", f.Name())
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_ports":
		if !s.locked {
			return nil, errors.New("port scans need a scope: start azhaq mcp with -allow or -scope")
		}
		hs := strList(a, "hosts")
		if len(hs) == 0 {
			return nil, errors.New("give hosts")
		}
		args := []string{"ports", "-json", "-silent"}
		for _, h := range hs {
			args = append(args, "-host", h)
		}
		if p := str(a, "ports"); p != "" {
			args = append(args, "-p", p)
		}
		if u := str(a, "udp_ports"); u != "" {
			if _, err := portscan.UDPPorts(u); err != nil {
				return nil, fmt.Errorf("udp_ports: %v", err)
			}
			args = append(args, "-pu", u)
		}
		for _, h := range hs {
			if !s.allows(h) {
				return nil, fmt.Errorf("%s is outside the scope this server was started with", h)
			}
		}
		// The lock is the scope; each connect counts against the server's
		// request budget and is paced at its -rate.
		r, err := s.runLedgered(ctx, progress, true, args...)
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_dirs":
		ts := strList(a, "targets")
		if len(ts) == 0 {
			return nil, errors.New("give targets: web services such as https://app.example.com/")
		}
		if err := s.checkTargetsInScope(ts); err != nil {
			return nil, err
		}
		args := []string{"dirs", "-json", "-silent"}
		for _, t := range ts {
			args = append(args, "-u", t)
		}
		wf, done, err := s.wordsFile(a, "words")
		if err != nil {
			return nil, err
		}
		defer done()
		if wf != "" {
			args = append(args, "-w", wf)
		}
		if ext := strList(a, "extensions"); len(ext) > 0 {
			args = append(args, "-e", strings.Join(ext, ","))
		}
		run := s.runLedgered
		if a["workspace"] != nil {
			db, err := s.workspace(a)
			if err != nil {
				return nil, err
			}
			args = append(args, "-db", db)
			run = s.run
		}
		r, err := run(ctx, progress, true, args...)
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_params":
		ts := strList(a, "targets")
		if len(ts) == 0 {
			return nil, errors.New("give targets: page URLs")
		}
		if err := s.checkTargetsInScope(ts); err != nil {
			return nil, err
		}
		method := strings.ToUpper(str(a, "method"))
		if method == "" {
			method = "GET"
		}
		switch method {
		case "GET", "POST", "JSON", "XML":
		default:
			return nil, fmt.Errorf("method %q: use GET, POST, JSON or XML", method)
		}
		if method != "GET" && !s.held.AllowWrites {
			return nil, errors.New("method " + method + " sends names in a body, which may change data: this server was not started with -allow-writes, so azhaq_params sends GET only")
		}
		if len(strList(a, "words")) > 0 && str(a, "wordlist") != "" {
			return nil, errors.New("give words or wordlist, not both")
		}
		args := []string{"params", "-json", "-silent", "-X", method}
		for _, t := range ts {
			args = append(args, "-u", t)
		}
		wf, done, err := s.wordsFile(a, "words")
		if err != nil {
			return nil, err
		}
		defer done()
		if wf != "" {
			args = append(args, "-w", wf)
		} else if wl := str(a, "wordlist"); wl != "" {
			args = append(args, "-w", wl)
		}
		run := s.runLedgered
		if a["workspace"] != nil {
			db, err := s.workspace(a)
			if err != nil {
				return nil, err
			}
			args = append(args, "-db", db)
			run = s.run
		}
		r, err := run(ctx, progress, true, args...)
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_dns_brute":
		ds := strList(a, "domain")
		if len(ds) == 0 {
			return nil, errors.New("give domain")
		}
		if len(strList(a, "words")) == 0 {
			return nil, errors.New("give words: the names to guess under each domain (at most 5000; the schema bounds the list)")
		}
		if err := s.checkTargetsInScope(ds); err != nil {
			return nil, err
		}
		if err := s.budgetSpent(); err != nil {
			return nil, err
		}
		wf, done, err := s.wordsFile(a, "words")
		if err != nil {
			return nil, err
		}
		defer done()
		args := []string{"dns", "-json", "-silent", "-w", wf}
		for _, d := range ds {
			args = append(args, "-d", d)
		}
		if s.rate > 0 {
			args = append(args, "-rl", fmt.Sprint(s.rate))
		}
		run := s.runLedgered
		if a["workspace"] != nil {
			db, err := s.workspace(a)
			if err != nil {
				return nil, err
			}
			args = append(args, "-db", db)
			run = s.run
		}
		// dns takes no -rate or -max-requests: the budget was checked
		// above, the pace is -rl, and its scope is the lock's allow and
		// deny rules (lockFor leaves the URL path rules out for dns).
		args = append(args, s.lockFor("dns")...)
		args = append(args, s.held.options("dns")...)
		r, err := run(ctx, progress, false, args...)
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_query":
		db, err := s.existing(a)
		if err != nil {
			return nil, err
		}
		args := []string{"query", "-db", db, "-json", "-limit", fmt.Sprint(limit)}
		for _, k := range []string{"type", "role", "coverage", "status", "method", "host", "match", "scope", "fields"} {
			if v := strList(a, k); len(v) > 0 {
				args = append(args, "-"+k, strings.Join(v, ","))
			}
		}
		if len(strList(a, "fields")) == 0 {
			args = append(args, "-fields", queryFields)
		}
		if boolean(a, "new") {
			args = append(args, "-new")
		}
		r, err := s.run(ctx, nil, false, args...)
		if err != nil {
			return nil, err
		}
		if notes, ok := r.summary["notes"].([]any); ok {
			for i, n := range notes {
				if t, ok := n.(string); ok {
					notes[i] = strings.ReplaceAll(t, "-limit ", "limit ") // the argument, not the flag
				}
			}
		}
		return listed(r)
	case "azhaq_show":
		db, err := s.existing(a)
		if err != nil {
			return nil, err
		}
		key := str(a, "key")
		if key == "" {
			return nil, errors.New("give key: a URL, hostname, address or domain")
		}
		r, err := s.run(ctx, nil, false, "show", "-db", db, "-json", key)
		if err != nil {
			return nil, err
		}
		got, _ := rows(r.lines, 1)
		if len(got) == 0 {
			return nil, stderrError(r.stderr, fmt.Errorf("%s is not in workspace %q", key, ws))
		}
		data := map[string]any{"entity": got[0]}
		raw, _ := json.Marshal(data)
		if len(raw) > maxShowBytes {
			// A GraphQL schema or a long page's facts: the export has them.
			trimPayloads(got[0])
			data["note"] = "large observation fields were left out; azhaq_export (graphql, sdl, openapi, jsonl) has them"
			raw, _ = json.Marshal(data)
		}
		return toolText(string(raw), false), nil
	case "azhaq_roles", "azhaq_roles_writes":
		roles, _ := a["roles"].([]any)
		if len(roles) < 2 {
			return nil, errors.New("give at least two roles: [" + roleAnon + "," + roleHeader + "," + roleLogin + "]")
		}
		db, err := s.workspace(a)
		if err != nil {
			return nil, err
		}
		args := []string{"roles", "-json", "-dir", strings.TrimSuffix(db, ".db") + "-roles"}
		if name == "azhaq_roles_writes" {
			spec := str(a, "replay_writes")
			if spec == "" {
				return nil, errors.New("give replay_writes: the write methods to replay, such as post,put,patch (add delete to delete objects)")
			}
			if _, err := writeMethods(spec); err != nil {
				return nil, err
			}
			if !s.held.AllowWrites && !boolean(a, "dry_writes") {
				return nil, errors.New("role write replay sends writes, which change data: this server was not started with -allow-writes, so azhaq_roles_writes is refused (dry_writes lists the writes and sends none)")
			}
			args = append(args, "-replay-writes", spec)
			if boolean(a, "dry_writes") {
				args = append(args, "-dry-writes")
			}
			if boolean(a, "canary") {
				args = append(args, "-replay-writes-canary")
			}
		}
		if u := str(a, "login_url"); u != "" {
			args = append(args, "-login", u)
		}
		for _, x := range roles {
			r, _ := x.(map[string]any)
			n := str(r, "name")
			switch {
			case n == "":
				return nil, errors.New("every role needs a name")
			case str(r, "user") != "" && len(strList(r, "header")) > 0:
				// roles signs a role in or sends its headers, not both: one
				// of them would be dropped.
				return nil, fmt.Errorf("role %s: give header, or user and password, not both", n)
			case str(r, "user") != "":
				args = append(args, "-role-login", n+"="+str(r, "user")+":"+str(r, "password"))
			case len(strList(r, "header")) > 0:
				for _, h := range strList(r, "header") {
					args = append(args, "-role", n+"="+h)
				}
			default:
				args = append(args, "-role", n)
			}
		}
		if boolean(a, "all") {
			args = append(args, "-all")
		}
		for _, id := range strList(a, "ids") {
			args = append(args, "-id", id)
		}
		t, list, err := targets()
		if err != nil {
			return nil, err
		}
		if list != "" {
			defer os.Remove(list) //nolint:errcheck // Best-effort cleanup of temporary data.
		}
		// The server's budget holds for roles too: what is left of it is the
		// budget of the whole command (the runs, the history reads, the replay).
		share := 0
		if s.budget > 0 {
			s.mu.Lock()
			left := s.budget - s.used
			s.mu.Unlock()
			if left <= 0 {
				return nil, fmt.Errorf("the request budget of this server (%d) is spent; restart azhaq mcp with a larger -max-requests", s.budget)
			}
			share = int(left)
			args = append(args, "-replay-max", fmt.Sprint(share))
		}
		args = append(args, "--")
		args = append(args, t...)
		args = append(args, runFlags()...)
		args = append(args, s.lock...)
		if s.rate > 0 {
			args = append(args, "-rate", fmt.Sprint(s.rate))
		}
		if share > 0 {
			args = append(args, "-max-requests", fmt.Sprint(share))
		}
		r, err := s.run(ctx, progress, false, args...)
		if err != nil {
			return nil, err
		}
		return listed(r)
	case "azhaq_export":
		db, err := s.existing(a)
		if err != nil {
			return nil, err
		}
		format := str(a, "format")
		if format == "" {
			format = "openapi"
		}
		if !slices.Contains(exportFormats, format) {
			return nil, fmt.Errorf("format %q: one of %s", format, strings.Join(exportFormats, ", "))
		}
		raw, notes, err := s.outputNotes(ctx, "export", "-db", db, "-format", format)
		if err != nil {
			return nil, err
		}
		path := exportPath(db, format)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			return nil, err
		}
		abs, _ := filepath.Abs(path)
		text := exportPart(abs, format, raw, num(a, "offset", 0))
		if notes != "" { // after the first line, before the data
			head, rest, _ := strings.Cut(text, "\n")
			text = head + "\nnote: " + strings.ReplaceAll(notes, "\n", "\nnote: ") + "\n" + rest
		}
		return toolText(text, false), nil
	case "azhaq_diff":
		db, err := s.existing(a)
		if err != nil {
			return nil, err
		}
		raw, err := s.output(ctx, "diff", "-db", db, "-jsonl", "-quiet")
		if err != nil {
			return nil, err
		}
		got, cut := rows(strings.Split(string(raw), "\n"), limit)
		data := map[string]any{"changes": got}
		if cut {
			data["truncated"] = true
		}
		out, _ := json.Marshal(data)
		return toolText(string(out), false), nil
	case "azhaq_workspaces":
		files, _ := filepath.Glob(filepath.Join(s.dir, "*.db"))
		var names []string
		for _, f := range files {
			names = append(names, strings.TrimSuffix(filepath.Base(f), ".db"))
		}
		sort.Strings(names)
		data := map[string]any{"workspaces": names, "dir": s.dir}
		out, _ := json.Marshal(data)
		return toolText(string(out), false), nil
	case "azhaq_status":
		return s.status()
	}
	return nil, fmt.Errorf("%w %q", errUnknownTool, name)
}

// targetArgs are the run flags for the targets the arguments name; list
// is the file that holds a list of them, "" when there is none.
func (s *mcpServer) targetArgs(a map[string]any) (args []string, list string, err error) {
	for _, u := range strList(a, "url") {
		args = append(args, "-url", u)
	}
	for _, d := range strList(a, "domain") {
		args = append(args, "-domain", d)
	}
	if boolean(a, "program_scope") {
		if !s.locked {
			return nil, "", errors.New("program_scope needs the server started with -scope")
		}
		args = append(args, s.scopeSeeds()...)
	}
	if ts := strList(a, "targets"); len(ts) > 0 {
		f, err := os.CreateTemp(s.dir, listPrefix+"*.txt")
		if err != nil {
			return nil, "", err
		}
		_, err = f.WriteString(strings.Join(ts, "\n") + "\n")
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, "", errors.Join(err, os.Remove(f.Name()))
		}
		args, list = append(args, "-list", f.Name()), f.Name()
	}
	if len(args) == 0 {
		return nil, "", errors.New("give url, domain or targets")
	}
	return args, list, nil
}

// sessionArgs are the session and time flags of a call's arguments.
func sessionArgs(a map[string]any) []string {
	var f []string
	if t := num(a, "timeout_seconds", 0); t > 0 {
		f = append(f, "-timeout", fmt.Sprintf("%ds", t))
	}
	if l, ok := a["login"].(map[string]any); ok && str(l, "url") != "" {
		f = append(f, "-login", str(l, "url"), "-login-user", str(l, "user"), "-login-pass", str(l, "password"))
	}
	for _, h := range strList(a, "headers") {
		f = append(f, "-header", h)
	}
	return f
}

// mapFlags are the run flags of a map call's arguments besides its targets.
func mapFlags(a map[string]any) []string {
	var f []string
	if boolean(a, "passive") {
		f = append(f, "-passive")
	}
	if boolean(a, "browser") {
		f = append(f, "-browser")
	}
	if boolean(a, "graphql") {
		f = append(f, "-graphql")
	}
	if d, ok := a["depth"].(float64); ok && d >= 0 && d <= 1<<30 {
		f = append(f, "-depth", fmt.Sprint(int(d))) // 0 too: the targets alone
	}
	return append(f, sessionArgs(a)...)
}

// mapCallArgs is the one request-planning code path of azhaq_plan and
// azhaq_map: the same targets and flags, planned by "plan" or sent by
// "run" into db. The server's lock, pace, budget and held options are
// added to both by run, so what a plan lists is what the call sends.
func (s *mcpServer) mapCallArgs(a map[string]any, command, db string) ([]string, string, error) {
	if err := s.checkGraphQL(a); err != nil {
		return nil, "", err
	}
	t, list, err := s.targetArgs(a)
	if err != nil {
		return nil, "", err
	}
	head := []string{"plan", "-json"}
	if command == "run" {
		head = []string{"run", "-quiet", "-json", "-db", db}
	}
	return append(append(head, t...), mapFlags(a)...), list, nil
}

// checkGraphQL refuses graphql before anything is sent unless the server
// was started with -allow-writes: the introspection and the schema
// recovery are POSTs.
func (s *mcpServer) checkGraphQL(a map[string]any) error {
	if boolean(a, "graphql") && !s.held.AllowWrites {
		return errors.New(graphQLRefused)
	}
	return nil
}

const graphQLRefused = "graphql asks each GraphQL endpoint for its schema with a POST (an introspection query, and where it is off, queries that recover the schema from validation errors), which this server sends only when started with -allow-writes"

// checkTargetsInScope refuses targets outside the server's lock before
// any network activity, for the tools whose commands would otherwise
// take the targets given as their own scope (dirs, params, dns).
func (s *mcpServer) checkTargetsInScope(targets []string) error {
	if !s.locked {
		return nil
	}
	for _, t := range targets {
		host, ok := hostOf(t)
		if !ok || host == "" {
			return fmt.Errorf("%s is not a target the scope can be checked against", t)
		}
		if !s.allows(host) {
			return fmt.Errorf("%s is outside the scope this server was started with", t)
		}
	}
	return nil
}

// wordsFile writes a call's word list to a file in the server's
// directory, for the commands that take a wordlist file. The list is
// bounded by the tool's schema (maxItems), so the file is bounded too.
func (s *mcpServer) wordsFile(a map[string]any, key string) (string, func(), error) {
	words := strList(a, key)
	if len(words) == 0 {
		return "", func() {}, nil
	}
	f, err := os.CreateTemp(s.dir, ".words-*.txt")
	if err != nil {
		return "", func() {}, err
	}
	_, err = f.WriteString(strings.Join(words, "\n") + "\n")
	if err = errors.Join(err, f.Close()); err != nil {
		return "", func() {}, errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), func() { os.Remove(f.Name()) }, nil //nolint:errcheck // Best-effort cleanup of temporary data.
}

// mapped is what azhaq_map and azhaq_resume return: the run's summary and
// the highlights of its workspace, what a researcher reads first (what
// needs a session, the API).
func (s *mcpServer) mapped(ctx context.Context, r cmdResult, db string, limit int,
	result func(cmdResult, map[string]any) (map[string]any, error)) (map[string]any, error) {
	if ctx.Err() != nil {
		return result(r, nil) // cancelled: no one reads it
	}
	q, _ := s.run(ctx, nil, false, "query", "-db", db, "-json", "-role", "auth,forbidden,api,app", "-scope", "target", "-limit", fmt.Sprint(limit),
		"-fields", "key,type,role,coverage,status,title,methods,params,body")
	got, cut := rows(q.lines, limit)
	extra := map[string]any{"workspace": strings.TrimSuffix(filepath.Base(db), ".db"), "highlights": got}
	if cut || q.summary != nil && q.summary["notes"] != nil {
		extra["more"] = "call azhaq_query on this workspace for the rest of the map"
	}
	return result(r, extra)
}

// status is azhaq_status: the scope, the request budget and how much of it
// is used, the pace, and every workspace in this server's directory with
// its state, read-only and sending nothing (no command runs for it).
func (s *mcpServer) status() (map[string]any, error) {
	s.mu.Lock()
	used, runs := s.used, make(map[string]runRecord, len(s.runs))
	for k, v := range s.runs {
		runs[k] = v
	}
	inFlight := s.inFlight()
	s.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.db"))
	sort.Strings(files)
	workspaces := make([]map[string]any, 0, len(files))
	for _, f := range files {
		ws := strings.TrimSuffix(filepath.Base(f), ".db")
		workspaces = append(workspaces, s.workspaceStatus(ws, f, runs[ws]))
	}
	budget := map[string]any{"rate": s.rate}
	if s.budget > 0 {
		budget["limit"], budget["used"], budget["left"] = s.budget, used, max(0, s.budget-used)
	} else {
		budget["used"] = used
	}
	raw, _ := json.Marshal(map[string]any{
		"scope":      map[string]any{"locked": s.locked, "rules": s.lock, "run_options": s.held.view()},
		"budget":     budget,
		"in_flight":  inFlight,
		"ledger":     s.serverLedgerPath(),
		"workspaces": workspaces,
	})
	return toolText(string(raw), false), nil
}

// inFlight is the calls running now, for azhaq_status: each with the command
// and the -max-requests it was handed, and the most they can still add to
// the budget's used (reserved); mu is held. used counts only calls that
// ended.
func (s *mcpServer) inFlight() map[string]any {
	ids := make([]int, 0, len(s.flying))
	for id := range s.flying {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	calls := make([]map[string]any, 0, len(ids))
	var reserved int64
	for _, id := range ids {
		f := s.flying[id]
		c := map[string]any{"command": f.command, "seconds": math.Round(time.Since(f.since).Seconds()*10) / 10}
		if f.max > 0 {
			c["max_requests"] = f.max
			reserved += f.max
		}
		calls = append(calls, c)
	}
	out := map[string]any{"count": len(calls), "calls": calls}
	if reserved > 0 {
		out["reserved"] = reserved
	}
	return out
}

// workspaceStatus is one workspace's row for azhaq_status, from what its
// database records of its runs: complete, or stopped with the tasks left,
// the requests the run has sent and the azhaq_resume call that continues
// it. rec adds what the database cannot hold: a command of this session
// that failed outright.
func (s *mcpServer) workspaceStatus(ws, path string, rec runRecord) map[string]any {
	row := map[string]any{"name": ws}
	st, err := store.OpenExisting(path)
	if err != nil {
		row["state"], row["detail"] = "unknown", err.Error()
		return row
	}
	p, err := st.Progress()
	again := st.GetMeta(fuzzResumeKey) != ""
	st.Close() //nolint:errcheck // Release the database handle after the operation.
	if err != nil {
		row["state"], row["detail"] = "unknown", err.Error()
		return row
	}
	if p.Requests > 0 {
		row["requests"] = p.Requests
	}
	switch {
	case p.Resumable:
		row["state"] = "stopped by a limit"
		row["detail"] = fmt.Sprintf("%d tasks left", p.Left)
		row["tasks_left"] = p.Left
		row["resume"] = s.resumeHint(ws)
	case again:
		row["state"], row["detail"] = "stopped by a limit", "a fuzz run to continue"
		row["resume"] = s.resumeHint(ws)
	default:
		row["state"] = "complete"
	}
	if rec.detail != "" {
		// Its last command failed: what the database shows is from before.
		row["state"], row["detail"] = "failed", rec.detail
	}
	return row
}

// resumable checks that a workspace has a run to continue, inside this
// server's lock, and returns the target list that run reads when it is a
// file of the server's, to remove once the run is complete.
func (s *mcpServer) resumable(db string) (string, error) {
	ws := strings.TrimSuffix(filepath.Base(db), ".db")
	st, err := store.OpenExisting(db)
	if err != nil {
		return "", err
	}
	_, args, _, ok, err := st.Resumable()
	st.Close() //nolint:errcheck // Release the database handle after the operation.
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("nothing to resume in workspace %q: every run finished", ws)
	}
	// The options the run was started with come back with it: a run
	// started elsewhere must not bring a wider scope than the server's.
	list := ""
	for i, arg := range args {
		k, v, inline := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		if !inline && i+1 < len(args) {
			v = args[i+1]
		}
		switch k {
		case "list":
			if filepath.Dir(v) == filepath.Clean(s.dir) && strings.HasPrefix(filepath.Base(v), listPrefix) {
				list = v
			}
		case "scope", "program":
			if s.locked {
				return "", fmt.Errorf("the run in workspace %q was started with a program scope of its own, not this server's: map it again with azhaq_map", ws)
			}
		case "allow":
			if s.locked && !slices.Contains(s.allowRules(), v) {
				return "", fmt.Errorf("the run in workspace %q was started with a scope wider than this server's (%s): map it again with azhaq_map", ws, v)
			}
		case "ports":
			if !s.locked {
				return "", errors.New("the run scans ports, which need a scope: start azhaq mcp with -allow or -scope")
			}
		case "graphql":
			if !s.held.AllowWrites {
				return "", fmt.Errorf("the run in workspace %q was started with -graphql: %s", ws, graphQLRefused)
			}
		default:
			// Only what the tools of a server start comes back: a run started
			// elsewhere with -dirs or -dns-brute is not resumed here.
			if !mcpRunFlags[k] {
				return "", fmt.Errorf("the run in workspace %q was started with -%s, which no tool of this server starts: map it again with azhaq_map", ws, k)
			}
		}
	}
	return list, nil
}

// mcpRunFlags are the run options the tools of a server start runs with.
var mcpRunFlags = map[string]bool{
	"url": true, "domain": true, "cidr": true, "passive": true, "browser": true, "graphql": true, "depth": true, "timeout": true,
	"header": true, "login": true, "login-user": true, "max-requests": true, "rate": true, "deny": true, "deny-path": true, "quiet": true,
	"json": true, "probe": true, "no-favicon": true, "skip": true, "port-rate": true, "max-items": true, "live": true,
	"resolvers": true, "sources": true, "no-takeover": true, "chrome-no-sandbox": true, "no-history": true,
	// The runs azhaq_dirs, azhaq_params and azhaq_dns_brute start, for a
	// workspace a resume continues.
	"dirs": true, "dirs-ext": true, "dirs-ic": true, "dirs-depth": true, "dirs-threads": true, "dirs-rate": true,
	"params": true, "params-method": true, "params-writes": true, "params-include": true, "params-per-host": true,
	"params-threads": true, "params-rate": true, "params-chunk": true, "params-timeout": true,
	"dns-brute": true, "ports-udp": true, "no-tech": true, "send-state-changing": true,
}

// forMCP rewrites what a summary says for the command line into what a
// client of the server can do: azhaq_resume continues a stopped run, and
// the next steps are tool calls.
// resumeHint is the azhaq_resume call that continues workspace ws, with a
// note when this server's own budget would refuse it right away.
func (s *mcpServer) resumeHint(ws string) string {
	hint := fmt.Sprintf(`azhaq_resume {"workspace":%q} continues it`, ws)
	s.mu.Lock()
	spent := s.budget > 0 && s.used >= s.budget
	s.mu.Unlock()
	if spent {
		hint += ", once azhaq mcp is restarted with a larger -max-requests: this server's budget is spent"
	}
	return hint
}

func (s *mcpServer) forMCP(sum map[string]any, ws string) {
	if sum == nil {
		return
	}
	if _, ok := sum["resume"]; ok {
		sum["resume"] = s.resumeHint(ws)
	}
	next, _ := sum["next"].([]any)
	var out []string
	for _, x := range next {
		n, _ := x.(string)
		switch {
		case strings.Contains(n, "-role auth,forbidden"):
			out = append(out, fmt.Sprintf(`azhaq_query {"workspace":%q,"role":["auth","forbidden"]}: what needs a session`, ws))
		case strings.Contains(n, "-role api"):
			out = append(out, fmt.Sprintf(`azhaq_query {"workspace":%q,"role":["api"],"fields":["key","methods","params","body"]}: the API routes`, ws))
		case strings.Contains(n, "-format openapi"):
			out = append(out, fmt.Sprintf(`azhaq_export {"workspace":%q,"format":"openapi"}: for Burp, Postman, ZAP`, ws))
		case strings.HasPrefix(n, "azhaq roles"):
			out = append(out, "azhaq_roles with two or more sessions: who may read what")
		case strings.Contains(n, "-type Hostname"):
			out = append(out, fmt.Sprintf(`azhaq_query {"workspace":%q,"type":["Hostname"]}: the names`, ws))
		}
		// The others take options no tool has (query -failed: the
		// summary's failed lists them).
	}
	if len(out) > 0 {
		sum["next"] = out
	} else {
		delete(sum, "next")
	}
}

// maxShowBytes bounds an azhaq_show answer.
const maxShowBytes = 24 << 10

// trimPayloads replaces each observation payload field longer than 2 KB
// with its size.
func trimPayloads(entity any) {
	m, _ := entity.(map[string]any)
	obs, _ := m["observations"].([]any)
	for _, o := range obs {
		om, _ := o.(map[string]any)
		p, _ := om["payload"].(map[string]any)
		for k, v := range p {
			if b, _ := json.Marshal(v); len(b) > 2<<10 {
				p[k] = fmt.Sprintf("(%d bytes, left out)", len(b))
			}
		}
	}
}

var exportFormats = []string{"openapi", "graphql", "sdl", "burp", "targets", "urls", "hosts", "names", "html", "graphml", "secrets", "jsonl"}

// exportPath is the file an export of db is written to, next to it:
// juice.html, juice.openapi.json, juice.urls.txt.
func exportPath(db, format string) string {
	base := strings.TrimSuffix(db, ".db")
	ext := exportExt(format)
	if ext == "."+format {
		return base + ext
	}
	return base + "." + format + ext
}

func exportExt(format string) string {
	switch format {
	case "openapi", "burp", "graphql":
		return ".json"
	case "sdl":
		return ".graphql"
	case "html":
		return ".html"
	case "graphml":
		return ".graphml"
	case "jsonl":
		return ".jsonl"
	}
	return ".txt"
}

// lockFor is the server's lock as a command takes it. A -deny-path rule
// is a rule on a URL's path: the commands that send no URL request
// (ports connects to ports, dns asks resolvers) do not take the flag,
// and the rule cannot apply to them, so it is left out for those alone.
// Their scope is still the -allow and -deny rules, checked before the
// command runs and held by it.
func (s *mcpServer) lockFor(command string) []string {
	if command != "ports" && command != "dns" {
		return s.lock
	}
	var out []string
	for i := 0; i < len(s.lock); i += 2 {
		if s.lock[i] == "-deny-path" {
			continue
		}
		out = append(out, s.lock[i:i+2]...)
	}
	return out
}

// budgetSpent refuses a call when the server's budget is spent, for the
// commands whose own flags take no -max-requests (dns): the same
// refusal s.run makes for the others, before anything is sent.
func (s *mcpServer) budgetSpent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.budget > 0 && s.used >= s.budget {
		return fmt.Errorf("the request budget of this server (%d) is spent; restart azhaq mcp with a larger -max-requests", s.budget)
	}
	return nil
}

// allowRules are the -allow rules of the server's lock.
func (s *mcpServer) allowRules() []string {
	var out []string
	for i := 0; i+1 < len(s.lock); i += 2 {
		if s.lock[i] == "-allow" {
			out = append(out, s.lock[i+1])
		}
	}
	return out
}

// hostHeadersInScope refuses a call whose headers (and roles' headers) name
// a host, or a host and port, the server's lock leaves out: the CLI's own
// check and message, so a client reads the same reason.
func (s *mcpServer) hostHeadersInScope(a map[string]any) error {
	if !s.locked {
		return nil
	}
	named := strList(a, "headers")
	roleList, _ := a["roles"].([]any)
	for _, x := range roleList {
		r, _ := x.(map[string]any)
		named = append(named, strList(r, "header")...)
	}
	h := http.Header{}
	for _, raw := range named {
		if k, v, ok := strings.Cut(raw, ":"); ok {
			h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	var deny []string
	for i := 0; i+1 < len(s.lock); i += 2 {
		if s.lock[i] == "-deny" {
			deny = append(deny, s.lock[i+1])
		}
	}
	err := hostHeadersFrom("headers", h, scopeRules(s.allowRules(), deny).Compile())
	var ue usageErr
	if errors.As(err, &ue) {
		return ue.err
	}
	return err
}

// allows: a host the server's lock lets a tool touch.
func (s *mcpServer) allows(host string) bool {
	if !s.locked {
		return true
	}
	var deny []string
	for i := 0; i+1 < len(s.lock); i += 2 {
		if s.lock[i] == "-deny" {
			deny = append(deny, s.lock[i+1])
		}
	}
	return scopeRules(s.allowRules(), deny).Allows(host)
}

// scopeSeeds are run flags that seed a run with the program's own scope.
func (s *mcpServer) scopeSeeds() []string {
	var out []string
	for _, rule := range s.allowRules() {
		r := strings.TrimPrefix(rule, "*.")
		switch {
		case strings.HasPrefix(r, "="):
			out = append(out, "-url", "https://"+strings.TrimPrefix(r, "=")+"/")
		case strings.Contains(r, "/"):
			out = append(out, "-cidr", r)
		default:
			out = append(out, "-domain", r)
		}
	}
	return out
}
