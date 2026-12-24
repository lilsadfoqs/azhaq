package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/browser"
	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/scope"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// rolesProxy is the runs' -proxy, which the requests between them use too.
var rolesProxy *url.URL

// rolesResolvers puts the runs' -resolvers in force again: fetch.Reset drops
// them, and a renewal's sign-in must resolve names as the runs did.
var rolesResolvers func()

// rolesRate is the pace of the runs (-rate), which the requests between them
// keep; 0: none was given.
var rolesRate float64

// rolesLeft is what the command's -max-requests leaves; nil: no budget.
var rolesLeft func() int64

// rolesEgress sends the requests between the runs as the runs sent theirs:
// through their -proxy, to the addresses their -resolvers give, at their
// pace. The transport of roles is made once, from the flags; every request
// of the command puts it back after a fetch.Reset (the sign-in, the refusal
// read, the renewal, each stage).
func rolesEgress() {
	egress.SetTargetProxy(rolesProxy)
	if rolesResolvers != nil {
		rolesResolvers()
	}
	if rolesRate > 0 {
		egress.SetRate(rolesRate)
	}
}

// rolesBudget holds the requests that follow to what the command's budget
// leaves, and says whether any is left to send.
func rolesBudget() bool {
	if rolesLeft == nil {
		return true
	}
	left := rolesLeft()
	if left <= 0 {
		return false
	}
	egress.SetMaxRequests(left)
	return true
}

// runOptionHint says, for a flag that roles does not have but run does, that
// it is a run option and goes after --.
func runOptionHint(err error) error {
	var ue usageErr
	if !errors.As(err, &ue) {
		return err
	}
	bad, ok := strings.CutPrefix(ue.err.Error(), "flag provided but not defined: -")
	if !ok || strings.ContainsAny(bad, " \t") {
		return err
	}
	if rf := runFlags(); rf == nil || rf.Lookup(bad) == nil {
		return err
	}
	return usagef("-%s is a run option, not an option of roles: put it after --, for example roles -role … -- -url https://app.example.com/ -%s", bad, bad)
}

// role is one session: a name and the headers its requests carry, or the
// account it signs in with. A role with neither is anonymous.
type role struct {
	name       string
	headers    []string
	user, pass string
	cmd        string        // prints its headers: run before its run and again before the replay
	session    http.Header   // what its requests carried, once its run signed in
	past       []http.Header // the sessions it had before the replay renewed it
}

func (r role) anonymous() bool { return len(r.headers) == 0 && r.user == "" && r.cmd == "" }

// rolesHostRules is the scope the headers of a role are held to: set by
// cmdRoles for the headers its roles are given and the ones a -role-cmd prints.
var rolesHostRules scope.Rules

// rolesScope is what a role's host-naming headers may name: the run options'
// -allow and -scope, else the -url targets, with the hosts of the histories
// (-har, -burp, -allow of roles); -deny and a scope's out rules always hold.
func rolesScope(runArgs []string, sc histScope, allows []string) (scope.Rules, error) {
	allow, deny := runFlagValues(runArgs, "allow"), runFlagValues(runArgs, "deny")
	denyPath := runFlagValues(runArgs, "deny-path")
	if err := scope.CompilePaths(denyPath); err != nil {
		return scope.Rules{}, usagef("%v", err)
	}
	if specs := runFlagValues(runArgs, "scope"); len(specs) > 0 {
		var program string
		if ps := runFlagValues(runArgs, "program"); len(ps) > 0 {
			program = ps[len(ps)-1]
		}
		s, err := loadScope(specs[len(specs)-1], program)
		if err != nil {
			return scope.Rules{}, err
		}
		allow, deny = append(allow, s.Allow...), append(deny, s.Deny...)
	}
	if len(allow) == 0 {
		allow = urlHosts(runArgs)
	}
	allow = append(allow, sc.allowEntries()...)
	for _, a := range allows {
		allow = append(allow, strings.TrimSpace(a))
	}
	return scope.Rules{Allow: allow, Deny: deny, DenyPath: denyPath}.Compile(), nil
}

// holdDeny keeps the run's -deny-path rules over a replay, which resets
// fetch's state before it sets its own scope.
func holdDeny() {
	if len(rolesHostRules.DenyPath) > 0 {
		egress.SetDenyPath(rolesHostRules.DeniedPath)
	}
}

// roleRow is one endpoint across the sessions.
type roleRow struct {
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"` // a write's: POST, PUT, PATCH, DELETE; reads have none
	Status  map[string]int    `json:"status"`           // 0: not asked in that role
	Answers map[string]answer `json:"answers"`
	FoundBy []string          `json:"found_by"`           // the roles whose own runs reached it, or whose answers held its identifier
	From    string            `json:"template,omitempty"` // the route it fills in, for an object URL
	Owner   string            `json:"owner,omitempty"`    // the role whose own object it is: given with -id, or held by that role's answers alone
	// CreatedOwner: for a create, the role whose object each sender's create
	// made (sender → owner), where the answers say.
	CreatedOwner map[string]string `json:"created_owner,omitempty"`
	OwnerBy      string            `json:"owner_by,omitempty"`  // what says it is the owner's: bid claim of alice's token → /rest/basket/{id}
	Readers      []string          `json:"readers,omitempty"`   // the roles the verdict says read it
	Sensitive    []string          `json:"sensitive,omitempty"` // the sensitive fields the verdict is about
	Verdict      string            `json:"verdict"`
	// For a role reading or writing another role's object: why, in one
	// line, and how surely the object is the owner's (proved, likely,
	// guess).
	Evidence   string   `json:"evidence,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Dir        string   `json:"dir,omitempty"`       // the -dir of the run, as an absolute path: where roles show and report find the answers
	Failed     []string `json:"failed,omitempty"`    // a write row's requests that got no answer (a write, or the owner's object read back), and why
	Control    *control `json:"control,omitempty"`   // what the readers got for a made-up identifier on the same route
	BothWays   bool     `json:"both_ways,omitempty"` // the owner reads one of its reader's objects on the same route too
	// ComparedWith: the comparison a verdict rests on. A read: the owner's (or
	// another role's) answer to the same request. A write: the object read
	// before it.
	ComparedWith *proof.Control `json:"compared_with,omitempty"`
	// SessionSuspect: an answer was asked after its role's session last
	// proved alive, and its session did not prove alive again.
	SessionSuspect bool `json:"session_suspect,omitempty"`
	// WriteVerification, on a write row the user gave a verification step
	// for (or a create that could not be located): proved,
	// accepted-not-verified or refuted. Distinct words on purpose: an
	// accepted write is not a proved one.
	WriteVerification string `json:"write_verification,omitempty"`
	// Truncated: the roles whose answer body was cut (a stream that never
	// ends, read for 64 KiB or 2 s, or longer than the read limit): its size
	// and hash are of what was read.
	Truncated []string `json:"truncated,omitempty"`
	// LandedOn, on a write row: "sender" when the canary a role sent was read
	// back in that role's own object, or its own object was read changed after the
	// write (the route does not use the name in the path). LandedBy names those roles. The sender's field is not restored.
	LandedOn string   `json:"landed_on,omitempty"`
	LandedBy []string `json:"landed_by,omitempty"`
	// Effects, on a write row: the objects of the roles that sent it that
	// the write changed, read before and after (the owner's is in owner_by).
	Effects []writeEffect `json:"effects,omitempty"`

	given   bool             // Owner was given with -id
	value   string           // the identifier filled into the route
	reqBody []byte           // a write's body
	reqType string           // and its Content-Type
	mutual  []string         // the readers whose objects on the route the owner reads too
	suspect []string         // the roles whose answers are suspect
	made    *createdObject   // a create's object that other roles read
	mades   []*createdObject // every create's object on this row that other roles read
}

// Verdicts, in the order rows are listed.
const (
	verdictAnyoneSecrets = "anyone reads sensitive fields"
	verdictCross         = "reads another role's object"
	verdictObject        = "every signed-in role reads the same object"
	verdictSecrets       = "roles read the same sensitive fields"
	verdictShared        = "same answer for a session that did not find it"
	verdictSignedIn      = "signed-in only"
	verdictOnly          = "only one role reads it"
	verdictRoleGated     = "some roles refused"
	verdictFields        = "different fields per role"
	verdictPublicObj     = "anyone reads the same object, signed in or not"
	verdictStatus        = "status differs"
	verdictData          = "different data per role"
	verdictSame          = "same for every role"
	verdictNone          = "no role reads it"
	verdictUnanswered    = "not answered"
)

var verdictOrder = map[string]int{verdictAnyoneSecrets: 0, verdictCross: 1, verdictObject: 2, verdictSecrets: 3, verdictShared: 4,
	verdictSignedIn: 5, verdictOnly: 6, verdictRoleGated: 7, verdictFields: 8, verdictPublicObj: 9, verdictStatus: 10,
	verdictData: 11, verdictSame: 12, verdictNone: 13, verdictUnanswered: 14}

// cmdRoles maps the same target once per session, then asks every
// endpoint any session reached with every other session, and lists the
// endpoints whose answer depends on who asks:
//
//	azhaq roles -role anon -role 'user=Authorization: Bearer …' -- -url https://app/
//	azhaq roles -login https://app/login -role anon -role-login 'alice=a@x.test:pw' -role-login 'bob=b@x.test:pw' -- -url https://app/
func cmdRoles(args []string) error {
	if len(args) > 0 && args[0] == "show" {
		return cmdRolesShow(args[1:])
	}
	fs := newFlags("roles")
	var specs, logins, cmds, idSpecs, hars, burps, allows, canarySpecs stringsFlag
	fs.Var(&specs, "role", "NAME, or NAME=Header: value (repeat a name to add headers; a role with none is anonymous). Only these headers are sent: a session the app reads from a cookie needs NAME=Cookie: …")
	fs.Var(&cmds, "role-cmd", "NAME=COMMAND: a role whose headers a shell command prints, one Header: value per line (a bare token is sent as Authorization: Bearer); run before the role's run and again before the replay, for tokens that live minutes; its own requests go through a loopback proxy of azhaq's (HTTP_PROXY, HTTPS_PROXY), held to the scope, the budget and the pace and listed in the ledger, unless it ignores the variables or -role-cmd-direct is given")
	cmdDirect := fs.Bool("role-cmd-direct", false, "run the -role-cmd commands with no proxy, as before: for a command that cannot use one; its own requests are then not in the ledger and not held to the scope, the budget or the pace")
	fs.Var(&logins, "role-login", "NAME=USER:PASSWORD: a role that signs in on the -login page with Chrome, and sends the cookies and the token the login left. Chrome runs with its sandbox: where the system gives none, allow it with run's -chrome-no-sandbox among the run options, after --")
	fs.Var(&idSpecs, "id", "[ROLE:]NAME=VALUE: also fill routes with this identifier. NAME is a path parameter (book_title), a JSON field holding such values (basket_id) or a route (/rest/basket/{id}); with ROLE, VALUE names ROLE's own object, and another role that reads it is listed")
	loginURL := fs.String("login", "", "the login page for -role-login")
	dir := fs.String("dir", "", "directory for one database per role (default: roles/ in the run's folder under ./.azhaq/runs; with AZHAQ_HOME=none azhaq-roles-<time>)")
	jsonl := fs.Bool("jsonl", false, "one JSON object per endpoint (same as -json)")
	asJSON := fs.Bool("json", false, "one JSON object per endpoint, and only the summary, as JSON, on stderr")
	replay := fs.Bool("replay", true, "ask every endpoint one session reached with every other session, and each role's objects with the others (reads only, by method: GET; a write is replayed only with -replay-writes)")
	replayMax := fs.Int("replay-max", 2000, "requests the history reads and the replay may send, over all roles (run's -max-requests caps the whole command)")
	all := fs.Bool("all", false, "also list endpoints that answer every role the same, or with each role's own data")
	writesSpec := fs.String("replay-writes", "", "also replay writes with every other role's session: post,put,patch (add delete to delete objects). They change data on the target and go only to the hosts of run's -url, or run's -allow/-scope given in the run options. The writes are each role's own from -har or -burp (sent only to the history's origins), and the PUT and PATCH (an empty object, the owner's first: a server that replaces on PUT may clear the owner's own object) and DELETE the runs' routes take, on each role's objects. A cross-role write is claimed only when the owner's object, read as the owner before and after, changed the way the write asks")
	dryWrites := fs.Bool("dry-writes", false, "with -replay-writes: list the writes it would send, with whose and why, and send none")
	writesCanary := fs.Bool("replay-writes-canary", false, "with -replay-writes: change one short string field of a PUT or PATCH body to a unique value for each role it is replayed with, before it is sent, so a write that would otherwise replay the owner's own value back (no change to read back) can still be proved; never on by default, since it changes data, and restoring the field afterward is not done")
	var canaryFields stringsFlag
	fs.Var(&canaryFields, "replay-writes-field", "NAME: with -replay-writes-canary, a field the canary may set although the rules leave it alone (an email or other owner field, an identifier, a credential, a timestamp): you accept that it changes whose the object is or what it holds (repeatable)")
	var verifySpecs stringsFlag
	fs.Var(&verifySpecs, "replay-writes-verify", "SPEC: with -replay-writes, a step that proves an accepted write took (repeatable): login:URL[;user=NAME] signs in as the owner (the application user the run learned for the role, or the user the written URL names, or NAME; never the role's own name) with the password the write set; read:URL[;field=NAME[=VALUE]][;user=NAME] reads URL as the writer ({owner} and {writer} are replaced) and, with field, checks that field holds VALUE or the value the write set. A step is asked before the write and after it and proves only a change it measured; it never overrules an owner readback that shows no change. A read without field proves nothing. A row then reports write_verification proved, accepted-not-verified or refuted. For a POST, a read step says where the created object is: {FIELD} is the body's value")
	fs.Var(&hars, "har", "NAME=FILE: the requests account NAME sent, as a browser or proxy saved them (HAR). Every GET is a page the role reached, its Authorization and Cookie headers of the latest request are its session (unless -role gives headers), its writes are replayed with -replay-writes. Without -- run options this is the whole input: no crawl")
	fs.Var(&burps, "burp", "NAME=FILE: the same from a Burp \"Save items\" XML file (repeat a name to add files)")
	fs.Var(&allows, "allow", "HOST: an origin of the history that is the target besides the ones most of a role's requests go to (the others, analytics and CDNs, are left out) (repeatable)")
	noAnon := fs.Bool("no-anon", false, "with -har or -burp: do not add the anonymous role")
	planOnly := fs.Bool("plan", false, "print what roles would send, by stage (sign-ins, each role's map, the history reads, the replay, the controls, the write replay and its verification) and send nothing; azhaq plan roles is the same")
	rateFlag := fs.Float64("rate", 0, "requests per second for the history reads and the replay, when the run options give none")
	proxyFlag := fs.String("proxy", "", "send every request through this proxy (http, https or socks5 URL): the runs, the history reads and the replay")
	fs.Var(&canarySpecs, "canary", "[ROLE:]URL[=REGEX]: what checks a session during the replay: a URL only a live session reads, and what its body holds (default: the role's own /me-like answer, or a page the anonymous role is refused)")
	canaryEvery := fs.Int("canary-every", 50, "requests between two checks of a role's session, in its own run and in the replay, which also asks at the start of the controls and of the write replay (0: no checks in the replay, none at those starts; the run keeps its own 50)")
	refusalSpec := fs.String("refusal", "", "REGEX: a 2xx answer whose body matches is a refusal, for every role (a 200 \"Access denied\" page); each origin's own refusal page is learned besides")
	// The egress flags of a run, given to roles itself: each role's run takes
	// them, and the replay reads them from there as it reads the runs' options.
	egressGiven := inherit(fs, "resolvers", "deny", "deny-path", "seal-to")
	if err := parse(fs, args); err != nil {
		return runOptionHint(err)
	}
	fetch.Reset() // as run does: nothing of an earlier command in this process holds the sign-ins
	*asJSON = *asJSON || *jsonl
	runArgs := fs.Args()
	if len(runArgs) > 0 && runArgs[0] == "--" {
		runArgs = runArgs[1:]
	}
	runArgs = append(egressGiven(), runArgs...)           // a run option given after -- still wins
	noRule := !hasFlag(runArgs, "allow", "deny", "scope") // before -replay-writes adds the targets as -allow
	roles, err := parseRoles(specs)
	if err != nil {
		return err
	}
	if roles, err = addLogins(roles, logins); err != nil {
		return err
	}
	if roles, err = addCmds(roles, cmds); err != nil {
		return err
	}
	if len(logins) > 0 && *loginURL == "" {
		return usagef("-role-login needs -login, the page to sign in on")
	}
	hist, err := loadHistories(hars, burps)
	if err != nil {
		return err
	}
	sc := historyScope(hist, append(slices.Clone(allows), runAllows(runArgs)...))
	roles = addHistories(roles, hist, sc, *noAnon)
	if len(roles) < 2 {
		return usagef("need at least two roles, for example -role anon -role 'user=Cookie: session=…', or -har alice=alice.har -har bob=bob.har")
	}
	for _, r := range roles {
		if r.name+".db" == evidenceFile {
			return usagef("a role may not be named %s: %s in -dir keeps the answers behind the rows", r.name, evidenceFile)
		}
	}
	given, err := parseIDs(idSpecs, roles)
	if err != nil {
		return err
	}
	crawl := len(runArgs) > 0
	if !crawl && len(hist) == 0 {
		return usagef("give the run options after --, for example -- -url https://app.example.com/, or the accounts' history: -har alice=alice.har -har bob=bob.har")
	}
	if !crawl && len(logins) > 0 {
		return usagef("-role-login signs in during a run: give the run options after --")
	}
	canaries, err := parseCanaries(canarySpecs, roles)
	if err != nil {
		return err
	}
	var refusalRE *regexp.Regexp
	if *refusalSpec != "" {
		if refusalRE, err = regexp.Compile(*refusalSpec); err != nil {
			return usagef("-refusal: %v", err)
		}
	}
	if *writesCanary && *writesSpec == "" {
		return usagef("-replay-writes-canary changes a field of the writes -replay-writes replays: give -replay-writes too")
	}
	if len(canaryFields) > 0 && !*writesCanary {
		return usagef("-replay-writes-field names a field for the canary: give -replay-writes-canary too")
	}
	verifySteps, err := parseVerifyWrites(verifySpecs)
	if err != nil {
		return err
	}
	if len(verifySteps) > 0 && *writesSpec == "" {
		return usagef("-replay-writes-verify verifies a write: give -replay-writes too")
	}
	var methods map[string]bool
	if *writesSpec != "" {
		if methods, err = writeMethods(*writesSpec); err != nil {
			return err
		}
		if crawl && !hasFlag(runArgs, "allow", "scope") {
			// The apps given are the scope: no write goes to a host their scripts name.
			hosts := urlHosts(runArgs)
			if len(hosts) == 0 {
				return usagef("-replay-writes changes data on the target: give -url in the run options, or -allow / -scope")
			}
			for _, h := range hosts {
				runArgs = append(runArgs, "-allow", h)
			}
			if noRule {
				// The hosts the -role headers name were typed with the targets.
				for _, r := range roles {
					for _, h := range headerHosts(headerOf(r.headers)) {
						runArgs = append(runArgs, "-allow", h)
					}
				}
			}
		}
	}
	for _, a := range runArgs {
		switch strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-") {
		case "db":
			return usagef("roles sets -db itself, one database per role in -dir; leave it out of the run options, and give -dir DIR before -- to choose where they go")
		case "cookie", "header", "H", "login", "login-user", "login-pass":
			return usagef("roles sets -%s itself; leave it out of the run options", strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-"))
		}
	}
	// A header that names a host is held to the scope before the first
	// request of any role: the runs and the replay send it to the target's
	// address. With no -allow, -deny or -scope, a host a -role header names
	// joins the targets (the user typed it); what a -role-cmd prints was not
	// typed, and is held to the targets when it has run.
	if rolesHostRules, err = rolesScope(runArgs, sc, allows); err != nil {
		return err
	}
	defer func() { rolesHostRules = scope.Rules{} }()
	resetRolesCmd(*cmdDirect, cmdProxyScope(runArgs, rolesHostRules))
	defer resetRolesCmd(false, egress.CmdScope{})
	if !noRule {
		for _, r := range roles {
			if err := hostHeadersFrom("role "+r.name+" header", headerOf(r.headers), rolesHostRules); err != nil {
				return err
			}
		}
	}
	costIn := rolesCostIn{roles: roles, logins: len(logins), crawl: crawl, hist: hist, sc: sc, replay: *replay, max: *replayMax, methods: methods, verify: verifySteps, canary: *writesCanary, cmdDirect: *cmdDirect}
	proxyVal := *proxyFlag
	if v, ok := flagValue(runArgs, "proxy"); ok && v != "" {
		proxyVal = v
	}
	costIn.proxyAsk = asksProxy(proxyVal)
	if v, ok := flagValue(runArgs, "max-requests"); ok {
		costIn.budget, _ = strconv.ParseInt(v, 10, 64)
	}
	if *planOnly {
		if crawl {
			var p runPlan
			if err := mapTarget(runArgs, newReport("plan"), &runOut{embedded: true, plan: true, planInto: &p}); err != nil {
				return err
			}
			costIn.mapsPlan = &p
		}
		var budget int64
		if v, ok := flagValue(runArgs, "max-requests"); ok {
			budget, _ = strconv.ParseInt(v, 10, 64)
		}
		return planRoles(costIn, *asJSON, budget)
	}
	if *dir == "" {
		*dir = "azhaq-roles-" + time.Now().Format("20060102-150405")
		if p := runFolderPath("roles"); p != "" {
			*dir = p
		}
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	rep := newReport("roles")
	rep.what = "endpoints listed"
	rep.DB = *dir
	est := estimateRoles(costIn)
	rep.estimate = &est
	rearmKill, closeLedger := func() {}, func() bool { return false }
	if path, _ := flagValue(runArgs, "ledger"); path != "off" {
		// One ledger for the role runs and the requests between them: the
		// file -ledger names in the run options, else roles.ledger.jsonl.
		if path == "" {
			path = filepath.Join(*dir, "roles.ledger.jsonl")
		}
		var rearm func()
		var err error
		if closeLedger, rearm, err = rolesLedger(*dir, path, rep); err != nil {
			return err
		}
		defer closeLedger() // for the returns before the summary
		rearmKill = rearm
	}
	// What was sent is what the policy counted, over every part of the run:
	// the role runs, Chrome's sign-ins, the replays, the redirect hops they
	// followed. Each part's own count would miss some of them.
	sentFrom := egress.Total()
	counted := func() { rep.Requests = egress.Total() - sentFrom }
	// -max-requests in the run options is the budget of the whole command:
	// each run is given what the ones before it left, and the history reads,
	// the replay and the writes stop at what is left too.
	var cmdMax int64
	if v, ok := flagValue(runArgs, "max-requests"); ok {
		cmdMax, _ = strconv.ParseInt(v, 10, 64)
	}
	var renewLeft func() int64 // what a renewal's sign-in may send, nil: no budget
	budgetLeft := func() int64 { return max(cmdMax-(egress.Total()-sentFrom), 0) }
	if cmdMax > 0 {
		renewLeft = budgetLeft
	}
	// stageBudget is what a stage may send: what -replay-max leaves, or less
	// when the command's budget leaves less (byCmd).
	stageLeft := *replayMax
	stageBudget := func(replayLeft int) (n int, byCmd bool) {
		replayLeft = max(replayLeft, 0)
		stageLeft = replayLeft
		if cmdMax <= 0 || budgetLeft() >= int64(replayLeft) {
			return replayLeft, false
		}
		return int(budgetLeft()), true
	}
	// capErr says an errReplayMax of a stage that ran on the command's budget
	// is that budget's, not -replay-max's.
	capErr := func(err error, byCmd bool) error {
		if !errors.Is(err, errReplayMax) {
			return err
		}
		if !byCmd {
			// -replay-max is shared by the stages: the stage's own cap is
			// what the stages before it left.
			if stageLeft >= *replayMax {
				return err
			}
			msg := strings.TrimPrefix(err.Error(), errReplayMax.Error()+": ")
			msg = regexp.MustCompile(`-replay-max \d+ requests`).ReplaceAllString(msg, fmt.Sprintf("-replay-max %d requests (the stages before it sent %d of them)", *replayMax, *replayMax-stageLeft))
			return fmt.Errorf("%w: %s", errReplayMax, msg)
		}
		msg := strings.TrimPrefix(err.Error(), errReplayMax.Error()+": ")
		msg = strings.ReplaceAll(msg, "raise -replay-max", "raise -max-requests")
		msg = regexp.MustCompile(`-replay-max \d+`).ReplaceAllString(msg, fmt.Sprintf("-max-requests %d (the budget of the whole command)", cmdMax))
		if !strings.Contains(msg, "-max-requests") {
			msg += fmt.Sprintf(" (-max-requests %d, the budget of the whole command, is spent)", cmdMax)
		}
		return fmt.Errorf("%w: %s", errReplayMax, msg)
	}
	bodies = newBodyKeep()
	defer func() { bodies = nil }()
	rate := *rateFlag
	rolesProxy, rolesResolvers, rolesRate, rolesLeft = nil, nil, 0, nil
	defer func() { rolesProxy, rolesResolvers, rolesRate, rolesLeft = nil, nil, 0, nil }()
	egress.ShareProxyAsk(true) // the runs and the replay ask the -proxy once between them
	defer egress.ShareProxyAsk(false)
	if *proxyFlag != "" {
		pu, err := parseProxy(*proxyFlag)
		if err != nil {
			return err
		}
		rolesProxy = pu
	}
	if crawl && *proxyFlag != "" && !hasFlag(runArgs, "proxy") {
		runArgs = append(runArgs, "-proxy", *proxyFlag) // the runs too
	}
	if fs := flagsOf("run"); fs != nil && crawl && fs.Parse(runArgs) == nil {
		// The sign-ins roles makes itself (a renewal in the replay) take the
		// runs' say on Chrome's sandbox; the first start is tried before any
		// request, so a Chrome that cannot start refuses the command at once.
		browser.RequireSandbox = fs.Lookup("chrome-require-sandbox").Value.String() == "true"
		browser.AllowNoSandbox = fs.Lookup("chrome-no-sandbox").Value.String() == "true"
		if len(logins) > 0 {
			if err := chromePreflight(fs.Lookup("chrome").Value.String()); err != nil {
				return fmt.Errorf("-role-login: %w", err)
			}
		}
		if r, _ := strconv.ParseFloat(fs.Lookup("rate").Value.String(), 64); r > 0 {
			rate = r
		}
		if rs, err := dnsr.ParseResolvers(fs.Lookup("resolvers").Value.String()); err == nil {
			dnsRate, _ := strconv.ParseFloat(fs.Lookup("dns-rate").Value.String(), 64)
			rolesResolvers = func() { useResolvers(rs, dnsRate) }
		}
		// The replay goes through the runs' proxy too, as every request does.
		if v := fs.Lookup("proxy").Value.String(); v != "" {
			pu, err := parseProxy(v)
			if err != nil {
				return err
			}
			rolesProxy = pu
		}
	}

	rolesRate, rolesLeft = rate, renewLeft
	var states rolesStates
	egress.UnwatchSent()
	defer egress.UnwatchSent()
	stale, soon, expired := expiryNotes(roles, time.Now())
	if !*asJSON {
		for _, n := range append(stale, soon...) {
			fmt.Fprintln(os.Stderr, "note: "+n)
		}
	}
	rep.Notes = append(rep.Notes, soon...)

	answers := map[string]map[string]answer{} // role → URL → answer
	found := map[string][]string{}            // URL → roles whose run reached it
	seen := map[string]runSeen{}              // role → the values its answers held
	templates := map[string]bool{}            // GET routes with path parameters
	lostInMap := map[string]bool{}            // roles whose own run ended with its session lost
	made := map[string]instance{}             // object URL → the route it fills and whose object it is
	signedIn := map[string]browser.Session{}  // role → what its Chrome login left
	var scopeHosts []string
	histOf := map[string]*history{}
	for _, h := range hist {
		histOf[h.name] = h
	}
	var histURLs []string
	replayed := 0 // requests the history reads and the read replay sent, of -replay-max
	for i, r := range roles {
		if r.cmd != "" {
			if roles[i].headers, err = cmdHeaders(r); err != nil {
				counted()
				return rolesFailed(rep, *asJSON, err, closeLedger)
			}
			r = roles[i]
		}
		var (
			got   = map[string]answer{}
			raw   = map[string]string{}
			hosts []string
			s     = newRunSeen()
		)
		if crawl && cmdMax > 0 && budgetLeft() == 0 {
			// -max-requests 0 would mean no cap: the run is not started.
			roles[i].session = headerOf(r.headers)
			stop := fmt.Sprintf("-max-requests %d, the budget of the whole command, was spent before role %s's run: its run did not start (raise -max-requests)", cmdMax, r.name)
			if rep.Stopped == "" {
				rep.Stopped = stop
			} else {
				rep.Notes = append(rep.Notes, stop)
			}
		} else if crawl {
			db := filepath.Join(*dir, r.name+".db")
			args := append([]string{"-db", db, "-quiet", "-kill-file", filepath.Join(*dir, "roles.stop")}, runArgs...) // one stop file for every role
			if cmdMax > 0 {
				args = append(withoutFlag(args, "max-requests"), "-max-requests", strconv.FormatInt(budgetLeft(), 10))
			}
			for _, h := range r.headers {
				args = append(args, "-header", h)
			}
			if *canaryEvery > 0 && !hasFlag(runArgs, "session-every") {
				// How often a role's session is checked is one number.
				args = append(args, "-session-every", strconv.Itoa(*canaryEvery))
			}
			if r.user != "" {
				args = append(args, "-login", *loginURL, "-login-user", r.user, "-login-pass", r.pass)
			}
			if !*asJSON {
				fmt.Fprintf(os.Stderr, "azhaq roles: %s\n", r.name)
			}
			browser.OnLogin = func(s browser.Session) { signedIn[r.name] = s }
			rolesSession = roleSessionOf(r, canaries)
			endStage := ledger.SetStage(stageRoleMaps)
			sub, err := quietly(*asJSON, func() (*report, error) { return runEmbedded(args) })
			endStage()
			rolesSession = nil
			rearmKill()
			browser.OnLogin = nil
			if err != nil {
				counted()
				return rolesFailed(rep, *asJSON, failedWithBudget(rep, fmt.Errorf("role %s: %w", r.name, err)), closeLedger)
			}
			roles[i].session = fetch.Extra.Clone()
			if got, raw, hosts, s, err = endpointAnswers(db); err != nil {
				return err
			}
			keepRunBodies(got, raw)
			readBodies(got, raw, s, hostSet(hosts))
			if cmdMax > 0 && strings.HasPrefix(sub.Stopped, "the request budget of") {
				sub.Stopped = fmt.Sprintf("-max-requests %d, the budget of the whole command, was spent in the %s stage (%s; raise -max-requests)", cmdMax, roleStage(ledger.LastSender()), stopDetail(ledger.LastSender().Collector, sub.refusedBy, accountCost(nil, rep.spentFrom, rolesStages)))
			}
			addRunEstimate(rep.estimate, sub)
			absorb(rep, r.name, sub)
			if sub.SessionLost != nil {
				lostInMap[r.name] = true
			}
			states.add(sub)
		} else {
			roles[i].session = headerOf(r.headers)
		}
		if h := histOf[r.name]; h != nil {
			// What the account's own browsing reached, read as the account.
			hosts = append(hosts, sc.hostnames()...)
			urls, _ := h.gets(sc, hostSet(hosts))
			histURLs = append(histURLs, urls...)
			failed := askFailures{}
			bud, byCmd := stageBudget(*replayMax - replayed)
			endStage := ledger.SetStage(stageHistory)
			n, err := readHistoryURLs(roles[i], urls, got, raw, s, hostSet(hosts), rate, bud, failed)
			endStage()
			replayed += n
			noteCap(rep, "history", capErr(err, byCmd))
			if len(failed) > 0 {
				rep.warned = true
				rep.Notes = append(rep.Notes, fmt.Sprintf("role %s: %s of its history got no answer, so it is missing from the comparison: %s", r.name, plural(len(failed), "page"), failed.reasons()))
			}
		}
		answers[r.name], seen[r.name] = got, s
		for t := range s.templates {
			templates[t] = true
		}
		for u := range got {
			found[u] = append(found[u], r.name)
		}
		scopeHosts = append(scopeHosts, hosts...)
	}
	for _, t := range historyTemplates(histURLs, seen) {
		templates[t] = true
	}
	if n := sc.note(); n != "" {
		rep.Notes = append(rep.Notes, n)
	}
	own := hostSet(scopeHosts)
	var who map[string]identity
	var pausedRoles map[string]bool // roles paused on session loss: no write is asked of them either
	var picked map[string]*canary   // each signed-in role's session check
	// stageCheck asks each signed-in role's session at the start of a stage
	// that sends as the roles. A role whose map lost its session and that
	// cannot be asked again is paused with the others.
	stageCheck := func(stage string, skipped map[string]int, what string) {
		if picked == nil {
			picked = pickCanaries(roles, answers, made, canaries, own)
		}
		pausedRoles = pauseLostInMap(pausedRoles, lostInMap, picked, *canaryEvery)
		ws := &replayWatch{every: *canaryEvery, canaries: picked, renew: renewer(roles, *loginURL, *asJSON, renewLeft), refusal: refusalRE, pausedRoles: pausedRoles}
		cbud, _ := stageBudget(*replayMax - replayed)
		ctx, stop := stopContext()
		endStage := ledger.SetStage(stage)
		n := ws.stageStart(ctx, roles, answers, own, rate, cbud, stage, skipped, what)
		endStage()
		stop()
		replayed += n
		pausedRoles = ws.pausedRoles
		rep.Notes = append(rep.Notes, ws.notes...)
		rep.warned = rep.warned || ws.failed
	}
	if *replay {
		// /books/v1/{book_title} with the titles each role's answers held
		// and those given with -id: whose objects can the others read?
		rank := map[string]int{}
		who = identities(roles, answers, seen, signedIn)
		// Routes that only take writes (PUT /users/v1/{username}/email) get
		// no GET instance; fill them too, from each role's own identifiers,
		// so -replay-writes has something to send. They are not read-replayed.
		allTemplates := map[string]bool{}
		for t := range templates {
			allTemplates[t] = true
		}
		for _, s := range seen {
			for k, ops := range s.writes {
				if len(ops) > 0 {
					allTemplates[k] = true
				}
			}
		}
		for u, in := range instances(roles, allTemplates, seen, answers, given, who) {
			made[u] = in
			if !templates[in.template] {
				continue // a write-only route: filled for writes, not read-replayed
			}
			if _, ok := found[u]; ok {
				rank[u] = min(in.rank, 2)
			} else {
				found[u], rank[u] = in.holders, in.rank
			}
		}
		for _, g := range given {
			if !g.used {
				rep.Notes = append(rep.Notes, fmt.Sprintf("-id %s=%s: no GET route with path parameters the runs found takes it", g.name, g.value))
			}
		}
		for i, r := range roles {
			// A fresh token for the replay: the runs before it may have
			// outlived the one each run started with.
			if r.cmd == "" {
				continue
			}
			lines, err := cmdHeaders(r)
			if err != nil {
				rep.Notes = append(rep.Notes, "replay: "+err.Error()+"; it sends the token the role's run started with")
				rep.warned = true // that token may be dead: the replay's answers may be a visitor's
				continue
			}
			if roles[i].session == nil {
				roles[i].session = http.Header{}
			}
			for k, v := range headerOf(lines) {
				roles[i].session[k] = v
			}
		}
		picked = pickCanaries(roles, answers, made, canaries, own)
		watch := &replayWatch{every: *canaryEvery, canaries: picked, renew: renewer(roles, *loginURL, *asJSON, renewLeft), refusal: refusalRE, pausedRoles: pauseLostInMap(nil, lostInMap, picked, *canaryEvery)}
		var triedCanary map[string]int
		if watch.every > 0 {
			bud, byCmd := stageBudget(*replayMax - replayed)
			endStage := ledger.SetStage(stageControls)
			n, cn, tried, err := signInCanaries(roles, watch.canaries, signedIn, *loginURL, answers, own, rate, bud, refusalRE)
			endStage()
			replayed += n
			noteCap(rep, "session checks", capErr(err, byCmd))
			rep.Notes = append(rep.Notes, cn...)
			triedCanary = tried
			for _, r := range roles {
				if !r.anonymous() && watch.canaries[r.name] == nil {
					note := fmt.Sprintf("role %s: nothing only its session reads was found to check it by during the replay", r.name)
					if n := triedCanary[r.name]; n > 0 {
						note += fmt.Sprintf(" (%s the browser asked for after signing in %s asked without the session, and none told it apart)", plural(n, "page"), map[bool]string{true: "was", false: "were"}[n == 1])
					}
					rep.Notes = append(rep.Notes, note+"; -canary URL gives one")
				}
			}
		}
		bud, byCmd := stageBudget(*replayMax - replayed)
		endStage := ledger.SetStage(stageReplay)
		n, err := replayAll(roles, answers, found, rank, own, rate, bud, watch)
		endStage()
		replayed += n
		pausedRoles = watch.pausedRoles
		rep.Notes = append(rep.Notes, watch.notes...)
		rep.warned = rep.warned || watch.failed
		noteCap(rep, "replay", capErr(err, byCmd))
	}
	// A 200 "Access denied" page is a refusal: each origin's, as the
	// anonymous role got it, and what -refusal says.
	pages := learnRefusals(roles, answers)
	_, byRE := markRefusals(answers, pages, refusalRE)
	rep.Notes = append(rep.Notes, refusalNotes(pages, byRE, refusalRE)...)
	if *replay {
		// Whose each object is, as its own answer says (UserId, owner,
		// BasketId), over what the identifier that filled its route said.
		settleOwners(roles, made, answers, who)
	}

	markRedirects(answers, *loginURL)
	rows := roleRows(roles, answers, found, made)
	if *replay {
		// A made-up identifier on each cross read's route: a route that
		// answers it alike answers anything.
		if slices.ContainsFunc(rows, func(r roleRow) bool { return r.Verdict == verdictCross }) {
			stageCheck(stageControls, nil, "")
		}
		fetch.Reset()
		egress.SetRate(rate)
		rolesEgress()
		holdDeny()
		bud, byCmd := stageBudget(*replayMax - replayed)
		endStage := ledger.SetStage(stageControls)
		n, skipped, err := askControlsPaused(roles, rows, own, pages, refusalRE, bud, pausedRoles)
		endStage()
		fetch.Reset()
		replayed += n
		rep.Notes = append(rep.Notes, controlSkipNotes(skipped, "")...)
		noteCap(rep, "controls", capErr(err, byCmd))
		cn, hard := controlNotes(rows)
		rep.Notes = append(rep.Notes, cn...)
		rep.warned = rep.warned || hard
		rep.Notes = append(rep.Notes, bothWays(rows)...)
		sortRows(rows)
	}
	notes, warn, _ := sessionNotes(roles, rows, expired, own)
	rep.Notes = append(rep.Notes, notes...)
	rep.warned = rep.warned || warn
	if methods != nil {
		var reqs []writeReq
		for _, h := range hist {
			reqs = append(reqs, historyWrites(h, sc, methods, own)...)
		}
		writes := map[string][]writeOp{}
		for _, s := range seen {
			for k, ops := range s.writes {
				for _, op := range ops {
					if !slices.ContainsFunc(writes[k], func(o writeOp) bool { return o.method == op.method }) {
						writes[k] = append(writes[k], op)
					}
				}
			}
		}
		for i := range reqs {
			reqs[i].route = routeOfWrite(reqs[i].url, templates, mapKeys(writes))
		}
		reqs = append(reqs, mapWrites(made, writes, methods)...)
		ownRead := senderObjects(made, templates, mapKeys(writes))
		for i := range reqs {
			reqs[i].ownRead = ownRead
		}
		var wrows []roleRow
		if *writesCanary {
			cn := canaryNotes(reqs, canaryFields)
			rep.Notes = append(rep.Notes, cn...)
			if !*asJSON {
				for _, n := range cn {
					fmt.Fprintln(os.Stderr, "note: "+n)
				}
			}
		}
		if *dryWrites {
			for _, w := range reqs {
				wrows = append(wrows, roleRow{URL: w.url, Method: w.method, Status: map[string]int{}, Answers: map[string]answer{},
					FoundBy: []string{w.owner}, Owner: w.owner, OwnerBy: w.from, Verdict: verdictWriteDry, reqBody: w.body, reqType: w.header.Get("Content-Type")})
			}
		} else {
			var n int
			if len(reqs) > 0 {
				// Each session is asked again before the writes: one that ended
				// since the replay's last check sends nothing.
				owned := map[string]int{}
				for _, w := range reqs {
					owned[w.owner]++
				}
				stageCheck(stageWrites, owned, "the writes on its objects were not replayed")
			}
			bud, byCmd := stageBudget(*replayMax - replayed)
			endStage := ledger.SetStage(stageWrites)
			wrows, n, err = replayWritesPaused(who, roles, reqs, answers, own, rate, bud, *writesCanary, verifySteps, pausedRoles, canaryFields...)
			endStage()
			replayed += n
			noteCap(rep, "write replay", capErr(err, byCmd))
			if objs := createdRows(roles, wrows, made); len(objs) > 0 {
				// What a create made and the other roles read: asked with a
				// made-up identifier too, as every cross read is.
				fetch.Reset()
				egress.SetRate(rate)
				rolesEgress()
				holdDeny()
				bud, byCmd := stageBudget(*replayMax - replayed)
				endStage := ledger.SetStage(stageControls)
				n, skipped, err := askControlsPaused(roles, objs, own, pages, refusalRE, bud, pausedRoles)
				endStage()
				fetch.Reset()
				replayed += n
				rep.Notes = append(rep.Notes, controlSkipNotes(skipped, " on the objects the writes created")...)
				noteCap(rep, "controls", capErr(err, byCmd))
				cn, hard := controlNotes(objs)
				rep.Notes = append(rep.Notes, cn...)
				rep.warned = rep.warned || hard
				rows = withRows(rows, objs)
			}
			wn, failed := writeNotes(wrows)
			rep.Notes = append(rep.Notes, wn...)
			rep.Notes = append(rep.Notes, canaryRejections(wrows)...)
			rep.Notes = append(rep.Notes, notAllowedNotes(wrows)...)
			rep.warned = rep.warned || failed
		}
		if len(reqs) == 0 {
			rep.Notes = append(rep.Notes, "-replay-writes: no write to replay (no -har or -burp write of the methods named, and no PUT, PATCH or DELETE on a route with a role's own object)")
		}
		rows = append(wrows, rows...)
		sort.SliceStable(rows, func(i, j int) bool { return verdictOrder[rows[i].Verdict] < verdictOrder[rows[j].Verdict] })
	}
	explain(rows, made, roles, who)
	counts, hidden := map[string]int{}, map[string]int{}
	public := map[string]bool{} // routes with an object anyone reads listed already: one says it
	var shown []roleRow
	for _, row := range rows {
		show := *all || listed(row.Verdict)
		if show && !*all && row.Verdict == verdictPublicObj {
			show = !public[row.From]
			public[row.From] = true
		}
		if show {
			counts[row.Verdict]++
			shown = append(shown, row)
		} else {
			hidden[row.Verdict]++
		}
	}
	if n := len(rows) - len(shown); n > 0 {
		var parts []string
		for _, v := range sortedCountKeys(hidden) {
			parts = append(parts, fmt.Sprintf("%d %s", hidden[v], v))
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d more endpoints compared and not listed (%s); -all lists them", n, strings.Join(parts, ", ")))
	}
	rep.Results, rep.Counts = len(shown), counts
	if methods == nil && rep.Stopped == "" && !rep.warned {
		if why, _ := writesPass(costIn, own); why != "" {
			rep.nextPass(writesPassCommand(args), why)
		}
	}
	counted()
	// The close ends the kill watch, which forgets a kill file: read it first.
	killed := egress.Killed()
	// Before the summary is settled: a ledger that failed while roles was
	// sending is in it, and its exit is 3.
	ledgerFailed := closeLedger()
	rep.Notes = append(rep.Notes, roleCmdNotes()...)
	if n := egress.ProxyAskNote(); n != "" && !slices.Contains(rep.Notes, n) {
		rep.Notes = append(rep.Notes, n)
	}
	states.settle(rep)
	rep.Cost = accountCost(rep.estimate, rep.spentFrom, rolesStages)
	if cmdMax > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("request budget %d for the whole command (the runs, the sign-ins, the history reads, the replay and the writes together), %d sent%s", cmdMax, rep.Requests, spentBy(rep.Cost)))
	}
	if k := killed; k != nil && !ledgerFailed && rep.Stopped == "" {
		// The replay's refusals are answers it could not get: the matrix is cut short.
		var kf *neterr.Killed
		errors.As(k, &kf)
		rep.Stopped = kf.Switch() + "; the rows are what was compared before it (remove the file, then run roles again)"
	}
	if abs, err := filepath.Abs(*dir); err == nil {
		for i := range shown {
			shown[i].Dir = abs
		}
	}
	if err := saveEvidence(*dir, roles, shown); err != nil {
		rep.Notes = append(rep.Notes, "the answers behind the rows could not be kept: "+err.Error())
	} else if len(shown) > 0 {
		rep.Next = append(rep.Next, "azhaq roles show -dir "+*dir+" URL   (a listed row's answers side by side, with curl lines)")
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		for _, row := range shown {
			if err := enc.Encode(row); err != nil {
				return err
			}
			rep.emitted().add(row.Verdict, 1)
		}
		return rep.finish(true, false)
	}
	printRoles(roles, shown, len(rows), *dir)
	for _, row := range shown {
		rep.emitted().add(row.Verdict, 1)
	}
	return rep.finish(false, false)
}

// quietly runs f with stderr going nowhere when on: under -json, stderr
// carries the summary of roles and nothing else.
func quietly(on bool, f func() (*report, error)) (*report, error) {
	if !on {
		return f()
	}
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return f()
	}
	saved := os.Stderr
	os.Stderr = null
	defer func() { os.Stderr = saved; null.Close() }() //nolint:errcheck // Best-effort resource teardown.
	return f()
}

// absorb adds to the summary of roles what a role's run did not finish:
// its failures, targets that did not answer, what it left alone, its
// notes, and the limit that stopped it.
func absorb(rep *report, name string, sub *report) {
	rep.Failed = append(rep.Failed, sub.Failed...)
	if sl := sub.SessionLost; sl != nil {
		// The run stopped this role: the others and the replay go on.
		own := *sl
		own.Role = name
		if rep.SessionLost == nil {
			rep.SessionLost = &own
		}
		how := fmt.Sprintf("%d GETs asked since its last good check may have been answered without it", sl.Asked)
		if sl.FirstAnswer != "" {
			how = fmt.Sprintf("%s answered like its end, and the %d GETs in flight after it may have been answered without it", sl.FirstAnswer, sl.InFlight)
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("session_lost: role %s's session ended in its own run, which stopped there: %s", name, how))
	}
	for _, u := range sub.Unreachable {
		if !slices.Contains(rep.Unreachable, u) {
			rep.Unreachable = append(rep.Unreachable, u)
		}
	}
	for _, s := range sub.Skipped {
		if !slices.Contains(rep.Skipped, s) {
			rep.Skipped = append(rep.Skipped, s)
		}
	}
	for _, n := range sub.Notes {
		if !slices.Contains(rep.Notes, n) {
			rep.Notes = append(rep.Notes, n)
		}
	}
	if sub.Stopped != "" {
		// Its map is incomplete, and so is the comparison.
		stop := fmt.Sprintf("role %s: %s", name, sub.Stopped)
		if rep.Stopped == "" {
			rep.Stopped = stop
		} else {
			rep.Notes = append(rep.Notes, stop)
		}
	}
}

// roleSessionOf is what a role's map run is told of its session: the
// -canary URL is its check page, and a -role-cmd renews it as the replay does.
func roleSessionOf(r role, canaries []canarySpec) *roleSession {
	rs := &roleSession{}
	if g := givenCanary(canaries, r.name); g != nil {
		rs.check = g.url
	}
	if r.cmd != "" {
		rs.renew = func(context.Context) error {
			lines, err := cmdHeaders(r)
			if err != nil {
				return err
			}
			h := fetch.CurrentExtra().Clone()
			if h == nil {
				h = http.Header{}
			}
			for k, v := range headerOf(lines) {
				h[k] = v
			}
			fetch.SetExtra(h)
			return nil
		}
	}
	if rs.check == "" && rs.renew == nil {
		return nil
	}
	return rs
}

// chromePreflight starts Chrome and closes it again, sending nothing: a
// Chrome the system gives no sandbox is refused here, before the first request.
func chromePreflight(path string) error {
	b := &browser.Browser{ChromePath: path}
	defer b.Close()
	if err := b.Start(); err != nil {
		return chromeStartErr(err)
	}
	return nil
}

// rolesFailed ends roles when a role's run could not be done (a sign-in
// that failed): under -json, as a summary that says so.
func rolesFailed(rep *report, asJSON bool, err error, closeLedger func() bool) error {
	// A ledger that failed while roles was sending is the failure: exit 3,
	// and in the summary.
	if closeLedger() {
		err = exitErr{code: exitPartial, msg: err.Error()}
	}
	if !asJSON {
		return err
	}
	rep.settle()
	rep.Exit, rep.Complete = exitCode(err), false
	if rep.Cost == nil {
		rep.Cost = accountCost(rep.estimate, rep.spentFrom, rolesStages)
	}
	rep.Notes = append(rep.Notes, roleCmdNotes()...)
	rep.Notes = append(rep.Notes, err.Error())
	raw, _ := json.Marshal(rep)
	fmt.Fprintf(os.Stderr, "%s\n", raw)
	return exitErr{code: rep.Exit}
}

// listed: the verdicts worth a reader's time by default.
func listed(v string) bool {
	switch v {
	case verdictWriteAnyone, verdictWriteCross, verdictWriteUnread, verdictWriteSender, verdictWriteCreate, verdictWriteAccepted, verdictWriteUnverifiable, verdictWriteDry, verdictWriteCanaryRejected, verdictWriteNotAllowed, verdictWriteMixedNotAllowed, verdictAnyoneSecrets, verdictCross, verdictAnyID, verdictObject, verdictSecrets, verdictShared, verdictSignedIn, verdictOnly,
		verdictRoleGated, verdictFields, verdictPublicObj, verdictStatus:
		return true
	}
	return false
}

func printRoles(roles []role, rows []roleRow, compared int, dir string) {
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = r.name
	}
	fmt.Printf("roles  %s  (%d endpoints compared, %d listed; databases in %s)\n", strings.Join(names, " · "), compared, len(rows), dir)
	for _, row := range rows {
		cells := make([]string, len(roles))
		for i, r := range roles {
			cells[i] = answerCell(row.Answers[r.name])
		}
		target := row.URL
		if row.Method != "" {
			target = row.Method + " " + row.URL
		}
		line := fmt.Sprintf("  %s  %s  [%s]", strings.Join(cells, " → "), target, row.label())
		switch row.Verdict {
		case verdictShared:
			line += " found by " + strings.Join(row.FoundBy, ", ")
		case verdictWriteAnyone, verdictWriteCross:
			line += " " + row.Confidence + " · " + row.Evidence
		case verdictWriteNoChange, verdictWriteSender, verdictWriteNotAllowed, verdictWriteMixedNotAllowed:
			if row.Evidence != "" {
				line += " · " + row.Evidence
			}
		case verdictWriteUnread, verdictWriteCanaryRejected:
			line += " · " + row.Evidence
		case verdictWriteDry:
			line += " · " + row.Owner + "'s, by " + row.OwnerBy
		case verdictCross, verdictAnyID, verdictObject, verdictPublicObj, verdictOnly:
			if row.Confidence != "" {
				line += " " + row.Confidence
			}
			if row.From != "" {
				line += " from " + row.From
			}
			if row.Evidence != "" {
				line += " · " + row.Evidence
			}
		}
		if len(row.Sensitive) > 0 && row.Verdict != verdictAnyoneSecrets && row.Verdict != verdictSecrets {
			line += " · sensitive: " + strings.Join(row.Sensitive, ", ")
		}
		if row.SessionSuspect {
			line += " · session suspect: " + strings.Join(row.suspect, ", ")
		}
		if len(row.Truncated) > 0 {
			line += " · body cut: " + strings.Join(row.Truncated, ", ")
		}
		if row.WriteVerification != "" {
			line += " · write_verification: " + row.WriteVerification
		}
		fmt.Println(line)
	}
}

// answerCell is an answer as the text table prints it: 200:1.2k, 401, 200:err (a
// refusal answered as success), 200:refused (the origin's refusal page, or
// -refusal), with ? when its session is suspect.
func answerCell(a answer) string {
	var c string
	switch {
	case a.Status == 0:
		return "-"
	case a.Error && ok2xx(a.Status):
		c = fmt.Sprintf("%d:err", a.Status)
	case a.Refusal && ok2xx(a.Status):
		c = fmt.Sprintf("%d:refused", a.Status)
	case ok2xx(a.Status) && a.Hash != "":
		c = fmt.Sprintf("%d:%s", a.Status, size(a.Length))
	default: // a status without its body: what a HAR recorded
		c = strconv.Itoa(a.Status)
	}
	if a.Truncated {
		c += ":cut"
	}
	if a.SessionSuspect {
		c += "?"
	}
	return c
}

// shortBy is owner_by as the text table prints it: without the route,
// printed already, nor where each value was read ("bid claim of alice's
// token; the answer's UserId 27 names alice").
func shortBy(by string) string {
	parts := strings.Split(by, "; ")
	for i, p := range parts {
		p, _, _ = strings.Cut(p, " → ")
		if j := strings.LastIndex(p, " ("); j > 0 && strings.HasSuffix(p, ")") {
			p = p[:j]
		}
		parts[i] = p
	}
	return strings.Join(parts, "; ")
}

// label is the verdict as the text table says it, with who and what.
func (row roleRow) label() string {
	who := strings.Join(row.Readers, ", ")
	switch {
	case row.Verdict == verdictAnyoneSecrets:
		return row.Verdict + ": " + strings.Join(row.Sensitive, ", ")
	case row.Verdict == verdictSecrets && len(row.Readers) > 0:
		return who + " read the same sensitive fields: " + strings.Join(row.Sensitive, ", ")
	case row.Verdict == verdictWriteAnyone:
		return "anyone writes " + row.Owner + "'s object (" + who + ")"
	case row.Verdict == verdictWriteCross && len(row.Readers) == 1:
		return who + " writes " + row.Owner + "'s object"
	case row.Verdict == verdictWriteCross:
		return who + " write " + row.Owner + "'s object"
	case row.Verdict == verdictWriteUnread && len(row.Readers) > 0:
		verb := " writes "
		if len(row.Readers) > 1 {
			verb = " write "
		}
		return who + verb + row.Owner + "'s object: accepted (" + strconv.Itoa(row.Answers[row.Readers[0]].Status) + "); the change cannot be read back to confirm"
	case row.Verdict == verdictWriteCreate && len(row.Readers) > 0:
		return who + " can create in the collection " + row.Owner + " wrote to"
	case row.Verdict == verdictWriteAccepted && len(row.Readers) > 0:
		s := who + "'s " + row.Method + " to " + pathOf(row.URL) + " was accepted"
		if len(row.CreatedOwner) > 0 {
			s += "; what it created belongs to its sender"
		}
		return s
	case row.Verdict == verdictWriteUnverifiable && len(row.Readers) > 0:
		return who + "'s " + row.Method + " to " + pathOf(row.URL) + " was accepted: unverifiable (the created object could not be located, so no role read it back and no negative is claimed)"
	case row.Verdict == verdictWriteSender && len(row.Readers) > 0:
		return who + "'s " + row.Method + " changed " + who + "'s own object, not " + row.Owner + "'s"
	case row.Verdict == verdictWriteNoChange && len(row.Readers) > 0:
		return who + " answered 2xx but changed nothing of " + row.Owner + "'s"
	case row.Verdict == verdictCross && len(row.Readers) == 1:
		return who + " reads " + row.Owner + "'s object"
	case row.Verdict == verdictCross && len(row.Readers) > 1:
		return who + " read " + row.Owner + "'s object"
	case row.Verdict == verdictAnyID && row.Control != nil:
		return "answers any identifier: " + strings.Join(row.Control.Alike, ", ") + " read " + row.Owner + "'s object and a made-up " + row.Control.Value + " alike"
	case row.Verdict == verdictOnly && len(row.Readers) == 1:
		return "only " + who + " reads it"
	}
	return row.Verdict
}

func size(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fk", float64(n)/(1<<10))
	default:
		return strconv.Itoa(n)
	}
}

// errReplayMax wraps the error a replay stage returns when -replay-max
// stopped it with work left: the run is incomplete and resumable (exit 4),
// not a clean pass.
var errReplayMax = errors.New("replay stopped by -replay-max")

// noteCap records a replay stage's error as a note, and when it is a
// -replay-max cap or an interrupt marks the run stopped (exit 4) so a clean
// exit 0 does not hide an access-control comparison that was cut short.
func noteCap(rep *report, prefix string, err error) {
	if err == nil {
		return
	}
	rep.Notes = append(rep.Notes, prefix+": "+err.Error())
	if errors.Is(err, errReplayMax) && rep.Stopped == "" {
		rep.Stopped = err.Error()
	}
	if errors.Is(err, context.Canceled) && rep.Stopped == "" {
		rep.Stopped = "interrupted: the " + prefix + " stopped with requests left; the rows are what was compared before it"
	}
}

// noAnswer: err is a request that should have been answered and was not
// (a refused connect, a timeout, a scope refusal), not one azhaq chose not
// to send (a -deny-path rule, a kill file, a spent budget, Ctrl-C).
func noAnswer(err error) bool {
	return err != nil && !errors.Is(err, neterr.ErrDenied) && !errors.Is(err, neterr.ErrBudget) && !errors.Is(err, context.Canceled)
}

// failWhy is err in a few words: the transport's own error, without the
// URL the request carried.
func failWhy(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

// distinctReasons lists up to three of reasons, each once, and counts the rest.
func distinctReasons(reasons []string) string {
	var out []string
	for _, r := range reasons {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	if len(out) > 3 {
		return strings.Join(out[:3], "; ") + fmt.Sprintf("; and %d more", len(out)-3)
	}
	return strings.Join(out, "; ")
}

// askFailures are the requests of one stage that got no answer, by URL,
// with why.
type askFailures map[string]string

// add records the request for u, when err is a failure to be answered.
func (f askFailures) add(u string, err error) {
	if noAnswer(err) {
		f[u] = failWhy(err)
	}
}

func (f askFailures) reasons() string {
	var rs []string
	for u := range f {
		rs = append(rs, f[u])
	}
	sort.Strings(rs)
	return distinctReasons(rs)
}

// replayAll asks each URL some role reached, and each object URL made
// from the roles' answers, with every role that has no answer for it,
// through that role's session. Only GETs (by method), on the
// run's own hosts, are sent. URLs go by rank (objects given with -id,
// the roles' own objects, what the runs reached, other objects), then
// name, and one is taken only while the budget holds every role's
// request for it, and the checks of each role's session (w) besides.
func replayAll(roles []role, answers map[string]map[string]answer, found map[string][]string, rank map[string]int, own map[string]bool, rate float64, budget int, w *replayWatch) (int, error) {
	if w == nil {
		w = &replayWatch{}
	}
	rankOf := func(u string) int {
		if r, ok := rank[u]; ok {
			return r
		}
		return 2
	}
	need := func(u string) int {
		n := 0
		for _, r := range roles {
			if _, ok := answers[r.name][u]; !ok {
				n++
			}
		}
		return n
	}
	var urls []string
	for u := range found {
		if replayable(u, own) && need(u) > 0 {
			urls = append(urls, u)
		}
	}
	sort.Slice(urls, func(i, j int) bool {
		if a, b := rankOf(urls[i]), rankOf(urls[j]); a != b {
			return a < b
		}
		return urls[i] < urls[j]
	})
	var stopped error
	total := 0
	asks := map[string]int{} // role → URLs taken that it is asked
	checks := func() int {
		n := 0
		for name, k := range asks {
			if w.canaries[name] != nil && w.every > 0 && k > 0 {
				n += 2 + k/w.every // before, every so many, after
			}
		}
		return n
	}
	for i, u := range urls {
		for _, r := range roles {
			if _, ok := answers[r.name][u]; !ok {
				asks[r.name]++
			}
		}
		if total+need(u)+checks() > budget {
			for _, r := range roles {
				if _, ok := answers[r.name][u]; !ok {
					asks[r.name]--
				}
			}
			stopped = fmt.Errorf("%w: stopped after -replay-max %d requests; %d URLs were not asked of every role (raise -replay-max to compare them)", errReplayMax, budget, len(urls)-i)
			urls = urls[:i]
			break
		}
		total += need(u)
	}
	ctx, stop := stopContext()
	defer stop()
	defer fetch.Reset()
	sent := 0
	for i, r := range roles {
		var todo []string
		for _, u := range urls {
			if _, ok := answers[r.name][u]; !ok {
				todo = append(todo, u)
			}
		}
		if len(todo) == 0 {
			continue
		}
		if w.pausedRoles[r.name] {
			// Its own run lost the session: nothing is sent as it, whatever -canary-every says.
			w.failed = true
			w.notes = append(w.notes, fmt.Sprintf("role %s's session was lost in its own run and did not come back: nothing was sent as %s in the replay, and %s not replayed (not-attempted, status 0)", r.name, r.name, plural(len(todo), "request")+map[bool]string{true: " was", false: " were"}[len(todo) == 1]))
			continue
		}
		rr := &roleReplay{ctx: ctx, roles: roles, i: i, answers: answers, own: own, rate: rate, w: w, sent: &sent, budget: budget}
		if err := rr.run(todo); err != nil {
			return sent, err
		}
		if rr.unasked > 0 && stopped == nil {
			stopped = fmt.Errorf("%w: stopped after -replay-max %d requests (a redirect's hops count); role %s was not asked %s (raise -replay-max to compare them)", errReplayMax, budget, r.name, plural(rr.unasked, "URL"))
		}
	}
	return sent, stopped
}

// sortRows orders rows by verdict, worst first, then URL.
func sortRows(rows []roleRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		if a, b := verdictOrder[rows[i].Verdict], verdictOrder[rows[j].Verdict]; a != b {
			return a < b
		}
		return rows[i].URL < rows[j].URL
	})
}

// contentType is the type of the body a fetch kept: the last hop's.
func contentType(res fetch.Result) string {
	if res.FinalHeader != nil {
		return res.FinalHeader.Get("Content-Type")
	}
	return res.Header.Get("Content-Type")
}

// resultAnswer is readAnswer for a fetch, with where a redirect sends
// the role; the body is kept as evidence.
func resultAnswer(res fetch.Result) (answer, *jsonFacts) {
	a, f := readAnswer(res.Status, res.Body, contentType(res))
	a.Truncated = res.Truncated
	if res.Status >= 300 && res.Status < 400 {
		a.Location = bareLocation(res.Header.Get("Location"))
	}
	keepBody(a.Hash, contentType(res), res.Body)
	return a, f
}

// signInPath: a path that asks the visitor to sign in, or says it may not.
var signInPath = lazyre.New(`(?i)(^|[/._-])(login|log-in|log_in|logon|signin|sign-in|sign_in|auth|authenticate|authorize|oauth2?|sso|saml|cas|openid|sessions?/new|unauthori[sz]ed|access-?denied|forbidden)($|[/._-])`)

// signInHost: another site's sign-in service (login.example.com, sso.…).
var signInHost = lazyre.New(`(?i)(^|[.-])(login|auth|sso|signin|accounts|idp)([.-]|$)`)

// markRedirects marks the redirects that refuse: to a sign-in page (a
// path that says login, sign-in, auth…, another site's sign-in service,
// or the -login page), and to the front page of the same site, which
// refuses when another role reads the endpoint.
func markRedirects(answers map[string]map[string]answer, loginURL string) {
	for _, as := range answers {
		for u, a := range as {
			if a.Status >= 300 && a.Status < 400 && a.Location != "" {
				a.toLogin, a.toRoot = redirectKind(u, a.Location, loginURL)
				as[u] = a
			}
		}
	}
}

// redirectKind says where a redirect from from to location goes: a
// sign-in page, or the site's front page.
func redirectKind(from, location, loginURL string) (toLogin, toRoot bool) {
	base, err := url.Parse(from)
	if err != nil {
		return false, false
	}
	to, err := base.Parse(location)
	if err != nil {
		return false, false
	}
	sameHost := strings.EqualFold(to.Host, base.Host)
	if l, err := url.Parse(loginURL); err == nil && loginURL != "" && strings.Trim(l.Path, "/") != "" &&
		strings.EqualFold(l.Host, to.Host) && strings.TrimRight(l.Path, "/") == strings.TrimRight(to.Path, "/") {
		return true, false
	}
	if signInPath.MatchString(to.Path) || !sameHost && signInHost.MatchString(to.Hostname()) {
		return true, false
	}
	return false, sameHost && strings.Trim(to.Path, "/") == "" && strings.Trim(base.Path, "/") != ""
}

func hostSet(hosts []string) map[string]bool {
	own := map[string]bool{}
	for _, h := range hosts {
		own[h] = true
	}
	return own
}

// replayable: a page or API route on the run's hosts, asked with GET.
func replayable(u string, own map[string]bool) bool {
	if strings.Contains(u, "{") || !own[normalize.HostFromURL(u)] {
		return false
	}
	switch webextract.ClassifyURL(u) {
	case "asset", "script":
		return false
	}
	return true
}

// roleRows puts each endpoint's answers side by side and says what the
// difference means.
func roleRows(roles []role, answers map[string]map[string]answer, found map[string][]string, made map[string]instance) []roleRow {
	var rows []roleRow
	for u, by := range found {
		if c := webextract.ClassifyURL(u); c == "asset" || c == "script" {
			continue // the same file for everyone, by design
		}
		in := made[u]
		if by == nil {
			by = []string{}
		}
		row := roleRow{URL: u, Status: map[string]int{}, Answers: map[string]answer{}, FoundBy: by,
			From: in.template, Owner: in.owner, given: in.given, value: in.value}
		if in.owner != "" {
			row.OwnerBy = in.by
		}
		for _, r := range roles {
			a := answers[r.name][u]
			row.Status[r.name] = a.Status
			if a.Status != 0 {
				row.Answers[r.name] = a
			}
			if a.SessionSuspect {
				row.SessionSuspect = true
				row.suspect = append(row.suspect, r.name)
			}
			if a.Truncated {
				row.Truncated = append(row.Truncated, r.name)
			}
		}
		row.Verdict = verdict(roles, &row)
		rows = append(rows, row)
	}
	sortRows(rows)
	return rows
}

func ok2xx(s int) bool { return s >= 200 && s < 300 }

// refusing are the roles a row's answers refuse: refused, or sent back to
// the front page while another role reads the endpoint.
func refusing(row roleRow) map[string]bool {
	anyReads := false
	for _, a := range row.Answers {
		anyReads = anyReads || reads(a)
	}
	out := map[string]bool{}
	for n, a := range row.Answers {
		if refused(a) || a.toRoot && anyReads {
			out[n] = true
		}
	}
	return out
}

// verdict says what the difference between the answers means, and fills
// the row's readers and sensitive fields when the verdict names them. A
// role reads an endpoint when it gets a 2xx answer that is not an error;
// any 4xx, an error answered as 2xx, and a redirect to a sign-in page (or
// to the front page, while another role reads it) is a refusal.
func verdict(roles []role, row *roleRow) string {
	if len(row.Answers) < 2 {
		return verdictUnanswered
	}
	found := map[string]bool{}
	for _, n := range row.FoundBy {
		found[n] = true
	}
	no := refusing(*row)
	var readers, refusers []string
	var anonReads, anonRefused, stranger bool
	signedReads, signedRefused := 0, 0
	statuses := map[int]bool{}
	hashes := map[string]bool{}
	for _, r := range roles {
		a, ok := row.Answers[r.name]
		if !ok {
			continue
		}
		statuses[a.Status] = true
		switch {
		case reads(a):
			readers = append(readers, r.name)
			hashes[a.Hash] = true
			if !found[r.name] {
				stranger = true // it reads what it never reached itself
			}
			if r.anonymous() {
				anonReads = true
			} else {
				signedReads++
			}
		case no[r.name]:
			refusers = append(refusers, r.name)
			if r.anonymous() {
				anonRefused = true
			} else {
				signedRefused++
			}
		}
	}
	if len(readers) == 0 {
		return verdictNone
	}
	for _, r := range roles {
		if r.anonymous() && found[r.name] {
			stranger = false // the anonymous visitor reached it: no one's private data
		}
	}
	if len(row.FoundBy) == 0 {
		stranger = false // an identifier given with -id: nobody found it
	}
	same := len(hashes) == 1
	anyone, shared, holders := exposed(roles, *row, readers)
	if len(anyone) > 0 {
		// Passwords, keys and other people's tokens, to a visitor who
		// never signed in, even when everyone gets the same answer.
		row.Sensitive = anyone
		return verdictAnyoneSecrets
	}
	if row.Owner != "" {
		if rs := othersRead(roles, *row); len(rs) > 0 {
			row.Readers, row.Sensitive = rs, shared
			return verdictCross
		}
	}
	switch {
	case row.From != "" && same && anonReads && signedRefused == 0:
		return verdictPublicObj
	case row.From != "" && same && signedReads > 1 && signedRefused == 0:
		// An object named in one answer (a book, a basket, a user) that
		// every signed-in role reads alike: worth a look for whose it is.
		row.Sensitive = shared
		return verdictObject
	case len(shared) > 0:
		// The same secret values for several sessions: not their own.
		row.Sensitive, row.Readers = shared, holders
		return verdictSecrets
	case same && stranger && !public(row.URL) && !staticDoc(row.URL):
		// A role that never reached the URL gets the answer the role
		// that found it got: another user's basket, an order. A static
		// document (a PDF, an image) is the same file for everyone, not
		// one session's private data.
		return verdictShared
	}
	allRead := len(readers) == len(row.Answers)
	switch {
	case allRead && same:
		return verdictSame
	case allRead && len(statuses) == 1:
		for _, n := range readers[1:] {
			if fieldsDiffer(row.Answers[readers[0]], row.Answers[n]) {
				return verdictFields
			}
		}
		return verdictData
	case anonRefused && signedReads > 0 && signedRefused == 0:
		return verdictSignedIn
	case len(readers) == 1 && len(refusers) == len(row.Answers)-1:
		row.Readers = readers
		return verdictOnly
	case signedReads > 0 && signedRefused > 0:
		return verdictRoleGated
	}
	return verdictStatus
}

// exposed sorts the sensitive values the readers got: the fields the
// anonymous visitor reads (a token only when another session reads the
// same value, else it is the visitor's own), and the fields more than
// one session reads with the same value (no session's own), with the
// roles that read them.
func exposed(roles []role, row roleRow, readers []string) (anyone, shared, holders []string) {
	count := map[string]int{}
	for _, n := range readers {
		sums := map[string]bool{}
		for _, s := range row.Answers[n].secrets {
			sums[s.sum] = true
		}
		for s := range sums {
			count[s]++
		}
	}
	for _, r := range roles {
		if !slices.Contains(readers, r.name) {
			continue
		}
		for _, s := range row.Answers[r.name].secrets {
			if r.anonymous() && (!s.token || count[s.sum] > 1) && !slices.Contains(anyone, s.field) {
				anyone = append(anyone, s.field)
			}
			if count[s.sum] > 1 {
				if !slices.Contains(shared, s.field) {
					shared = append(shared, s.field)
				}
				if !slices.Contains(holders, r.name) {
					holders = append(holders, r.name)
				}
			}
		}
	}
	sort.Strings(anyone)
	sort.Strings(shared)
	return anyone, shared, holders
}

// othersRead are the roles besides the owner that read the owner's
// object as the owner does. An object the owner was not given for, which
// the anonymous visitor reads alike, is public rather than the owner's.
func othersRead(roles []role, row roleRow) []string {
	oa, ok := row.Answers[row.Owner]
	if !ok || !reads(oa) {
		return nil
	}
	var out []string
	for _, r := range roles {
		a, ok := row.Answers[r.name]
		if r.name == row.Owner || !ok || !reads(a) || !alike(a, oa, row.value) {
			continue
		}
		if r.anonymous() && !row.given {
			return nil
		}
		out = append(out, r.name)
	}
	return out
}

// alike: the same object: the same body, or the same fields around the
// same identifier.
func alike(a, b answer, id string) bool {
	if a.Hash == b.Hash {
		return true
	}
	return id != "" && len(a.Keys) > 0 && !fieldsDiffer(a, b) && a.held[id] && b.held[id]
}

// public: a front page or a static document every visitor gets.
func public(u string) bool {
	p, err := url.Parse(u)
	return err == nil && (p.Path == "" || p.Path == "/")
}

// staticDocExt are document and media extensions a crawler finds and every
// visitor downloads the same: not one session's private data. Scripts,
// images, CSS and fonts are classed as assets already (ClassifyURL) and
// never reach a verdict; these carry no such class.
var staticDocExt = map[string]bool{".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true, ".csv": true, ".txt": true, ".rtf": true, ".zip": true, ".gz": true,
	".tar": true, ".7z": true, ".rar": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".webp": true, ".ico": true, ".mp4": true, ".webm": true, ".woff": true, ".woff2": true,
	".ttf": true, ".eot": true, ".css": true}

// staticDoc: a URL whose path ends in a static document or media
// extension.
func staticDoc(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	path := strings.ToLower(p.Path)
	if i := strings.LastIndex(path, "."); i >= 0 && i > strings.LastIndex(path, "/") {
		return staticDocExt[path[i:]]
	}
	return false
}

func parseRoles(specs []string) ([]role, error) {
	var out []role
	idx := map[string]int{}
	for _, s := range specs {
		name, header, hasHeader := strings.Cut(s, "=")
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, `/\ `) {
			return nil, usagef("-role %q: want NAME or NAME=Header: value", s)
		}
		i, ok := idx[name]
		if !ok {
			i = len(out)
			idx[name] = i
			out = append(out, role{name: name})
		}
		if hasHeader {
			if k, _, ok := strings.Cut(header, ":"); !ok || strings.TrimSpace(k) == "" {
				return nil, usagef("-role %q: the header must be K: V", s)
			}
			out[i].headers = append(out[i].headers, strings.TrimSpace(header))
		}
	}
	return out, nil
}

// addLogins adds the roles that sign in: NAME=USER:PASSWORD.
func addLogins(roles []role, specs []string) ([]role, error) {
	for _, s := range specs {
		name, cred, _ := strings.Cut(s, "=")
		user, pass, ok := strings.Cut(cred, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || user == "" || pass == "" || strings.ContainsAny(name, `/\ `) {
			return nil, usagef("-role-login %q: want NAME=USER:PASSWORD", strings.SplitN(s, ":", 2)[0]+":…")
		}
		for _, r := range roles {
			if r.name == name {
				return nil, usagef("-role-login %s: a role of that name is already given", name)
			}
		}
		roles = append(roles, role{name: name, user: user, pass: pass})
	}
	return roles, nil
}

// addCmds adds the roles whose headers a command prints: NAME=COMMAND.
func addCmds(roles []role, specs []string) ([]role, error) {
	for _, s := range specs {
		name, cmd, _ := strings.Cut(s, "=")
		name = strings.TrimSpace(name)
		if name == "" || strings.TrimSpace(cmd) == "" || strings.ContainsAny(name, `/\ `) {
			return nil, usagef("-role-cmd %q: want NAME=COMMAND", s)
		}
		for _, r := range roles {
			if r.name == name {
				return nil, usagef("-role-cmd %s: a role of that name is already given", name)
			}
		}
		roles = append(roles, role{name: name, cmd: cmd})
	}
	return roles, nil
}

// cmdHeaders runs a -role-cmd role's command and reads the headers it
// prints: Header: value lines, or one bare token, sent as a bearer
// token.
func cmdHeaders(r role) ([]string, error) {
	out, err := runRoleCmd(r)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.Contains(l, ": "):
			lines = append(lines, l)
		case !strings.ContainsAny(l, " :") && len(lines) == 0:
			lines = append(lines, "Authorization: Bearer "+l)
		default:
			return nil, fmt.Errorf("role %s: its -role-cmd printed a line that is neither Header: value nor a token", r.name)
		}
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("role %s: its -role-cmd printed no header", r.name)
	}
	if err := hostHeadersFrom("role "+r.name+": its -role-cmd printed the header", headerOf(lines), rolesHostRules); err != nil {
		return nil, err
	}
	return lines, nil
}

// runRoleCmd runs a role's command and returns what it printed. Unless
// -role-cmd-direct says otherwise it runs with the proxy variables pointing
// at a loopback proxy of azhaq's that lives as long as the command: what the
// command requests through it is held to the scope, the budget and the pace
// and listed in the ledger under the role's name. A request the proxy
// refused fails the sign-in with the reason, whatever the command then did.
func runRoleCmd(r role) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", r.cmd)
	c.Stderr = os.Stderr
	st := cmdStatsOf(r.name)
	if rolesCmd.direct {
		out, err := c.Output()
		st.add(0, false)
		if err != nil {
			return nil, fmt.Errorf("role %s: its -role-cmd failed: %w", r.name, err)
		}
		return out, nil
	}
	sc := rolesCmd.scope
	if rolesLeft != nil {
		sc.Capped, sc.Left = true, rolesLeft()
	}
	px, err := egress.StartCmdProxy(r.name, sc)
	if err != nil {
		return nil, fmt.Errorf("role %s: its -role-cmd's proxy did not start: %w", r.name, err)
	}
	c.Env = px.Env(os.Environ())
	endStage := ledger.SetStage(signInStage)
	out, err := c.Output()
	endStage()
	px.Close()
	refused := px.Refused()
	st.add(px.Requests(), refused != nil)
	switch {
	case refused != nil && err != nil:
		return nil, fmt.Errorf("role %s: its -role-cmd failed (%v) after azhaq refused its request: %w", r.name, err, refused)
	case refused != nil:
		return nil, fmt.Errorf("role %s: its -role-cmd made a request azhaq refused, so its sign-in is not taken: %w", r.name, refused)
	case err != nil:
		return nil, fmt.Errorf("role %s: its -role-cmd failed: %w", r.name, err)
	}
	return out, nil
}

// readBodies reads the answers of a role's run again, through the
// process cache the run just filled with the role's session, so nothing
// is sent unless the cache lost one: the JSON answers for their nested
// fields, error shape, sensitive fields, the identifiers they hold and
// the list items that name their owner, and every answer the run kept
// without its body (a URL the paths collector found keeps its status
// only), so that no answer is compared by its status alone. A JSON answer
// that is not the one the run stored is left as stored. Only GETs
// (by method), on the run's own hosts, are asked.
func readBodies(got map[string]answer, raw map[string]string, seen runSeen, own map[string]bool) {
	ctx := context.Background()
	client := fetch.Client(nil)
	urls := make([]string, 0, len(got))
	for u := range got {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	for _, u := range urls {
		a := got[u]
		blind := a.Hash == "" // the run kept no body
		if !replayable(u, own) || !blind && (!ok2xx(a.Status) || len(a.Keys) == 0) {
			continue
		}
		res, _, err := fetch.Do(ctx, client, raw[u])
		if err != nil || !blind && res.Status != a.Status {
			continue
		}
		b, f := resultAnswer(res)
		if !blind {
			if f == nil || b.Hash != a.Hash {
				continue
			}
			b.Length, b.Title = a.Length, a.Title
		}
		got[u] = b
		if f != nil {
			seen.add(u, f.ids)
			if len(f.objects) > 0 {
				seen.objects[u] = f.objects
			}
		}
	}
}

// endpointAnswers is how each URL answered in one role's run (the first
// real answer, catch-all answers left out) with the URL as the run asked
// for it, the hosts the run was pointed at, and what it saw that the
// replay can fill templates with.
func endpointAnswers(db string) (map[string]answer, map[string]string, []string, runSeen, error) {
	seen := newRunSeen()
	st, err := store.Open(db)
	if err != nil {
		return nil, nil, nil, seen, err
	}
	defer st.Close() //nolint:errcheck // Release the database handle after the operation.
	obs, err := st.Observations()
	if err != nil {
		return nil, nil, nil, seen, err
	}
	out := map[string]answer{}
	raw := map[string]string{}
	for _, o := range obs {
		var q struct {
			URL     string   `json:"url"`
			Methods []string `json:"methods"`
			Ops     []struct {
				Method   string `json:"method"`
				BodyType string `json:"body_type"`
			} `json:"ops"`
		}
		if json.Unmarshal(o.Payload, &q) == nil {
			if o.Kind == "url" {
				seen.addWrites(q.URL, q.Methods, q.Ops)
			}
			if u, err := normalize.URL(q.URL); err == nil {
				row, _ := httprow.ParseRow(o.Payload)
				seen.add(u, row.JSONIDs)
			}
			if o.Kind == "url" && strings.Contains(q.URL, "{") && slices.ContainsFunc(q.Methods, func(m string) bool { return strings.EqualFold(m, "GET") }) {
				if u, err := normalize.URL(q.URL); err == nil {
					seen.templates[webextract.RouteKey(u)] = true
				}
			}
		}
		if o.Kind == "error" || o.Kind == "skipped" {
			continue
		}
		// Rows of other collectors (paths, an import) share these fields: one that
		// has another type for a field this does not read stays a row.
		p, _ := httprow.ParseRow(o.Payload)
		if p.URL == "" || p.Status == 0 || p.Catchall {
			continue
		}
		if o.Collector != "azhaq-http" && o.Collector != "azhaq-paths" && o.Kind != "application" {
			continue
		}
		u, err := normalize.URL(p.URL)
		if err != nil {
			continue
		}
		// The first answer with its body's hash: the paths collector keeps
		// a status only, and the probe of the same URL comes later.
		if old, ok := out[u]; !ok || old.Hash == "" && p.BodyHash != "" {
			a := storedAnswer(p.Status, p.Length, p.BodyHash, p.JSONKeys, p.Title)
			a.Truncated = p.Truncated
			if a.Status >= 300 && a.Status < 400 {
				a.Location = bareLocation(p.Location)
				if a.Location == "" && len(p.Hops) > 0 {
					a.Location = bareLocation(p.Hops[0].Location)
				}
			}
			out[u] = a
			raw[u] = p.URL
		}
	}
	seeds, err := st.LoadSeeds()
	if err != nil {
		return nil, nil, nil, seen, err
	}
	var hosts []string
	for _, s := range seeds {
		s = normalize.Seed(s)
		switch s.Type {
		case types.TypeURL:
			hosts = append(hosts, normalize.HostFromURL(s.Key()))
		case types.TypeHostname, types.TypeIPAddress:
			hosts = append(hosts, s.Key())
		}
	}
	return out, raw, hosts, seen, nil
}

// urlHosts are the hosts of the -url values in args.
func urlHosts(args []string) []string {
	var out []string
	for i, a := range args {
		k, v, eq := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || k != "url" {
			continue
		}
		if !eq && i+1 < len(args) {
			v = args[i+1]
		}
		if h := normalize.HostFromURL(v); h != "" {
			out = append(out, h)
		}
	}
	return out
}
