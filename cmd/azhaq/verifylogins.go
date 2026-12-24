package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/productname"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// verifyLoginsFlags is -verify-logins, shared by run and ports (ports
// passes it to the run it makes), off unless given.
type verifyLoginsFlags struct {
	on bool
}

func (v *verifyLoginsFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&v.on, "verify-logins", false, "with the services this run confirmed: for a product internal/verify's logins catalog names, one sign-in attempt per published default credential pair (each sourced to a vendor doc or an advisory), sent after two controls on the same request, one with no credential and one with a random wrong one, and accepted only when the controls are refused or answered measurably differently (a page that answers the same without a credential proves nothing); stopping at the first success and, for that host, at a lockout sign, a 429 or a captcha on the sign-in page; for a confirmed MySQL or MariaDB, one handshake response with an empty user name and no password, sent after the greeting and closed at once when accepted, with no query (a refusal is counted as \"tried, refused\"); for a confirmed plain FTP service (named ftp from its 220 greeting), one USER anonymous and a PASS with a fixed string that is not an address, then on acceptance one PWD and a QUIT, with no listing, no data connection and no directory change; `azhaq plan` lists every check the catalog has before anything is sent. Off by default. The sign-in attempts are the writes this flag asks for and no others; a password is never printed, only \"the published default\"; no session is kept after a check, and a logout is sent where the product has one. Every request goes through the scope, run's -deny-path, -max-requests, the pace and the kill file, and is a ledger line of the collector azhaq-verify-logins")
}

// loginsStage is the whole of -verify-logins after a run: for each web
// service the run confirmed, the catalog's sign-in attempts for its
// product (stopping at the first success, a lockout, a 429 or a
// captcha). Every request goes
// through egress (scope, -deny-path, the budget, the pace, the kill
// file, the ledger), with the collector azhaq-verify-logins. A success
// is stored as one azhaq-verify observation, exactly as -verify's own
// results are, so it is one row of `azhaq show`, one line of findings
// and one entry of the summary's verify.
func loginsStage(ctx context.Context, st *store.Store, obs []types.StoredObservation, command string) (results []verify.Result, failures []engine.Failure, note string) {
	cctx := ledger.WithCollector(ctx, "azhaq-verify-logins")
	client := egress.TargetClient(egress.TargetOptions{Timeout: 15 * time.Second})
	doer := verify.HTTPDoer{Client: client, Spend: func(ctx context.Context) error { return egress.Spend(ctx) }}

	var loginsPlanned, loginsSucceeded, captchaSkipped, lockoutStopped int
	var notProved []string // a path that answers the same without a credential: the pair was not proved
	var refused, denied, stopped, failed int

	note1 := func(err error) {
		switch {
		case isDenied(err):
			denied++
		case isScopeRefusal(err):
			refused++
		case isStop(err):
			stopped++
		default:
			failed++
		}
	}

	done := map[string]bool{}  // origin + product already asked this run
	named := map[string]bool{} // every product the run named, by its key
	var namedList []string
	var unasked []string // catalog products named and not asked, with why
	for _, svc := range loginWebServices(obs) {
		if k := loginsKey(svc.Product); !named[k] {
			named[k] = true
			namedList = append(namedList, svc.Product)
		}
		inCatalog := len(verify.LoginsForProduct(svc.Product)) > 0
		if inCatalog && svc.Origin == "" {
			unasked = append(unasked, fmt.Sprintf("%s on %s (named by %s) has no web origin: its sign-in is a web request, so none was made", svc.Product, svc.Target(), nonEmpty(svc.Source, "its banner")))
			continue
		}
		key := svc.Origin + "\x00" + loginsKey(svc.Product)
		if done[key] {
			continue
		}
		done[key] = true

		if pairs := verify.LoginsForProduct(svc.Product); len(pairs) > 0 {
			loginsPlanned++
			lg, outcome, _, err := verify.AttemptLogins(cctx, doer, svc.Origin, pairs)
			switch {
			case err != nil:
				note1(err)
			case outcome.CaptchaSkip:
				captchaSkipped++
			case outcome.Lockout:
				lockoutStopped++
			case outcome.Note != "":
				notProved = append(notProved, fmt.Sprintf("%s on %s (%s): %s", lg.Product, svc.Target(), lg.Path, outcome.Note))
			case outcome.Success:
				loginsSucceeded++
				if lg.Logout != nil {
					lg.Logout(egress.WithAsked(cctx), doer, svc.Origin, outcome.Cookie, outcome.Body)
				}
				r := verify.Result{
					Kind: verify.KindDefaultLogin, Label: verify.Proved, // the proof holds the two controls
					Host: svcHost(svc), Port: svc.Port, Target: svc.Target(),
					Service: svc.Service, Product: svc.Product, Version: svc.Version,
					URL: svc.Origin + lg.Path, Request: outcome.Request, Evidence: outcome.Excerpt,
					Command: command, Proof: outcome.Proof,
				}
				r.Severity = verify.SeverityOf(r)
				results = append(results, r)
			}
		}
	}

	tcp := tcpLoginsStage(cctx, obs, command, func(r verify.Result) { results = append(results, r) }, note1)

	leads := hostLeads(obs, loginWebServices(obs), done)

	ceilResults(results)
	now := time.Now().UTC()
	for _, r := range results {
		raw, _ := json.Marshal(r)
		if r.Host == "" {
			continue
		}
		ent, err := st.UpsertEntity(types.TypeHostname, r.Host, now)
		if err != nil {
			continue
		}
		_, _ = st.AddObservation(ent.ID, types.Observation{
			Collector: "azhaq-verify", Source: r.Kind, Kind: "verify",
			Payload: raw, Confidence: 0.9, ObservedAt: now,
		})
	}
	liveWake(ctx)
	if failed > 0 {
		failures = append(failures, engine.Failure{Collector: "azhaq-verify-logins", Error: "a sign-in attempt got no answer", Count: failed, Retryable: true})
	}
	note = fmt.Sprintf("verify-logins: %d product(s) asked for a published default login (%d succeeded, %d stopped for a captcha, %d stopped for a lockout sign or a 429)",
		loginsPlanned, loginsSucceeded, captchaSkipped, lockoutStopped)
	if tcp.asked > 0 {
		note += "; " + tcp.note()
	}
	if loginsPlanned == 0 && tcp.asked == 0 {
		// A zero says why: nothing named is in the catalog, or what is was not asked.
		switch {
		case len(namedList) == 0:
			note += "; none asked: the run named no product on a web service"
		case len(unasked) == 0:
			note += fmt.Sprintf("; none asked: no product the run named is in the catalog (%s named: %s)", plural(len(namedList), "product"), clipList(namedList, 6))
		}
	}
	if len(notProved) > 0 {
		note += "; not proved: " + strings.Join(notProved, "; ")
	}
	if len(unasked) > 0 {
		note += "; not asked: " + strings.Join(unasked, "; ")
	}
	if len(leads) > 0 {
		note += "; leads, not matches (nothing was sent for them): " + strings.Join(leads, "; ")
	}
	if denied > 0 {
		note += fmt.Sprintf("; %d requests were not sent: a -deny-path rule keeps their paths out", denied)
	}
	if refused > 0 {
		note += fmt.Sprintf("; %d requests were not sent: their targets are outside the scope", refused)
	}
	if stopped > 0 {
		note += fmt.Sprintf("; %d requests were not sent: the run's limit stopped them", stopped)
	}
	return results, failures, note
}

// tcpLoginCounts is what the logins sent over a service's own protocol did.
type tcpLoginCounts struct {
	asked, accepted int
	refused         int // a login was sent and the server did not accept it
	refusedEarly    int // the server refused the connection before a login could be sent
	notTried        int // the greeting could not carry a login: nothing was sent
	noAnswer        int
	codes           map[int]bool // the error codes the refusals gave
}

func (c tcpLoginCounts) note() string {
	s := fmt.Sprintf("%s asked for a published default login over the service's own protocol (%d accepted, %d tried, refused, %d got no answer",
		plural(c.asked, "service"), c.accepted, c.refused, c.noAnswer)
	if c.refusedEarly > 0 {
		s += fmt.Sprintf(", %d refused the connection before a login was sent", c.refusedEarly)
	}
	if len(c.codes) > 0 {
		var cs []string
		for code := range c.codes {
			cs = append(cs, strconv.Itoa(code))
		}
		slices.Sort(cs)
		s += "; refusals gave error " + strings.Join(cs, ", ")
	}
	if c.notTried > 0 {
		s += fmt.Sprintf(", %d not tried: the greeting could not carry a login", c.notTried)
	}
	return s + ")"
}

// tcpLoginsStage makes the logins of internal/verify's TCP list (the MySQL
// empty-user login, FTP's anonymous account) on each confirmed listener: one connect each, through the
// scope, the budget, the pace and the ledger, as the web pairs are. An
// accepted login is given to keep; a refusal is only counted. onErr is told of
// each attempt that was not made or not answered.
func tcpLoginsStage(ctx context.Context, obs []types.StoredObservation, command string, keep func(verify.Result), onErr func(error)) (c tcpLoginCounts) {
	dialer := egress.NewPortDialer(5*time.Second, nil, "", "")
	for _, rd := range verify.TCPLoginReads(advisory.ServicesAnyVersion(obs), advisory.NameAddrs(obs)) {
		svc, lg := rd.Svc, rd.Login
		if err := egress.Current().CheckAddr(svcHost(svc), strconv.Itoa(svc.Port)); err != nil {
			onErr(err)
			continue
		}
		if err := egress.Take(); err != nil {
			onErr(err)
			continue
		}
		if err := egress.Pace(ctx); err != nil {
			egress.Refund()
			onErr(err)
			continue
		}
		dial := func(ctx context.Context, host, ip string, port int) (net.Conn, error) {
			addrHost := ip
			if addrHost == "" {
				addrHost = host
			}
			return dialer.TCPDirect(ctx, host, net.JoinHostPort(addrHost, strconv.Itoa(port)))
		}
		c.asked++
		out, err := lg.Attempt(ctx, svc, dial)
		switch {
		case err != nil:
			if isDenied(err) || isScopeRefusal(err) || isStop(err) {
				c.asked--
			} else {
				c.noAnswer++
			}
			onErr(err)
		case out.Success:
			c.accepted++
			r := verify.Result{
				Kind: verify.KindDefaultLogin, Label: verify.Observed, // one attempt: nothing to compare it with
				Host: svcHost(svc), Port: svc.Port, Target: svc.Target(),
				Service: strings.TrimSuffix(svc.Service, "?"), Product: svc.Product, Version: svc.Version,
				Request: lg.Request, Evidence: out.Evidence, Command: command, Proof: out.Proof, Names: rdNames(rd),
			}
			r.Severity = verify.SeverityOf(r)
			if lg.Severity != "" {
				r.Severity = lg.Severity
			}
			keep(r)
		case out.Refused:
			if out.Tried {
				c.refused++
			} else {
				c.refusedEarly++
			}
			if out.Code != 0 {
				if c.codes == nil {
					c.codes = map[int]bool{}
				}
				c.codes[out.Code] = true
			}
		default:
			c.notTried++
		}
	}
	return c
}

func rdNames(rd verify.TCPLoginRead) []string {
	if len(rd.Names) > 1 {
		return rd.Names
	}
	return nil
}

// hostLeads are the hosts that confirmed exactly one product the catalog lists,
// on a service that is not a web one, and have web services no check was asked
// of for it: the product's console may be among them, but nothing on those
// services says so, so it is a lead and no request is made for it.
func hostLeads(obs []types.StoredObservation, web []advisory.Service, done map[string]bool) []string {
	type conf struct {
		product string
		at      string
	}
	byHost := map[string]map[string]conf{} // host or ip -> product key -> where it was confirmed
	catalogued := func(p string) bool { return len(verify.LoginsForProduct(p)) > 0 }
	for _, svc := range advisory.ServicesAnyVersion(obs) {
		if svc.Origin != "" || svc.Product == "" || !catalogued(svc.Product) {
			continue
		}
		for _, h := range []string{svc.Host, svc.IP} {
			if h == "" {
				continue
			}
			h = strings.ToLower(h)
			if byHost[h] == nil {
				byHost[h] = map[string]conf{}
			}
			byHost[h][loginsKey(svc.Product)] = conf{svc.Product, svc.Target()}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, svc := range web {
		if svc.Origin == "" || catalogued(svc.Product) {
			continue // a web service that names a catalog product is asked as it
		}
		for _, h := range []string{svc.Host, svc.IP} {
			cs := byHost[strings.ToLower(h)]
			if h == "" || len(cs) != 1 {
				continue
			}
			for k, c := range cs {
				if done[svc.Origin+"\x00"+k] || seen[svc.Origin] {
					continue
				}
				seen[svc.Origin] = true
				out = append(out, fmt.Sprintf("%s is confirmed on %s and the host's web service %s (%s) names no product the catalog lists, so no default login was asked there",
					c.product, c.at, svc.Target(), nonEmpty(svc.Product, svc.Service)))
			}
		}
	}
	return out
}

func svcHost(svc advisory.Service) string {
	if svc.Host != "" {
		return svc.Host
	}
	return svc.IP
}

func loginsKey(product string) string {
	if k := productname.Canon(product); k != "" {
		return k // "Apache ActiveMQ" and "ActiveMQ" are asked once
	}
	return strings.ToLower(strings.TrimSpace(product))
}

// loginWebServices is the web services the run confirmed, for -verify-
// logins to match its catalog against: advisory.ServicesAnyVersion's own
// list (a port scan's web product, or a page's Server header and the
// technologies it names with a version), plus the technologies a page
// names with no version — a product -verify-logins may still have a
// catalog entry for, since its check does not need one.
func loginWebServices(obs []types.StoredObservation) []advisory.Service {
	out := advisory.ServicesAnyVersion(obs)
	seen := map[string]bool{}
	for _, s := range out {
		if s.Origin != "" {
			seen[s.Origin+"\x00"+loginsKey(s.Product)] = true
		}
	}
	add := func(s advisory.Service) {
		if s.Origin == "" || s.Product == "" {
			return
		}
		key := s.Origin + "\x00" + loginsKey(s.Product)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, s)
	}
	for _, o := range obs {
		if o.Collector != "azhaq-http" {
			continue
		}
		row, err := httprow.ParseRow(o.Payload)
		if err != nil || len(row.Tech) == 0 {
			continue
		}
		u, err := url.Parse(row.URL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		port := 0
		if p, err := strconv.Atoi(u.Port()); err == nil {
			port = p
		} else if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		origin := u.Scheme + "://" + u.Host
		for _, t := range row.Tech {
			name, _, _ := strings.Cut(t, ":") // "Name" or "Name:version": the bare name either way
			if name == "" {
				continue
			}
			add(advisory.Service{Host: u.Hostname(), Port: port, Proto: "tcp", Service: u.Scheme, Product: name, Origin: origin})
		}
	}
	return out
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// clipList is the first n of xs, comma separated, and how many more.
func clipList(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(xs[:n], ", "), len(xs)-n)
}
