package main

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/store"
)

// Evidence: the answers behind the rows roles lists, kept in roles.db in
// -dir with the request that got each (its session as placeholders), and
// azhaq roles show, which prints one row's answers side by side.

const (
	maxKeptBody  = 256 << 10 // of each body, kept
	maxKeptTotal = 64 << 20  // of all bodies, gzipped, held until the listed rows are known
	evidenceFile = "roles.db"
)

// Confidence that a row's object is its owner's.
const (
	confProved = "proved" // what filled the route (the session, the owner's own list, -id) and the object's answer both say so
	confLikely = "likely" // one of them says so
	confGuess  = "guess"  // initials or the owner's answers alone, or a route that answers any identifier
)

// bodyKeep holds the bodies of the answers by hash, gzipped and cut, until
// the listed rows are known. Bodies the same for several roles are kept
// once.
type bodyKeep struct {
	mu   sync.Mutex
	m    map[string]keptBody
	size int
}

type keptBody struct {
	gz    []byte
	ctype string
	cut   bool
}

// bodies is where roles keeps bodies while it runs; nil keeps none.
var bodies *bodyKeep

func newBodyKeep() *bodyKeep { return &bodyKeep{m: map[string]keptBody{}} }

// keepBody keeps body under hash, the hash of the whole body.
func keepBody(hash, ctype string, body []byte) {
	k := bodies
	if k == nil || hash == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.m[hash]; ok || k.size >= maxKeptTotal {
		return
	}
	cut := len(body) > maxKeptBody
	if cut {
		body = body[:maxKeptBody]
	}
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	_, _ = w.Write(body)
	_ = w.Close()
	k.m[hash] = keptBody{gz: buf.Bytes(), ctype: ctype, cut: cut}
	k.size += buf.Len()
}

// keptBodyOf is the body kept under hash.
func keptBodyOf(hash string) (body []byte, ctype string, cut, ok bool) {
	k := bodies
	if k == nil || hash == "" {
		return nil, "", false, false
	}
	k.mu.Lock()
	kb, ok := k.m[hash]
	k.mu.Unlock()
	if !ok {
		return nil, "", false, false
	}
	r, err := gzip.NewReader(bytes.NewReader(kb.gz))
	if err != nil {
		return nil, "", false, false
	}
	defer r.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	body, err = io.ReadAll(r)
	return body, kb.ctype, kb.cut, err == nil
}

// keepRunBodies keeps the bodies a role's run got, from the process cache
// the run filled: nothing is sent.
func keepRunBodies(got map[string]answer, raw map[string]string) {
	if bodies == nil {
		return
	}
	for u, a := range got {
		if c := webextract.ClassifyURL(u); a.Hash == "" || c == "asset" || c == "script" {
			continue
		}
		res, ok := fetch.Cached(raw[u])
		if !ok {
			continue
		}
		if sum := sha256.Sum256(res.Body); hex.EncodeToString(sum[:8]) == a.Hash {
			keepBody(a.Hash, contentType(res), res.Body)
		}
	}
}

// redactor takes out of a kept body what must not be kept: the values of
// sensitive fields, JSON Web Tokens, and every value a role sent (its
// headers, cookies, the credential after Bearer). Each is replaced by a
// tag keyed for this run alone, so two answers holding the same secret
// still show the same tag, and the tag tells nothing of the secret.
type redactor struct {
	key  []byte
	sent []string // longest first
}

func newRedactor(roles []role) *redactor {
	rd := &redactor{key: make([]byte, 32)}
	_, _ = rand.Read(rd.key)
	seen := map[string]bool{}
	for _, r := range roles {
		hs := append([]http.Header{r.session, headerOf(r.headers)}, r.past...)
		for k, vs := range mergeHeaders(hs) {
			if plainHeader(k) {
				continue
			}
			for _, v := range vs {
				parts := []string{v}
				for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ' ' || r == ',' }) {
					if _, val, ok := strings.Cut(p, "="); ok {
						p = val
					}
					parts = append(parts, p)
				}
				for _, p := range parts {
					if len(p) >= 6 && !seen[p] && !authScheme(p) {
						seen[p] = true
						rd.sent = append(rd.sent, p)
					}
				}
			}
		}
	}
	slices.SortFunc(rd.sent, func(a, b string) int { return len(b) - len(a) })
	return rd
}

// authScheme: the word before a credential ("Bearer"), which is not one.
func authScheme(p string) bool {
	switch strings.ToLower(p) {
	case "bearer", "basic", "digest", "negotiate":
		return true
	}
	return false
}

// mergeHeaders is every value of hs under its name.
func mergeHeaders(hs []http.Header) http.Header {
	out := http.Header{}
	for _, h := range hs {
		for k, vs := range h {
			for _, v := range vs {
				out.Add(k, v)
			}
		}
	}
	return out
}

func (rd *redactor) tag(v string) string {
	m := hmac.New(sha256.New, rd.key)
	m.Write([]byte(v))
	return "[redacted " + hex.EncodeToString(m.Sum(nil))[:8] + "]"
}

var (
	shellVar     = lazyre.New(`\$([A-Z0-9_]+)`)
	jsonPair     = lazyre.New(`"((?:[^"\\]|\\.){1,64})"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*)`)
	jsonPairOpen = lazyre.New(`"((?:[^"\\]|\\.){1,64})"\s*:\s*"(?:[^"\\]|\\.)*$`)
)

// body is a kept body, its secrets taken out.
func (rd *redactor) body(b []byte) []byte {
	s := jsonPair.ReplaceAllStringFunc(string(b), func(m string) string {
		sub := jsonPair.FindStringSubmatch(m)
		v := strings.Trim(sub[2], `"`)
		if sensitiveField(sub[1]) == "" || v == "" || masked(v) {
			return m
		}
		return m[:len(m)-len(sub[2])] + `"` + rd.tag(v) + `"`
	})
	// A secret the cut left open at the end.
	if loc := jsonPairOpen.FindStringSubmatchIndex(s); loc != nil && sensitiveField(s[loc[2]:loc[3]]) != "" {
		s = s[:loc[3]+1] + `: "` + rd.tag(s[loc[3]:]) + `"`
	}
	return []byte(rd.text(s))
}

// text takes out of s the tokens and the values the roles sent: a URL can
// carry them too (?token=…).
func (rd *redactor) text(s string) string {
	s = jwtValue.ReplaceAllStringFunc(s, rd.tag)
	for _, v := range rd.sent {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, rd.tag(v))
		}
	}
	return s
}

// plainHeader: a header that says how to answer, not who asks.
func plainHeader(k string) bool {
	switch http.CanonicalHeaderKey(k) {
	case "Accept", "Accept-Language", "User-Agent", "Content-Type", "X-Requested-With":
		return true
	}
	return false
}

// envName is the shell variable a role's credential is given in:
// ALICE_TOKEN.
func envName(roleName, what string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(roleName + "_" + what) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := b.String()
	if s[0] >= '0' && s[0] <= '9' {
		s = "ROLE_" + s
	}
	return s
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// curlLine is the request as curl sends it, with the role's session as
// shell variables (-H "Authorization: Bearer $ALICE_TOKEN", -b
// "$BOB_COOKIE"), never its values. vars are the variables it names.
func curlLine(method, u string, r role, ctype string, body []byte) (line string, vars []string) {
	parts := []string{"curl -sS -i"}
	if method != "" && method != http.MethodGet {
		parts = append(parts, "-X "+method)
	}
	parts = append(parts, shellQuote(u))
	h := r.session
	if h == nil {
		h = headerOf(r.headers)
	}
	for _, k := range sortedKeys(mapKeys(h)) {
		v := h.Get(k)
		switch ck := http.CanonicalHeaderKey(k); {
		case v == "":
		case plainHeader(ck):
			if ck != "User-Agent" && ck != "Accept" {
				parts = append(parts, "-H "+shellQuote(ck+": "+v))
			}
		case ck == "Cookie":
			name := envName(r.name, "COOKIE")
			vars = append(vars, name)
			parts = append(parts, `-b "$`+name+`"`)
		case ck == "Authorization":
			scheme, _, ok := strings.Cut(v, " ")
			what := "AUTHORIZATION"
			switch strings.ToLower(scheme) {
			case "bearer":
				what = "TOKEN"
			case "basic":
				what = "BASIC"
			}
			name := envName(r.name, what)
			vars = append(vars, name)
			if ok && what != "AUTHORIZATION" {
				parts = append(parts, `-H "Authorization: `+scheme+` $`+name+`"`)
			} else {
				parts = append(parts, `-H "Authorization: $`+name+`"`)
			}
		default:
			name := envName(r.name, ck)
			vars = append(vars, name)
			parts = append(parts, `-H "`+ck+`: $`+name+`"`)
		}
	}
	if body != nil || method == http.MethodPut || method == http.MethodPatch || method == http.MethodPost {
		if ctype != "" {
			parts = append(parts, "-H "+shellQuote("Content-Type: "+ctype))
		}
		parts = append(parts, "--data-raw "+shellQuote(string(body)))
	}
	return strings.Join(parts, " "), vars
}

// explain fills the evidence and confidence of each row that says a role
// reads or writes another role's object.
func explain(rows []roleRow, made map[string]instance, roles []role, who map[string]identity) {
	for i := range rows {
		row := &rows[i]
		switch row.Verdict {
		case verdictCross, verdictAnyID:
			row.ComparedWith = readComparison(*row)
			in := made[row.URL]
			row.Confidence = confidenceOf(in)
			row.Evidence = readEvidence(*row)
			if row.Verdict == verdictAnyID {
				row.Confidence = confGuess
			}
		case verdictWriteCross, verdictWriteAnyone:
			// The cross write is proved: the owner's object changed as the
			// write asked.
			row.Confidence = confProved
			row.Evidence = writeEvidence(*row)
		}
	}
}

// readComparison is a reader's answer beside another role's to the same
// request: the owner's when there is one, else a role's that is not named as a
// reader, else a second reader's. Nil when only one role was answered.
func readComparison(row roleRow) *proof.Control {
	if len(row.Readers) == 0 {
		return nil
	}
	reader := row.Readers[0]
	got := row.Answers[reader]
	others := []string{row.Owner}
	names := make([]string, 0, len(row.Answers))
	for n := range row.Answers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !containsString(row.Readers, n) {
			others = append(others, n)
		}
	}
	others = append(others, row.Readers[1:]...)
	for _, n := range others {
		a, ok := row.Answers[n]
		if n == "" || n == reader || !ok || a.Status == 0 || got.Status == 0 {
			continue
		}
		same := "not the same bytes"
		if a.Hash != "" && a.Hash == got.Hash {
			same = "the same body"
		}
		who := n
		if n == row.Owner {
			who += ", the owner"
		}
		return &proof.Control{
			Request: "GET " + row.URL + " as " + who,
			Answer:  controlAnswer(a),
			Difference: fmt.Sprintf("%s, a different role, was answered %s: %s",
				reader, controlAnswer(got), same),
		}
	}
	return nil
}

// controlAnswer is an answer as a control keeps it: status and size.
func controlAnswer(a answer) string { return fmt.Sprintf("%d, %d bytes", a.Status, a.Length) }

// confidenceOf says how surely an object is its owner's. Proved: what
// filled its route named the owner from its session (an identifier it
// holds by its full name, a list item naming the owner by it), its own
// list or -id, and the object's own answer confirms it. Likely: one of
// the two. A guess: initials, or the owner's answers alone.
func confidenceOf(in instance) string {
	filled := in.given || in.sure == proved || strings.HasPrefix(in.by, "item of ")
	if in.told == toldNames {
		filled = false // the answer named the owner; what filled the route did not
	}
	switch {
	case filled && in.told == toldConfirms:
		return confProved
	case filled, in.told != toldNone:
		return confLikely
	}
	return confGuess
}

// readEvidence says in one line why a cross read is one: who got what the
// owner got, what says whose it is, and the control.
func readEvidence(row roleRow) string {
	oa := row.Answers[row.Owner]
	same := true
	for _, n := range row.Readers {
		same = same && row.Answers[n].Hash == oa.Hash
	}
	how := "the same body, " + byteSize(oa.Length)
	if !same {
		how = "the same fields around " + row.value
	}
	who := strings.Join(row.Readers, " and ")
	parts := []string{fmt.Sprintf("%s got %s's answer (%s)", who, row.Owner, how)}
	if row.OwnerBy != "" {
		parts = append(parts, shortBy(row.OwnerBy))
	}
	if c := row.Control; c != nil && len(c.Answers) > 0 {
		var got []string
		for _, n := range sortedKeys(mapKeys(c.Answers)) {
			g := n + " " + answerCell(c.Answers[n])
			if slices.Contains(c.Alike, n) {
				g += " alike"
			}
			got = append(got, g)
		}
		line := "a made-up " + c.Value + " got " + strings.Join(got, ", ")
		switch {
		case len(c.Alike) == len(c.Answers):
			line += ": the route answers any identifier"
		case len(c.Alike) > 0:
			line += ": the route answers any identifier for " + strings.Join(c.Alike, " and ")
		}
		parts = append(parts, line)
	}
	if c := row.Control; c != nil && len(c.Failed) > 0 {
		parts = append(parts, "the control (a made-up "+c.Value+") could not be asked, "+strings.Join(c.Failed, ", ")+": the route is not checked for answering any identifier")
	}
	if len(row.mutual) > 0 {
		parts = append(parts, "both ways: "+row.Owner+" reads "+strings.Join(row.mutual, " and ")+"'s too")
	}
	return strings.Join(parts, "; ")
}

// byteSize is n bytes in words: 80 bytes, 1.2 KB.
func byteSize(n int) string {
	if n < 1<<10 {
		return plural(n, "byte")
	}
	return strings.ReplaceAll(strings.ReplaceAll(size(n), "k", " KB"), "M", " MB")
}

// writeEvidence says in one line who was let to write the owner's object,
// and where the write came from.
func writeEvidence(row roleRow) string {
	var let []string
	for _, n := range row.Readers {
		let = append(let, n+" got "+answerCell(row.Answers[n]))
	}
	s := strings.Join(let, ", ")
	if a, ok := row.Answers[row.Owner]; ok && a.Status != 0 {
		s += ", as " + row.Owner + " did (" + answerCell(a) + ")"
	}
	if len(row.Failed) > 0 {
		s += "; no answer: " + strings.Join(row.Failed, ", ")
	}
	return s + "; " + row.OwnerBy
}

// saveEvidence writes the listed rows and every answer behind them to
// roles.db in dir: each body as kept (cut at 256 KB, secrets taken out),
// and the request as curl sends it.
func saveEvidence(dir string, roles []role, rows []roleRow) error {
	ev, err := store.OpenEvidence(filepath.Join(dir, evidenceFile))
	if err != nil {
		return err
	}
	defer ev.Close() //nolint:errcheck // Release the database handle after the operation.
	rd := newRedactor(roles)
	var out []store.EvidenceRow
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = r.name
	}
	for _, row := range rows {
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		er := store.EvidenceRow{URL: row.URL, Method: row.Method, Owner: row.Owner, Row: raw}
		reqBody := row.reqBody
		if reqBody != nil {
			reqBody = rd.body(reqBody)
		}
		add := func(r role, kind, asked string, a answer) {
			asked = rd.text(asked)
			line, _ := curlLine(row.Method, asked, r, row.reqType, reqBody)
			ea := store.EvidenceAnswer{Role: r.name, Kind: kind, Asked: asked, Status: a.Status, Length: a.Length, Curl: line}
			if b, ctype, cut, ok := keptBodyOf(a.Hash); ok {
				ea.Body, ea.ContentType, ea.Truncated = rd.body(b), ctype, cut
			}
			er.Answers = append(er.Answers, ea)
		}
		for _, r := range roles {
			if a, ok := row.Answers[r.name]; ok && a.Status != 0 {
				add(r, "answer", row.URL, a)
			}
		}
		if c := row.Control; c != nil {
			for _, r := range roles {
				if a, ok := c.Answers[r.name]; ok {
					add(r, "control", c.URL, a)
				}
			}
		}
		out = append(out, er)
	}
	return ev.Save(names, out)
}

// cmdRolesShow prints one row a roles run listed: per role, its status,
// how its answer differs from the owner's field by field, and the request
// as curl sends it with the role's session as a shell variable.
//
//	azhaq roles show -dir azhaq-roles-… https://app/rest/basket/6
func cmdRolesShow(args []string) error {
	fs := newFlags("roles show")
	dir := fs.String("dir", "", "the -dir of the roles run (it holds "+evidenceFile+")")
	method := fs.String("method", "", "the method of a write row (-replay-writes); a read's row by default")
	asJSON := fs.Bool("json", false, "one JSON object: the row, and each answer with its curl line and its differences")
	bodyOf := fs.String("body", "", "print the answer ROLE got, as kept (secrets taken out), and nothing else")
	owner := fs.String("owner", "", "the owner of the row, when several owners' requests share the URL and method (two roles creating in one collection): every owner's row is shown by default")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *dir == "" || fs.NArg() != 1 {
		return usagef("usage: azhaq roles show -dir DIR URL [-method M] [-owner NAME]")
	}
	ev, err := store.OpenEvidenceExisting(filepath.Join(*dir, evidenceFile))
	if err != nil {
		return usagef("%v: give the -dir of a roles run", err)
	}
	defer ev.Close() //nolint:errcheck // Release the database handle after the operation.
	m := strings.ToUpper(*method)
	if m == http.MethodGet {
		m = ""
	}
	u := fs.Arg(0)
	found, err := loadEvidenceRows(ev, u, m, *owner)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		keys, _ := ev.Keys()
		var near []string
		for _, k := range keys {
			if strings.Contains(k, pathOf(u)) || len(near) < 5 && len(keys) <= 5 {
				near = append(near, k)
			}
		}
		verb := m
		if verb == "" {
			verb = http.MethodGet
		}
		msg := fmt.Sprintf("no row for %s %s in %s", verb, u, filepath.Join(*dir, evidenceFile))
		if *owner != "" {
			msg = fmt.Sprintf("no row of owner %s for %s %s in %s", *owner, verb, u, filepath.Join(*dir, evidenceFile))
		}
		if len(near) > 0 {
			msg += "; it holds " + strings.Join(near[:min(len(near), 10)], ", ")
		}
		return exitErr{code: exitError, msg: msg}
	}
	if *bodyOf != "" && len(found) > 1 {
		return usagef("%d owners' rows share %s (%s): give -owner with -body", len(found), u, ownersOf(found))
	}
	for i, er := range found {
		if i > 0 && !*asJSON {
			fmt.Println()
		}
		if err := showEvidenceRow(ev, er, len(found) > 1, *asJSON, *bodyOf); err != nil {
			return err
		}
	}
	return nil
}

// loadEvidenceRows reads the rows kept for a URL and method as roles show
// does: by the URL as given, or normalized; only the owner's with owner.
func loadEvidenceRows(ev *store.Evidence, u, method, owner string) ([]store.EvidenceRow, error) {
	rows, err := ev.Rows(u, method)
	if err == nil && len(rows) == 0 {
		if n, nerr := normalize.URL(u); nerr == nil && n != u {
			rows, err = ev.Rows(n, method)
		}
	}
	if err != nil || owner == "" {
		return rows, err
	}
	var out []store.EvidenceRow
	for _, r := range rows {
		if r.Owner == owner {
			out = append(out, r)
		}
	}
	return out, nil
}

func ownersOf(rows []store.EvidenceRow) string {
	var names []string
	for _, r := range rows {
		names = append(names, r.Owner)
	}
	return strings.Join(names, ", ")
}

// showEvidenceRow prints one kept row: with owners, when several owners'
// rows share its URL and method, the owner is named.
func showEvidenceRow(ev *store.Evidence, er store.EvidenceRow, owners, asJSON bool, bodyOf string) error {
	var row roleRow
	_ = json.Unmarshal(er.Row, &row)
	if bodyOf != "" {
		for _, a := range er.Answers {
			if a.Role == bodyOf && a.Kind == "answer" {
				_, err := os.Stdout.Write(a.Body)
				return err
			}
		}
		return exitErr{code: exitError, msg: fmt.Sprintf("no answer of %s kept for %s", bodyOf, er.URL)}
	}
	order := ev.Roles()
	sortAnswers(er.Answers, order)
	base := baseAnswer(row, er.Answers)
	type shown struct {
		Role        string     `json:"role"`
		Kind        string     `json:"kind"`
		Asked       string     `json:"url"`
		Status      int        `json:"status"`
		Length      int        `json:"length"`
		ContentType string     `json:"content_type,omitempty"`
		Truncated   bool       `json:"truncated,omitempty"`
		Curl        string     `json:"curl"`
		SameAs      string     `json:"same_as,omitempty"`
		Against     string     `json:"against,omitempty"`
		NotJSON     bool       `json:"not_json,omitempty"` // either body is not JSON: no field to compare
		Diff        []diffLine `json:"diff,omitempty"`
		More        int        `json:"diff_more,omitempty"`
		kept        bool
	}
	var list []shown
	var vars []string
	for _, a := range er.Answers {
		s := shown{Role: a.Role, Kind: a.Kind, Asked: a.Asked, Status: a.Status, Length: a.Length, ContentType: a.ContentType, Truncated: a.Truncated, Curl: a.Curl, kept: a.Body != nil}
		for _, v := range shellVar.FindAllStringSubmatch(a.Curl, -1) {
			if !slices.Contains(vars, v[1]) {
				vars = append(vars, v[1])
			}
		}
		if base != nil && (a.Role != base.Role || a.Kind != base.Kind) && a.Body != nil {
			if bytes.Equal(a.Body, base.Body) {
				s.SameAs = base.Role
			} else {
				s.Against = base.Role
				var ok bool
				s.Diff, s.More, ok = jsonDiff(base.Body, a.Body, 20)
				s.NotJSON = !ok
			}
		}
		list = append(list, s)
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(struct {
			URL     string          `json:"url"`
			Method  string          `json:"method,omitempty"`
			Row     json.RawMessage `json:"row"`
			Answers []shown         `json:"answers"`
			Vars    []string        `json:"vars,omitempty"`
		}{er.URL, er.Method, er.Row, list, vars})
	}
	verb := er.Method
	if verb == "" {
		verb = http.MethodGet
	}
	fmt.Printf("%s %s\n  [%s]", verb, er.URL, row.label())
	if owners {
		fmt.Printf(" owner %s", er.Owner)
	}
	if row.Confidence != "" {
		fmt.Printf(" %s", row.Confidence)
	}
	fmt.Println()
	if row.Evidence != "" {
		fmt.Printf("  evidence: %s\n", row.Evidence)
	}
	if row.OwnerBy != "" {
		fmt.Printf("  owner_by: %s\n", row.OwnerBy)
	}
	if row.SessionSuspect {
		fmt.Println("  session_suspect: an answer was asked after its role's session last proved alive")
	}
	for _, s := range list {
		fmt.Println()
		who := s.Role
		switch {
		case s.Kind == "control":
			who += " (made-up identifier)"
		case s.Role == row.Owner:
			who += " (owner)"
		}
		info := []string{fmt.Sprintf("%d", s.Status)}
		if s.kept || s.Length > 0 {
			info = append(info, size(s.Length))
		}
		if s.ContentType != "" {
			info = append(info, s.ContentType)
		}
		if s.Truncated {
			info = append(info, "cut at 256 KB")
		}
		if !s.kept && s.Length > 0 {
			info = append(info, "body not kept")
		}
		fmt.Printf("%s  %s\n", who, strings.Join(info, "  "))
		fmt.Printf("  %s\n", s.Curl)
		switch {
		case s.SameAs != "":
			fmt.Printf("  the same body as %s's\n", s.SameAs)
		case s.NotJSON:
			fmt.Printf("  the body differs from %s's (not JSON: no field to compare)\n", s.Against)
		case s.Against != "" && len(s.Diff) == 0:
			fmt.Printf("  the same fields and values as %s's\n", s.Against)
		case s.Against != "":
			fmt.Printf("  against %s's:\n", s.Against)
			for _, d := range s.Diff {
				fmt.Printf("    %s\n", d)
			}
			if s.More > 0 {
				fmt.Printf("    … %d more\n", s.More)
			}
		}
	}
	if len(vars) > 0 {
		fmt.Printf("\nset %s to the sessions the roles sent (roles keeps none of them)\n", strings.Join(vars, ", "))
	}
	return nil
}

// sortAnswers puts the answers in the roles' order, the controls last.
func sortAnswers(as []store.EvidenceAnswer, order []string) {
	idx := func(n string) int {
		if i := slices.Index(order, n); i >= 0 {
			return i
		}
		return len(order)
	}
	sort.SliceStable(as, func(i, j int) bool {
		if as[i].Kind != as[j].Kind {
			return as[i].Kind == "answer"
		}
		return idx(as[i].Role) < idx(as[j].Role)
	})
}

// baseAnswer is what the other answers are compared with: the owner's,
// else the first role's that reads it.
func baseAnswer(row roleRow, as []store.EvidenceAnswer) *store.EvidenceAnswer {
	for i := range as {
		if as[i].Kind == "answer" && as[i].Role == row.Owner && as[i].Body != nil {
			return &as[i]
		}
	}
	for i := range as {
		if as[i].Kind == "answer" && ok2xx(as[i].Status) && as[i].Body != nil {
			return &as[i]
		}
	}
	return nil
}

// diffLine is one field that differs: in the base only (-), in the other
// only (+), or with another value (~).
type diffLine struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Base  string `json:"base,omitempty"`
	Other string `json:"other,omitempty"`
}

func (d diffLine) String() string {
	switch d.Op {
	case "-":
		return "- " + d.Path + "  " + d.Base
	case "+":
		return "+ " + d.Path + "  " + d.Other
	}
	return "~ " + d.Path + "  " + d.Base + " → " + d.Other
}

// jsonDiff compares two JSON bodies field by field: at most limit lines,
// and how many more; not ok when either is not JSON.
func jsonDiff(base, other []byte, limit int) (lines []diffLine, more int, ok bool) {
	var a, b any
	if json.Unmarshal(base, &a) != nil || json.Unmarshal(other, &b) != nil {
		return nil, 0, false
	}
	fa, fb := map[string]string{}, map[string]string{}
	flatten(a, "", fa)
	flatten(b, "", fb)
	keys := mapKeys(fa)
	for k := range fb {
		keys[k] = true
	}
	for _, k := range sortedKeys(keys) {
		x, inA := fa[k]
		y, inB := fb[k]
		var d diffLine
		switch {
		case inA && !inB:
			d = diffLine{Op: "-", Path: k, Base: x}
		case inB && !inA:
			d = diffLine{Op: "+", Path: k, Other: y}
		case x != y:
			d = diffLine{Op: "~", Path: k, Base: x, Other: y}
		default:
			continue
		}
		if len(lines) == limit {
			more++
			continue
		}
		lines = append(lines, d)
	}
	return lines, more, true
}

// flatten puts each leaf of a JSON value under its path: data.items[0].id.
func flatten(v any, path string, out map[string]string) {
	if len(out) > 20000 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			out[path] = "{}"
		}
		for _, k := range sortedKeys(mapKeys(t)) {
			p := k
			if path != "" {
				p = path + "." + k
			}
			flatten(t[k], p, out)
		}
	case []any:
		if len(t) == 0 {
			out[path] = "[]"
		}
		for i, e := range t {
			flatten(e, fmt.Sprintf("%s[%d]", path, i), out)
		}
	default:
		raw, _ := json.Marshal(t)
		s := string(raw)
		if len(s) > 80 {
			s = s[:77] + "…"
		}
		out[path] = s
	}
}
