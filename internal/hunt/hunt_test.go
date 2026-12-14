package hunt

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/types"
)

var now = time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)

func urlRow(key, role, cov string, status int, mod func(*engine.MapEntry)) engine.MapEntry {
	r := engine.MapEntry{
		Entity:   types.Entity{ID: key, Type: types.TypeURL, Key: key, FirstSeen: now.Add(-30 * 24 * time.Hour)},
		Scope:    "target",
		Coverage: cov,
		Role:     role,
		Status:   status,
	}
	if mod != nil {
		mod(&r)
	}
	return r
}

func build(rows ...engine.MapEntry) []Row {
	return Build(Input{DB: "w.db", Rows: rows, Now: now, Since: 7 * 24 * time.Hour})
}

func find(rows []Row, key string) *Row {
	for i := range rows {
		if rows[i].Key == key {
			return &rows[i]
		}
	}
	return nil
}

func has(r *Row, signal string) bool {
	if r == nil {
		return false
	}
	for _, x := range r.Reasons {
		if x.Signal == signal {
			return true
		}
	}
	return false
}

func TestScoringTable(t *testing.T) {
	const o = "http://t.test"
	cases := []struct {
		name   string
		row    engine.MapEntry
		signal string
		score  int
	}{
		{"admin path answers", urlRow(o+"/admin", "page", "visited", 200, nil), "path-admin", 40},
		{"admin path refused is still there", urlRow(o+"/admin", "forbidden", "visited", 403, nil), "path-admin", 30 + forbiddenWeight},
		{"admin path not requested weighs half", urlRow(o+"/admin", "page", "hint", 0, nil), "path-admin", 20},
		{"debug word with underscore", urlRow(o+"/x/_debug", "api", "visited", 200, nil), "path-debug", 50},
		{"hyphenated api-docs word", urlRow(o+"/v2/api-docs", "api", "visited", 200, nil), "path-doc", 15 + weights["api-description"]},
		{"kdbx served", urlRow(o+"/ftp/a.kdbx", "page", "visited", 200, nil), "exposed-file", 70},
		{"bak refused", urlRow(o+"/ftp/a.bak", "page", "visited", 403, nil), "exposed-file", 55*fileUnseen/100 + forbiddenWeight},
		{"git directory", urlRow(o+"/.git/HEAD", "page", "visited", 200, nil), "exposed-file", 70},
		{"graphql by proof", urlRow(o+"/graphql", "api", "visited", 400, func(r *engine.MapEntry) { r.Proof = "status=400 role=graphql" }), "graphql", 40},
		{"id in the path", urlRow(o+"/obj/{id}", "api", "hint", 0, func(r *engine.MapEntry) { r.Methods = []string{"GET"} }), "object-id", 35},
		{"id in a write-only path", urlRow(o+"/obj/{id}", "api", "hint", 0, func(r *engine.MapEntry) { r.Methods = []string{"PUT"} }), "object-id", objectWriteOnly + unauthWriteDry},
		{"redirect parameter", urlRow(o+"/go?next=x", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"next"} }), "param-redirect", 30 + weights["input"]},
		{"command parameter the engine lacks", urlRow(o+"/t", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"ip"} }), "param-command", 40 + weights["input"]},
		{"unauthenticated write answered", urlRow(o+"/api/x", "api", "visited", 200, func(r *engine.MapEntry) { r.Methods = []string{"GET", "POST"} }), "unauth-write", 25},
		{"upload form", urlRow(o+"/up", "page", "visited", 200, func(r *engine.MapEntry) {
			r.Forms = []engine.MapForm{{Method: "POST", Action: o + "/up", Files: []string{"f"}}}
		}), "upload", 35},
		{"password in a GET form", urlRow(o+"/pw", "page", "visited", 200, func(r *engine.MapEntry) {
			r.Forms = []engine.MapForm{{Method: "GET", Action: o + "/pw", Fields: []string{"password_new"}}}
		}), "password-in-url", 30 + weights["input"]},
		{"source map", urlRow(o+"/a.js.map", "sourcemap", "visited", 200, nil), "sourcemap", 45},
		{"server error", urlRow(o+"/boom", "page", "visited", 500, func(r *engine.MapEntry) { r.Title = "TypeError" }), "server-error", 10},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rows := build(c.row)
			if len(rows) != 1 {
				t.Fatalf("got %d rows, want 1: %+v", len(rows), rows)
			}
			if !has(&rows[0], c.signal) {
				t.Errorf("no %s reason in %+v", c.signal, rows[0].Reasons)
			}
			if rows[0].Score != c.score {
				t.Errorf("score %d, want %d (%+v)", rows[0].Score, c.score, rows[0].Reasons)
			}
		})
	}
}

// A 401 asks for authentication; a bare 403 only says forbidden and weighs less.
func TestGatedNamesOnlyWhatTheAnswerShowed(t *testing.T) {
	for _, c := range []struct {
		status int
		role   string
		weight int
		detail string
	}{
		{401, "auth", weights["gated"], "authentication requested"},
		{403, "forbidden", forbiddenWeight, "forbidden"},
	} {
		rows := build(urlRow("http://t.test/x", c.role, "visited", c.status, nil))
		if len(rows) != 1 || rows[0].Score != c.weight || len(rows[0].Reasons) != 1 {
			t.Fatalf("%d: %+v, want one reason of weight %d", c.status, rows, c.weight)
		}
		if d := rows[0].Reasons[0].Detail; !strings.Contains(d, c.detail) || strings.Contains(d, "a session is needed") {
			t.Errorf("%d: detail %q, want %q", c.status, d, c.detail)
		}
	}
	if forbiddenWeight >= weights["gated"] {
		t.Errorf("a bare 403 weighs %d, not less than a 401's %d", forbiddenWeight, weights["gated"])
	}
}

func TestWritesNeedNoSession(t *testing.T) {
	post := func(r *engine.MapEntry) { r.Methods = []string{"POST"} }
	for name, r := range map[string]engine.MapEntry{
		"refused without a session": urlRow("http://t.test/w", "auth", "visited", 401, post),
		"a run that held a cookie":  urlRow("http://t.test/w", "page", "visited", 200, func(r *engine.MapEntry) { post(r); r.Proof = "status=200 auth=cookie" }),
		"a cookie refused":          urlRow("http://t.test/w", "page", "visited", 302, func(r *engine.MapEntry) { post(r); r.Proof = "status=302 auth=refused" }),
		"a description asks":        urlRow("http://t.test/w", "api", "visited", 200, func(r *engine.MapEntry) { post(r); r.Ops = []engine.Op{{Method: "POST", Auth: true}} }),
	} {
		if rows := build(r); has(find(rows, r.Entity.Key), "unauth-write") {
			t.Errorf("%s: ranked as an unauthenticated write", name)
		}
	}
}

func TestExclusions(t *testing.T) {
	const o = "http://t.test"
	word := func(r *engine.MapEntry) { r.Title = "Index of /" } // a signal that would rank it
	for name, r := range map[string]engine.MapEntry{
		"script":          urlRow(o+"/admin/app.js", "script", "visited", 200, word),
		"script by name":  urlRow(o+"/debug/main.js", "page", "visited", 200, word),
		"image":           urlRow(o+"/admin/logo.png", "asset", "hint", 0, word),
		"stylesheet":      urlRow(o+"/static/admin.css", "asset", "visited", 200, word),
		"font":            urlRow(o+"/debug.woff2", "asset", "visited", 200, word),
		"catch-all page":  urlRow(o+"/admin/anything", "page", "catchall", 200, word),
		"gone":            urlRow(o+"/admin/old", "page", "gone", 404, word),
		"plain page":      urlRow(o+"/about", "page", "visited", 200, nil),
		"static html app": urlRow(o+"/", "app", "visited", 200, nil),
	} {
		if rows := build(r); len(rows) != 0 {
			t.Errorf("%s ranked: %+v", name, rows)
		}
	}
}

func TestNewAloneNeverRanks(t *testing.T) {
	old := urlRow("http://t.test/old", "page", "visited", 200, nil)
	fresh := func(key string) engine.MapEntry {
		return urlRow(key, "page", "visited", 200, func(r *engine.MapEntry) { r.Entity.FirstSeen = now.Add(-time.Hour) })
	}
	rows := build(old, fresh("http://t.test/fresh"), fresh("http://t.test/admin"))
	if len(rows) != 1 || rows[0].Key != "http://t.test/admin" {
		t.Fatalf("rows: %+v", rows)
	}
	if !has(&rows[0], "new") {
		t.Errorf("a fresh row beside older ones carries the new bonus: %+v", rows[0].Reasons)
	}
	// With nothing older, "new" tells nothing and is not added.
	if rows := build(fresh("http://t.test/admin")); has(&rows[0], "new") {
		t.Errorf("first run: every row is new, none is flagged: %+v", rows[0].Reasons)
	}
	// The bonus never lifts a row over one with more evidence only by itself.
	a := urlRow("http://t.test/admin", "page", "visited", 200, nil)
	b := fresh("http://t.test/debug")
	got := build(a, b, old)
	if got[0].Key != "http://t.test/debug" { // debug 50 + new 5 over admin 40
		t.Errorf("order: %v", []string{got[0].Key, got[1].Key})
	}
}

func TestGroupKey(t *testing.T) {
	for in, want := range map[string]string{
		"http://t.test/rest/basket/6":                          "http://t.test/rest/basket/{n}",
		"http://t.test/rest/basket/7":                          "http://t.test/rest/basket/{n}",
		"http://t.test/books/v1/%7Bbook_title%7D":              "http://t.test/books/v1/{book_title}",
		"http://t.test/ftp/":                                   "http://t.test/ftp",
		"http://t.test/":                                       "http://t.test/",
		"http://t.test/fi/?page=a.php":                         "http://t.test/fi/?page={v}",
		"http://t.test/fi/?page=b.php":                         "http://t.test/fi/?page={v}",
		"http://t.test/s?b=1&a=2":                              "http://t.test/s?a={v}&b={v}",
		"http://t.test/u/550e8400-e29b-41d4-a716-446655440000": "http://t.test/u/{uuid}",
	} {
		if got := GroupKey(in, false); got != want {
			t.Errorf("GroupKey(%q) = %q, want %q", in, got, want)
		}
	}
	if got := GroupKey("http://t.test/#/administration", true); got != "http://t.test/#/administration" {
		t.Errorf("a client route keeps its fragment: %q", got)
	}
}

func TestOneRowPerTemplate(t *testing.T) {
	const o = "http://t.test"
	rows := build(
		urlRow(o+"/rest/basket/6", "api", "visited", 200, nil),
		urlRow(o+"/rest/basket/7", "api", "visited", 200, nil),
		urlRow(o+"/rest/basket/8", "api", "visited", 200, nil),
		urlRow(o+"/fi/?page=a.php", "page", "visited", 200, nil),
		urlRow(o+"/fi/?page=b.php", "page", "visited", 200, nil),
		urlRow(o+"/fi/?page=c", "page", "visited", 200, nil),
	)
	if r := find(rows, o+"/rest/basket/{n}"); r == nil || len(rows) != 2 {
		t.Fatalf("one row for the basket template, one for fi: %+v", rows)
	}
	if find(rows, o+"/fi/?page={v}") == nil {
		t.Errorf("fi rows folded under their template: %+v", rows)
	}
	// A route seen once shows its own URL.
	if r := build(urlRow(o+"/app/redirect?url=", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"url"} })); r[0].Key != o+"/app/redirect?url=" {
		t.Errorf("single instance key: %q", r[0].Key)
	}
	// /ftp and /ftp/ are one route.
	rows = build(
		urlRow(o+"/ftp", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"cmd"} }),
		urlRow(o+"/ftp/", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"cmd"} }),
	)
	if len(rows) != 1 || len(rows[0].Reasons) != 2 {
		t.Errorf("slash variants fold, with one reason per signal: %+v", rows)
	}
}

func TestOrderingTies(t *testing.T) {
	rows := []Row{
		{Key: "d", Score: 50, scope: "fanout", signals: 3},
		{Key: "c", Score: 50, scope: "target", signals: 1},
		{Key: "b", Score: 50, scope: "target", signals: 2},
		{Key: "a", Score: 50, scope: "target", signals: 2},
		{Key: "z", Score: 60, scope: "fanout", signals: 1},
	}
	sortRows(rows)
	var got []string
	for _, r := range rows {
		got = append(got, r.Key)
	}
	// score; then target before fan-out; then more signals; then key
	if want := "z a b c d"; strings.Join(got, " ") != want {
		t.Errorf("order %v, want %s", got, want)
	}
}

func TestScoreIsTheSumOfSignals(t *testing.T) {
	r := build(urlRow("http://t.test/admin/setup", "page", "visited", 200, nil))
	if len(r) != 1 || r[0].Score != 80 || r[0].signals != 2 {
		t.Errorf("admin 40 + config 40: %+v", r)
	}
	// A signal counts once, at its highest weight.
	r = build(urlRow("http://t.test/admin/internal/console", "page", "visited", 200, nil))
	if r[0].Score != 40 || len(r[0].Reasons) != 1 {
		t.Errorf("one admin signal at its strongest word: %+v", r)
	}
}

func TestRolesRankFirst(t *testing.T) {
	const o = "http://t.test"
	rows := Build(Input{DB: "w.db", Now: now, Since: time.Hour,
		Rows: []engine.MapEntry{
			urlRow(o+"/books/v1/{b}", "api", "hint", 0, func(r *engine.MapEntry) { r.Methods = []string{"GET"} }),
			urlRow(o+"/.git/HEAD", "page", "visited", 200, nil),
		},
		Roles: []RoleRow{
			{URL: o + "/books/v1/mine", Template: o + "/books/v1/{b}", Verdict: "reads another role's object", Evidence: "bob got alice's answer", Confidence: "likely", Dir: "/w/azhaq-roles-1"},
			{URL: o + "/other", Verdict: "same for every role"},
		}})
	if rows[0].Key != o+"/books/v1/{b}" || !has(&rows[0], "cross-role") {
		t.Fatalf("a cross-role read leads: %+v", rows)
	}
	d := rows[0].Reasons[0].Detail
	if !strings.Contains(d, "bob got alice's answer") || !strings.Contains(d, "(likely)") {
		t.Errorf("the reason quotes evidence and confidence: %q", d)
	}
	if want := "azhaq roles show -dir /w/azhaq-roles-1 " + o + "/books/v1/mine"; rows[0].Next != want {
		t.Errorf("next = %q, want %q", rows[0].Next, want)
	}
	if find(rows, o+"/other") != nil {
		t.Error("a verdict that is not a cross-role one adds no row")
	}
	// Confidence scales the weight.
	w := func(conf string) int {
		return RoleRow{Verdict: "reads another role's object", Confidence: conf}.Weight()
	}
	if !(w("proved") > w("likely") && w("likely") > w("guess")) {
		t.Errorf("confidence order: %d %d %d", w("proved"), w("likely"), w("guess"))
	}
	if w("proved") <= 60 {
		t.Error("cross-role verdicts outweigh the 60-90 band of open findings")
	}
	// A write verdict names the method.
	r := Build(Input{Now: now, Roles: []RoleRow{{URL: o + "/x", Method: "PUT", Verdict: "writes another role's object", Confidence: "likely", Dir: "/w/r"}}})
	if !strings.HasSuffix(r[0].Next, "-method PUT") {
		t.Errorf("next for a write: %q", r[0].Next)
	}
}

func TestSecretsTakeoversHosts(t *testing.T) {
	rows := Build(Input{DB: "w.db", Now: now,
		Rows: []engine.MapEntry{
			{Entity: types.Entity{Type: types.TypeHostname, Key: "staging.t.test"}, Scope: "target", Role: "live"},
			{Entity: types.Entity{Type: types.TypeHostname, Key: "www.t.test"}, Scope: "target", Role: "live"},
			{Entity: types.Entity{Type: types.TypeHostname, Key: "dev.gone.test"}, Scope: "target", Role: "dead"},
		},
		Secrets:   []Secret{{Kind: "aws-key", Severity: "high", Where: "http://t.test/main.js", Known: true}, {Kind: "jwt", Severity: "info", Where: "http://t.test/main.js"}},
		Takeovers: []Takeover{{Host: "old.t.test", Strong: true, Detail: "s3 takeover"}, {Host: "x.t.test", Detail: "dangling"}}})
	got := map[string]int{}
	for _, r := range rows {
		got[r.Key] = r.Score
	}
	for key, want := range map[string]int{"http://t.test/main.js": 70, "old.t.test": takeoverStrong, "x.t.test": weights["takeover"], "staging.t.test": 30} {
		if got[key] != want {
			t.Errorf("%s scored %d, want %d (%v)", key, got[key], want, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("only rows with a signal: %v", got)
	}
	if r := find(rows, "old.t.test"); r.Type != "Hostname" || r.Next != "azhaq show -db w.db old.t.test" {
		t.Errorf("takeover row: %+v", r)
	}
}

func TestNextCommands(t *testing.T) {
	const o = "http://t.test"
	rows := build(
		urlRow(o+"/rest/basket/{id}", "api", "hint", 0, func(r *engine.MapEntry) { r.Methods = []string{"GET"} }),
		urlRow(o+"/page", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"zz"} }),
		urlRow(o+"/.git/HEAD", "page", "visited", 200, nil),
	)
	want := map[string]string{
		o + "/rest/basket/{id}": "azhaq roles -role anon -role 'user=Authorization: Bearer …' -- -url " + o + "/",
		o + "/page":             "azhaq params -u " + o + "/page -w WORDLIST",
		o + "/.git/HEAD":        "azhaq show -db w.db " + o + "/.git/HEAD",
	}
	for k, n := range want {
		if r := find(rows, k); r == nil || r.Next != n {
			t.Errorf("%s: next %v, want %q", k, r, n)
		}
	}
	if got := quote("http://t.test/a?b={v}"); got != "'http://t.test/a?b={v}'" {
		t.Errorf("quote: %s", got)
	}
}

func TestReadRoles(t *testing.T) {
	in := `{"url":"http://t/x","verdict":"reads another role's object","confidence":"proved","readers":["bob"]}

{"type":"summary","command":"roles"}
{"url":"http://t/y","verdict":"signed-in only"}
`
	rs, err := ReadRoles(strings.NewReader(in))
	if err != nil || len(rs) != 2 || rs[0].Readers[0] != "bob" {
		t.Fatalf("%v %+v", err, rs)
	}
	if _, err := ReadRoles(strings.NewReader("not json\n")); err == nil {
		t.Error("a line that is not JSON is an error naming the line")
	}
}

// A secret candidate shows what a reader judges it by: the name it was
// assigned to, its value redacted, the rule that listed it and its entropy.
func TestSecretDetailShowsTheEvidence(t *testing.T) {
	d := secretDetail(Secret{Kind: "generic-secret", Severity: "medium", Where: "http://t.test/app.js",
		Name: "apiToken", Preview: "Zx81Qp…7Ks", Rule: "name says secret, value looks random", Entropy: 4.3})
	for _, want := range []string{"generic-secret (medium) in http://t.test/app.js", "name apiToken", "value Zx81Qp…7Ks", "rule: name says secret, value looks random", "entropy 4.3"} {
		if !strings.Contains(d, want) {
			t.Errorf("%q lacks %q", d, want)
		}
	}
	if d := secretDetail(Secret{Kind: "jwt", Severity: "info", Where: "http://t.test/a.js"}); d != "jwt (info) in http://t.test/a.js" {
		t.Errorf("a secret with no evidence: %q", d)
	}
}

// A CNAME to a cloud name that does not resolve rests on one DNS answer: a
// candidate that sorts after a strong takeover and after any row the server
// answered, however few signals it has.
func TestDanglingTakeoverIsAnUnverifiedCandidate(t *testing.T) {
	rows := Build(Input{DB: "w.db", Now: now,
		Rows: []engine.MapEntry{
			urlRow("http://t.test/q?id=1", "page", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"zz"} }),
		},
		Takeovers: []Takeover{
			{Host: "assets.t.test", Dangling: true, Detail: "unverified who can claim x.test: NXDOMAIN does not show the name is free (Azure candidate)"},
			{Host: "old.t.test", Strong: true, Detail: "s3 takeover"},
		}})
	d := find(rows, "assets.t.test")
	if d == nil || !has(d, "takeover-candidate") || has(d, "takeover") {
		t.Fatalf("dangling row: %+v", rows)
	}
	if !strings.Contains(d.Reasons[0].Detail, "unverified who can claim") {
		t.Errorf("reason: %+v", d.Reasons)
	}
	if find(rows, "old.t.test").Rank != 1 || d.Rank != len(rows) {
		t.Errorf("want the strong row first and the candidate after the answered page: %+v", rows)
	}
	if d.Score >= weights["takeover"] {
		t.Errorf("a candidate scores %d, as much as a finding", d.Score)
	}
}

// A host's source maps are one row, weighted by what they expose: the app's
// code (sourcesContent) or only the names of its files.
func TestSourceMapsAreOneRowPerHostByWhatTheyExpose(t *testing.T) {
	a, b := "https://a.test", "https://b.test"
	mapObs := func(u string, files []string, code int) types.StoredObservation {
		p, _ := json.Marshal(map[string]any{"url": u, "via": "js", "role": "sourcemap", "sources": len(files) + 3, "files": files, "with_code": code})
		return types.StoredObservation{EntityID: u, Observation: types.Observation{Collector: "azhaq-js", Kind: "url", Payload: p}}
	}
	in := Input{DB: "w.db", Now: now, Since: 7 * 24 * time.Hour,
		Rows: []engine.MapEntry{
			urlRow(a+"/main.js.map", "sourcemap", "visited", 200, nil),
			urlRow(a+"/vendor.js.map", "sourcemap", "visited", 200, nil),
			urlRow(b+"/app.js.map", "sourcemap", "visited", 200, nil),
		},
		Obs: []types.StoredObservation{
			mapObs(a+"/main.js.map", []string{"src/app.ts", "src/api.ts"}, 2),
			mapObs(a+"/vendor.js.map", []string{"src/x.ts"}, 0),
			mapObs(b+"/app.js.map", []string{"src/y.ts"}, 0),
		},
	}
	rows := Build(in)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want one per host: %+v", len(rows), rows)
	}
	ra, rb := find(rows, a+"/main.js.map"), find(rows, b+"/app.js.map")
	if ra == nil || rb == nil {
		t.Fatalf("rows %+v", rows)
	}
	if ra.Score != weights["sourcemap"] || !strings.Contains(ra.Reasons[0].Detail, "2 source maps read on this host, naming 3 source files of the app's own, 2 with their code") {
		t.Errorf("the host with code: score %d, %+v", ra.Score, ra.Reasons)
	}
	if rb.Score != mapNamesOnly || !strings.Contains(rb.Reasons[0].Detail, "names only: no code") {
		t.Errorf("the host with names only: score %d, %+v", rb.Score, rb.Reasons)
	}
	// With no answer kept, the next step lists the map's sources.
	if want := "azhaq show -db w.db " + a + "/main.js.map"; ra.Next != want {
		t.Errorf("next %q, want %q", ra.Next, want)
	}
	// A map whose answer -sr kept has its code printed by -body, and comes first.
	in.Rows[1].ResponseFile = "/tmp/sr/vendor"
	in.Obs[1] = mapObs(a+"/vendor.js.map", []string{"src/x.ts"}, 1)
	ra = find(Build(in), a+"/vendor.js.map")
	if ra == nil || ra.Next != "azhaq show -db w.db -body "+a+"/vendor.js.map" {
		t.Errorf("next with a kept answer: %+v", ra)
	}
}

// A file with several secrets is named by its strongest one.
func TestASecretRowNamesTheStrongestSecret(t *testing.T) {
	u := "https://a.test/app.js"
	in := Input{DB: "w.db", Now: now, Since: 7 * 24 * time.Hour, Secrets: []Secret{
		{Kind: "generic-secret", Severity: "medium", Where: u, Name: "weak", Entropy: 3.3},
		{Kind: "generic-secret", Severity: "medium", Where: u, Name: "strong", Entropy: 4.4},
	}}
	rows := Build(in)
	if len(rows) != 1 || !strings.Contains(rows[0].Reasons[0].Detail, "strong") {
		t.Errorf("rows %+v", rows)
	}
}
