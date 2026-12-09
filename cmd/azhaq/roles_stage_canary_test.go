package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// stageApp is a notes API with two users, alice (alice-fixed) and bob, whose
// token bob-N is the Nth the -role-cmd printed: bob-1 maps, bob-2 is the
// replay's, bob-3 and later are renewals. bob-2 ends at its dieAt-th /api/me
// (0: it never ends); bob-1 ends once the replay starts (its map is done);
// bob-3 lives only when renewable.
type stageApp struct {
	*httptest.Server
	mu    sync.Mutex
	dieAt int
	me    map[string]int // token → /api/me asked
	dead  map[string]bool
	after map[string][]string // token → requests sent once it was dead
	log   map[string][]string // token → every request
	// ctl counts, by token, the GETs of a made-up identifier: the controls.
	ctl    map[string]int
	mapDie int // bob-1 ends after this many requests (0: when the replay starts)
}

func newStageApp(t *testing.T, dieAt int, renewable bool) *stageApp {
	t.Helper()
	a := &stageApp{dieAt: dieAt, me: map[string]int{}, dead: map[string]bool{}, after: map[string][]string{}, log: map[string][]string{}, ctl: map[string]int{}}
	spec := `{"openapi":"3.0.0","info":{"title":"notes","version":"1"},"paths":{"/api/me":{"get":{}},"/api/notes":{"get":{}},
		"/api/notes/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true}]},"put":{"parameters":[{"name":"id","in":"path","required":true}]}}}}`
	ownerOf := func(id int) string {
		switch {
		case id >= 1 && id <= 3:
			return "alice"
		case id >= 4 && id <= 6:
			return "bob"
		}
		return ""
	}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		user, nstr, _ := strings.Cut(tok, "-")
		n, _ := strconv.Atoi(nstr)
		p := r.URL.Path
		a.mu.Lock()
		if p == "/api/me" {
			a.me[tok]++
		}
		alive := user == "alice" || user == "bob" && (n == 1 || n == 2 || n >= 3 && renewable)
		if tok == "bob-2" && a.dieAt > 0 && a.me[tok] >= a.dieAt {
			a.dead[tok] = true
		}
		if user == "bob" && n == 1 && (a.mapDie == 0 && a.me["bob-2"]+a.me["bob-3"] > 0 || a.mapDie > 0 && len(a.log[tok]) >= a.mapDie) {
			a.dead[tok] = true
		}
		if id, err := strconv.Atoi(strings.TrimPrefix(p, "/api/notes/")); err == nil && ownerOf(id) == "" && strings.HasPrefix(p, "/api/notes/") {
			a.ctl[tok]++
		}
		if a.dead[tok] {
			alive = false
			a.after[tok] = append(a.after[tok], r.Method+" "+p)
		}
		if tok != "" {
			a.log[tok] = append(a.log[tok], r.Method+" "+p)
		}
		a.mu.Unlock()
		id, err := strconv.Atoi(strings.TrimPrefix(p, "/api/notes/"))
		switch {
		case p == "/":
			fmt.Fprint(w, `{"name":"notes"}`)
		case p == "/openapi.json":
			fmt.Fprint(w, spec)
		case !alive && strings.HasPrefix(p, "/api/"):
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"session ended"}`)
		case p == "/api/me":
			fmt.Fprintf(w, `{"user":{"name":%q}}`, user)
		case p == "/api/notes":
			var items []string
			for i := 1; i <= 6; i++ {
				if ownerOf(i) == user {
					items = append(items, fmt.Sprintf(`{"id":%d}`, i))
				}
			}
			fmt.Fprintf(w, `{"notes":[%s]}`, strings.Join(items, ","))
		case err == nil && ownerOf(id) != "":
			fmt.Fprintf(w, `{"id":%d,"owner":%q,"text":"note %d"}`, id, ownerOf(id), id)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		}
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *stageApp) sentAs(tok string) (all, after []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.log[tok]...), append([]string(nil), a.after[tok]...)
}

func (a *stageApp) controlsAs(tok string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctl[tok]
}

func (a *stageApp) meAsked(tok string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.me[tok]
}

func (a *stageApp) run(t *testing.T, extra ...string) (map[string]roleRow, map[string]any, error) {
	t.Helper()
	args := append([]string{"-canary-every", "50", "-replay-writes", "put", "-all", "-role", "anon", "-role", "alice=Authorization: Bearer alice-fixed", "-role-cmd", "bob=" + counter(t, "bob")}, extra...)
	_, rows, sum, err := rolesJSON(t, a.URL, append(args, "--", "-url", a.URL+"/")...)
	return rows, sum, err
}

func stageNotes(sum map[string]any) string { return strings.Join(toStrings(sum["notes"]), "\n") }

// A session that ends right after bob's map stage is found by the check at the
// start of the replay: nothing is sent as bob after it but that check, the
// summary names bob and the replay, and the exit is 3.
func TestRolesNothingSentAsARoleWhoseSessionEndedAfterItsMap(t *testing.T) {
	app := newStageApp(t, 0, false)
	app.mu.Lock()
	app.dead["bob-2"], app.dead["bob-3"] = true, true // the replay's token is already ended
	app.mu.Unlock()
	_, sum, err := app.run(t)
	if exitCode(err) != exitPartial {
		t.Errorf("exit %d (%v), want %d", exitCode(err), err, exitPartial)
	}
	for _, tok := range []string{"bob-2", "bob-3"} {
		_, after := app.sentAs(tok)
		for _, req := range after {
			if req != "GET /api/me" {
				t.Errorf("%s: %q was sent after the session ended", tok, req)
			}
		}
		if n := app.controlsAs(tok); n != 0 {
			t.Errorf("%s: %d controls sent as bob", tok, n)
		}
	}
	notes := stageNotes(sum)
	if !strings.Contains(notes, "role bob's session failed its check (/api/me → 401) at the start of the replay and was not renewed") ||
		!strings.Contains(notes, "role bob's session was lost earlier and did not come back: nothing was sent as bob in the write replay") {
		t.Errorf("notes do not name bob and both stages:\n%s", notes)
	}
}

// A session that ends between the read replay and the write replay, not
// between two checks of its own stage: the check at the start of the write
// replay finds it, and nothing is sent as bob after it, not even the reads of
// his objects the writes on them need.
func TestRolesWriteReplayAsksTheSessionFirst(t *testing.T) {
	app := newStageApp(t, 4, false) // /api/me: replay start, replay end, controls start, write replay start
	rows, sum, err := app.run(t)
	if exitCode(err) != exitPartial {
		t.Errorf("exit %d (%v), want %d", exitCode(err), err, exitPartial)
	}
	_, after := app.sentAs("bob-2")
	if len(after) != 1 || after[0] != "GET /api/me" {
		t.Errorf("sent as bob after his session ended: %q, want only the check that found it", after)
	}
	_, after = app.sentAs("bob-3")
	for _, req := range after {
		if req != "GET /api/me" {
			t.Errorf("the renewal %q was sent after it ended", req)
		}
	}
	notes := stageNotes(sum)
	if !strings.Contains(notes, "role bob's session failed its check (/api/me → 401) at the start of the write replay and was not renewed") {
		t.Errorf("notes do not name bob and the write replay:\n%s", notes)
	}
	if strings.Contains(notes, "at the start of the replay") {
		t.Errorf("the read replay found no end:\n%s", notes)
	}
	for k, row := range rows {
		if strings.HasPrefix(k, "PUT ") && row.Owner == "bob" {
			t.Errorf("a write on bob's object was replayed: %s %+v", k, row)
		}
	}
}

// With a role-cmd that gives a new session, the check at the start of the
// write replay renews it and the writes go on with the new token.
func TestRolesWriteReplayRenewedAtItsStart(t *testing.T) {
	app := newStageApp(t, 4, true)
	_, sum, err := app.run(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, stageNotes(sum))
	}
	_, after := app.sentAs("bob-2")
	if len(after) != 1 || after[0] != "GET /api/me" {
		t.Errorf("sent as bob with the ended session: %q", after)
	}
	all, _ := app.sentAs("bob-3")
	puts := 0
	for _, req := range all {
		if strings.HasPrefix(req, "PUT ") {
			puts++
		}
	}
	if puts == 0 {
		t.Errorf("no write was sent with the new session: %q", all)
	}
	if !strings.Contains(stageNotes(sum), "at the start of the write replay; its -role-cmd gave a new one") {
		t.Errorf("notes:\n%s", stageNotes(sum))
	}
}

// A session that stays good costs one more check of each role at the start
// of the controls and of the write replay, and no more: the replay's check at
// its start and its end, and those two.
func TestRolesGoodSessionCostsOneCheckPerRolePerStage(t *testing.T) {
	app := newStageApp(t, 0, false)
	_, sum, err := app.run(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, stageNotes(sum))
	}
	if n := app.meAsked("bob-2"); n != 4 {
		t.Errorf("bob's replay token asked /api/me %d times, want 4 (replay start, replay end, controls start, write replay start)", n)
	}
}

// -canary-every 0 is the user's choice of no checks: none is asked at a stage.
func TestRolesNoCanaryEveryAsksNoStageCheck(t *testing.T) {
	app := newStageApp(t, 0, false)
	_, sum, err := app.run(t, "-canary-every", "0")
	if err != nil {
		t.Fatalf("%v\n%s", err, stageNotes(sum))
	}
	if n := app.meAsked("bob-2"); n != 0 {
		t.Errorf("asked /api/me %d times with -canary-every 0", n)
	}
}

// A session that ends after the replay's last check and before the controls:
// the check at the start of the controls finds it, and no control (a GET of a
// made-up identifier) is sent as bob, while alice's still are. A note names
// bob, the controls and how many were not asked; the exit is 3.
func TestRolesNoControlSentAsARoleWhoseSessionEnded(t *testing.T) {
	app := newStageApp(t, 3, false) // /api/me: replay start, replay end, controls start
	_, sum, err := app.run(t, "-replay-writes", "")
	if exitCode(err) != exitPartial {
		t.Errorf("exit %d (%v), want %d", exitCode(err), err, exitPartial)
	}
	for _, tok := range []string{"bob-2", "bob-3"} {
		all, after := app.sentAs(tok)
		if n := app.controlsAs(tok); n != 0 {
			t.Errorf("%s: %d controls sent as bob, want 0 (%q)", tok, n, all)
		}
		if len(after) > 1 {
			t.Errorf("%s: %q sent after the session ended", tok, after)
		}
	}
	if n := app.controlsAs("alice-fixed"); n == 0 {
		t.Errorf("alice's controls were not asked: the check of bob must not stop hers")
	}
	notes := stageNotes(sum)
	if !strings.Contains(notes, "role bob's session failed its check (/api/me → 401) at the start of the controls and was not renewed") ||
		!regexp.MustCompile(`role bob's session was lost and did not come back: nothing was sent as bob in the controls, and \d+ controls? (was|were) not asked`).MatchString(notes) {
		t.Errorf("notes do not name bob, the controls and how many were not asked:\n%s", notes)
	}
}

// A role whose own run lost its session is paused for the writes and the
// controls unless a check can ask again; a role that is paused is sent no
// control, and the controls not asked are counted.
func TestRolesLostInMapIsPausedWithoutACheck(t *testing.T) {
	canaries := map[string]*canary{"bob": {url: "http://127.0.0.1/me"}}
	lost := map[string]bool{"bob": true, "carol": true}
	got := pauseLostInMap(nil, lost, canaries, 50)
	if len(got) != 1 || !got["carol"] {
		t.Errorf("with a check for bob: paused %v, want only carol (no check)", got)
	}
	if got := pauseLostInMap(nil, lost, canaries, 0); len(got) != 2 {
		t.Errorf("-canary-every 0: paused %v, want both", got)
	}
}

func TestAskControlsSendsNothingAsAPausedRole(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[r.Header.Get("Authorization")]++
		mu.Unlock()
		w.WriteHeader(404)
	}))
	defer site.Close()
	h := func(v string) http.Header { return http.Header{"Authorization": {v}} }
	roles := []role{{name: "alice", session: h("alice")}, {name: "bob", session: h("bob")}, {name: "carol", session: h("carol")}}
	real, _ := readAnswer(200, []byte(`{"id":7,"name":"shoes"}`), "application/json")
	rows := []roleRow{{URL: site.URL + "/api/items/7", From: site.URL + "/api/items/{id}", value: "7", Owner: "alice", Verdict: verdictCross,
		Readers: []string{"bob", "carol"}, Answers: map[string]answer{"alice": real, "bob": real, "carol": real}}}
	n, skipped, err := askControlsPaused(roles, rows, map[string]bool{"127.0.0.1": true}, nil, nil, 10, map[string]bool{"bob": true})
	if err != nil || n != 1 || got["bob"] != 0 || got["carol"] != 1 || skipped["bob"] != 1 || skipped["carol"] != 0 {
		t.Errorf("sent %d (%v), skipped %v, err %v", n, got, skipped, err)
	}
	notes := controlSkipNotes(skipped, "")
	if len(notes) != 1 || notes[0] != "role bob's session was lost and did not come back: nothing was sent as bob in the controls, and 1 control was not asked" {
		t.Errorf("notes %q", notes)
	}
}

// replayAll sends nothing as a role paused before it starts (its own run lost
// the session), and counts the requests not replayed.
func TestReplayAllSendsNothingAsAPausedRole(t *testing.T) {
	fetch.Reset()
	var mu sync.Mutex
	got := map[string]int{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[r.Header.Get("Authorization")]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer site.Close()
	h := func(v string) http.Header { return http.Header{"Authorization": {v}} }
	roles := []role{{name: "alice", session: h("alice")}, {name: "bob", session: h("bob")}}
	answers := map[string]map[string]answer{"alice": {}, "bob": {}}
	found := map[string][]string{}
	for i := 1; i <= 3; i++ {
		found[fmt.Sprintf("%s/o/%d", site.URL, i)] = []string{"x"}
	}
	w := &replayWatch{every: 0, pausedRoles: map[string]bool{"bob": true}}
	sent, err := replayAll(roles, answers, found, nil, map[string]bool{"127.0.0.1": true}, 0, 100, w)
	if err != nil || sent != 3 || got["bob"] != 0 || got["alice"] != 3 || len(answers["bob"]) != 0 {
		t.Errorf("sent %d (%v), bob's answers %d, err %v", sent, got, len(answers["bob"]), err)
	}
	if !w.failed || len(w.notes) != 1 || w.notes[0] != "role bob's session was lost in its own run and did not come back: nothing was sent as bob in the replay, and 3 requests were not replayed (not-attempted, status 0)" {
		t.Errorf("failed %v, notes %q", w.failed, w.notes)
	}
}

// -canary-every 0 turns off the checks, not the pause: bob's map ended with
// session_lost, and nothing of the replay is sent with his token.
func TestRolesNothingReplayedAsARoleWhoseMapLostTheSession(t *testing.T) {
	app := newStageApp(t, 0, false)
	app.mapDie = 40
	_, _, sum, err := rolesJSON(t, app.URL, "-canary-every", "0", "-canary", app.URL+"/api/me", "-role", "anon",
		"-role", "alice=Authorization: Bearer alice-fixed", "-role", "bob=Authorization: Bearer bob-1", "--", "-url", app.URL+"/")
	if exitCode(err) != exitPartial {
		t.Errorf("exit %d (%v), want %d", exitCode(err), err, exitPartial)
	}
	all, _ := app.sentAs("bob-1")
	for _, req := range all {
		if req == "GET /api/notes/1" || req == "GET /api/notes/2" || req == "GET /api/notes/3" {
			t.Errorf("%q was sent as bob: alice's notes are asked of him in the replay only", req)
		}
	}
	if !regexp.MustCompile(`role bob's session was lost in its own run and did not come back: nothing was sent as bob in the replay, and \d+ requests? (was|were) not replayed`).MatchString(stageNotes(sum)) {
		t.Errorf("notes:\n%s", stageNotes(sum))
	}
}

// A control the spent budget refuses left nothing: it is not counted as sent.
func TestAskControlsCountsNoControlTheBudgetRefused(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	var mu sync.Mutex
	got := 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got++
		mu.Unlock()
		w.WriteHeader(404)
	}))
	defer site.Close()
	egress.SetMaxRequests(1)
	if err := egress.Spend(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := func(v string) http.Header { return http.Header{"Authorization": {v}} }
	roles := []role{{name: "alice", session: h("alice")}, {name: "bob", session: h("bob")}}
	real, _ := readAnswer(200, []byte(`{"id":7,"name":"shoes"}`), "application/json")
	rows := []roleRow{{URL: site.URL + "/api/items/7", From: site.URL + "/api/items/{id}", value: "7", Owner: "alice", Verdict: verdictCross,
		Readers: []string{"bob"}, Answers: map[string]answer{"alice": real, "bob": real}}}
	n, _, err := askControlsPaused(roles, rows, map[string]bool{"127.0.0.1": true}, nil, nil, 10, nil)
	if err != nil || n != 0 || got != 0 {
		t.Errorf("sent %d, the site got %d, err %v; want 0 and 0", n, got, err)
	}
}
