package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// meServer is an API with two users where PUT /me sets the caller's email
// (the token names the user, the path names no one). keep: the PUT is
// accepted and sets nothing.
func meServer(keep bool) (*httptest.Server, func(string) string) {
	var mu sync.Mutex
	emails := map[string]string{"alice": "alice@x.test", "bob": "bob@x.test"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer tok-")
		if _, ok := emails[user]; !ok || r.URL.Path != "/me" {
			w.WriteHeader(401)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"username":%q,"email":%q}`, user, emails[user])
		case http.MethodPut:
			var in map[string]string
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &in)
			if !keep {
				emails[user] = in["email"]
			}
			w.WriteHeader(204)
		default:
			w.WriteHeader(405)
		}
	}))
	return srv, func(n string) string { mu.Lock(); defer mu.Unlock(); return emails[n] }
}

func meArgs(t *testing.T, srv *httptest.Server, dir string) []string {
	t.Helper()
	args := []string{"-json", "-dir", dir}
	for _, u := range []string{"alice", "bob"} {
		h := writeHAR(t, u+".har",
			harEntry("2026-11-13T10:00:00.000Z", "GET", srv.URL+"/me", "", 200, "Authorization", "Bearer tok-"+u),
			harEntry("2026-11-13T10:00:01.000Z", "PUT", srv.URL+"/me", `{"email":"`+u+`.new@x.test"}`, 204, "Authorization", "Bearer tok-"+u, "Content-Type", "application/json"))
		args = append(args, "-har", u+"="+h, "-role", u+"=Authorization: Bearer tok-"+u)
	}
	return append(args, "-no-anon", "-replay-writes", "put")
}

func putRows(t *testing.T, out string) []roleRow {
	t.Helper()
	var rows []roleRow
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l == "" {
			continue
		}
		var row roleRow
		if json.Unmarshal([]byte(l), &row) != nil {
			t.Fatalf("not a row: %s", l)
		}
		rows = append(rows, row)
	}
	return rows
}

// A PUT replayed as the other role overwrote that role's own data, whatever
// the owner's object kept: that is a row, with the field before and after and
// the role whose object changed; `roles show -method PUT` finds it and the
// summary counts it.
func TestRolesAReplayedPutThatOverwroteTheSendersDataIsARow(t *testing.T) {
	srv, email := meServer(false)
	defer srv.Close()
	dir := t.TempDir()
	out, errOut, err := captureBoth(t, func() error { return cmdRoles(meArgs(t, srv, dir)) })
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	rows := putRows(t, out)
	if len(rows) != 2 {
		t.Fatalf("%d rows, want one PUT row for each owner:\n%s", len(rows), out)
	}
	for _, row := range rows {
		sender := map[string]string{"alice": "bob", "bob": "alice"}[row.Owner]
		if row.Method != "PUT" || row.Verdict != verdictWriteSender || len(row.Effects) != 1 {
			t.Fatalf("%s's row: %+v", row.Owner, row)
		}
		e := row.Effects[0]
		if e.Of != sender || e.Field != "email" || len(e.Before) != 1 || len(e.After) != 1 || e.Before[0] == e.After[0] || e.After[0] != row.Owner+".new@x.test" {
			t.Errorf("%s's row: effect %+v, want %s's email before and after", row.Owner, e, sender)
		}
		if !strings.Contains(row.Evidence, sender+"'s own object") || !strings.Contains(row.Evidence, "email") {
			t.Errorf("%s's row: the evidence does not say whose object changed: %q", row.Owner, row.Evidence)
		}
	}
	if email("alice") != "bob.new@x.test" || email("bob") != "alice.new@x.test" {
		t.Errorf("emails after the run: alice %q, bob %q", email("alice"), email("bob"))
	}
	if rep := lastReport(t, errOut); rep.Counts[verdictWriteSender] != 2 {
		t.Errorf("the summary counts %v, want 2 of %q", rep.Counts, verdictWriteSender)
	}
	shown, err := captureStdout(t, func() error {
		return cmdRolesShow([]string{"-dir", dir, srv.URL + "/me", "-method", "PUT", "-owner", "alice"})
	})
	if err != nil || !strings.Contains(shown, "PUT") {
		t.Errorf("roles show -method PUT: %v\n%s", err, shown)
	}
}

// A write that changed nothing is still folded.
func TestRolesAReplayedPutThatChangedNothingIsFolded(t *testing.T) {
	srv, _ := meServer(true)
	defer srv.Close()
	dir := t.TempDir()
	out, errOut, err := captureBoth(t, func() error { return cmdRoles(meArgs(t, srv, dir)) })
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if rows := putRows(t, out); len(rows) != 0 {
		t.Errorf("rows for a write that changed nothing: %+v", rows)
	}
	if !strings.Contains(strings.Join(lastReport(t, errOut).Notes, "\n"), "changed nothing of the owner's") {
		t.Errorf("no note counts the folded writes:\n%s", errOut)
	}
}

// The route that writes the caller's own record whatever name the path has
// (PUT /users/v1/{name}/email), with no canary: the sender's own object, found
// on the route and read before and after, shows the overwrite.
func TestRolesAReplayedPutOnANamedRouteThatWritesTheCallersRecordIsARow(t *testing.T) {
	srv, email := landingServer(true)
	defer srv.Close()
	args := landingHARs(t, srv)
	args = args[:len(args)-6] // without -replay-writes-canary, -replay-writes-field and -all
	_, rows, _, err := rolesJSONReport(t, srv.URL, append(args, "-replay-writes", "put")...)
	if err != nil {
		t.Fatal(err)
	}
	row := rows["/users/v1/alice/email"]
	if row.Verdict != verdictWriteSender || len(row.Effects) != 1 {
		t.Fatalf("alice's row: %+v", row)
	}
	e := row.Effects[0]
	if e.Of != "bob" || e.URL != srv.URL+"/users/v1/bob" || e.Field != "email" || e.Before[0] != "bob@x.test" || e.After[0] != "alice.old@x.test" {
		t.Errorf("effect %+v", e)
	}
	if email("bob") != "alice.old@x.test" || email("alice") != "bob.old@x.test" {
		t.Errorf("emails after the run: alice %q, bob %q", email("alice"), email("bob"))
	}
}

// A write whose sender's own object cannot be read stays folded, and the row
// says the effect was not measured.
func TestRolesAReplayedPutWhoseSendersObjectCannotBeReadIsSaidNotMeasured(t *testing.T) {
	srv, _ := landingServer(true)
	defer srv.Close()
	h := func(v string) http.Header { x := http.Header{}; x.Set("Authorization", "Bearer tok-"+v); return x }
	roles := []role{{name: "alice", headers: []string{"Authorization: Bearer tok-alice"}, session: h("alice")}, {name: "bob", headers: []string{"Authorization: Bearer tok-bob"}, session: h("bob")}}
	ownAnswer, _ := readAnswer(200, []byte(`{"username":"alice","email":"alice@x.test"}`), "application/json")
	answers := map[string]map[string]answer{"alice": {srv.URL + "/users/v1/alice": ownAnswer}}
	put := writeReq{owner: "alice", method: "PUT", url: srv.URL + "/users/v1/alice/email", header: http.Header{"Content-Type": {"application/json"}},
		body: []byte(`{"email":"alice.old@x.test"}`), status: 204, from: "alice.har"}
	rows, _, err := replayWrites(roles, []writeReq{put}, answers, map[string]bool{"127.0.0.1": true}, 0, 100, false)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v err %v", rows, err)
	}
	r := rows[0]
	if r.Verdict != verdictWriteNoChange || len(r.Effects) != 0 {
		t.Errorf("verdict %q effects %v: nothing was measured, so the write stays folded", r.Verdict, r.Effects)
	}
	if !strings.Contains(r.OwnerBy, "effect on bob's own object not measured: no object of bob's own is known") {
		t.Errorf("owner_by does not say it was not measured: %q", r.OwnerBy)
	}
}
