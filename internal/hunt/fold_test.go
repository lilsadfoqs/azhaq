package hunt

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/types"
)

func hashObs(url, hash string) types.StoredObservation {
	raw, _ := json.Marshal(map[string]any{"url": url, "status": 200, "body_hash": hash})
	return types.StoredObservation{EntityID: url, Observation: types.Observation{Collector: "azhaq-http", Kind: "application", Payload: raw, ObservedAt: now}}
}

func foldInput(hashes map[string]string, addrs map[string]string, urls ...string) Input {
	in := Input{DB: "w.db", Now: now, Since: 7 * 24 * time.Hour, Addrs: addrs}
	for _, u := range urls {
		in.Rows = append(in.Rows, urlRow(u, "api", "visited", 200, func(r *engine.MapEntry) { r.Params = []string{"id"} }))
		if h, ok := hashes[u]; ok {
			in.Obs = append(in.Obs, hashObs(u, h))
		}
	}
	return in
}

// A route at an address and at a name that resolves to it, answering the same
// body, is one row that names the other URL; a different body, an answer that
// was not read, or a name of another address leaves one row each.
func TestARouteAnsweredTheSameAtAnAddressAndItsNameIsOneRow(t *testing.T) {
	const a, n = "http://127.0.0.1:8080/api/v1/users", "http://localhost:8080/api/v1/users"
	addrs := map[string]string{"localhost": "127.0.0.1"}
	rows := Build(foldInput(map[string]string{a: "aa", n: "aa"}, addrs, a, n))
	if len(rows) != 1 {
		t.Fatalf("same body: %d rows %+v, want 1", len(rows), rows)
	}
	if rows[0].Key != a || len(rows[0].AlsoAt) != 1 || rows[0].AlsoAt[0] != n || !has(&rows[0], "same-answer") {
		t.Errorf("the row %+v must name %s as answering the same", rows[0], n)
	}
	for name, in := range map[string]Input{
		"another body":       foldInput(map[string]string{a: "aa", n: "bb"}, addrs, a, n),
		"unread answer":      foldInput(map[string]string{a: "aa"}, addrs, a, n),
		"another address":    foldInput(map[string]string{a: "aa", n: "aa"}, map[string]string{"localhost": "127.0.0.2"}, a, n),
		"an unresolved name": foldInput(map[string]string{a: "aa", n: "aa"}, nil, a, n),
		"another port":       foldInput(map[string]string{a: "aa", "http://localhost:8081/api/v1/users": "aa"}, addrs, a, "http://localhost:8081/api/v1/users"),
	} {
		if got := Build(in); len(got) != 2 {
			t.Errorf("%s: %d rows, want 2: %+v", name, len(got), got)
		}
	}
}

// Three names of one address that answer the same are one row listing the
// other two, in the order of their URLs.
func TestThreeNamesAnsweringTheSameAreOneRow(t *testing.T) {
	hashes := map[string]string{}
	var urls []string
	addrs := map[string]string{}
	for _, h := range []string{"a.test", "b.test", "c.test"} {
		u := fmt.Sprintf("http://%s/api/orders", h)
		urls = append(urls, u)
		hashes[u], addrs[h] = "ff", "10.0.0.5"
	}
	rows := Build(foldInput(hashes, addrs, urls...))
	if len(rows) != 1 || len(rows[0].AlsoAt) != 2 {
		t.Fatalf("%d rows %+v, want 1 with 2 others", len(rows), rows)
	}
}

// AnswerSig is the rule `report -findings` and `export` fold by: the same
// address, port, path, status and body hash under two names are equal; a
// different body, a different port, or an answer not read are not.
func TestAnswerSigFoldsOnlyTheSameAnswerOfOneAddress(t *testing.T) {
	addrs := map[string]string{"app.example.com": "192.0.2.7", "other.example.com": "192.0.2.8"}
	sig := func(u string, st int, hash string) string { return AnswerSig(u, st, hash, addrs) }
	a := sig("http://192.0.2.7:3000/docs", 200, "h1")
	if a == "" || a != sig("http://app.example.com:3000/docs", 200, "h1") {
		t.Errorf("an address and the name that resolves to it differ: %q", a)
	}
	for name, got := range map[string]string{
		"other body":    sig("http://app.example.com:3000/docs", 200, "h2"),
		"other status":  sig("http://app.example.com:3000/docs", 403, "h1"),
		"other port":    sig("http://app.example.com:3001/docs", 200, "h1"),
		"other address": sig("http://other.example.com:3000/docs", 200, "h1"),
		"other path":    sig("http://app.example.com:3000/doc", 200, "h1"),
	} {
		if got == a {
			t.Errorf("%s folds with the first", name)
		}
	}
	for name, got := range map[string]string{
		"no hash":      sig("http://app.example.com:3000/docs", 200, ""),
		"no status":    sig("http://app.example.com:3000/docs", 0, "h1"),
		"unknown name": sig("http://nowhere.example.com:3000/docs", 200, "h1"),
	} {
		if got != "" {
			t.Errorf("%s has a signature %q: nothing shows it equal", name, got)
		}
	}
}

// A route listed under the address and under a name of one listener (the same
// address and port, root pages that answered the same) is one row, whether or
// not its own answer was read under both: the row names the other URL and
// says why. Answers that were read and differ, root pages that differ or are
// not known, and another address leave one row each.
func TestARouteUnderTwoNamesOfOneListenerIsOneRow(t *testing.T) {
	const a, n = "http://127.0.0.1:8080/api/v1/users", "http://localhost:8080/api/v1/users"
	const ra, rn = "http://127.0.0.1:8080/", "http://localhost:8080/"
	addrs := map[string]string{"localhost": "127.0.0.1"}
	with := func(in Input, roots map[string]string) Input {
		for u, h := range roots {
			in.Obs = append(in.Obs, hashObs(u, h))
		}
		return in
	}
	same := map[string]string{ra: "rr", rn: "rr"}
	for name, in := range map[string]Input{
		"read under one name": with(foldInput(map[string]string{a: "aa"}, addrs, a, n), same),
		"read under neither":  with(foldInput(nil, addrs, a, n), same),
	} {
		rows := Build(in)
		if len(rows) != 1 {
			t.Fatalf("%s: %d rows %+v, want 1", name, len(rows), rows)
		}
		if rows[0].Key != a || len(rows[0].AlsoAt) != 1 || rows[0].AlsoAt[0] != n || !has(&rows[0], "same-listener") || has(&rows[0], "same-answer") {
			t.Errorf("%s: the row %+v must name %s as the same listener's, not as the same answer", name, rows[0], n)
		}
	}
	// The row keeps the name whose answer was read.
	if rows := Build(with(foldInput(map[string]string{n: "aa"}, addrs, a, n), same)); len(rows) != 1 || rows[0].Key != n {
		t.Errorf("read under the name only: %+v, want the one row keyed %s", rows, n)
	}
	for name, in := range map[string]Input{
		"answers read and different": with(foldInput(map[string]string{a: "aa", n: "bb"}, addrs, a, n), same),
		"root pages differ":          with(foldInput(map[string]string{a: "aa"}, addrs, a, n), map[string]string{ra: "rr", rn: "ss"}),
		"one root page not read":     with(foldInput(map[string]string{a: "aa"}, addrs, a, n), map[string]string{ra: "rr"}),
		"another address":            with(foldInput(map[string]string{a: "aa"}, map[string]string{"localhost": "127.0.0.2"}, a, n), same),
	} {
		if got := Build(in); len(got) != 2 {
			t.Errorf("%s: %d rows, want 2: %+v", name, len(got), got)
		}
	}
}

// Two spellings of one route that differ only in the name of a placeholder
// are one row, which says how else it is written; a literal segment in the
// placeholder's place is another route, and so is the same path of another host.
func TestRoutesThatDifferInAPlaceholderNameAreOneRow(t *testing.T) {
	const id, user, me = "http://127.0.0.1:8080/api/users/{id}/orders", "http://127.0.0.1:8080/api/users/{userId}/orders", "http://127.0.0.1:8080/api/users/me/orders"
	rows := Build(foldInput(nil, nil, id, user, me))
	if len(rows) != 2 {
		t.Fatalf("%d rows %+v, want 2: the route and /users/me", len(rows), rows)
	}
	var route *Row
	for i := range rows {
		if rows[i].Key == id {
			route = &rows[i]
		}
		if rows[i].Key == user {
			t.Errorf("the second spelling is a row of its own: %+v", rows[i])
		}
	}
	if route == nil || !has(route, "same-route") {
		t.Fatalf("no row for %s that names its other spelling: %+v", id, rows)
	}
	for _, r := range route.Reasons {
		if r.Signal == "same-route" && r.Detail != "also written as "+user {
			t.Errorf("the reason says %q", r.Detail)
		}
	}
	if got := Build(foldInput(nil, nil, id, "http://127.0.0.2:8080/api/users/{userId}/orders")); len(got) != 2 {
		t.Errorf("the same path of another host: %d rows, want 2", len(got))
	}
}

// The summary's note counts what the two folds joined, and there is none when
// they joined nothing.
func TestJoinedNoteSaysHowManyRoutesTheFoldsJoined(t *testing.T) {
	const a, n = "http://127.0.0.1:8080/api/users/{id}", "http://localhost:8080/api/users/{id}"
	in := foldInput(nil, map[string]string{"localhost": "127.0.0.1"}, a, n, "http://127.0.0.1:8080/api/users/{userId}")
	in.Obs = append(in.Obs, hashObs("http://127.0.0.1:8080/", "rr"), hashObs("http://localhost:8080/", "rr"))
	rows := Build(in)
	if len(rows) != 1 {
		t.Fatalf("%d rows %+v, want 1", len(rows), rows)
	}
	want := "one row for a route listed more than once: 1 under another name of the same listener (also_at), 1 written with another placeholder name (also_written)"
	if got := JoinedNote(rows); got != want {
		t.Errorf("note %q, want %q", got, want)
	}
	if got := JoinedNote(Build(foldInput(nil, nil, a))); got != "" {
		t.Errorf("nothing joined, note %q", got)
	}
}
