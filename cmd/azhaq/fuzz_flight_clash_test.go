package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// rotatingLogin is a login page that rotates its hidden user_token on each GET
// and takes a POST only with the current token (in a form field, a JSON key or
// the X-Csrf header) and password=password.
func rotatingLogin(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var tok string
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			n++
			tok = fmt.Sprintf("tok%d", n)
			fmt.Fprintf(w, `<form><input type='hidden' name='user_token' value='%s' /></form>`, tok)
			return
		}
		var got, pw string
		if strings.Contains(r.Header.Get("Content-Type"), "json") {
			var m map[string]string
			json.NewDecoder(r.Body).Decode(&m)
			got, pw = m["user_token"], m["password"]
		} else {
			r.ParseForm()
			got, pw = r.Form.Get("user_token"), r.Form.Get("password")
		}
		if got == "" {
			got = r.Header.Get("X-Csrf")
		}
		loc := "login.php"
		if got != "" && got == tok && pw == "password" {
			loc = "index.php"
		}
		tok = ""
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func loginPre(t *testing.T) string {
	t.Helper()
	pre := filepath.Join(t.TempDir(), "pre.req")
	os.WriteFile(pre, []byte("GET /login.php HTTP/1.1\n\n"), 0o644)
	return pre
}

func flightNote(rep report) string {
	for _, n := range rep.Notes {
		if strings.Contains(n, "flight variable") {
			return n
		}
	}
	return ""
}

// A variable named like the field it fills replaces the field's name too: the
// server sees no user_token, every login misses and the run is empty. The run
// says so; with a placeholder that is not in the request it finds the word.
func TestFuzzFlightVarNamedLikeAFormFieldIsSaid(t *testing.T) {
	srv := rotatingLogin(t)
	pre := loginPre(t)
	words := wlist(t, "admin", "letmein", "password", "qwerty")
	run := func(body, name string) ([]string, report) {
		rows, rep, err := fuzzRows(t, "-u", srv.URL+"/login.php", "-X", "POST", "-d", body, "-w", words, "-ac=false", "-mr", "Location: index\\.php",
			"-preflight", pre, "-preflight-var-auto", name+":form:user_token")
		if err != nil {
			t.Fatalf("%v", err)
		}
		return rows, rep
	}
	rows, rep := run("username=admin&password=FUZZ&user_token=user_token&Login=Login", "user_token")
	if len(rows) != 0 {
		t.Errorf("rows %q: the field's name was replaced, nothing should log in", rows)
	}
	note := flightNote(rep)
	for _, want := range []string{"user_token", `the form field "user_token" in the body of the request`, "-preflight-var-auto TOKEN:form:user_token"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q lacks %q", note, want)
		}
	}
	rows, rep = run("username=admin&password=FUZZ&user_token=TOKEN&Login=Login", "TOKEN")
	if len(rows) != 1 || !strings.Contains(rows[0], "password") || flightNote(rep) != "" {
		t.Errorf("distinct placeholder: rows %q notes %q", rows, rep.Notes)
	}
}

// The note is on stderr under -s too: it is said before the first request.
func TestFuzzFlightVarNoteIsOnStderrUnderSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, errOut, _ := captureBoth(t, func() error {
		return cmdFuzz([]string{"-u", srv.URL + "/login.php?user_token=1", "-w", wlist(t, "a"), "-s", "-ac=false",
			"-preflight", loginPre(t), "-preflight-var-auto", "user_token:form:user_token", "-X", "POST", "-d", "p=FUZZ"})
	})
	if !strings.Contains(errOut, `the query parameter "user_token" in the URL of the request`) {
		t.Errorf("stderr %q", errOut)
	}
}

// A JSON key named like the variable is told apart from a JSON value.
func TestFuzzFlightVarNamedLikeAJSONKeyIsSaid(t *testing.T) {
	srv := rotatingLogin(t)
	pre := loginPre(t)
	words := wlist(t, "admin", "password", "qwerty")
	run := func(body, name string) ([]string, report) {
		rows, rep, err := fuzzRows(t, "-u", srv.URL+"/login.php", "-X", "POST", "-H", "Content-Type: application/json", "-d", body, "-w", words, "-ac=false",
			"-mr", "Location: index\\.php", "-preflight", pre, "-preflight-var-auto", name+":form:user_token")
		if err != nil {
			t.Fatalf("%v", err)
		}
		return rows, rep
	}
	rows, rep := run(`{"username":"admin","password":"FUZZ","user_token":"user_token"}`, "user_token")
	if len(rows) != 0 || !strings.Contains(flightNote(rep), `the JSON key "user_token" in the body of the request`) {
		t.Errorf("rows %q note %q", rows, flightNote(rep))
	}
	rows, rep = run(`{"username":"admin","password":"FUZZ","user_token":"TOKEN"}`, "TOKEN")
	if len(rows) != 1 || !strings.Contains(rows[0], "password") || flightNote(rep) != "" {
		t.Errorf("distinct placeholder: rows %q notes %q", rows, rep.Notes)
	}
}

// A header's name is never replaced, so a header named like its variable is
// not a clash: the run finds the word and says nothing. A cookie of that name
// is one: the Cookie header's value is replaced.
func TestFuzzFlightVarNamedLikeAHeaderOrCookie(t *testing.T) {
	srv := rotatingLogin(t)
	pre := loginPre(t)
	words := wlist(t, "admin", "password", "qwerty")
	rows, rep, err := fuzzRows(t, "-u", srv.URL+"/login.php", "-X", "POST", "-H", "X-Csrf: X-Csrf", "-d", "password=FUZZ", "-w", words, "-ac=false",
		"-mr", "Location: index\\.php", "-preflight", pre, "-preflight-var-auto", "X-Csrf:form:user_token")
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0], "password") || flightNote(rep) != "" {
		t.Errorf("header name: rows %q notes %q err %v", rows, rep.Notes, err)
	}
	_, rep, err = fuzzRows(t, "-u", srv.URL+"/login.php", "-X", "POST", "-b", "user_token=1", "-d", "password=FUZZ", "-w", words, "-ac=false",
		"-preflight", pre, "-preflight-var-auto", "user_token:form:user_token")
	if err != nil || !strings.Contains(flightNote(rep), `the cookie "user_token" in the Cookie header of the request`) {
		t.Errorf("cookie name: notes %q err %v", rep.Notes, err)
	}
}

// A field named by its own token (`TOKEN=1`) is meant: the note is said and
// the run goes on, with the requests sent, not refused.
func TestFuzzFlightVarThatIsTheFieldNameIsANoteNotAnError(t *testing.T) {
	srv := rotatingLogin(t)
	_, rep, err := fuzzRows(t, "-u", srv.URL+"/login.php", "-X", "POST", "-d", "TOKEN=1&password=FUZZ", "-w", wlist(t, "a", "b"), "-ac=false",
		"-preflight", loginPre(t), "-preflight-var-auto", "TOKEN:form:user_token")
	if exitCode(err) == exitUsage || rep.Requests < 2 || !strings.Contains(flightNote(rep), `the form field "TOKEN" in the body of the request`) {
		t.Errorf("exit %d, requests %d, notes %q", exitCode(err), rep.Requests, rep.Notes)
	}
}
