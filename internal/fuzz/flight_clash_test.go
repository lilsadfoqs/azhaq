package fuzz

import (
	"regexp"
	"strings"
	"testing"
)

func clashFlights(pre, post []FlightStep) *Flights {
	return &Flights{Pre: pre, Post: post}
}

func autoVar(name, key string) FlightVar {
	return FlightVar{Name: name, Source: "form", Key: key}
}

func TestNameClashesPlaces(t *testing.T) {
	json := Header{"Content-Type", "application/json"}
	tests := []struct {
		name string
		t    Template
		want string // empty: no note
	}{
		{"query name", Template{URL: "http://x/a?user_token=1&p=FUZZ"}, `the query parameter "user_token" in the URL of the request`},
		{"query value", Template{URL: "http://x/a?t=user_token&p=FUZZ"}, ""},
		{"form name", Template{URL: "http://x/a", Data: "a=1&user_token=user_token"}, `the form field "user_token" in the body of the request`},
		{"form name inside a longer name", Template{URL: "http://x/a", Data: "a=1&x_user_token_y=1"}, `the form field "x_user_token_y"`},
		{"form value", Template{URL: "http://x/a", Data: "a=1&t=user_token"}, ""},
		{"json key", Template{URL: "http://x/a", Data: `{"user_token":"FUZZ"}`, Headers: []Header{json}}, `the JSON key "user_token" in the body of the request`},
		{"json nested key and keyword value", Template{URL: "http://x/a", Data: `{"a":{"user_token":1},"b":FUZZ}`}, `the JSON key "user_token"`},
		{"json value", Template{URL: "http://x/a", Data: `{"t":"user_token","u":["user_token"]}`}, ""},
		{"cookie name", Template{URL: "http://x/a", Headers: []Header{{"Cookie", "a=b; user_token=c"}}}, `the cookie "user_token" in the Cookie header of the request`},
		{"cookie value", Template{URL: "http://x/a", Headers: []Header{{"Cookie", "a=user_token"}}}, ""},
		{"header name", Template{URL: "http://x/a", Headers: []Header{{"user_token", "user_token"}}}, ""},
		{"header value", Template{URL: "http://x/a", Headers: []Header{{"Authorization", "Bearer user_token"}}}, ""},
		{"path segment", Template{URL: "http://x/user_token.php"}, `the path segment "user_token.php" in the URL of the request`},
		{"path placeholder", Template{URL: "http://x/api/user_token/items"}, ""},
		{"xml body", Template{URL: "http://x/a", Data: `<a user_token="1"/>`}, ""},
	}
	for _, tc := range tests {
		fl := clashFlights([]FlightStep{{File: "pre.req", Vars: []FlightVar{autoVar("user_token", "user_token")}}}, nil)
		got := fl.NameClashes(tc.t, []string{"FUZZ"})
		switch {
		case tc.want == "" && len(got) != 0:
			t.Errorf("%s: unexpected note %q", tc.name, got)
		case tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)):
			t.Errorf("%s: notes %q, want one holding %q", tc.name, got, tc.want)
		}
	}
}

// The suggested name is not in any request, nor a variable or keyword.
func TestNameClashesSuggestionIsFree(t *testing.T) {
	main := Template{URL: "http://x/a", Data: "TOKEN=1&user_token=user_token"}
	fl := clashFlights([]FlightStep{{File: "pre.req", Vars: []FlightVar{autoVar("user_token", "user_token")}}}, nil)
	got := fl.NameClashes(main, []string{"FUZZ"})
	if len(got) != 1 || !strings.Contains(got[0], "e.g. -preflight-var-auto TOKEN2:form:user_token with TOKEN2 where") {
		t.Errorf("notes %q, want TOKEN2", got)
	}
	re := FlightVar{Name: "user_token", Regex: regexp.MustCompile(`name="t" value="([^"]+)"`)}
	fl = clashFlights([]FlightStep{{File: "pre.req", Vars: []FlightVar{re, autoVar("TOKEN2", "x")}}}, nil)
	got = fl.NameClashes(main, []string{"FUZZ"})
	if len(got) != 1 || !strings.Contains(got[0], "e.g. -preflight-var TOKEN3:name=") {
		t.Errorf("notes %q, want TOKEN3 as a regexp variable", got)
	}
}

// A variable reaches the main request and the files after its own step; a
// postflight's, only the postflight files after it.
func TestNameClashesReach(t *testing.T) {
	main := Template{URL: "http://x/a", Data: "user_token=1"}
	file := func(body string, vars ...FlightVar) FlightStep {
		return FlightStep{File: "f.req", Vars: vars, req: flightRequest{method: "POST", path: "/p", body: []byte(body)}}
	}
	v := autoVar("user_token", "user_token")
	// A preflight variable reaches a later preflight file and a postflight file.
	fl := clashFlights([]FlightStep{file("", v), file("user_token=1")}, nil)
	if got := fl.NameClashes(Template{URL: "http://x/a"}, nil); len(got) != 1 || !strings.Contains(got[0], "of f.req") {
		t.Errorf("later preflight file: %q", got)
	}
	fl = clashFlights([]FlightStep{file("", v)}, []FlightStep{file("user_token=1")})
	if got := fl.NameClashes(Template{URL: "http://x/a"}, nil); len(got) != 1 {
		t.Errorf("postflight file: %q", got)
	}
	// Its own file's body is sent before the variable is read.
	fl = clashFlights([]FlightStep{file("user_token=1", v)}, nil)
	if got := fl.NameClashes(Template{URL: "http://x/a"}, nil); len(got) != 0 {
		t.Errorf("its own file: %q", got)
	}
	// A postflight variable does not reach the main request.
	fl = clashFlights(nil, []FlightStep{file("", v)})
	if got := fl.NameClashes(main, nil); len(got) != 0 {
		t.Errorf("postflight var, main request: %q", got)
	}
	fl = clashFlights(nil, []FlightStep{file("", v), file("user_token=1")})
	if got := fl.NameClashes(main, nil); len(got) != 1 || !strings.Contains(got[0], "the postflight variable") || !strings.Contains(got[0], "-postflight-var-auto TOKEN") {
		t.Errorf("later postflight file: %q", got)
	}
}
