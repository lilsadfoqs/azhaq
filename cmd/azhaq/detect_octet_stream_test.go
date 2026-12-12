package main

import (
	"strings"
	"testing"
)

// nginx as shipped gives a file with no extension, or with one its mime.types
// does not list (.md), as application/octet-stream; S3 gives binary/octet-stream.
// Such a type says nothing of the body, so the bytes decide: the same README
// names Tiki Wiki as it does served as text/plain.
func TestRunNamesAProductFromATextFileServedAsOctetStream(t *testing.T) {
	for _, ctype := range []string{"application/octet-stream", "binary/octet-stream", "text/markdown; charset=utf-8"} {
		t.Run(ctype, func(t *testing.T) {
			rows, st := runTikiAs(t, tikiReadme25, ctype, "-dirs", wlist(t, "README"))
			if !askedPath(st, "/README") {
				t.Fatalf("the sweep did not ask /README: %v", st.paths())
			}
			r := named(rows, "Tiki Wiki CMS Groupware")
			if r == nil {
				t.Fatalf("hunt does not name Tiki Wiki CMS Groupware from a README served as %s: %+v", ctype, rows)
			}
			if r.Version != "25.3" {
				t.Errorf("Tiki Wiki is named with version %q, want 25.3", r.Version)
			}
		})
	}
}

// A binary served as application/octet-stream is not read, even when it holds
// the same lines: an archive that stores the README, and one with a NUL byte
// ahead of them.
func TestRunDoesNotReadABinaryServedAsOctetStream(t *testing.T) {
	for name, body := range map[string]string{
		"zip archive":    "PK\x03\x04\x14\x00\x00\x00\x00\x00" + tikiReadme25,
		"NUL byte first": "\x00\x00\x01\x02" + tikiReadme25,
	} {
		t.Run(name, func(t *testing.T) {
			rows, st := runTikiAs(t, body, "application/octet-stream", "-dirs", wlist(t, "README"))
			if !askedPath(st, "/README") {
				t.Fatalf("the sweep did not ask /README: %v", st.paths())
			}
			for _, r := range rows {
				if strings.Contains(strings.ToLower(r.Product), "tiki") {
					t.Errorf("hunt names %s from a binary: %+v", r.Product, r.Ident)
				}
			}
		})
	}
}

// A type that says what the body is stays as it was: a script or JSON that
// holds the same lines is part of a page, not a page.
func TestRunDoesNotReadAScriptOrJSONAsAPage(t *testing.T) {
	for _, ctype := range []string{"application/javascript", "application/json", "text/css"} {
		t.Run(ctype, func(t *testing.T) {
			rows, _ := runTikiAs(t, tikiReadme25, ctype, "-dirs", wlist(t, "README"))
			for _, r := range rows {
				if strings.Contains(strings.ToLower(r.Product), "tiki") {
					t.Errorf("hunt names %s from a body served as %s: %+v", r.Product, ctype, r.Ident)
				}
			}
		})
	}
}
