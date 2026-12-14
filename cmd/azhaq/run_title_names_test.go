package main

import (
	"fmt"
	"strings"
	"testing"
)

// A front page whose title is the name of a product the shipped data knows (and nothing else in
// the answer names one) is listed as that product as the page writes it, with the source "page
// title" and no version, beside a generic word or not; a page whose title is a name a detection
// template also names keeps the template as its source.
func TestRunNamesAProductByItsPageTitle(t *testing.T) {
	for _, extra := range [][]string{nil, {"-no-tech"}} { // the title is read with technologies off too
		t.Run(strings.Join(extra, " "), func(t *testing.T) { runNamesAProductByItsPageTitle(t, extra) })
	}
}

func runNamesAProductByItsPageTitle(t *testing.T, extra []string) {
	lab := newNamesLabPages(t, map[string]string{
		"jenkins." + namesZone: `<html><head><title>ASGAROS Forum</title></head><body>sign in</body></html>`,
		"grafana." + namesZone: `<html><head><title>Login - Umbraco CMS</title></head><body>sign in</body></html>`,
		"wiki." + namesZone:    `<html><head><title>Dockge</title></head><body>sign in</body></html>`,
	})
	t.Chdir(t.TempDir())
	db := "titles.db"
	_, rep, code := runContract(t, append([]string{"run"}, lab.urlArgs(append([]string{"-db", db, "-no-paths", "-no-favicon"}, extra...)...)...)...)
	if code != exitOK && code != exitPartial {
		t.Fatalf("exit %d: failed %+v notes %q", code, rep.Failed, rep.Notes)
	}
	out, _, err := captureBoth(t, func() error {
		return run([]string{"report", "-findings", "-db", db, "-format", "jsonl"})
	})
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[string][]map[string]any{}
	for _, r := range jsonLines(t, out) {
		if r["type"] == "identification" {
			byHost[fmt.Sprint(r["host"])] = append(byHost[fmt.Sprint(r["host"])], r)
		}
	}
	for host, product := range map[string]string{"jenkins." + namesZone: "ASGAROS Forum", "grafana." + namesZone: "Umbraco CMS"} {
		rows := byHost[host]
		if len(rows) != 1 || rows[0]["product"] != product || rows[0]["source"] != "page title" || rows[0]["version"] != nil {
			t.Errorf("%s: want one %q row by page title with no version, got %v", host, product, rows)
		}
	}
	// The detection template that matches the page names it: the title does not take its place. With
	// -no-tech the template is not matched, and the title names it.
	want := "detection template"
	if len(extra) > 0 {
		want = "page title"
	}
	if rows := byHost["wiki."+namesZone]; len(rows) != 1 || rows[0]["product"] != "Dockge" || rows[0]["source"] != want {
		t.Errorf("Dockge: want one row by %s, got %v", want, rows)
	}
}
