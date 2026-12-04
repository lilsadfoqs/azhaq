package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTemplate(t *testing.T, root, dir, id, name, sev, body string) {
	t.Helper()
	p := filepath.Join(root, "http", dir)
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	text := "id: " + id + "\ninfo:\n  name: " + name + "\n  severity: " + sev + "\n" + body
	if err := os.WriteFile(filepath.Join(p, id+".yaml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCompilePack(t *testing.T) {
	src := t.TempDir()
	get := func(path, matchers string) string {
		return "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}" + path + "\"\n    matchers-condition: and\n    matchers:\n" + matchers
	}
	words := "      - type: word\n        words:\n          - \"secret_key\"\n"
	status := "      - type: status\n        status:\n          - 200\n"
	writeTemplate(t, src, "exposures/files", "low-dev", "Low Dev", "low", get("/dev.yml", words+status))
	writeTemplate(t, src, "exposures/configs", "high-config", "High Config", "high", get("/app.cfg", words+status))
	writeTemplate(t, src, "exposures/tokens", "high-creds", "High Creds", "high", get("/creds.txt", words+status))
	writeTemplate(t, src, "misconfiguration", "status-only", "Status Only", "high", get("/s.txt", status))
	writeTemplate(t, src, "misconfiguration", "negative-only", "Negative Only", "high", get("/n.txt", "      - type: word\n        negative: true\n        words:\n          - \"html\"\n"+status))
	writeTemplate(t, src, "misconfiguration", "or-status", "Or Status", "high",
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/o.txt\"\n    matchers:\n"+words+status)
	writeTemplate(t, src, "misconfiguration", "post-it", "Post It", "high",
		"http:\n  - method: POST\n    path:\n      - \"{{BaseURL}}/p\"\n    body: x\n    matchers:\n"+words)
	writeTemplate(t, src, "misconfiguration", "payload-it", "Payload It", "high",
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{f}}\"\n    payloads:\n      f: helpers/list.txt\n    matchers:\n"+words)
	writeTemplate(t, src, "misconfiguration", "raw-get", "Raw Get", "medium",
		"http:\n  - raw:\n      - |\n        GET /raw.cfg HTTP/1.1\n        Host: {{Hostname}}\n    matchers-condition: and\n    matchers:\n"+words+status)
	writeTemplate(t, src, "misconfiguration", "raw-tricky", "Raw Tricky", "medium",
		"http:\n  - raw:\n      - |\n        GET /x;%0a.css HTTP/1.1\n        Host: {{Hostname}}\n        Referer: {{BaseURL}}\n    matchers-condition: and\n    matchers:\n"+words+status)
	ids := []packID{{"low-dev", "dev"}, {"high-config", "config"}, {"high-creds", "credentials"}, {"status-only", "config"}, {"negative-only", "config"},
		{"or-status", "config"}, {"post-it", "config"}, {"payload-it", "config"}, {"raw-get", "config"}, {"raw-tricky", "config"}}
	res, err := compilePack(src, ids)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, u := range res.data.Units {
		order = append(order, u.ID)
	}
	// Severity first (high before medium before low), then kind (credentials before config).
	if got, want := strings.Join(order, " "), "high-creds high-config raw-get low-dev"; got != want {
		t.Errorf("units %q, want %q", got, want)
	}
	for id, why := range map[string]string{
		"status-only":   "no word or pattern",
		"negative-only": "no word or pattern",
		"or-status":     "a status or negative matcher alone",
		"post-it":       "request body",
		"payload-it":    "payloads",
		"raw-tricky":    "raw request",
	} {
		got := strings.Join(res.skipped[id], "; ")
		if !strings.Contains(got, why) {
			t.Errorf("%s skipped for %q, want %q", id, got, why)
		}
	}
	raw := res.data.Units[2]
	if raw.ID != "raw-get" || len(raw.Paths) != 1 || raw.Paths[0] != "/raw.cfg" {
		t.Errorf("raw GET compiled to %+v", raw)
	}
	if u := res.data.Units[0]; u.Product != "High Creds" || u.Severity != "high" || u.Kind != "credentials" {
		t.Errorf("pack fields: %+v", u)
	}
	if _, err := compilePack(src, []packID{{"missing", "dev"}}); err == nil {
		t.Error("an id with no template compiled")
	}
	doc := packDoc(res, len(ids), [][2]string{{"rebuild-it", "its path names a state change"}}, "", "abc")
	for _, id := range []string{"- status-only:", "- post-it:", "- raw-tricky:", "- rebuild-it: its path names a state change"} {
		if !strings.Contains(doc, id) {
			t.Errorf("SOURCE.md does not list %s", id)
		}
	}
}

func TestReadLeftOut(t *testing.T) {
	dir := t.TempDir()
	ids := []packID{{"listed", "dev"}}
	if got, err := readLeftOut(filepath.Join(dir, "none.tsv"), ids); err != nil || got != nil {
		t.Errorf("no file: %v %v", got, err)
	}
	p := filepath.Join(dir, "left-out.tsv")
	write := func(s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a\tbecause one\nb\tbecause two\n")
	got, err := readLeftOut(p, ids)
	if err != nil || len(got) != 2 || got[1] != [2]string{"b", "because two"} {
		t.Errorf("read %v, %v", got, err)
	}
	for _, bad := range []string{"a\n", "a\t\n", "listed\tit is in ids.tsv\n"} {
		write(bad)
		if _, err := readLeftOut(p, ids); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
