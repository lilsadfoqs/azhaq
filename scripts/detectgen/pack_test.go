package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/detect"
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

// packTemplate is a plain GET read of path that holds word.
func packTemplate(path, word string) string {
	return "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/" + path + "\"\n    matchers:\n      - type: word\n        words:\n          - \"" + word + "\"\n"
}

// packDir writes a small release and the pack compiled from it.
func packDir(t *testing.T) (src, dir string) {
	t.Helper()
	src, dir = t.TempDir(), t.TempDir()
	writeTemplate(t, src, "exposures/files", "env-file", "Env File", "high", packTemplate(".env", "db_password"))
	writeTemplate(t, src, "exposures/files", "cfg-file", "Cfg File", "low", packTemplate("app.cfg", "secret_key"))
	writeTemplate(t, src, "misconfiguration", "unlisted", "Unlisted", "low", packTemplate("u.txt", "unlisted"))
	if err := os.WriteFile(filepath.Join(dir, "ids.tsv"), []byte("env-file\tdev\ncfg-file\tconfig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runPack(src, dir, "", "abc123"); err != nil {
		t.Fatal(err)
	}
	return src, dir
}

// capture returns what f prints to standard output.
func capture(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	f()
	os.Stdout = old
	w.Close()
	return <-done
}

func TestPackCheckPassesOnWhatPackWrote(t *testing.T) {
	src, dir := packDir(t)
	if err := runPackCheck(src, dir, "", ""); err != nil {
		t.Fatalf("a fresh pack does not pass its own check: %v", err)
	}
	// The check writes nothing.
	before, _ := os.ReadFile(filepath.Join(dir, "templates.json.gz"))
	_ = runPackCheck(src, dir, "", "")
	after, _ := os.ReadFile(filepath.Join(dir, "templates.json.gz"))
	if !bytes.Equal(before, after) {
		t.Error("the check rewrote the pack")
	}
}

func TestPackCheckNamesTheTemplateThatDiffers(t *testing.T) {
	src, dir := packDir(t)
	p := filepath.Join(dir, "templates.json.gz")
	gz, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var d detect.Data
	if err := unpack(gz, &d); err != nil {
		t.Fatal(err)
	}
	for i := range d.Units {
		if d.Units[i].ID == "cfg-file" {
			d.Units[i].Severity = "high"
		}
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	var err2 error
	out := capture(t, func() { err2 = runPackCheck(src, dir, "", "") })
	if err2 == nil {
		t.Fatal("a changed unit passes the check")
	}
	if !strings.Contains(out, "cfg-file: severity differ") || strings.Contains(out, "env-file:") {
		t.Errorf("the check names %q", out)
	}
}

func TestPackCheckFailsWhenTheReleaseCompilesToAnotherPack(t *testing.T) {
	src, dir := packDir(t)
	writeTemplate(t, src, "exposures/files", "cfg-file", "Cfg File Renamed", "low", packTemplate("app.cfg", "secret_key"))
	var err error
	out := capture(t, func() { err = runPackCheck(src, dir, "", "") })
	if err == nil || !strings.Contains(out, "cfg-file: product") {
		t.Errorf("a release that compiles to another pack: %v, %q", err, out)
	}
}
