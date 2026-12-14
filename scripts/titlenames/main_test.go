package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

const (
	pack  = "../../internal/detect/templates.json.gz"
	names = "../../internal/portscan/titlenames.tsv"
)

// The names file is what the pack and the index give today: a change of either one without
// `go run ./scripts/titlenames` fails here.
func TestTitleNamesFileIsCurrent(t *testing.T) {
	want, err := build(pack)
	if err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile(names)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, want) {
		t.Fatalf("%s is not what the detection pack and the advisory index give; run go run ./scripts/titlenames", names)
	}
}

func TestTitleNamesFileHoldsBothSources(t *testing.T) {
	have, err := os.ReadFile(names)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, line := range strings.Split(string(have), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 || len(f[0]) < 4 {
			t.Fatalf("a line that is not a name of four characters or more, its product and its sources: %q", line)
		}
		seen[f[2]]++
	}
	for _, s := range []string{fromPack, fromIndex, fromPack + "," + fromIndex} {
		if seen[s] == 0 {
			t.Errorf("no name comes from %q: %v", s, seen)
		}
	}
}

func TestProperName(t *testing.T) {
	for cpe, want := range map[string]string{
		"opentsdb:opentsdb":                     "opentsdb",
		"mongo-express_project:mongo-express":   "mongo express",
		"asgaros:asgaros_forum":                 "asgaros forum",
		"zabbix:zabbix_server":                  "zabbix server",
		"smartbear:swagger_ui":                  "", // a phrase of another vendor
		"zerof:web_server":                      "",
		"redhat:enterprise_linux_for_real_time": "",
		"vendor:single":                         "", // a single word of another vendor
		"nocolon":                               "",
	} {
		got, ok := properName(cpe)
		if got != want || ok != (want != "") {
			t.Errorf("properName(%q) = %q, %v; want %q", cpe, got, ok, want)
		}
	}
}

// A name two products answer to is left out.
func TestAmbiguousNameIsLeftOut(t *testing.T) {
	if !ambiguous([]candidate{{"Foo", "a:foo", fromPack}, {"foo", "b:foo", fromIndex}}) {
		t.Error("two products of one name were not told apart")
	}
	if ambiguous([]candidate{{"Foo", "a:foo", fromPack}, {"foo", "a:foo", fromIndex}, {"Foo", "", fromPack}}) {
		t.Error("one product of several sources is ambiguous")
	}
}
