package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

// maxLines caps what a check prints per kind of difference.
const maxLines = 100

// runCheck compiles src again and compares it with the files in dir. Its tag
// and commit are the ones dir/SOURCE.md names, so a release that is not the
// one committed shows up as a SOURCE.md difference too.
func runCheck(src, dir, tag, commit string) error {
	have := map[string][]byte{}
	for _, name := range outputs {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		have[name] = b
	}
	if tag == "" {
		tag = sourceField(have["SOURCE.md"], "Release tag")
	}
	if commit == "" {
		commit = sourceField(have["SOURCE.md"], "Commit")
	}
	want, _, err := generate(src, tag, commit)
	if err != nil {
		return err
	}
	var bad []string
	for _, name := range outputs {
		if bytes.Equal(have[name], want[name]) {
			continue
		}
		// The compressed bytes follow the Go release that built them; the
		// data inside is what a run has to reproduce.
		if a, b, ok := inflated(have[name], want[name]); ok && bytes.Equal(a, b) {
			fmt.Printf("%s: the data is the same byte for byte; its compressed bytes differ, as they do between Go releases\n", name)
			continue
		}
		bad = append(bad, name)
	}
	if len(bad) == 0 {
		fmt.Printf("%s is what detectgen compiles from %s (%s)\n", dir, commit, tag)
		return nil
	}
	fmt.Printf("%s differs from what detectgen compiles from %s (%s): %s\n", dir, commit, tag, strings.Join(bad, ", "))
	if slicesHas(bad, "templates.json.gz") {
		var a, b detect.Data
		if err := unpack(have["templates.json.gz"], &a); err != nil {
			return fmt.Errorf("committed templates.json.gz: %w", err)
		}
		if err := unpack(want["templates.json.gz"], &b); err != nil {
			return err
		}
		lines := diffData(&a, &b)
		for i, l := range lines {
			if i == maxLines {
				fmt.Printf("  and %d more\n", len(lines)-i)
				break
			}
			fmt.Println(" ", l)
		}
		if len(lines) == 0 {
			fmt.Println("  the units are the same; the JSON bytes differ (field order or spacing)")
		}
	}
	if slicesHas(bad, "SOURCE.md") {
		fmt.Println("  SOURCE.md differs:")
		for _, l := range lineDiff(string(have["SOURCE.md"]), string(want["SOURCE.md"])) {
			fmt.Println("   ", l)
		}
	}
	return fmt.Errorf("%d file(s) differ from the compiled release: regenerate with `go run ./scripts/detectgen -src DIR -out %s -tag %s -commit %s`",
		len(bad), dir, tag, commit)
}

// inflated is both files decompressed, when both are gzip.
func inflated(a, b []byte) (x, y []byte, ok bool) {
	read := func(gz []byte) ([]byte, bool) {
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			return nil, false
		}
		raw, err := io.ReadAll(zr)
		return raw, err == nil
	}
	x, okA := read(a)
	y, okB := read(b)
	return x, y, okA && okB
}

func slicesHas(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// sourceField reads "- Name: value" from SOURCE.md.
func sourceField(doc []byte, name string) string {
	prefix := "- " + name + ": "
	for _, l := range strings.Split(string(doc), "\n") {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(l, prefix))
		}
	}
	return ""
}

func unpack(gz []byte, d *detect.Data) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, d)
}

// diffData lists what differs between two compiled sets, by template id. A
// template with several units is told apart by the unit's place among its id's.
func diffData(have, want *detect.Data) []string {
	key := func(units []detect.Unit) (map[string]detect.Unit, []string) {
		seen := map[string]int{}
		m := map[string]detect.Unit{}
		var order []string
		for _, u := range units {
			seen[u.ID]++
			k := u.ID
			if seen[u.ID] > 1 {
				k = fmt.Sprintf("%s#%d", u.ID, seen[u.ID])
			}
			m[k] = u
			order = append(order, k)
		}
		return m, order
	}
	a, ao := key(have.Units)
	b, bo := key(want.Units)
	var out []string
	for _, k := range ao {
		y, ok := b[k]
		if !ok {
			out = append(out, k+": committed, not compiled from the release")
			continue
		}
		if x := a[k]; !reflect.DeepEqual(x, y) {
			out = append(out, k+": "+unitDiff(x, y))
		}
	}
	for _, k := range bo {
		if _, ok := a[k]; !ok {
			out = append(out, k+": compiled from the release, not committed")
		}
	}
	if have.Version != want.Version {
		out = append(out, fmt.Sprintf("version: committed %d, compiled %d", have.Version, want.Version))
	}
	if !reflect.DeepEqual(have.Skipped, want.Skipped) {
		var rs []string
		for r := range have.Skipped {
			if have.Skipped[r] != want.Skipped[r] {
				rs = append(rs, fmt.Sprintf("%s: committed %d, compiled %d", r, have.Skipped[r], want.Skipped[r]))
			}
		}
		for r := range want.Skipped {
			if _, ok := have.Skipped[r]; !ok {
				rs = append(rs, fmt.Sprintf("%s: committed 0, compiled %d", r, want.Skipped[r]))
			}
		}
		sort.Strings(rs)
		for _, r := range rs {
			out = append(out, "skipped "+r)
		}
	}
	return out
}

// unitDiff says which fields of two units differ; a product name is shown.
func unitDiff(a, b detect.Unit) string {
	var parts []string
	if a.Product != b.Product {
		parts = append(parts, fmt.Sprintf("product %q, compiled %q", a.Product, b.Product))
	}
	for _, f := range []struct {
		name string
		x, y any
	}{
		{"multi", a.Multi, b.Multi}, {"nvd", a.NVD, b.NVD}, {"paths", a.Paths, b.Paths},
		{"and", a.And, b.And}, {"matchers", a.Matchers, b.Matchers}, {"extractors", a.Extractors, b.Extractors},
		{"severity", a.Severity, b.Severity}, {"kind", a.Kind, b.Kind},
	} {
		if !reflect.DeepEqual(f.x, f.y) {
			parts = append(parts, f.name+" differ")
		}
	}
	return strings.Join(parts, "; ")
}

// lineDiff lists the lines only one of two texts has, the committed ones
// marked "-" and the compiled ones "+".
func lineDiff(have, want string) []string {
	count := map[string]int{}
	for _, l := range strings.Split(want, "\n") {
		count[l]++
	}
	var out []string
	for _, l := range strings.Split(have, "\n") {
		if count[l] > 0 {
			count[l]--
			continue
		}
		out = append(out, "- "+l)
	}
	for _, l := range strings.Split(want, "\n") {
		if count[l] > 0 {
			count[l]--
			out = append(out, "+ "+l)
		}
	}
	return out
}
