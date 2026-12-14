// Command titlenames builds internal/portscan/titlenames.tsv: the product
// names a front page's title is read as, taken from the data the binary
// carries (the detection pack and the advisory index). It reads no network.
//
//	go run ./scripts/titlenames          write the file
//	go run ./scripts/titlenames -check   fail when the file is not what the data gives
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// The sources a name comes from.
const (
	fromPack  = "detect"
	fromIndex = "advisory"
)

const header = "# The product names a front page's title is read as, built by `go run ./scripts/titlenames`\n" +
	"# from internal/detect/templates.json.gz and the advisory index. Do not edit.\n" +
	"# folded name, product as written, sources\n"

func main() {
	check := flag.Bool("check", false, "compare the file with what the data gives instead of writing it")
	out := flag.String("out", "internal/portscan/titlenames.tsv", "the names file")
	pack := flag.String("detect", "internal/detect/templates.json.gz", "the compiled detection templates")
	flag.Parse()
	want, err := build(*pack)
	if err != nil {
		fmt.Fprintln(os.Stderr, "titlenames:", err)
		os.Exit(1)
	}
	if *check {
		have, err := os.ReadFile(*out)
		if err != nil || !bytes.Equal(have, want) {
			fmt.Fprintf(os.Stderr, "titlenames: %s is not what the data gives; run go run ./scripts/titlenames\n", *out)
			os.Exit(1)
		}
		return
	}
	if err := os.WriteFile(*out, want, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "titlenames:", err)
		os.Exit(1)
	}
}

// candidate is a product one source says a folded name is.
type candidate struct {
	display, cpe, source string
}

// build reads the pack and the built-in index and returns the file.
func build(pack string) ([]byte, error) {
	byName := map[string][]candidate{}
	add := func(name, display, cpe, source string) {
		if len(name) < portscan.TitleNameMin {
			return
		}
		byName[name] = append(byName[name], candidate{display, cpe, source})
	}
	f, err := os.Open(pack)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // a read handle: nothing is lost if its close fails
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var d detect.Data
	if err := json.NewDecoder(zr).Decode(&d); err != nil {
		return nil, err
	}
	for _, u := range d.Units {
		if !u.Multi && u.Product != "" {
			add(portscan.TitleNameKey(u.Product), u.Product, strings.ToLower(u.NVD), fromPack)
		}
	}
	ix, err := advisory.Builtin()
	if err != nil {
		return nil, err
	}
	for _, cpe := range ix.CPEProducts() {
		if name, ok := properName(cpe); ok {
			add(portscan.TitleNameKey(name), name, cpe, fromIndex)
		}
	}
	var lines []string
	for name, cs := range byName {
		if ambiguous(cs) {
			continue
		}
		lines = append(lines, name+"\t"+display(cs)+"\t"+sources(cs))
	}
	sort.Strings(lines)
	return []byte(header + strings.Join(lines, "\n") + "\n"), nil
}

// properName says a CPE vendor:product names a product by a proper name, by
// the data's own shape: the vendor is the product (or the product and
// "_project"), or the product is two or more words that start with the vendor's
// name ("zabbix_server"). A common word or phrase another vendor owns
// ("web_server", "swagger_ui") is not.
func properName(cpe string) (string, bool) {
	vendor, product, ok := strings.Cut(strings.ReplaceAll(cpe, `\`, ""), ":")
	if !ok {
		return "", false
	}
	p, v := portscan.TitleNameKey(product), portscan.TitleNameKey(vendor)
	pk, vk := strings.ReplaceAll(p, " ", ""), strings.ReplaceAll(v, " ", "")
	named := vk == pk || vk == pk+"project"
	words := strings.Contains(p, " ") && vk != "" && strings.HasPrefix(pk, vk)
	if named || words {
		return p, true
	}
	return "", false
}

// ambiguous says two different products answer to the name.
func ambiguous(cs []candidate) bool {
	seen := ""
	for _, c := range cs {
		switch {
		case c.cpe == "":
		case seen == "":
			seen = c.cpe
		case seen != c.cpe:
			return true
		}
	}
	return false
}

// display is the product as the pack writes it, the commonest spelling first,
// else the name of the index.
func display(cs []candidate) string {
	count := map[string]int{}
	for _, c := range cs {
		if c.source == fromPack {
			count[c.display]++
		}
	}
	best := ""
	for d, n := range count {
		if best == "" || n > count[best] || n == count[best] && d < best {
			best = d
		}
	}
	if best != "" {
		return best
	}
	return cs[0].display
}

func sources(cs []candidate) string {
	var pack, index bool
	for _, c := range cs {
		pack = pack || c.source == fromPack
		index = index || c.source == fromIndex
	}
	switch {
	case pack && index:
		return fromPack + "," + fromIndex
	case pack:
		return fromPack
	}
	return fromIndex
}
