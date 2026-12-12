package build

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"sort"
	"strings"

	awesomesearchqueries "github.com/projectdiscovery/awesome-search-queries"

	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/internal/productname"
	"github.com/lilsadfoqs/azhaq/internal/wappalyzer"
)

// The places a name azhaq reports comes from.
const (
	FromDetect     = "detection template"
	FromWappalyzer = "wappalyzer rule"
	FromCatalogue  = "-cpe catalogue"
	FromPortScan   = "port scan"
)

// Reported is a product name azhaq can report and where it comes from.
type Reported struct{ Name, From string }

// ReportedNames are the product names azhaq's detection templates (a template that
// names one product; the matcher names of the multi-product ones are plugin and
// theme slugs and icon names, not products), wappalyzer rules, -cpe catalogue
// and port scan report, read from the data the binary carries. detectPack is the
// path of internal/detect/templates.json.gz, which that package does not export.
func ReportedNames(detectPack string) ([]Reported, error) {
	var out []Reported
	f, err := os.Open(detectPack)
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
			out = append(out, Reported{u.Product, FromDetect})
		}
	}
	var w struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if err := json.Unmarshal([]byte(wappalyzer.GetRawFingerprints()), &w); err != nil {
		return nil, err
	}
	for name := range w.Apps {
		out = append(out, Reported{name, FromWappalyzer})
	}
	raw, err := awesomesearchqueries.GetQueries()
	if err != nil {
		return nil, err
	}
	var qs []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &qs); err != nil {
		return nil, err
	}
	for _, q := range qs {
		if q.Name != "" {
			out = append(out, Reported{q.Name, FromCatalogue})
		}
	}
	for _, n := range portscan.ProductNames() {
		out = append(out, Reported{n, FromPortScan})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].From < out[j].From
	})
	return out, nil
}

// ProductKeys are the folded names a vendor:product answers to: its product part, and
// the vendor and product together ("woocommerce_blocks" and "automattic woocommerce_blocks").
func ProductKeys(cpe string) []string {
	v, p, ok := strings.Cut(strings.ReplaceAll(cpe, `\`, ""), ":")
	if !ok {
		return nil
	}
	return []string{productname.Key(p), productname.Key(v + p)}
}

// Unreached is a reported name that folds to a product and that no line of the map
// reaches, with no reason in the map's header.
type Unreached struct {
	Reported
	Products []string // the vendor:product the name folds to
}

// UnreachedNames lists the names that fold to one of products (a name folds to the
// product part of a vendor:product, or to the vendor and product together), that reach
// returns false for, and that the header's reasons do not cover.
func UnreachedNames(reported []Reported, products []string, reach func(name string) bool, notes MapNotes) []Unreached {
	byKey := map[string][]string{}
	for _, c := range products {
		for _, k := range ProductKeys(c) {
			if k != "" {
				byKey[k] = append(byKey[k], c)
			}
		}
	}
	reasoned := map[string]bool{}
	for _, m := range []map[string]string{notes.LeftOut, notes.NoRecord} {
		for n := range m {
			reasoned[productname.Key(n)] = true
		}
	}
	var out []Unreached
	for _, r := range reported {
		if reach(r.Name) || reasoned[productname.Key(r.Name)] {
			continue
		}
		var folds []string
		for _, k := range productname.Keys(r.Name) {
			folds = append(folds, byKey[k]...)
		}
		if len(folds) > 0 {
			sort.Strings(folds)
			out = append(out, Unreached{r, folds})
		}
	}
	return out
}
