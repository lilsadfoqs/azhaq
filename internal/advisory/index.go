package advisory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/productname"
)

// The index is what azhaq carries so that a run can name the known
// issues of a product and version with no file from the user. It is
// built by hand, with network access, from public records (the CISA KEV
// catalogue and the NVD records with their CPE configurations) by
// `go run ./scripts/advindex`, and embedded here. Matching it is a
// lookup: it sends nothing.
//
// File format: gzip of JSON lines. The first line is IndexMeta; each
// next line is one product (its CPE vendor:product) with its records.

//go:embed index/index.json.gz
var embeddedIndex []byte

// IndexGenerator names the format and the generator that wrote an index.
const IndexGenerator = "advindex/1"

// IndexSource is one public source an index was built from.
type IndexSource struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Date string `json:"date"` // the day the source says it was made (YYYY-MM-DD)
	N    int    `json:"records,omitempty"`
}

// IndexMeta is the first line of an index: what it was built from, when,
// and how the product names azhaq reports find its products.
type IndexMeta struct {
	Generator string        `json:"generator"`
	Built     string        `json:"built"` // the day it was built (YYYY-MM-DD)
	Sources   []IndexSource `json:"sources"`
	Records   int           `json:"records"`  // distinct advisory ids
	Entries   int           `json:"entries"`  // (product, advisory) pairs
	Products  int           `json:"products"` // CPE vendor:product keys
	Scope     string        `json:"scope,omitempty"`
	// Ambiguous holds the names that more than one product answers to at their best tier (ProductKey
	// → vendor:product), each kept in Names with the one a better source reaches, else listed here
	// alone: a match for those is listed with the candidates, never dropped. Before Names,
	// which ReadIndexMeta stops at.
	Ambiguous map[string][]string `json:"ambiguous,omitempty"`
	Names     map[string][]string `json:"names"` // ProductKey of a name azhaq reports → CPE keys
}

// Label is the index as the plan and `azhaq version` name it.
func (m IndexMeta) Label() string {
	return fmt.Sprintf("advisory index %s (%d records)", m.Built, m.Records)
}

// IndexVuln is one advisory of one product. Ranges are "[1.0|2.0)" (a
// round bracket leaves the bound out, an empty bound is open); Versions
// are listed exactly.
type IndexVuln struct {
	ID       string   `json:"i"`
	CVSS     float64  `json:"s,omitempty"`
	KEV      bool     `json:"k,omitempty"`
	Plat     []string `json:"p,omitempty"` // with CondPlatform: what the record says it runs on or with (vendor:product), the first few
	Cond     int      `json:"c,omitempty"` // CondPlatform and CondEdition: what the version alone cannot settle
	Ranges   []string `json:"r,omitempty"`
	Versions []string `json:"v,omitempty"`
	Comp     []string `json:"n,omitempty"` // what the record's own CNA names as affected, when none of it is this product (the first two)
	AV       string   `json:"a,omitempty"` // AVLocal or AVPhysical: the record's CVSS attack vector, when it is not one the network reaches
	Needs    []Need   `json:"q,omitempty"` // the protocols and features the record's own text says the flaw needs, each with its quote
}

// IndexProduct is one product line of an index.
type IndexProduct struct {
	CPE   string      `json:"cpe"`
	Vulns []IndexVuln `json:"vulns"`
}

// WriteIndex writes meta and products as an index file: deterministic,
// products and records in order.
func WriteIndex(w io.Writer, meta IndexMeta, products []IndexProduct) error {
	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(zw)
	if err := enc.Encode(meta); err != nil {
		return err
	}
	sort.Slice(products, func(i, j int) bool { return products[i].CPE < products[j].CPE })
	for _, p := range products {
		sort.Slice(p.Vulns, func(i, j int) bool { return p.Vulns[i].ID < p.Vulns[j].ID })
		if err := enc.Encode(p); err != nil {
			return err
		}
	}
	return zw.Close()
}

// Index is a read index: its meta and, for each product, its records,
// decoded the first time a service names that product.
type Index struct {
	meta IndexMeta
	raw  map[string][]byte

	mu    sync.Mutex
	vulns map[string][]IndexVuln
}

// Meta is what the index was built from.
func (ix *Index) Meta() IndexMeta { return ix.meta }

func readLines(raw []byte, each func(line []byte) error) error {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer zr.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	br := bufio.NewReaderSize(zr, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if e := each(line); e != nil {
				return e
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// ReadIndex reads an index file. A line that is not a record of the
// format is an error: an index azhaq cannot read exactly is not guessed at.
func ReadIndex(raw []byte) (*Index, error) {
	ix := &Index{raw: map[string][]byte{}, vulns: map[string][]IndexVuln{}}
	first := true
	err := readLines(raw, func(line []byte) error {
		if first {
			first = false
			if err := json.Unmarshal(line, &ix.meta); err != nil {
				return fmt.Errorf("the index header: %w", err)
			}
			if ix.meta.Generator != IndexGenerator {
				return fmt.Errorf("the index was made by %q, azhaq reads %q", ix.meta.Generator, IndexGenerator)
			}
			return nil
		}
		var head struct {
			CPE string `json:"cpe"`
		}
		if err := json.Unmarshal(line, &head); err != nil || head.CPE == "" {
			return fmt.Errorf("an index line is not a product record")
		}
		ix.raw[head.CPE] = append([]byte(nil), line...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if first {
		return nil, fmt.Errorf("the index is empty")
	}
	return ix, nil
}

// ReadIndexMeta reads the header of an index only, which is cheap: it
// stops at the names map (the last key of the header, and most of its
// bytes), which no caller of this uses, so the line is never held whole.
func ReadIndexMeta(raw []byte) (IndexMeta, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return IndexMeta{}, err
	}
	defer zr.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	dec := json.NewDecoder(zr)
	if t, err := dec.Token(); err == io.EOF {
		return IndexMeta{}, fmt.Errorf("the index is empty")
	} else if err != nil || t != json.Delim('{') {
		return IndexMeta{}, fmt.Errorf("the index header: not an object")
	}
	var meta IndexMeta
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return IndexMeta{}, fmt.Errorf("the index header: %w", err)
		}
		key, _ := t.(string)
		var dst any
		switch key {
		case "generator":
			dst = &meta.Generator
		case "built":
			dst = &meta.Built
		case "sources":
			dst = &meta.Sources
		case "records":
			dst = &meta.Records
		case "entries":
			dst = &meta.Entries
		case "products":
			dst = &meta.Products
		case "scope":
			dst = &meta.Scope
		case "ambiguous":
			dst = &meta.Ambiguous
		case "names":
			return meta, nil
		default:
			dst = new(json.RawMessage)
		}
		if err := dec.Decode(dst); err != nil {
			return IndexMeta{}, fmt.Errorf("the index header: %w", err)
		}
	}
	return meta, nil
}

var (
	builtinOnce sync.Once
	builtin     *Index
	builtinErr  error

	overrideMu sync.Mutex
	override   *Index
)

// NewIndex is an index made of meta and products already in memory (what
// ReadIndex makes of a file), for tests and for a build.
func NewIndex(meta IndexMeta, products []IndexProduct) *Index {
	ix := &Index{meta: meta, raw: map[string][]byte{}, vulns: map[string][]IndexVuln{}}
	if ix.meta.Names == nil {
		ix.meta.Names = map[string][]string{}
	}
	for _, p := range products {
		ix.vulns[p.CPE] = p.Vulns
	}
	return ix
}

// SetBuiltin makes ix the built-in index until the returned function is
// called, for a test that needs its own records; the embedded index is
// what every other caller gets.
func SetBuiltin(ix *Index) (restore func()) {
	overrideMu.Lock()
	prev := override
	override = ix
	overrideMu.Unlock()
	return func() {
		overrideMu.Lock()
		override = prev
		overrideMu.Unlock()
	}
}

func overridden() *Index {
	overrideMu.Lock()
	defer overrideMu.Unlock()
	return override
}

// Builtin is the index embedded in the binary, read the first time it is
// asked for.
func Builtin() (*Index, error) {
	if ix := overridden(); ix != nil {
		return ix, nil
	}
	builtinOnce.Do(func() { builtin, builtinErr = ReadIndex(embeddedIndex) })
	return builtin, builtinErr
}

// BuiltinMeta is the header of the embedded index: its date and counts,
// with no need to read its records.
func BuiltinMeta() (IndexMeta, error) {
	if ix := overridden(); ix != nil {
		return ix.meta, nil
	}
	return ReadIndexMeta(embeddedIndex)
}

func (ix *Index) productVulns(cpe string) []IndexVuln {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if v, ok := ix.vulns[cpe]; ok {
		return v
	}
	var p IndexProduct
	if line, ok := ix.raw[cpe]; ok {
		_ = json.Unmarshal(line, &p) // the line was read as a record once; a bad one has no records
	}
	ix.vulns[cpe] = p.Vulns
	return p.Vulns
}

// CPEs are the products an index holds under a name azhaq reports: under the
// name as it is, else without its vendor prefix ("Apache Druid" is "druid").
func (ix *Index) CPEs(product string) []string {
	for _, k := range productname.Keys(product) {
		if c := ix.meta.Names[k]; len(c) > 0 {
			return c
		}
	}
	return nil
}

// Candidates are the products an index holds under a name azhaq reports when the name is
// ambiguous: more than one product answers to it and no rule told them apart. CPEs has none
// for such a name.
func (ix *Index) Candidates(product string) []string {
	for _, k := range productname.Keys(product) {
		if c := ix.meta.Ambiguous[k]; len(c) > 0 {
			return c
		}
	}
	return nil
}

// ProductAmbiguous is the label of a match whose product name two NVD products answer to. The
// match is stored as conditional, which every later stage already ranks and words as one, and
// its precondition starts with this label and lists the candidates.
const ProductAmbiguous = "product ambiguous"

func joinNonEmpty(sep, s string) string {
	if s == "" {
		return ""
	}
	return sep + s
}

func ambiguousText(product string, cpes []string, cpe string) string {
	return fmt.Sprintf("%s: %q is the name of more than one NVD product (%s) and nothing azhaq read tells them apart; this record is of %s", ProductAmbiguous, product, strings.Join(cpes, ", "), cpe)
}

// NVDURL is the NVD page of a CVE.
func NVDURL(id string) string { return "https://nvd.nist.gov/vuln/detail/" + id }

// What a record's configuration leaves open, as bits of IndexVuln.Cond.
const (
	CondPlatform = 1 // it also names a platform or component the product runs with
	CondEdition  = 2 // its ranges are for a named edition or target, or for several
)

// The attack vectors an index record carries: the flaw is not reachable
// over the network from the listener (CVSS AV:L, AV:P).
const (
	AVLocal    = "L"
	AVPhysical = "P"
)

const (
	condPlatformText = "the advisory's configuration also names a platform or component the product runs with (see the advisory): azhaq does not see it"
	condEditionText  = "the advisory gives its ranges for a named edition or target of the product, or for several (a long-term release line and the weekly one): the version seen does not say which the service is"
)

func condText(c int, plat []string, av string) string {
	var t []string
	switch av {
	case AVLocal:
		t = append(t, "needs local access: the record's CVSS attack vector is local (AV:L): by that score the network alone does not reach it")
	case AVPhysical:
		t = append(t, "needs physical access: the record's CVSS attack vector is physical (AV:P): by that score the network alone does not reach it")
	}
	if c&CondPlatform != 0 {
		if len(plat) > 0 {
			t = append(t, "the advisory's configuration also names what the product runs on or with ("+strings.Join(plat, ", ")+"): azhaq does not see whether the service does")
		} else {
			t = append(t, condPlatformText)
		}
	}
	if c&CondEdition != 0 {
		t = append(t, condEditionText)
	}
	return strings.Join(t, "; ")
}

// advisoryOf is an index record as an advisory of its product: the
// ranges and versions the record lists, as the OSV shape Match reads.
func advisoryOf(cpe string, v IndexVuln) (Advisory, Affected, error) {
	adv := Advisory{ID: v.ID, References: []Reference{{Type: "WEB", URL: NVDURL(v.ID)}}}
	if v.Cond != 0 || v.AV != "" {
		adv.Precondition = condText(v.Cond, v.Plat, v.AV)
	}
	adv.Component = strings.Join(v.Comp, ", ")
	adv.Needs = v.Needs
	aff := Affected{Package: Package{Name: cpe, Ecosystem: "cpe"}, Versions: v.Versions}
	for _, r := range v.Ranges {
		rng, err := ParseIndexRange(r)
		if err != nil {
			return adv, aff, fmt.Errorf("%s of %s: %w", v.ID, cpe, err)
		}
		aff.Ranges = append(aff.Ranges, rng)
	}
	return adv, aff, nil
}

// MatchIndex is every lead of the services against the index: one per
// service and record that names its product, labelled by where the
// version seen sits in the record's range, exactly as Match labels a
// user's records. It sends nothing. A service's product is found by
// ProductKey in the names the index holds.
func MatchIndex(services []Service, ix *Index) ([]Lead, error) {
	var out []Lead
	label := "azhaq " + ix.meta.Label()
	for _, svc := range services {
		if svc.Product == "" || svc.Version == "" {
			continue
		}
		// One lead for each advisory: a record under two names NVD has used
		// for the product (proftpd:proftpd and proftpd_project:proftpd) is one
		// lead, the one that says most.
		at := map[string]int{}
		cpes, all := ix.CPEs(svc.Product), ix.Candidates(svc.Product)
		ambiguous := len(cpes) == 0
		if ambiguous {
			cpes = all
		}
		for _, cpe := range cpes {
			for _, v := range ix.productVulns(cpe) {
				adv, aff, err := advisoryOf(cpe, v)
				if err != nil {
					return nil, err
				}
				lead := leadFor(svc, adv, aff)
				lead.KEV, lead.CVSS, lead.Source = v.KEV, v.CVSS, label
				if len(cpes) > 1 || len(all) > 0 {
					// Several products answer to the name: each lead says which one it is of.
					lead.CPE, lead.Candidates = cpe, all
				}
				if ambiguous && lead.Label != LabelNotAffected {
					lead.Label = LabelConditional
					lead.Precondition = ambiguousText(svc.Product, cpes, cpe) + joinNonEmpty("; ", lead.Precondition)
				}
				if i, dup := at[v.ID]; dup {
					if stronger(lead, out[i]) {
						out[i] = lead
					}
					continue
				}
				at[v.ID] = len(out)
				out = append(out, lead)
			}
		}
	}
	sortLeads(out)
	return out, nil
}

// Advisory is the index record id as the advisory of the product a
// service named, for a confirmation read that needs its range.
func (ix *Index) Advisory(product, id string) (Advisory, bool) {
	cpes := ix.CPEs(product)
	if len(cpes) == 0 {
		cpes = ix.Candidates(product)
	}
	for _, cpe := range cpes {
		for _, v := range ix.productVulns(cpe) {
			if v.ID == id {
				adv, aff, err := advisoryOf(product, v)
				if err != nil {
					return Advisory{}, false
				}
				adv.Affected = []Affected{aff}
				return adv, true
			}
		}
	}
	return Advisory{}, false
}

// MatchAll is every lead of the services against the user's records and,
// when ix is not nil, the index: the leads a reader is shown, and how many
// not-affected leads of the index were only counted (see Notable). The
// user's records keep every label, as they always did.
func MatchAll(services []Service, user []Advisory, ix *Index) (leads []Lead, quiet int, err error) {
	leads = Match(services, user)
	if ix != nil {
		il, err := MatchIndex(services, ix)
		if err != nil {
			return nil, 0, err
		}
		for _, l := range il {
			if Notable(l) {
				leads = append(leads, l)
			} else {
				quiet++
			}
		}
	}
	sortLeads(leads)
	return leads, quiet, nil
}

// Notable says a lead of the index is worth a line of its own: an
// affected or conditional one, or a not-affected one for an advisory CISA
// lists as exploited (so that a patched version of a well-known flaw says
// so). The other not-affected leads are only counted.
func Notable(l Lead) bool { return l.Label != LabelNotAffected || l.KEV }

// FormatIndexRange is the text of a range of the index.
func FormatIndexRange(start string, startIncl bool, end string, endIncl bool) string {
	open, closeB := "(", ")"
	if startIncl {
		open = "["
	}
	if endIncl {
		closeB = "]"
	}
	return open + start + "|" + end + closeB
}

// ParseIndexRange reads a range of the index back into an OSV range.
func ParseIndexRange(s string) (Range, error) {
	if len(s) < 3 || (s[0] != '[' && s[0] != '(') || (s[len(s)-1] != ']' && s[len(s)-1] != ')') {
		return Range{}, fmt.Errorf("range %q is not [a|b) or its forms", s)
	}
	lo, hi, ok := strings.Cut(s[1:len(s)-1], "|")
	if !ok {
		return Range{}, fmt.Errorf("range %q has no |", s)
	}
	var ev []Event
	switch {
	case lo == "":
		ev = append(ev, Event{Introduced: "0"})
	case s[0] == '[':
		ev = append(ev, Event{Introduced: lo})
	default:
		ev = append(ev, Event{IntroducedAfter: lo})
	}
	switch {
	case hi == "":
	case s[len(s)-1] == ']':
		ev = append(ev, Event{LastAffected: hi})
	default:
		ev = append(ev, Event{Fixed: hi})
	}
	return Range{Type: "ECOSYSTEM", Events: ev}, nil
}

// CPEProducts are the vendor:product of every product the index holds, sorted.
func (ix *Index) CPEProducts() []string {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	seen := map[string]bool{}
	for c := range ix.raw {
		seen[c] = true
	}
	for c := range ix.vulns {
		seen[c] = true
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
