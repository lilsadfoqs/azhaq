// Package advisory matches a product and version azhaq already confirmed
// against public advisory records (the built-in index, and OSV JSON the user
// gives), and, only when asked, reads
// one benign signal a service already exposes to say how far that match
// is confirmed. It never sends a payload, never logs in, never changes
// state and never tries to trigger an issue: a version-range match is a
// labelled lead, never a proven, exploitable finding.
//
// Data sources: the index azhaq carries (index.go, built by hand with
// `go run ./scripts/advindex` from the CISA KEV catalogue and the NVD
// records, and embedded), and the OSV records of the user's
// -advisory-source, a file (works offline) or a URL asked once as a
// third-party source. The index is dated and the date is shown wherever
// it is used (plan, version, the summary's note), so an old one reads as
// old; azhaq fetches no record it was not given. This package itself does
// no I/O but reading the bytes it is given and, in Confirm, the one read
// its caller counted and scoped.
package advisory

import (
	"encoding/json"
	"fmt"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/productname"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Labels of a Part-1 match, as stored. LabelAffected is the stored name of a
// match the version put in range and nothing checked: users read it as
// WordVersionOnly (see Word), and scripts keep reading "affected".
const (
	LabelAffected    = "affected"
	LabelNotAffected = "not affected"
	LabelConditional = "conditional"
)

// The words a user reads for a match, as report -findings and hunt say them.
const (
	WordVersionOnly = "version-only"
	WordVersionRead = "version-read"
	// WordNamed labels an identification no advisory was matched with: the
	// product is named, with its version when one was read, and nothing more.
	WordNamed = "named"
)

// Word is the label of a match as a user reads it: the stored "affected" is
// "version-only" (the version is in range, nothing checked); a read that
// restated the version makes it "version-read", and one that left a
// precondition open "conditional". These are the labels of verify.AdvisoryResult.
func Word(label, confidence string) string {
	switch {
	case label == LabelNotAffected:
		return label
	case label == LabelConditional || confidence == Inferred:
		return LabelConditional
	case confidence == Observed:
		return WordVersionRead
	case label == LabelAffected:
		return WordVersionOnly
	}
	return label
}

// Confidence labels of a Part-2 read. Claimed is a range match only:
// nothing was read that settles it.
const (
	Observed = "observed"
	Inferred = "inferred"
	Claimed  = "claimed"
)

// Reference is one link of an advisory record.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Event is one boundary of an OSV range: introduced (inclusive), fixed
// (exclusive) or last_affected (inclusive), each with its version.
type Event struct {
	Introduced      string `json:"introduced,omitempty"`
	IntroducedAfter string `json:"azhaq_introduced_after,omitempty"` // exclusive: NVD's versionStartExcluding
	Fixed           string `json:"fixed,omitempty"`
	LastAffected    string `json:"last_affected,omitempty"`
}

// Range is one OSV affected range, in the advisory's own syntax.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Package names what an affected entry is about.
type Package struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

// Affected is one product's part of an advisory.
type Affected struct {
	Package  Package  `json:"package"`
	Ranges   []Range  `json:"ranges,omitempty"`
	Versions []string `json:"versions,omitempty"`
}

// Advisory is one public advisory record, the OSV fields azhaq reads.
// The two azhaq_ fields are an extension a dataset may carry beside the
// OSV fields (or under database_specific with the same names): the
// precondition a match alone cannot see, and the one documented read
// that can settle it. Both are read-only by construction (see Confirm).
type Advisory struct {
	ID           string            `json:"id"`
	Summary      string            `json:"summary,omitempty"`
	Aliases      []string          `json:"aliases,omitempty"`
	Affected     []Affected        `json:"affected"`
	References   []Reference       `json:"references,omitempty"`
	Precondition string            `json:"azhaq_precondition,omitempty"`
	ConfirmPath  string            `json:"azhaq_confirm_path,omitempty"`
	Specific     map[string]string `json:"database_specific,omitempty"`
	// Component is what the record's own CNA names as affected when it is not
	// the product the record was matched under (an index record only).
	Component string `json:"-"`
	// Needs are the protocols and features the record's own text says the
	// flaw needs (an index record only), each with the words it was read from.
	Needs []Need `json:"-"`
}

// Need is a precondition a record states in its own text: a short name
// ("HTTP/2", "mod_rewrite") and the clause of the record it was read from.
type Need struct {
	Name  string `json:"n"`
	Quote string `json:"t"`
}

// Text tells the need with its quote: needs HTTP/2: "the HTTP/2 protocol…".
func (n Need) Text() string { return `needs ` + n.Name + `: "` + n.Quote + `"` }

// NeedHTTP2 is the need azhaq can settle from a run's own observation of the
// listener (an answer that spoke HTTP/2); no other need has a measurement.
const NeedHTTP2 = "HTTP/2"

// URL is the advisory's own page: its first web reference, else the
// public OSV page for its id.
func (a Advisory) URL() string {
	for _, r := range a.References {
		if r.URL != "" && (r.Type == "WEB" || r.Type == "ADVISORY" || r.Type == "") {
			return r.URL
		}
	}
	if a.ID != "" {
		return "https://osv.dev/vulnerability/" + a.ID
	}
	return ""
}

func (a Advisory) precondition() string {
	if a.Precondition != "" {
		return a.Precondition
	}
	return a.Specific["azhaq_precondition"]
}

func (a Advisory) confirmPath() string {
	if a.ConfirmPath != "" {
		return a.ConfirmPath
	}
	return a.Specific["azhaq_confirm_path"]
}

// Load reads advisory records from OSV JSON bytes: one record, a list of
// them, a {"vulns": [...]} wrapper, or JSON lines (one record a line, as
// an OSV bulk file's per-record files read when joined). A record with
// no id or no affected entry, and a confirm path that is not one plain
// read of the service itself, are errors: a dataset azhaq cannot read
// exactly is not guessed at.
func Load(raw []byte) ([]Advisory, error) {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return nil, fmt.Errorf("the advisory source is empty")
	}
	var out []Advisory
	switch raw[0] {
	case '[':
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
	case '{':
		var wrap struct {
			Vulns []Advisory `json:"vulns"`
		}
		if err := json.Unmarshal(raw, &wrap); err == nil && len(wrap.Vulns) > 0 {
			out = wrap.Vulns
			break
		}
		var one Advisory
		if err := json.Unmarshal(raw, &one); err == nil {
			out = []Advisory{one}
			break
		}
		// JSON lines: one whole record a line. A pretty-printed record
		// was already taken whole above, so a line that does not read
		// as one record means the source is not OSV JSON azhaq reads.
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var rec Advisory
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				return nil, fmt.Errorf("the advisory source is not OSV JSON (a record, a list of records, or JSON lines)")
			}
			out = append(out, rec)
		}
	default:
		return nil, fmt.Errorf("the advisory source is not OSV JSON (a record, a list of records, or JSON lines)")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the advisory source holds no advisory records")
	}
	for _, a := range out {
		if a.ID == "" {
			return nil, fmt.Errorf("an advisory record has no id")
		}
		if len(a.Affected) == 0 {
			return nil, fmt.Errorf("advisory %s names no affected product", a.ID)
		}
		if p := a.confirmPath(); p != "" {
			if err := ValidConfirmPath(p); err != nil {
				return nil, fmt.Errorf("advisory %s: %v", a.ID, err)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ValidConfirmPath says p is one benign read: a path on the service
// itself, no scheme, host, query trick or parent step. The method is
// always GET; there is no way to name another.
func ValidConfirmPath(p string) error {
	switch {
	case !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//"):
		return fmt.Errorf("confirm path %q is not a path on the service (it must start with one /)", p)
	case strings.ContainsAny(p, "\\# "):
		return fmt.Errorf("confirm path %q holds a character a plain read does not send", p)
	case strings.Contains(p, ".."):
		return fmt.Errorf("confirm path %q steps outside the path it names", p)
	}
	return nil
}

// Service is one product and version azhaq already confirmed, with where
// it was seen. Origin is the web origin a confirmation reads, when the
// service is a web one; Banner is what it said first, when it said
// anything.
type Service struct {
	Host    string `json:"host"`
	IP      string `json:"ip,omitempty"`
	Port    int    `json:"port"`
	Proto   string `json:"proto,omitempty"`
	Service string `json:"service,omitempty"`
	Product string `json:"product"`
	Version string `json:"version"`
	Banner  string `json:"banner,omitempty"`
	TLS     bool   `json:"tls,omitempty"`
	Origin  string `json:"origin,omitempty"`
	// Names are the host strings whose own answer named this product and
	// version (a name, its address); the other names of the listener are not.
	Names []string `json:"names,omitempty"`
	// AlsoSeen are other versions of the product on the listener that the
	// one chosen does not refine: said, not dropped.
	AlsoSeen []string `json:"also_seen,omitempty"`
	// Source is what a page said to name the product, for a service a name's
	// root page names (page title, generator, header X-Powered-By, header
	// Server, technology); "" for any other.
	Source string `json:"source,omitempty"`
	// Template and NVD are, for a service a detection template named, its id and
	// the vendor:product it states; Templates the names of the templates that
	// named the same product under another name, as evidence on this row.
	Template  string   `json:"-"`
	NVD       string   `json:"-"`
	Templates []string `json:"-"`
	// H2 is how the run saw the listener speak HTTP/2 ("ALPN h2", "h2c
	// upgrade"), when a probe recorded it; "" says nothing: not seen, not asked.
	H2 string `json:"h2,omitempty"`
	// ObservedAt is when the answer that named it was received, and From the
	// URL it came from when it was a web answer (the proof of an identification).
	ObservedAt time.Time `json:"-"`
	From       string    `json:"-"`
}

// Target names the service for a summary line: host:port.
func (s Service) Target() string {
	host := s.Host
	if host == "" {
		host = s.IP
	}
	if s.Port > 0 {
		return fmt.Sprintf("%s:%d", host, s.Port)
	}
	return host
}

// Address is the IP address of the listener, when the run holds one: the
// scan's own, the one a web answer came from, or the host itself when it is
// an address. A name and its address are one listener.
func (s Service) Address() string {
	if a := normIP(s.IP); a != "" {
		return a
	}
	return normIP(s.Host)
}

// Listener is the key of the listener a service runs on: its address (else
// its host name) and port, and the protocol when it is not TCP.
func (s Service) Listener() string {
	return listenerKey(s.Address(), s.Host, s.Port, s.Proto)
}

func listenerKey(addr, host string, port int, proto string) string {
	h := addr
	if h == "" {
		h = strings.ToLower(host)
	}
	if port > 0 {
		h = fmt.Sprintf("%s:%d", h, port)
	}
	if proto == "udp" {
		h += "/udp"
	}
	return h
}

func normIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

// Lead is one labelled match of one service against one advisory. It is
// a lead, never a finding: Label says where the version seen sits in the
// advisory's range, and Confidence, when a confirmation ran, how far a
// benign read settled it.
type Lead struct {
	AdvisoryID        string   `json:"advisory_id"`
	URL               string   `json:"url"`
	Summary           string   `json:"summary,omitempty"`
	Target            string   `json:"target"`
	Host              string   `json:"host"`
	Port              int      `json:"port,omitempty"`
	Address           string   `json:"address,omitempty"`   // the listener's IP address, when the run holds it
	Names             []string `json:"names,omitempty"`     // the host strings whose own answer named this product and version
	Proto             string   `json:"proto,omitempty"`     // udp, when it is not TCP
	AlsoSeen          []string `json:"also_seen,omitempty"` // other versions of the product seen on the listener
	Service           string   `json:"service,omitempty"`
	Product           string   `json:"product"`
	VersionSeen       string   `json:"version_seen"`
	AffectedRange     string   `json:"affected_range"`
	FixedIn           *string  `json:"fixed_in,omitempty"`
	OpenPreconditions []string `json:"open_preconditions,omitempty"`
	Label             string   `json:"label"` // stored: affected (told as version-only), not affected or conditional
	Precondition      string   `json:"precondition,omitempty"`
	Needs             []string `json:"needs,omitempty"`     // the protocols and features the record's text states and the run did not settle
	Settled           string   `json:"settled,omitempty"`   // what the run observed that settles one of the record's needs
	Component         string   `json:"component,omitempty"` // what the record's own CNA names as affected, when it is not this product
	KEV               bool     `json:"kev,omitempty"`       // CISA lists the advisory as exploited in the wild
	CVSS              float64  `json:"cvss,omitempty"`      // the base score the record states
	Source            string   `json:"source,omitempty"`    // the built-in index (with its date), when the record came from it
	// CPE is the NVD vendor:product the record is of, said when the product's name is the name
	// of more than one; Candidates are the products that answer to a name that was ambiguous. When
	// no rule chose between them the label is product ambiguous, stored as conditional.
	CPE        string   `json:"cpe,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
	// A lead is one service: the fields above are those of its top advisory
	// (the exploited and best scored of those that apply), and these hold
	// the whole list, so nothing is lost by listing one line a service.
	Counts     map[string]int `json:"counts,omitempty"`          // advisories by label
	Advisories []Ref          `json:"advisories,omitempty"`      // all of them, the top first
	KEVCount   int            `json:"kev_count,omitempty"`       // of those that apply, how many CISA lists as exploited
	MaxCVSS    float64        `json:"max_cvss,omitempty"`        // the highest score among those that apply
	IndexLabel string         `json:"index_source,omitempty"`    // the built-in index, for the advisories that came from it
	Confidence string         `json:"confidence,omitempty"`      // observed, inferred or claimed, when confirmation ran
	Read       string         `json:"read,omitempty"`            // what the confirmation read, or why it read nothing
	Origin     string         `json:"origin,omitempty"`          // the web origin of the service, when it is a web one
	ConfirmReq string         `json:"confirm_request,omitempty"` // the exact request a confirmation sent or would send ("GET /version")
}

// WithoutList is the lead as a run's summary holds it: the top advisory and the
// counts by label, without the list of every advisory (the stored row, the map
// and `report -findings` keep it). A not-affected match is counted in Counts
// and never listed.
func (l Lead) WithoutList() Lead {
	l.Advisories = nil
	return l
}

// Line is the lead as one line of text output: the label, the product
// and version seen, the advisory and its source, and, when a
// confirmation ran, its confidence and what was read.
func (l Lead) Line() string {
	var s string
	if len(l.Advisories) > 1 {
		s = fmt.Sprintf("advisory: %s %s on %s: %s; top %s is %s (range %s) — %s", l.Product, l.VersionSeen, l.where(), l.CountsText(), l.AdvisoryID, Word(l.Label, l.Confidence), l.AffectedRange, l.URL)
	} else {
		s = fmt.Sprintf("advisory: %s %s on %s is %s (range %s) — %s %s", l.Product, l.VersionSeen, l.where(), Word(l.Label, l.Confidence), l.AffectedRange, l.AdvisoryID, l.URL)
	}
	if len(l.AlsoSeen) > 0 {
		s += "; also seen as " + strings.Join(l.AlsoSeen, ", ")
	}
	if l.CPE != "" {
		s += "; NVD product " + l.CPE
		if others := without(l.Candidates, l.CPE); len(others) > 0 && !strings.HasPrefix(l.Precondition, ProductAmbiguous) {
			s += " (the name also answers to " + strings.Join(others, ", ") + ")"
		}
	}
	if l.KEV {
		s += "; known exploited (CISA KEV)"
	}
	if l.CVSS > 0 {
		s += fmt.Sprintf("; CVSS %.1f", l.CVSS)
	}
	if l.Component != "" {
		s += fmt.Sprintf("; the record's own CNA names %s, not %s (ranked after the advisories that name it)", l.Component, l.Product)
	}
	switch {
	case l.Precondition != "":
		s += "; precondition: " + l.Precondition
	case l.Confidence == "" && len(l.Advisories) > 1 && l.Label != LabelNotAffected:
		s += "; range match only, no precondition checked"
	}
	if l.Settled != "" {
		s += "; settled: " + l.Settled
	}
	if l.Confidence != "" {
		s += "; confidence " + l.Confidence
	}
	if l.Read != "" {
		s += "; read: " + l.Read
	}
	return s + l.foldText()
}

func without(l []string, x string) []string {
	var out []string
	for _, s := range l {
		if s != x {
			out = append(out, s)
		}
	}
	return out
}

// foldText is the advisories after the top one, for a line: the next ones
// that apply, and the others counted by label ("; then CVE-B (conditional,
// CVSS 7.5) and 41 more: 30 version-only, 8 conditional, 3 not affected"). Empty
// when the lead has no other advisory that applies: the counts say the rest.
func (l Lead) foldText() string {
	top, more, rest := l.Fold(TopAdvisories)
	if len(top) < 2 {
		return ""
	}
	var next []string
	for _, r := range top[1:] {
		next = append(next, fmt.Sprintf("%s (%s)", r.ID, r.Tags()))
	}
	s := "; then " + strings.Join(next, ", ")
	if more > 0 {
		s += fmt.Sprintf(" and %d more: %s", more, rest)
	}
	return s
}

// where is the listener as a line names it: host:port, and the other
// host strings it was reached by ("app.test:80 (also 10.0.0.5)").
func (l Lead) where() string {
	var also []string
	for _, n := range l.Names {
		if !strings.EqualFold(n, l.Host) {
			also = append(also, n)
		}
	}
	if len(also) == 0 {
		return l.Target
	}
	return l.Target + " (also " + strings.Join(also, ", ") + ")"
}

// Listener is the key of the listener a lead is about: its address (else its
// host name) and port.
func (l Lead) Listener() string {
	return listenerKey(l.Address, l.Host, l.Port, l.Proto)
}

// ProductKey folds a product name for comparison: case, spaces, dashes
// and the usual spellings of the same product (Apache httpd, OpenSSH). The
// index stores its names by this key.
func ProductKey(s string) string { return productname.Key(s) }

// identity is the key a product is told apart by in a run's own rows: the
// name without its vendor prefix, so "Apache Tomcat" and "Tomcat" are one.
func identity(s string) string { return productname.Canon(s) }

// sameProduct says the advisory's package is the service's product, with or
// without the vendor prefix. A package name that is a path (an ecosystem's
// group/name) matches on its last part.
func sameProduct(pkg, product string) bool {
	if i := strings.LastIndex(pkg, "/"); i >= 0 {
		pkg = pkg[i+1:]
	}
	return productname.Same(pkg, product)
}

// state is where a version sits in one affected entry.
type state int

const (
	stateOut state = iota
	stateIn
	stateUncertain
)

// Match is every lead of the services against the advisories: one per
// service and advisory that names its product, labelled by where the
// version seen sits in the advisory's range. It sends nothing and reads
// nothing: a pure lookup over what azhaq already holds.
func Match(services []Service, advisories []Advisory) []Lead {
	var out []Lead
	for _, svc := range services {
		if svc.Product == "" || svc.Version == "" {
			continue
		}
		for _, adv := range advisories {
			for _, aff := range adv.Affected {
				if !sameProduct(aff.Package.Name, svc.Product) {
					continue
				}
				out = append(out, leadFor(svc, adv, aff))
			}
		}
	}
	sortLeads(out)
	return out
}

// leadFor labels one service against one affected entry of an advisory:
// where the version seen sits in the entry's range.
func leadFor(svc Service, adv Advisory, aff Affected) Lead {
	st, ranges, why, fixed := affectedDetails(aff, svc.Version)
	lead := Lead{
		AdvisoryID: adv.ID, URL: adv.URL(), Summary: adv.Summary,
		Target: svc.Target(), Host: firstNonEmpty(svc.Host, svc.IP), Port: svc.Port,
		Address: svc.Address(), Names: svc.Names, Proto: svc.Proto, AlsoSeen: svc.AlsoSeen,
		Service: svc.Service, Product: svc.Product, VersionSeen: svc.Version,
		AffectedRange: ranges, FixedIn: &fixed, Origin: svc.Origin, Component: adv.Component,
	}
	if p := adv.confirmPath(); p != "" {
		lead.ConfirmReq = "GET " + p
	} else if svc.Origin != "" {
		lead.ConfirmReq = "GET /"
	}
	open, settled := splitNeeds(adv.Needs, svc)
	switch {
	case st == stateUncertain:
		lead.Label = LabelConditional
		lead.Precondition = "the version seen could not be compared with the advisory's range: " + why
	case st == stateOut:
		lead.Label = LabelNotAffected
	case adv.precondition() != "" || len(open) > 0:
		lead.Label = LabelConditional
		lead.Precondition, lead.Needs = needsPrecondition(adv.precondition(), open)
	default:
		lead.Label = LabelAffected
	}
	if lead.Label != LabelNotAffected {
		lead.Settled = settled
		if st == stateUncertain {
			lead.OpenPreconditions = append(lead.OpenPreconditions, lead.Precondition)
		}
		if base := adv.precondition(); base != "" {
			lead.OpenPreconditions = append(lead.OpenPreconditions, base)
		}
		for _, need := range open {
			lead.OpenPreconditions = append(lead.OpenPreconditions, need.Text())
		}
		if len(lead.OpenPreconditions) == 0 && settled == "" {
			lead.OpenPreconditions = []string{"none stated in the record"}
		}
	}
	return lead
}

// splitNeeds sets the record's needs against what the run saw of the
// listener: the ones nothing settled stay open, and settled says in words
// which the observation answered. Only HTTP/2 has a measurement, and only a
// positive one: an answer that spoke it. A listener that was not asked, or
// that did not answer it, leaves the need open.
func splitNeeds(needs []Need, svc Service) (open []Need, settled string) {
	for _, n := range needs {
		if n.Name == NeedHTTP2 && svc.H2 != "" {
			settled = "HTTP/2 offered (" + svc.H2 + ")"
			continue
		}
		open = append(open, n)
	}
	return open, settled
}

// needsPrecondition is the precondition text of a lead: what the record's
// configuration gave (platform, edition, attack vector), then each open need
// with its quote, and the names of those needs.
func needsPrecondition(base string, open []Need) (text string, names []string) {
	var t []string
	if base != "" {
		t = append(t, base)
	}
	for _, n := range open {
		t = append(t, n.Text())
		names = append(names, n.Name)
	}
	return strings.Join(t, "; "), names
}

func labelRank(l string) int {
	switch l {
	case LabelAffected:
		return 0
	case LabelConditional:
		return 1
	}
	return 2
}

// sortLeads orders leads by target, then affected, conditional and not
// affected, the ones that name the product before those whose record names
// another (Lead.Component), the exploited ones and the higher scores first,
// then by advisory id.
func sortLeads(out []Lead) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if ri, rj := labelRank(out[i].Label), labelRank(out[j].Label); ri != rj {
			return ri < rj
		}
		if ci, cj := out[i].Component != "", out[j].Component != ""; ci != cj {
			return !ci
		}
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if out[i].CVSS != out[j].CVSS {
			return out[i].CVSS > out[j].CVSS
		}
		if out[i].AdvisoryID != out[j].AdvisoryID {
			return out[i].AdvisoryID < out[j].AdvisoryID
		}
		if out[i].VersionSeen != out[j].VersionSeen {
			return out[i].VersionSeen < out[j].VersionSeen
		}
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].AffectedRange < out[j].AffectedRange
	})
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// evalAffected is where version sits in one affected entry: its listed
// versions first, then its ranges. why says what was uncertain.
func evalAffected(aff Affected, version string) (state, string, string) {
	st, text, why, _ := affectedDetails(aff, version)
	return st, text, why
}

func affectedDetails(aff Affected, version string) (state, string, string, string) {
	listedMatch := ""
	for _, v := range aff.Versions {
		if sameVersion(v, version) {
			listedMatch = "version " + v + " listed as affected"
			break
		}
	}
	listed := versionsText(aff.Versions)
	if len(aff.Ranges) == 0 {
		if listedMatch != "" {
			return stateIn, listedMatch, "", ""
		}
		if len(aff.Versions) > 0 {
			return stateOut, listed, "", ""
		}
		return stateUncertain, "no range given", "the advisory gives neither a range nor a list of versions for this product", ""
	}
	var texts []string
	// What the record states, ranges first and then its listed versions.
	text := func() string {
		parts := append([]string(nil), texts...)
		if listed != "" {
			parts = append(parts, listed)
		}
		return strings.Join(parts, "; ")
	}
	uncertain := ""
	for _, r := range aff.Ranges {
		texts = append(texts, rangeText(r))
		if r.Type != "" && r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
			uncertain = "range type " + r.Type + " is not a version range azhaq compares"
			continue
		}
		st, why, fixed := evalRange(r, version)
		switch st {
		case stateIn:
			if listedMatch != "" {
				if fixed != "" {
					return stateIn, listedMatch, "", fixed
				}
				continue
			}
			return stateIn, text(), "", fixed
		case stateUncertain:
			uncertain = why
		}
	}
	if listedMatch != "" {
		return stateIn, listedMatch, "", ""
	}
	if uncertain != "" {
		return stateUncertain, text(), uncertain, ""
	}
	return stateOut, text(), "", ""
}

// sameVersion says two versions are the same release: equal by Compare
// (8.2p1 and 8.2-p1, 9.0.0.M1 and 9.0.0-m1), else equal as text.
func sameVersion(a, b string) bool {
	if c, ok := Compare(a, b); ok {
		return c == 0
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// versionsText names the versions an advisory lists as affected, one by
// one: "=2.4.49, =2.4.50", cut after eight.
func versionsText(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	shown := vs
	if len(vs) > 8 {
		shown = vs[:8]
	}
	parts := make([]string, len(shown))
	for i, v := range shown {
		parts[i] = "=" + v
	}
	s := strings.Join(parts, ", ")
	if len(vs) > 8 {
		s += fmt.Sprintf(" and %d more", len(vs)-8)
	}
	return s
}

// evalRange walks one range's events in order: the version is in from
// an introduced boundary until a fixed or last_affected one passes it.
func evalRange(r Range, version string) (state, string, string) {
	if len(r.Events) == 0 {
		return stateUncertain, "a range with no events", ""
	}
	in := false
	decided := false
	fixed, ended := "", false
	for _, ev := range r.Events {
		switch {
		case ev.Introduced != "":
			if ev.Introduced == "0" {
				in, decided = true, true
				continue
			}
			c, ok := Compare(version, ev.Introduced)
			if !ok {
				return stateUncertain, uncertainWhy(version, ev.Introduced), ""
			}
			if c >= 0 {
				in, decided = true, true
			} else if !decided {
				in = false
			}
		case ev.IntroducedAfter != "":
			c, ok := Compare(version, ev.IntroducedAfter)
			if !ok {
				return stateUncertain, uncertainWhy(version, ev.IntroducedAfter), ""
			}
			if c > 0 {
				in, decided = true, true
			} else if !decided {
				in = false
			}
		case ev.Fixed != "":
			c, ok := Compare(version, ev.Fixed)
			if !ok {
				return stateUncertain, uncertainWhy(version, ev.Fixed), ""
			}
			if in && !ended && c < 0 {
				fixed, ended = ev.Fixed, true
			}
			if c >= 0 {
				in = false
			}
			decided = true
		case ev.LastAffected != "":
			c, ok := Compare(version, ev.LastAffected)
			if !ok {
				return stateUncertain, uncertainWhy(version, ev.LastAffected), ""
			}
			if in && c <= 0 {
				ended = true
			}
			if c > 0 {
				in = false // past the last affected version; a version before the range stays out
			}
			decided = true
		}
	}
	if in {
		return stateIn, "", fixed
	}
	return stateOut, "", ""
}

func uncertainWhy(seen, bound string) string {
	return fmt.Sprintf("%q against the range boundary %q is not a comparison azhaq can make exactly (a version with no number, or a form outside semver and epoch-version-release)", seen, bound)
}

// rangeText is a range as a reader knows it: ">=1.0.0 <1.2.3",
// "<=2.0.0", "affected versions listed" for a range with no events.
func rangeText(r Range) string {
	var parts []string
	for _, ev := range r.Events {
		switch {
		case ev.Introduced != "" && ev.Introduced != "0":
			parts = append(parts, ">="+ev.Introduced)
		case ev.IntroducedAfter != "":
			parts = append(parts, ">"+ev.IntroducedAfter)
		case ev.Fixed != "":
			parts = append(parts, "<"+ev.Fixed)
		case ev.LastAffected != "":
			parts = append(parts, "<="+ev.LastAffected)
		}
	}
	if len(parts) == 0 {
		return "every version"
	}
	return strings.Join(parts, " ")
}

// HeaderProductVersion reads the product and version a Server header names:
// the whole name before the version ("Apache Traffic Server/9.1.0" is that
// product, not "Server"). A value that names no version reads as ProductVersion
// does.
func HeaderProductVersion(value string) (product, version string) {
	if name, v := productname.Token(value); name != "" && v != "" {
		return name, v
	}
	return ProductVersion(value)
}

// foreignVersion says a version a detection template stated is the version of
// the Server header's own product, not the template's: an answer from before
// templates checked the token they read ("Apache" 1.1 from "Apache-Coyote/1.1").
func foreignVersion(server, product, version string) bool {
	if version == "" || server == "" {
		return false
	}
	name, v := productname.Token(server)
	return name != "" && v == version && !productname.Names(server, product)
}

var versionInText = lazyre.New(`(?i)([A-Za-z][A-Za-z0-9 ._-]{0,40}?)[/ ]v?(\d[\w.:+~-]*)`)

// ProductVersion reads a product and version out of a line that names
// them, as a Server header or a version page does ("nginx/1.18.0",
// "OpenSSH 9.6p1"): the first name/number or name number pair.
func ProductVersion(line string) (product, version string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	if name, ver, ok := strings.Cut(line, "/"); ok {
		if fields := strings.Fields(name); len(fields) > 0 {
			name = fields[len(fields)-1]
		}
		ver = strings.Fields(ver + " ")[0]
		if name != "" && strings.ContainsAny(ver, "0123456789") {
			return name, strings.Trim(ver, "();,")
		}
	}
	if m := versionInText.FindStringSubmatch(line); m != nil {
		return strings.TrimSpace(m[1]), m[2]
	}
	return "", ""
}
