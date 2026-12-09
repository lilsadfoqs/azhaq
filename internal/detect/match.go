package detect

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/productname"
)

//go:embed templates.json.gz
var embedded []byte

// Response is the page a template is matched against.
type Response struct {
	Path   string // request path, "/" for the root
	Status int
	Header http.Header
	Body   []byte
}

// Hit is one template that matched.
type Hit struct {
	Product, Version, Template, Matcher, Extracted string
	// Many: the template names many products, this one by its matcher
	// (tech-detect, fingerprinthub): a library or a CDN as well as an app.
	Many bool
	// Icon: the hash of an image is all that matched. A lead to read of the
	// product itself, not a name the answer states.
	Icon bool
	// Severity and Kind are the template's own and the pack's (see MatchExposure).
	Severity, Kind string
	// NVD is the vendor:product the template states for its product ("" when it states none).
	NVD string
}

// Stats describes the loaded data.
type Stats struct {
	Compiled, Skipped int
	Reasons           map[string]int
}

var (
	loadOnce sync.Once
	engine   *index
	stats    Stats
	paths    []string
)

// Load decodes the embedded data once. Match and Paths call it as needed.
func Load() Stats {
	loadOnce.Do(func() {
		var d Data
		decode(&d)
		engine = build(&d)
		paths = engine.paths()
		release(&d)
		stats = Stats{Compiled: len(d.Units), Reasons: map[string]int{}}
		for r, n := range d.Skipped {
			stats.Reasons[r] = n
			stats.Skipped += n
		}
	})
	s := stats
	s.Reasons = make(map[string]int, len(stats.Reasons))
	for r, n := range stats.Reasons {
		s.Reasons[r] = n
	}
	return s
}

func decode(d *Data) {
	decodeData(embedded, d)
	// The compiled names were made before the check words were stripped;
	// naming them again is the same as regenerating the file.
	for i := range d.Units {
		d.Units[i].Product = Product(d.Units[i].Product)
	}
}

func decodeData(raw []byte, d *Data) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return
	}
	// The gzip trailer holds the size, so the text is read into one buffer
	// of that size, not a slice grown by doubling.
	buf := bytes.NewBuffer(make([]byte, 0, min(gzipSize(raw), 1<<28)+bytes.MinRead))
	if _, err := buf.ReadFrom(zr); err == nil {
		_ = json.Unmarshal(buf.Bytes(), d)
	}
}

// gzipSize is the length of the data b holds once unzipped (mod 2^32), or 0.
func gzipSize(b []byte) int {
	if len(b) < 4 {
		return 0
	}
	return int(binary.LittleEndian.Uint32(b[len(b)-4:]))
}

// release drops what only build reads (the paths and the prefilter needles,
// which the automata now hold), so that the units stay resident without them.
func release(d *Data) {
	for i := range d.Units {
		u := &d.Units[i]
		u.Paths = nil
		for j := range u.Matchers {
			u.Matchers[j].Lits = nil
		}
	}
}

// Paths lists the request paths of the compiled units other than "/".
func Paths() []string {
	Load()
	return append([]string(nil), paths...)
}

// Match returns every unit whose path list holds r.Path and whose matchers
// match, in template order.
func Match(r Response) []Hit {
	Load()
	return engine.match(r)
}

// index holds the compiled units grouped by request path.
type index struct {
	confirm map[string][]string // product key → the paths of its own templates, see ConfirmPaths
	// confirmKeys are those keys in template order, so that the paths come out in it too.
	confirmKeys []string
	groups      map[string]*group
	side        *side // the literal index of every group but the root's
	memo        scanMemo
}

// side is one literal index over the needles of all the groups but the
// root's, which are few (about 4,000 against 56,000): what a response holds
// of them is scanned once and shared by every path it answers, which a site
// that gives every path one page asks a thousand times.
type side struct {
	ac    *ac
	n     int
	cross int // 0, or the longest needle that could read across the header/body blank line
}

type sideBuilder struct {
	b     *acBuilder
	ids   map[string]int32
	cross int
}

func (sb *sideBuilder) add(lit string) int32 {
	id, ok := sb.ids[lit]
	if !ok {
		id = int32(len(sb.ids))
		sb.ids[lit] = id
		sb.b.add(lit, id)
		if strings.ContainsRune(lit, '\r') || strings.HasPrefix(lit, "\n") {
			sb.cross = max(sb.cross, len(lit))
		}
	}
	return id
}

// scanMemo remembers, for the last few large bodies, which side needles
// they hold and the values of the DSL calls that read the body alone
// (mmh3(base64_py(body))). A site that gives every path one page makes a
// thousand answers of one body, and the headers of each differ (Date, a
// request id): the key is the body alone.
type scanMemo struct {
	mu   sync.Mutex
	ent  [4]*memoEnt
	next int

	hit, miss atomic.Int64 // what the tests and benchmarks read
}

type memoEnt struct {
	body []byte // a copy: the caller's body is not held

	once sync.Once
	hits []uint64

	mu   sync.Mutex
	vals map[string]value
}

const (
	memoMin = 1 << 9 // smaller responses are scanned in less than a lookup costs
	memoMax = 1 << 20
	// memoVal is the longest value kept for a body: a hash, not an
	// intermediate that is as large as the page.
	memoVal = 128
)

// entry is the memo of body, made when there is none; nil for a body that
// is not worth one. Bodies of one page are told apart by their bytes, not
// by a hash of them: a hash costs more than the compare of the few that
// have its length.
func (m *scanMemo) entry(body []byte) *memoEnt {
	if len(body) < memoMin || len(body) > memoMax {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.ent {
		if e != nil && len(e.body) == len(body) && bytes.Equal(e.body, body) {
			m.hit.Add(1)
			return e
		}
	}
	m.miss.Add(1)
	e := &memoEnt{body: bytes.Clone(body)}
	m.ent[m.next] = e
	m.next = (m.next + 1) % len(m.ent)
	return e
}

// sideHits is the set of side needles that occur in the response text
// (headers, a blank line, body, lower-cased), as a bitset. The body is
// scanned once per distinct body; the headers, which are small, each time.
func (idx *index) sideHits(c *ctx) []uint64 {
	head, body := c.headers(), c.r.Body
	hits := idx.bodyHits(body)
	var own []uint64 // a copy of hits, made when the headers add to it
	set := func(n int32) {
		if hits[n>>6]>>(n&63)&1 != 0 {
			return
		}
		if own == nil {
			own = append([]uint64(nil), hits...)
			hits = own
		}
		own[n>>6] |= 1 << (n & 63)
	}
	if head != "" {
		idx.side.ac.scan(strings.ToLower(head), set)
	}
	// Scanned apart, headers and body lose a needle that reads across the
	// blank line between them (one holding a CR, or starting at an LF).
	if idx.side.cross > 0 {
		k := idx.side.cross - 1
		w := head[max(0, len(head)-k):] + "\r\n\r\n" + string(body[:min(len(body), k)])
		idx.side.ac.scan(strings.ToLower(w), set)
	}
	return hits
}

// bodyHits is the set of side needles in the lower-cased body, remembered
// for the last few large bodies. The result is shared: callers do not write it.
func (idx *index) bodyHits(body []byte) []uint64 {
	scan := func() []uint64 {
		hits := make([]uint64, (idx.side.n+63)/64)
		idx.side.ac.scan(strings.ToLower(string(body)), func(n int32) { hits[n>>6] |= 1 << (n & 63) })
		return hits
	}
	e := idx.memo.entry(body)
	if e == nil {
		idx.memo.miss.Add(1)
		return scan()
	}
	e.once.Do(func() { e.hits = scan() })
	return e.hits
}

// requestPath is what a template's path asks of the server: a fragment
// ("/#/login", a single-page app's route) is not sent, so it asks the root.
func requestPath(p string) string {
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	return p
}

// group is the units that share one request path, with one literal index
// over all their prefilterable matchers.
type group struct {
	units   []*gunit
	ac      *ac
	sideIDs []int32   // needle -> side needle id, for a group with no ac of its own
	groupOf [][]int32 // needle -> cover group ids
	gSize   []int32   // needles per cover group
	gCand   []int32   // cover group -> candidate id
	refs    []ref     // candidate id -> matcher
	pool    sync.Pool
}

// gunit is a unit as seen from one group.
type gunit struct {
	u    *cunit
	cand []int32 // matcher -> candidate id, or -1 when it is not indexed
	free []int32 // matchers evaluated every time
}

type ref struct{ unit, matcher int32 }

// cunit is a unit with its lazily compiled parts.
type cunit struct {
	spec *Unit
	ms   []*cmatcher
	xs   []*cextractor
	icon bool // iconUnit: a hash of the body is its only evidence
}

// cmatcher is small until it first runs (there are 68,000 of them): what
// it compiles to is held apart.
type cmatcher struct {
	spec *Matcher
	once sync.Once
	*mcomp
}

type mcomp struct {
	words []string
	res   []*regexp.Regexp
	exprs []*node
}

type cextractor struct {
	spec *Extractor
	once sync.Once
	res  []*regexp.Regexp
}

func build(d *Data) *index {
	idx := &index{groups: map[string]*group{}}
	byPath := map[string][]*cunit{}
	all := make([]*cunit, 0, len(d.Units))
	for i := range d.Units {
		u := &d.Units[i]
		cu := &cunit{spec: u, icon: iconUnit(u)}
		all = append(all, cu)
		for j := range u.Matchers {
			cu.ms = append(cu.ms, &cmatcher{spec: &u.Matchers[j]})
		}
		for j := range u.Extractors {
			cu.xs = append(cu.xs, &cextractor{spec: &u.Extractors[j]})
		}
		seen := map[string]bool{}
		for _, p := range u.Paths {
			if p = requestPath(p); !seen[p] {
				seen[p] = true
				byPath[p] = append(byPath[p], cu)
			}
		}
	}
	idx.confirm, idx.confirmKeys = confirmPaths(all)
	sb := &sideBuilder{b: newACBuilder(), ids: map[string]int32{}}
	for p, units := range byPath {
		if p == "/" {
			idx.groups[p] = buildGroup(units, nil)
		} else {
			idx.groups[p] = buildGroup(units, sb)
		}
	}
	if len(sb.ids) > 0 {
		idx.side = &side{ac: sb.b.build(), n: len(sb.ids), cross: sb.cross}
	}
	return idx
}

func buildGroup(units []*cunit, sb *sideBuilder) *group {
	g := &group{}
	needle := map[string]int32{}
	b := newACBuilder()
	if sb == nil { // the root's trie holds most of the needles
		n := 0
		for _, cu := range units {
			for _, cm := range cu.ms {
				for _, grp := range cm.spec.Lits {
					for _, lit := range grp {
						n += len(lit)
					}
				}
			}
		}
		b.reserve(n)
	}
	var needleGroups [][]int32
	for ui, cu := range units {
		gu := &gunit{u: cu}
		for mi, cm := range cu.ms {
			lits := cm.spec.Lits
			if len(lits) == 0 {
				gu.cand = append(gu.cand, -1)
				gu.free = append(gu.free, int32(mi))
				continue
			}
			cid := int32(len(g.refs))
			g.refs = append(g.refs, ref{unit: int32(ui), matcher: int32(mi)})
			gu.cand = append(gu.cand, cid)
			for _, grp := range lits {
				gid := int32(len(g.gSize))
				g.gSize = append(g.gSize, int32(len(grp)))
				g.gCand = append(g.gCand, cid)
				for _, lit := range grp {
					nid, ok := needle[lit]
					if !ok {
						nid = int32(len(needle))
						needle[lit] = nid
						if sb != nil {
							g.sideIDs = append(g.sideIDs, sb.add(lit))
						} else {
							b.add(lit, nid)
						}
						needleGroups = append(needleGroups, nil)
					}
					needleGroups[nid] = append(needleGroups[nid], gid)
				}
			}
		}
		g.units = append(g.units, gu)
	}
	if len(g.refs) > 0 {
		if sb == nil {
			g.ac = b.build()
		}
		g.groupOf = needleGroups
	}
	g.pool.New = func() any {
		return &scratch{
			seen: make([]bool, len(g.groupOf)),
			cnt:  make([]int32, len(g.gSize)),
			cand: make([]bool, len(g.refs)),
		}
	}
	return g
}

func (idx *index) paths() []string {
	var out []string
	for p := range idx.groups {
		if p != "/" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// scratch is per-call state, recycled so a match allocates little.
type scratch struct {
	seen   []bool
	seenL  []int32
	cnt    []int32
	cntL   []int32
	cand   []bool
	candL  []int32
	picked []pick
}

type pick struct{ unit, matcher int32 }

func (s *scratch) reset() {
	for _, n := range s.seenL {
		s.seen[n] = false
	}
	for _, n := range s.cntL {
		s.cnt[n] = 0
	}
	for _, c := range s.candL {
		s.cand[c] = false
	}
	s.seenL, s.cntL, s.candL, s.picked = s.seenL[:0], s.cntL[:0], s.candL[:0], s.picked[:0]
}

func (idx *index) match(r Response) []Hit {
	path := r.Path
	if path == "" {
		path = "/"
	}
	g := idx.groups[path]
	if g == nil {
		return nil
	}
	c := newCtx(r)
	c.shared = &idx.memo
	s := g.pool.Get().(*scratch)
	defer func() { s.reset(); g.pool.Put(s) }()

	visit := func(n int32) {
		if s.seen[n] {
			return
		}
		s.seen[n] = true
		s.seenL = append(s.seenL, n)
		for _, gid := range g.groupOf[n] {
			if s.cnt[gid] == 0 {
				s.cntL = append(s.cntL, gid)
			}
			s.cnt[gid]++
			if s.cnt[gid] == g.gSize[gid] {
				if cid := g.gCand[gid]; !s.cand[cid] {
					s.cand[cid] = true
					s.candL = append(s.candL, cid)
				}
			}
		}
	}
	switch {
	case g.ac != nil:
		g.ac.scan(strings.ToLower(c.response()), visit)
	case len(g.sideIDs) > 0:
		hits := idx.sideHits(c)
		for n, id := range g.sideIDs {
			if hits[id>>6]>>(id&63)&1 != 0 {
				visit(int32(n))
			}
		}
	}

	var hits []Hit
	type got struct {
		x     string
		token bool
	}
	extracted := map[int]got{}
	emit := func(ui int32, name string) {
		u := g.units[ui].u
		e, ok := extracted[int(ui)]
		if !ok {
			e.x, e.token = u.extract(c)
			extracted[int(ui)] = e
		}
		x := e.x
		prod, many := u.spec.Product, false
		if u.spec.Multi && name != "" {
			prod, many = Humanise(name), true
		}
		// A Server or X-Powered-By token names its own product: another
		// product's version is not this one's, and a template that only read
		// a word of the headers has not found its product in them.
		if e.token && !productname.Names(x, prod) {
			if u.headerOnly() {
				return
			}
			x = ""
		}
		hits = append(hits, Hit{
			Product: prod, Version: versionOf(x), Template: u.spec.ID,
			Matcher: name, Extracted: x, Many: many, Icon: u.icon,
			Severity: u.spec.Severity, Kind: u.spec.Kind,
		})
		if !many {
			hits[len(hits)-1].NVD = u.spec.NVD
		}
	}

	// Units are visited in order; matched matchers of or-units are gathered
	// first so hits come out sorted by unit and matcher.
	for ui, gu := range g.units {
		u := gu.u
		if u.spec.And {
			ok := true
			for mi := range u.ms {
				if id := gu.cand[mi]; id >= 0 && !s.cand[id] {
					ok = false
					break
				}
			}
			for mi := 0; ok && mi < len(u.ms); mi++ {
				ok = u.ms[mi].eval(c)
			}
			if ok {
				s.picked = append(s.picked, pick{int32(ui), -1})
			}
			continue
		}
		for _, mi := range gu.free {
			if u.ms[mi].eval(c) {
				s.picked = append(s.picked, pick{int32(ui), mi})
			}
		}
	}
	for _, cid := range s.candL {
		rf := g.refs[cid]
		u := g.units[rf.unit].u
		if !u.spec.And && u.ms[rf.matcher].eval(c) {
			s.picked = append(s.picked, pick{rf.unit, rf.matcher})
		}
	}
	sort.Slice(s.picked, func(i, j int) bool {
		a, b := s.picked[i], s.picked[j]
		if a.unit != b.unit {
			return a.unit < b.unit
		}
		return a.matcher < b.matcher
	})
	done := map[string]bool{}
	lastUnit := int32(-1)
	for _, p := range s.picked {
		u := g.units[p.unit].u
		if p.unit != lastUnit {
			lastUnit = p.unit
			done = map[string]bool{}
		}
		if p.matcher < 0 { // and-unit: one hit, named by its first named matcher
			name := ""
			for _, m := range u.ms {
				if m.spec.Name != "" {
					name = m.spec.Name
					break
				}
			}
			emit(p.unit, name)
			continue
		}
		name := u.ms[p.matcher].spec.Name
		key := name
		if !u.spec.Multi {
			key = "" // one hit per template unless names are products
		}
		if done[key] {
			continue
		}
		done[key] = true
		emit(p.unit, name)
	}
	return hits
}

var versionRe = lazyre.New(`\d+(?:\.\d+)+[0-9A-Za-z.\-_]*`)

func versionOf(extracted string) string { return versionRe.FindString(extracted) }

// ctx is one response with its derived strings built on first use.
type ctx struct {
	r    Response
	body *string
	hdr  *string
	resp *string
	low  map[string]string
	memo map[string]value

	shared *scanMemo // where the values that read the body alone are kept
	ent    *memoEnt
	entSet bool
}

func newCtx(r Response) *ctx { return &ctx{r: r} }

func (c *ctx) bodyStr() string {
	if c.body == nil {
		s := string(c.r.Body)
		c.body = &s
	}
	return *c.body
}

func (c *ctx) headers() string {
	if c.hdr == nil {
		s := headerText(c.r.Header)
		c.hdr = &s
	}
	return *c.hdr
}

func (c *ctx) response() string {
	if c.resp == nil {
		s := c.headers() + "\r\n\r\n" + c.bodyStr()
		c.resp = &s
	}
	return *c.resp
}

// part returns the text a matcher or extractor part reads.
func (c *ctx) part(p string) string {
	switch {
	case p == partBody:
		return c.bodyStr()
	case p == partHeaders:
		return c.headers()
	case p == partResponse:
		return c.response()
	case strings.HasPrefix(p, partHeader):
		return strings.Join(c.r.Header.Values(p[len(partHeader):]), ", ")
	}
	return ""
}

func (c *ctx) lower(p string) string {
	if s, ok := c.low[p]; ok {
		return s
	}
	if c.low == nil {
		c.low = map[string]string{}
	}
	s := strings.ToLower(c.part(p))
	c.low[p] = s
	return s
}

func (c *ctx) ident(name string) value {
	switch name {
	case "body":
		return vStr(c.bodyStr())
	case "header", "all_headers":
		return vStr(c.headers())
	case "status_code":
		return vNum(float64(c.r.Status))
	case "content_length":
		if v := c.r.Header.Get("Content-Length"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				return vNum(float64(n))
			}
		}
		return vNum(float64(len(c.r.Body)))
	}
	return vStr(strings.Join(c.r.Header.Values(dslIdents[name]), ", "))
}

// bodyEnt is the memo of this answer's body, or nil.
func (c *ctx) bodyEnt() *memoEnt {
	if !c.entSet {
		c.entSet = true
		if c.shared != nil {
			c.ent = c.shared.entry(c.r.Body)
		}
	}
	return c.ent
}

// bodyOnly says a memo key reads the body and no header.
func bodyOnly(key string) bool { return !strings.Contains(key, "header") }

func (c *ctx) memoGet(key string) (value, bool) {
	if v, ok := c.memo[key]; ok {
		return v, true
	}
	if bodyOnly(key) {
		if e := c.bodyEnt(); e != nil {
			e.mu.Lock()
			v, ok := e.vals[key]
			e.mu.Unlock()
			return v, ok
		}
	}
	return value{}, false
}

func (c *ctx) memoSet(key string, v value) {
	if bodyOnly(key) && len(v.s) <= memoVal {
		if e := c.bodyEnt(); e != nil {
			e.mu.Lock()
			if e.vals == nil {
				e.vals = map[string]value{}
			}
			e.vals[key] = v
			e.mu.Unlock()
			return
		}
	}
	if c.memo == nil {
		c.memo = map[string]value{}
	}
	c.memo[key] = v
}

func (m *cmatcher) compile() {
	s := m.spec
	m.mcomp = &mcomp{}
	switch s.Type {
	case "word":
		m.words = s.Vals
		if s.CI {
			m.words = make([]string, len(s.Vals))
			for i, w := range s.Vals {
				m.words[i] = strings.ToLower(w)
			}
		}
	case "regex":
		for _, v := range s.Vals {
			if re, err := regexp.Compile(regexSource(v, s.CI)); err == nil {
				m.res = append(m.res, re)
			} else {
				m.res = append(m.res, nil)
			}
		}
	case "dsl":
		for _, v := range s.Vals {
			n, _ := parseDSL(v)
			m.exprs = append(m.exprs, n)
		}
	}
}

func (m *cmatcher) eval(c *ctx) bool {
	m.once.Do(m.compile)
	s := m.spec
	var ok bool
	switch s.Type {
	case "status":
		for _, st := range s.Status {
			if st == c.r.Status {
				ok = true
				break
			}
		}
	case "word":
		text := c.part(s.Part)
		if s.CI {
			text = c.lower(s.Part)
		}
		ok = anyAll(len(m.words), s.And, func(i int) bool { return strings.Contains(text, m.words[i]) })
	case "regex":
		text := c.part(s.Part)
		ok = anyAll(len(m.res), s.And, func(i int) bool { return m.res[i] != nil && m.res[i].MatchString(text) })
	case "dsl":
		ok = anyAll(len(m.exprs), s.And, func(i int) bool { return m.exprs[i] != nil && evalNode(m.exprs[i], c).truthy() })
	}
	return ok != s.Neg
}

// anyAll folds n checks by a matcher's condition.
func anyAll(n int, and bool, check func(i int) bool) bool {
	for i := 0; i < n; i++ {
		if ok := check(i); ok != and {
			return ok
		}
	}
	return and && n > 0
}

// tokenHeaders are the headers whose value starts with a product token.
var tokenHeaders = map[string]bool{"server": true, "x-powered-by": true}

// headerOnly says every matcher of the unit reads the headers (or the status):
// the headers alone are its evidence.
func (u *cunit) headerOnly() bool {
	for _, m := range u.ms {
		s := m.spec
		if s.Type == "status" {
			continue
		}
		if (s.Type != "word" && s.Type != "regex") || (s.Part != partHeaders && !strings.HasPrefix(s.Part, partHeader)) {
			return false
		}
	}
	return true
}

// maxExtracted bounds the matches one regex gives. Nuclei gives all of them;
// a page repeats a banner, and only the first version-shaped one counts.
const maxExtracted = 16

// extract runs the unit's extractors and returns the first value that names a
// version (a copyright range such as 2005-2024 does not), else the first
// non-empty value, and whether it is the value of a header that holds a
// product token. A regex capture of only punctuation (a lone dot) is no value.
func (u *cunit) extract(c *ctx) (string, bool) {
	var first string
	var firstToken, have bool
	// pick reports true when v names a version, which ends the search.
	pick := func(v string, token bool) bool {
		if v == "" {
			return false
		}
		if !have {
			first, firstToken, have = v, token, true
		}
		return versionOf(v) != ""
	}
	for _, x := range u.xs {
		x.once.Do(x.compile)
		switch x.spec.Type {
		case "kval":
			for _, name := range x.spec.Vals {
				token := tokenHeaders[strings.ToLower(strings.ReplaceAll(name, "_", "-"))]
				if v := kval(c.r.Header, name); pick(v, token) {
					return v, token
				}
			}
		case "regex":
			text := c.part(x.spec.Part)
			for _, re := range x.res {
				if re == nil {
					continue
				}
				for _, sm := range re.FindAllStringSubmatch(text, maxExtracted) {
					if x.spec.Group < len(sm) && !punctOnly(sm[x.spec.Group]) && pick(sm[x.spec.Group], false) {
						return sm[x.spec.Group], false
					}
				}
			}
		}
	}
	return first, firstToken
}

// punctOnly reports a capture with no letter and no digit: a pattern such as
// [\d.|\d]+ can match a lone dot, which names neither a version nor a word.
func punctOnly(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

func (x *cextractor) compile() {
	if x.spec.Type != "regex" {
		return
	}
	for _, v := range x.spec.Vals {
		re, err := regexp.Compile(v)
		if err != nil {
			re = nil
		}
		x.res = append(x.res, re)
	}
}

// kval reads a header by a template's key: case-insensitive, "_" for "-".
func kval(h http.Header, key string) string {
	want := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
	for k, vs := range h {
		if strings.ToLower(k) == want && len(vs) > 0 {
			return strings.Join(vs, ", ")
		}
	}
	return ""
}
