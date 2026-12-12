package hunt

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// One service reached by its address and by a name that resolves to it, and
// answering both the same, is one row: the routes of the two hosts have the
// same address, port, path and status, and the answers carry the same body
// hash. The row names the other URLs that answered the same. A route whose
// answer was not read on both hosts is folded only when the hosts are one
// listener by their root pages (foldListeners), and the row says so.

// foldNames folds the URL routes that answered the same on every name of one
// address and port into the first of them (a route the target scope holds
// first, then by key).
func (h *hunter) foldNames() {
	if len(h.cands) < 2 {
		return
	}
	hashes := map[string]string{}
	for _, a := range proof.AnswersOf(h.in.Obs) {
		if a.Hash != "" {
			hashes[a.URL] = a.Hash
		}
	}
	groups := map[string][]*cand{}
	for _, c := range h.cands {
		if sig := h.answerSig(c, hashes); sig != "" {
			groups[sig] = append(groups[sig], c)
		}
	}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		sort.Slice(g, func(i, j int) bool {
			if (g[i].scope == "target") != (g[j].scope == "target") {
				return g[i].scope == "target"
			}
			return g[i].key < g[j].key
		})
		first := g[0]
		for _, c := range g[1:] {
			first.merge(c)
			delete(h.cands, c.typ+"\x00"+c.key)
		}
	}
}

// answerSig identifies what a URL route's answers are: the scheme, the
// address and port the host resolves to, the path and the status and body hash
// of every instance. "" when a host has no known address or an instance's
// answer was not read: such a route stands alone.
func (h *hunter) answerSig(c *cand, hashes map[string]string) string {
	if c.typ != "URL" || len(c.instances) == 0 {
		return ""
	}
	var parts []string
	head := ""
	for _, raw := range c.instances {
		at, part := instanceSig(raw, h.status[raw], hashes[raw], h.in.Addrs)
		if at == "" || (head != "" && head != at) {
			return ""
		}
		head = at
		parts = append(parts, part)
	}
	sort.Strings(parts)
	return head + "\x00" + strings.Join(parts, "\x00")
}

// AnswerSig is the signature of one URL's answer, by the rule the hunt rows
// fold by: the scheme, the address and port its host resolves to (addrs, by
// lower-case name), then the path, the status and the body hash. Two URLs with
// the same signature are one service answering the same under two names. ""
// when the host has no known address or the answer was not read (no status or
// no body hash): such a URL stands alone. Every command that lists one row for
// a service calls this, so they fold the same URLs.
func AnswerSig(raw string, status int, hash string, addrs map[string]string) string {
	at, part := instanceSig(raw, status, hash, addrs)
	if at == "" {
		return ""
	}
	return at + "\x00" + part
}

// instanceSig is the origin (scheme, address, port) and the answer (path,
// status, hash) of one URL, or "" for the origin when either is unknown.
func instanceSig(raw string, st int, hash string, addrs map[string]string) (at, part string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || hash == "" || st == 0 {
		return "", ""
	}
	addr := addrOf(u.Hostname(), addrs)
	if addr == "" {
		return "", ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if port == "" {
		return "", ""
	}
	return u.Scheme + "://" + addr + ":" + port, strings.TrimPrefix(raw, u.Scheme+"://"+u.Host) + "=" + strconv.Itoa(st) + "/" + hash
}

// addrOf is the one address a host name resolved to: the host itself when it
// is an address.
func addrOf(host string, addrs map[string]string) string {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	if a, err := netip.ParseAddr(addrs[host]); err == nil {
		return a.Unmap().String()
	}
	return ""
}

// mergeReasons gives c the signals o has and c does not.
func (c *cand) mergeReasons(o *cand) {
	for _, r := range o.reasons {
		if c.weights[r.Signal] == 0 || r.Signal == "cross-role" {
			if o.proved[r.Signal] {
				c.addProved(r.Signal, o.weights[r.Signal], r.Detail)
			} else {
				c.addW(r.Signal, o.weights[r.Signal], r.Detail)
			}
		}
	}
}

// merge folds o, a route of another name that answered the same, into c: what
// it shows that c does not, and where else the same answer came from.
func (c *cand) merge(o *cand) {
	c.mergeReasons(o)
	c.fresh = c.fresh || o.fresh
	c.also = append(c.also, o.instances...)
	c.also = append(c.also, o.also...)
}

// placeholder is a path segment that stands for a value, whatever it is named.
var placeholder = lazyre.New(`\{[^{}/]*\}`)

// better orders the rows of one fold: one with every answer read first, then
// one the server answered for itself, then a route the target scope holds,
// then by key. The first keeps the others.
func (h *hunter) better(g []*cand, signed map[*cand]bool) {
	sort.Slice(g, func(i, j int) bool {
		a, b := g[i], g[j]
		if signed[a] != signed[b] {
			return signed[a]
		}
		if an, bn := a.namedOnly(), b.namedOnly(); an != bn {
			return !an
		}
		if (a.scope == "target") != (b.scope == "target") {
			return a.scope == "target"
		}
		return a.key < b.key
	})
}

// namedOnly says only a script names the route: no instance answered for itself.
func (c *cand) namedOnly() bool { return c.named > 0 && c.named == len(c.instances) }

// foldSpellings folds the routes of one host whose paths differ only in the
// name of a placeholder (/users/{id} and /users/{userId}): one route, written
// twice by the sources that name it. A literal segment is never a placeholder,
// so /users/me stays a row of its own.
func (h *hunter) foldSpellings() {
	groups := map[string][]*cand{}
	for _, c := range h.cands {
		if c.typ != "URL" || !strings.Contains(c.key, "{") {
			continue
		}
		path, query, _ := strings.Cut(c.key, "?")
		k := placeholder.ReplaceAllString(path, "{}") + "?" + query
		groups[k] = append(groups[k], c)
	}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		h.better(g, nil)
		first := g[0]
		for _, c := range g[1:] {
			first.absorb(c)
			delete(h.cands, c.typ+"\x00"+c.key)
		}
	}
}

// absorb folds o, the same route under another spelling, into c: its
// instances are c's, and the row says how else the route is written.
func (c *cand) absorb(o *cand) {
	c.mergeReasons(o)
	c.fresh = c.fresh || o.fresh
	c.instances = append(c.instances, o.instances...)
	c.named += o.named
	c.prefixed += o.prefixed
	if c.prefixWhy == "" {
		c.prefixWhy = o.prefixWhy
	}
	if c.namedGET == 0 {
		c.namedGET = o.namedGET
	}
	c.also = append(c.also, o.also...)
	c.alsoHere = append(c.alsoHere, o.alsoHere...)
	c.spelled = append(append(c.spelled, o.key), o.spelled...)
}

// foldListeners folds a route listed under several names of one listener: the
// names resolve to one address and port and their root pages answered the
// same, so they are one site. Only a route nothing shows to differ is folded:
// one whose answer was not read under every name (a script or an API
// description names it, or one name alone was asked). Two answers that were
// read and differ stay two rows, and foldNames has joined the equal ones.
func (h *hunter) foldListeners() {
	if len(h.cands) < 2 {
		return
	}
	hashes := map[string]string{}
	roots := map[string]string{} // origin → what its root page answered, at its address and port
	for _, a := range proof.AnswersOf(h.in.Obs) {
		if a.Hash == "" {
			continue
		}
		hashes[a.URL] = a.Hash
		u, err := url.Parse(a.URL)
		if err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			continue
		}
		origin := strings.ToLower(u.Scheme + "://" + u.Host)
		if sig := AnswerSig(origin+"/", a.Status, a.Hash, h.in.Addrs); sig != "" {
			roots[origin] = sig
		}
	}
	groups := map[string][]*cand{}
	signed := map[*cand]bool{}
	for _, c := range h.cands {
		if c.typ != "URL" {
			continue
		}
		origin, rest := splitOrigin(c.key)
		site := roots[strings.ToLower(origin)]
		if site == "" {
			continue
		}
		signed[c] = h.answerSig(c, hashes) != ""
		groups[site+"\x00"+rest] = append(groups[site+"\x00"+rest], c)
	}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		h.better(g, signed)
		first := g[0]
		for _, c := range g[1:] {
			if signed[c] {
				continue // its answers were read and are not the first's: another row
			}
			first.join(c)
			delete(h.cands, c.typ+"\x00"+c.key)
		}
	}
}

// splitOrigin cuts a route's key into its origin (scheme://host[:port]) and
// the rest; "" for the origin when the key is no absolute URL.
func splitOrigin(key string) (origin, rest string) {
	i := strings.Index(key, "://")
	if i < 0 {
		return "", key
	}
	if j := strings.IndexAny(key[i+3:], "/?#"); j >= 0 {
		return key[:i+3+j], key[i+3+j:]
	}
	return key, ""
}

// join folds o, the same route under another name of c's listener, into c.
func (c *cand) join(o *cand) {
	c.mergeReasons(o)
	c.fresh = c.fresh || o.fresh
	c.alsoHere = append(append(c.alsoHere, o.instances...), o.alsoHere...)
	c.also = append(c.also, o.also...)
	c.spelled = append(c.spelled, o.spelled...)
}

// JoinedNote says what the folds took out of rows, for the summary: the URLs
// of a route listed under another name of its listener, and the other
// spellings of a route's placeholders. "" when they joined nothing.
func JoinedNote(rows []Row) string {
	here, spelled := 0, 0
	for _, r := range rows {
		here += r.joinedHere
		spelled += len(r.AlsoWritten)
	}
	if here+spelled == 0 {
		return ""
	}
	return fmt.Sprintf("one row for a route listed more than once: %d under another name of the same listener (also_at), %d written with another placeholder name (also_written)", here, spelled)
}
