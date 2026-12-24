package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A Role is somebody who may use the target, and the headers that say who.
type Role struct {
	Name   string
	Client *Client

	at    *url.URL // where the session shows
	mine  [2]*Answer
	other [2]*Answer // what nobody gets there
	links map[string]bool
}

// Nobody is the name of who has no session.
const Nobody = "nobody"

// As is the same client for somebody else: they share the pace.
func (c *Client) As(h http.Header) *Client {
	all := c.Header.Clone()
	for k, v := range h {
		all[k] = v
	}
	return &Client{HTTP: c.HTTP, Header: all, Rate: c.Rate, pace: c.pace}
}

// reEnds are the addresses and names that end a session, reAlters those that
// may take something away when a link to them is only followed.
var (
	reEnds   = regexp.MustCompile(`(?i)(?:log|sign)[_-]?(?:out|off)|(?:end|kill|destroy|close|clear)[_-]?session|d[eé]connexion|abmeld|cerrar[_-]?sesi|dang[_-]?xuat`)
	reAlters = regexp.MustCompile(`(?i)(?:^|[/_.=?&-])(?:delete|remove|destroy|drop|erase|purge|uninstall|deactivate|disable|revoke|reset|truncate|wipe)(?:$|[/_.=?&A-Z-])`)
)

// keeps says whether an address may be asked by somebody with a session.
func keeps(u *url.URL) bool {
	at := u.Path + "?" + u.RawQuery
	return !reEnds.MatchString(at) && !reAlters.MatchString(at)
}

// shows looks where the session makes a difference: at the start.
func (p *Role) shows(ctx context.Context, nobody *Client, at *url.URL) bool {
	p.at = at
	p.mine = [2]*Answer{p.Client.Get(ctx, at), p.Client.Get(ctx, at)}
	p.other = [2]*Answer{nobody.Get(ctx, at), nobody.Get(ctx, at)}
	return !onePage(p.mine, p.other)
}

// onePage: two answers one got and two another got are the same page. What
// differs between the two of one of them does not count.
func onePage(a, b [2]*Answer) bool {
	if a[0].Status != b[0].Status || a[0].Location != b[0].Location && a[0].goes() != b[0].goes() {
		return false
	}
	return a[0].sum == b[0].sum || steady(a[0], a[1], b[0], b[1]) == 0 && a[0].bin == b[0].bin && (!a[0].bin || a[0].size == b[0].size)
}

// watch ends the run when the session does: from then on everything would be
// read as nobody.
func (r *Run) watch(ctx context.Context, p *Role) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.Watch):
		}
		if p.ended(ctx) {
			r.mu.Lock()
			r.over, r.Stopped = true, "the session of "+p.Name+" ended"
			r.cond.Broadcast()
			r.mu.Unlock()
			return
		}
	}
}

func (p *Role) ended(ctx context.Context) bool {
	now := [2]*Answer{p.Client.Get(ctx, p.at), p.Client.Get(ctx, p.at)}
	return now[0].Status != 0 && onePage(now, p.other) && !onePage(now, p.mine)
}

// Roles reads the target as each of them and as nobody, and compares what they
// get at every address that one of them was given. The first is read in full;
// the others only follow links. It gives the first run, and what went wrong
// with the sessions.
func Roles(ctx context.Context, base *Run, roles []*Role, start *url.URL) (first map[string]Tally, notes []string) {
	nobody := &Role{Name: Nobody, Client: base.Client}
	places := map[string]*url.URL{}
	for i, p := range append(roles, nobody) {
		r := &Run{Client: p.Client, Sink: base.Sink, Prints: base.Prints, Threads: base.Threads, In: base.In, Keep: p != nobody, Watch: 20 * time.Second}
		if i == 0 {
			r = base
			r.Client, r.Keep, r.Watch = p.Client, true, 20*time.Second
		}
		if p != nobody {
			if !p.shows(ctx, nobody.Client, start) {
				notes = append(notes, "the session of "+p.Name+" makes no difference at "+start.String()+": it cannot be told whether it holds")
			} else {
				r.role = p
			}
		}
		rules := r.Do(ctx, start)
		if i == 0 {
			first = rules
		}
		if r.role != nil && r.Stopped == "" && p.ended(ctx) {
			r.Stopped = "the session of " + p.Name + " ended"
		}
		if r.Stopped != "" {
			notes = append(notes, r.Stopped)
		}
		p.links = r.linked
		if n := r.alike[""]; n > 0 {
			notes = append(notes, strconv.Itoa(n)+" addresses that "+p.Name+" was given differ from others only in values and were not compared")
		}
		for k, u := range r.places {
			if places[k] == nil {
				places[k] = u
			}
		}
	}
	keys := make([]string, 0, len(places))
	for k := range places {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	next := make(chan string)
	done := make(chan bool)
	for range max(1, base.Threads) {
		go func() {
			for k := range next {
				compare(ctx, base.Sink, append(slices.Clone(roles), nobody), k, places[k])
			}
			done <- true
		}()
	}
	for _, k := range keys {
		if ctx.Err() != nil {
			notes = append(notes, "the time was over before every address was compared")
			break
		}
		next <- k
	}
	close(next)
	for range max(1, base.Threads) {
		<-done
	}
	return first, notes
}

const (
	// Of addresses that differ only in numbers this many are compared, and of
	// those that differ only in the values of a query so many. Both are choices.
	alikeNumbers = 3
	alikeValues  = 300
)

// place keeps an address for the comparison of roles. Its query counts: many
// applications have all of their pages at one path. The lock is held.
func (r *Run) place(u *url.URL, linked bool) {
	k := spot(u)
	if r.places[k] == nil {
		n, v := reNumber.ReplaceAllString(k, "N"), shape(u)
		if u.RawQuery != "" || n != k {
			if r.alike[n] >= alikeNumbers || r.alike[v] >= alikeValues {
				r.alike[""]++
				return
			}
			r.alike[n]++
			if v != n {
				r.alike[v]++
			}
		}
		r.places[k] = u
	}
	r.linked[k] = r.linked[k] || linked
}

// spot is a route with its query, without what is new for each session.
func spot(u *url.URL) string {
	q := u.Query()
	for k := range q {
		if reToken.MatchString(k) {
			delete(q, k)
		}
	}
	if len(q) == 0 {
		return Route(u)
	}
	return Route(u) + "?" + q.Encode()
}

var reToken = regexp.MustCompile(`(?i)csrf|xsrf|nonce|token|^_$`)

// refused: the answer keeps somebody out, by itself or by sending them to
// where one signs in.
func refused(a *Answer) bool {
	return a.Status == 401 || a.Status == 403 || a.Status == 404 || a.Status == 407 || a.Status/100 == 3 && reSignIn.MatchString(a.Location)
}

var reSignIn = regexp.MustCompile(`(?i)log[_-]?[io]n|sign[_-]?[io]n|auth|sso|account/session`)

// compare asks one address as everybody and writes who got what, when that
// differs or somebody got what only the pages of another lead to.
func compare(ctx context.Context, sink *Sink, all []*Role, key string, u *url.URL) {
	got := make([][2]*Answer, len(all))
	for i, p := range all {
		got[i] = [2]*Answer{p.Client.Get(ctx, u), p.Client.Get(ctx, u)}
		if got[i][0].Status == 0 || got[i][0].Status != got[i][1].Status {
			sink.Add(key, Fact{Kind: "access", URL: u.String(), Rule: "not the same twice"})
			return
		}
	}
	as, linked := map[string]string{}, []string{}
	var same [][]string // who got the same
	var heads []int
	given, kept := map[int]int{}, 0            // of those that got the same, how many were not kept out
	led, not := map[int]bool{}, map[int]bool{} // and whether the pages of one lead there, and those of one do not
	for i, p := range all {
		a := got[i][0]
		if as[p.Name] = strconv.Itoa(a.Status); a.Status/100 == 3 {
			as[p.Name] += " " + a.Location
		}
		if p.links[key] {
			linked = append(linked, p.Name)
		}
		at := slices.IndexFunc(heads, func(h int) bool { return onePage(got[h], got[i]) })
		if at < 0 {
			at, heads, same = len(heads), append(heads, i), append(same, nil)
		}
		same[at] = append(same[at], p.Name)
		if refused(a) {
			kept++
			continue
		}
		given[at]++
		led[at], not[at] = led[at] || p.links[key], not[at] || !p.links[key]
	}
	open := false
	for at := range given {
		open = open || led[at] && not[at]
	}
	public := slices.Contains(linked, Nobody)
	rule := ""
	switch {
	case open && !public:
		rule = "given without a link"
	case len(given) > 1:
		rule = "a page of one's own"
	case len(given) > 0 && kept > 0:
		rule = "refused to some"
	case len(given) == 0:
		rule = "kept from all"
	default:
		rule = "the same for all"
	}
	sink.Add(key, Fact{Kind: "access", URL: u.String(), As: as, Same: same, Linked: linked, Rule: rule, Check: "curl -ski '" + strings.ReplaceAll(u.String(), "'", "%27") + "'"})
}
