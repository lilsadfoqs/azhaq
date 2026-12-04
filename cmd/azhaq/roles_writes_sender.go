package main

import (
	"fmt"
	"net/http"
	"strings"
)

// A replayed write is sent with the sender's session: an API that writes the
// caller's own object whatever the path names changes the sender's data, and
// the owner's object stays as it was. The sender's object is read before and
// after, so the row says whose object changed.

// writeEffect is a measured change of one role's object by a replayed write.
type writeEffect struct {
	Of     string   `json:"of"`               // the role whose object changed
	URL    string   `json:"url"`              // where it was read
	Field  string   `json:"field,omitempty"`  // the field the write sets, when one shows the change
	Before []string `json:"before,omitempty"` // that field before the write (omitted for a secret)
	After  []string `json:"after,omitempty"`  // and after it
	Gone   bool     `json:"gone,omitempty"`   // a DELETE: the object no longer answers
}

// senderView is a sender's own object before its write.
type senderView struct {
	role   role
	url    string
	before answer
	ok     bool
	why    string // when not ok: why the effect on the sender's object is not measured
}

// senderBefore reads, before a write is sent, the object the sender owns:
// its own object on the route, a read step of the user filled with it, or the
// object the owner's was read at when the sender's own run read that too (a
// route such as /me) and answered it differently from the owner. Nothing is
// read before the write for the last, whose answer the run holds already.
func senderBefore(w writeReq, r role, vu string, steps []verifyWrite, who map[string]identity, answers map[string]map[string]answer, latest map[string]answer, read func(role, string) (answer, bool)) senderView {
	v := senderView{role: r}
	if r.anonymous() {
		v.why = r.name + " has no session, so no object of its own"
		return v
	}
	if w.ownRead != nil {
		from := vu
		if from == "" {
			from = w.url
		}
		v.url = w.ownRead(r.name, from)
	}
	if v.url == "" {
		if l := stepLandings(steps, r, who); len(l) > 0 {
			v.url = l[0]
		}
	}
	if v.url == "" && vu != "" {
		// The same URL answering each session its own object: what the caller
		// asks for is the caller's. The owner's object read by the sender
		// (a cross read) answers alike, and is not the sender's.
		ours, theirs := answers[r.name][vu], answers[w.owner][vu]
		if len(ours.held) > 0 && reads(ours) && reads(theirs) && ours.Hash != theirs.Hash {
			v.url = vu
		}
	}
	if v.url == "" {
		v.why = "no object of " + r.name + "'s own is known on the route"
		return v
	}
	if !v.ok {
		v.before, v.ok = resolveBefore(r, v.url, answers, latest, read)
		if !v.ok {
			v.why = "the read of " + pathOf(v.url) + " got no answer, or the request budget was spent"
			return v
		}
	}
	if !fieldsVisible(w, v.before) {
		v.ok, v.why = false, fmt.Sprintf("%s shows no %s, the field the write sets", pathOf(v.url), strings.Join(setFields(w), "/"))
	}
	return v
}

// senderEffect says whether the sender's object, read again after its write,
// changed the way the write asks, and how.
func senderEffect(w writeReq, v senderView, after answer) *writeEffect {
	if !v.ok {
		return nil
	}
	e := &writeEffect{Of: v.role.name, URL: v.url}
	if w.method == http.MethodDelete {
		if reads(after) {
			return nil
		}
		e.Gone = true
		return e
	}
	if !reads(after) || !provesCross(w, v.before, after) {
		return nil
	}
	fields := setFields(w)
	if w.empty {
		fields = nil
	}
	for _, f := range fields {
		n := norm(f)
		b, a := v.before.vals[n], after.vals[n]
		if len(a) == 0 || strings.Join(a, "\x00") == strings.Join(b, "\x00") {
			continue
		}
		e.Field = f
		if sensitiveField(f) == "" {
			e.Before, e.After = b, a
		}
		break
	}
	return e
}

// describe is the effect as a row says it.
func (e writeEffect) describe() string {
	s := fmt.Sprintf("%s's own object, read at %s", e.Of, pathOf(e.URL))
	switch {
	case e.Gone:
		return s + ", no longer answers"
	case e.Field == "":
		return s + ", changed to match the write"
	case e.Before == nil && e.After == nil:
		return s + fmt.Sprintf(", changed in %s (a secret: the values are not kept)", e.Field)
	}
	return s + fmt.Sprintf(", %s: %s -> %s", e.Field, quoted(e.Before), quoted(e.After))
}

func quoted(vs []string) string {
	if len(vs) == 0 {
		return "(absent)"
	}
	return `"` + strings.Join(vs, `", "`) + `"`
}

// noteEffects puts the measured changes on a write row. A row whose owner's
// object is unchanged then says the write changed the sender's own object.
func noteEffects(row *roleRow, effects []writeEffect) {
	if len(effects) == 0 {
		return
	}
	row.Effects = effects
	row.LandedOn = "sender"
	var parts []string
	for _, e := range effects {
		row.LandedBy = append(row.LandedBy, e.Of)
		parts = append(parts, e.describe())
	}
	text := "the write changed " + strings.Join(parts, "; ") + "; it is not restored"
	row.Evidence = strings.TrimPrefix(row.Evidence+"; "+text, "; ")
	if row.Verdict == verdictWriteNoChange {
		row.Verdict = verdictWriteSender
		row.Readers = row.LandedBy
		row.OwnerBy += "; " + row.Owner + "'s own object did not change: the route writes the caller's"
	}
}
