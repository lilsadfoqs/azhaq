package portcol

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/types"
)

// A task's first pass is counted from the moment the scheduler starts it, not
// from the moment its goroutine reaches the scan: a second pass of another task
// that woke in between would find no first pass left and spend a request cap
// first. Expect counts the task (the scheduler calls it where it starts one, so
// the count is there before anything else can look) and gives back a bind that
// puts the task's token in the context Run gets, so the token is the task's own
// and no other task's. The token is held only while the task runs work of its
// own: it is let go when the task's first pass ends, before it waits on another
// scan's claim, before it waits for the second pass, and when Run returns (the
// scheduler lets go too, whatever came of the task), so a task never waits for
// another while its count holds the others back.
type token struct {
	released sync.Once
	spent    atomic.Bool // released, or taken by a first pass
	c        *Collector
}

type tokenKey struct{}

func (t *token) release() {
	t.spent.Store(true)
	t.released.Do(func() { t.c.pass1.Add(-1) })
}

// Expect counts a task of seed that is about to run, until the release it
// returns (or the task itself, which takes the count) lets go of it. The task's
// Run reads the count from the context bind makes.
func (c *Collector) Expect(types.Seed) (bind func(context.Context) context.Context, release func()) {
	if !c.Escalate {
		return func(ctx context.Context) context.Context { return ctx }, func() {}
	}
	t := &token{c: c}
	c.pass1.Add(1)
	return func(ctx context.Context) context.Context { return context.WithValue(ctx, tokenKey{}, t) }, t.release
}

// letGo ends the task's hold on the count before it waits for anything.
func letGo(ctx context.Context) {
	if t, ok := ctx.Value(tokenKey{}).(*token); ok {
		t.release()
	}
}

// enterPass1 notes a scan that is asking its first pass; leave, which may be
// called any number of times, ends it. The first scan of a task that holds a
// token is already counted by it.
func (c *Collector) enterPass1(ctx context.Context) (leave func()) {
	if t, ok := ctx.Value(tokenKey{}).(*token); ok && t.spent.CompareAndSwap(false, true) {
		return t.release
	}
	c.pass1.Add(1)
	var once sync.Once
	return func() { once.Do(func() { c.pass1.Add(-1) }) }
}

// beforePass2 holds a second pass until every first pass the run has is
// asked: the tasks waiting for a worker (the engine gives theirs up to them
// meanwhile) and the scans still in their first pass. Under a request cap the
// ports of the default set are then asked on every address before any other
// port of one that answered.
func (c *Collector) beforePass2(ctx context.Context) {
	letGo(ctx)
	catalog.Idle(ctx, Name)
	for c.pass1.Load() > 0 && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
}
