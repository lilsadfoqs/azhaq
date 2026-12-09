package engine_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// wide turns the domain into n hostnames.
type wide struct{ n int }

func (*wide) Name() string             { return "test-wide" }
func (*wide) Info() catalog.Info       { return catalog.Info{Kind: catalog.Passive} }
func (*wide) Inputs() []types.SeedType { return []types.SeedType{types.TypeDomain, types.TypeHostname} }
func (*wide) Outputs() []string        { return nil }
func (c *wide) Run(_ context.Context, seed types.Seed, _ func(types.Observation) error) (types.RunMeta, error) {
	var hints []types.Seed
	if seed.Type == types.TypeDomain {
		for i := 0; i < c.n; i++ {
			hints = append(hints, types.Seed{Type: types.TypeHostname, Keys: map[string]string{"fqdn": fmt.Sprintf("h%d.example.org", i)}})
		}
	}
	return types.RunMeta{Status: types.StatusOK, NextHints: hints}, nil
}

func capsRun(t *testing.T, st *store.Store, c catalog.Collector, b engine.Budgets) engine.Caps {
	t.Helper()
	cat := catalog.New()
	cat.MustRegister(c)
	eng := &engine.Engine{Cat: cat, Store: st}
	if err := eng.RunLocal(context.Background(), []types.Seed{{Type: types.TypeDomain, Keys: map[string]string{"domain": "example.org"}}}, b); err != nil {
		t.Fatal(err)
	}
	return eng.Caps()
}

func capsStore(t *testing.T, depth int) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.BeginRun("r", depth, 0); err != nil {
		t.Fatal(err)
	}
	return st
}

// A run has no cap on the tasks it starts unless -max-items says so: an
// estate of thousands of names is mapped in one run.
func TestDefaultBudgetsDoNotCapTheTasks(t *testing.T) {
	st := capsStore(t, 4)
	caps := capsRun(t, st, &wide{n: 3000}, engine.DefaultBudgets())
	if left := st.TasksLeft(); left != 0 || caps != (engine.Caps{}) {
		t.Errorf("%d tasks left after a run with no cap, caps %+v", left, caps)
	}
}

// -max-items holds for each run, as -max-requests does: a resume given the
// same cap starts that many more tasks, and a few resumes finish the run.
func TestMaxItemsHoldsForEachRun(t *testing.T) {
	st := capsStore(t, 4)
	b := engine.DefaultBudgets()
	b.MaxItems = 20
	caps := capsRun(t, st, &wide{n: 100}, b)
	if caps.ItemsLeft == 0 || st.TasksLeft() == 0 {
		t.Fatalf("a run capped at 20 tasks left %d, caps %+v", st.TasksLeft(), caps)
	}
	b.Resume = true
	for i := 0; st.TasksLeft() > 0; i++ {
		if i == 10 {
			t.Fatalf("%d tasks left after %d resumes at the same cap", st.TasksLeft(), i)
		}
		before := st.TasksDone()
		capsRun(t, st, &wide{n: 100}, b)
		if st.TasksDone() <= before {
			t.Fatalf("a resume at the same cap did no task: %d done before and after", before)
		}
	}
}

// What -depth left unasked is named, and a resume with a larger -depth asks it.
func TestResumeWithALargerDepthAsksWhatDepthLeft(t *testing.T) {
	st := capsStore(t, 2)
	b := engine.DefaultBudgets()
	b.MaxDepth = 2
	first := &tree{ran: map[string]int{}}
	caps := capsRun(t, st, first, b)
	if caps.DepthNames+caps.DepthURLs == 0 || caps.DepthURLs != 12 {
		t.Fatalf("caps %+v: the 12 URLs past -depth 2 are not counted", caps)
	}
	if len(first.ran) != 5 {
		t.Fatalf("ran %v", first.ran)
	}
	b.Resume, b.MaxDepth = true, 3
	second := &tree{ran: map[string]int{}}
	caps = capsRun(t, st, second, b)
	if len(second.ran) != 12 || caps.DepthURLs != 0 {
		t.Errorf("a resume at -depth 3 ran %d tasks (%v), caps %+v: want the 12 URLs asked", len(second.ran), second.ran, caps)
	}
}

// site is a web crawl of fixed pages: each URL hints the ones its page links.
type site struct {
	links map[string][]string
	// sweep makes the collector ask paths on its own at a page (as a -dirs
	// sweep does): an observation and a hint for each.
	sweep map[string][]string
	name  string
}

func (c *site) Name() string {
	if c.name != "" {
		return c.name
	}
	return "test-site"
}
func (*site) Info() catalog.Info       { return catalog.Info{Kind: catalog.Passive} }
func (*site) Inputs() []types.SeedType { return []types.SeedType{types.TypeURL} }
func (*site) Outputs() []string        { return nil }
func (c *site) Run(_ context.Context, seed types.Seed, emit func(types.Observation) error) (types.RunMeta, error) {
	var hints []types.Seed
	u := func(p string) types.Seed {
		return types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": "http://127.0.0.1:9" + p}}
	}
	for _, p := range c.links[strings.TrimPrefix(seed.Key(), "http://127.0.0.1:9")] {
		hints = append(hints, u(p))
	}
	for _, p := range c.sweep[strings.TrimPrefix(seed.Key(), "http://127.0.0.1:9")] {
		row := fmt.Sprintf(`{"url":"http://127.0.0.1:9%s","status":200}`, p)
		if err := emit(types.Observation{Collector: "azhaq-dirs", Source: seed.Key(), Kind: "url", Payload: []byte(row), ObservedAt: time.Now()}); err != nil {
			return types.RunMeta{}, err
		}
		hints = append(hints, u(p))
	}
	return types.RunMeta{Status: types.StatusOK, NextHints: hints}, nil
}

func siteRun(t *testing.T, c catalog.Collector, b engine.Budgets) (engine.Caps, []types.Seed) {
	t.Helper()
	st := capsStore(t, b.MaxDepth)
	cat := catalog.New()
	cat.MustRegister(c)
	eng := &engine.Engine{Cat: cat, Store: st}
	root := types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": "http://127.0.0.1:9/"}}
	if err := eng.RunLocal(context.Background(), []types.Seed{root}, b); err != nil {
		t.Fatal(err)
	}
	left, _ := st.LoadLeftover()
	return eng.Caps(), left
}

// A URL a sweep asked on its own is not left past -depth, in the count and in
// the work left: a larger -depth has nothing to ask of it. The sweep's
// collector is a test one named as -dirs, whose rows the map reads.
func TestDepthCountLeavesOutAURLASweepAsked(t *testing.T) {
	b := engine.DefaultBudgets()
	b.MaxDepth = 1
	c := &site{links: map[string][]string{"/": {"/admin", "/extra"}}, sweep: map[string][]string{"/": {"/admin"}}}
	caps, left := siteRun(t, c, b)
	if caps.DepthURLs != 1 || len(left) != 1 || left[0].Key() != "http://127.0.0.1:9/extra" {
		t.Errorf("caps %+v, left %v: want /extra only, /admin was asked by the sweep", caps, left)
	}
}

// -max-items and -depth both cap, and a sweep asked one URL past -depth: the
// depth count has the URL found past -depth that nothing asked, and ItemsLeft
// the tasks -max-items left; neither holds the other's.
func TestDepthCountAndItemsCapAreSeparate(t *testing.T) {
	b := engine.DefaultBudgets()
	b.MaxDepth = 2
	b.MaxItems, b.Parallel, b.Passive = 3, 1, true // the root, /a and /b run; /c waits (no reserve)
	c := &site{links: map[string][]string{
		"/":  {"/a", "/b", "/c"},
		"/a": {"/a/deep"},
		"/b": {"/b/deep"},
	}, sweep: map[string][]string{"/a": {"/a/deep"}}}
	caps, left := siteRun(t, c, b)
	if caps.DepthURLs != 1 || caps.ItemsLeft != 1 || len(left) != 2 {
		t.Errorf("caps %+v, left %v: want /b/deep past -depth and /c left by -max-items", caps, left)
	}
}
