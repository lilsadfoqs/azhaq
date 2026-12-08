package engine

import (
	"context"
	"testing"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/types"
)

type sweeper struct{}

func (sweeper) Name() string             { return "sweeper" }
func (sweeper) Inputs() []types.SeedType { return []types.SeedType{types.TypeIPAddress} }
func (sweeper) Outputs() []string        { return nil }
func (sweeper) Info() catalog.Info       { return catalog.Info{Kind: catalog.Active, Flag: "ports"} }
func (sweeper) Run(context.Context, types.Seed, func(types.Observation) error) (types.RunMeta, error) {
	return types.RunMeta{}, nil
}

// Only a sweep this process ran is run again: one lent to a worker never went
// through noteStarted, and the collector here has not learnt its rows.
func TestOnlyASweepRunHereIsRegained(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	cat := catalog.New()
	cat.MustRegister(sweeper{})
	s := &scheduler{e: &Engine{Cat: cat}}
	tk := task{col: "sweeper", seed: types.Seed{Type: types.TypeIPAddress, Keys: map[string]string{"ip": "127.0.0.1"}}}
	s.noteCapped(tk)
	if len(s.regain) != 0 {
		t.Fatal("a lent sweep was kept to be run again here")
	}
	s.noteStarted(tk)
	s.noteCapped(tk)
	if len(s.regain) != 1 {
		t.Fatalf("a sweep run here was not kept: %d", len(s.regain))
	}
}
