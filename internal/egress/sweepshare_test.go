package egress

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// The sweep's requests stop at its share with ErrSweepShare, which is an
// ErrBudget; the requests of any other collector are not counted against it.
func TestSweepShareRefusesTheSweepPastItsShareOnly(t *testing.T) {
	srv, hits := counting(t)
	SetSweepShare(2)
	t.Cleanup(func() { SetSweepShare(-1) })
	ask := func(collector, purpose string) error {
		ctx := ledger.WithPurpose(ledger.WithCollector(context.Background(), collector), purpose)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		resp, err := TargetClient(TargetOptions{}).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	for i := range 2 {
		if err := ask("azhaq-paths", ledger.PurposePathChecks); err != nil {
			t.Fatalf("request %d of the share: %v", i+1, err)
		}
	}
	err := ask("azhaq-paths", ledger.PurposeExposure)
	if !errors.Is(err, neterr.ErrSweepShare) || !errors.Is(err, neterr.ErrBudget) {
		t.Fatalf("a request past the share: %v, want ErrSweepShare, which is an ErrBudget", err)
	}
	if err := ask("azhaq-http", ledger.PurposePages); err != nil {
		t.Fatalf("a request of another collector: %v", err)
	}
	if n := hits.Load(); n != 3 {
		t.Errorf("the server saw %d requests, want 2 of the sweep and 1 of the page", n)
	}
	limit, spent, sent, refused, on := SweepShare()
	if !on || limit != 2 || spent != 2 || sent[ledger.PurposePathChecks] != 2 || refused[ledger.PurposeExposure] != 1 {
		t.Errorf("share %d, spent %d, sent %v, refused %v, on %v", limit, spent, sent, refused, on)
	}
}

func TestSweepShareIsOffByDefault(t *testing.T) {
	SetSweepShare(-1)
	if _, _, _, _, on := SweepShare(); on {
		t.Fatal("a share is set by default")
	}
}
