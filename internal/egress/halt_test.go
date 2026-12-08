package egress

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// A Halt refuses every send as the kill file does, wakes what waits for the
// pace, and keeps its reason when a kill file appears later.
func TestHaltStopsSendsAndKeepsItsReason(t *testing.T) {
	Reset()
	defer Reset()
	kill := filepath.Join(t.TempDir(), "stop")
	defer SetKill(kill)()
	wake := Current().killWake()
	Halt("the ledger failed")
	select {
	case <-wake:
	case <-time.After(time.Second):
		t.Fatal("a Halt did not wake what waits for the pace")
	}
	if err := os.WriteFile(kill, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := Killed()
	var k *neterr.Killed
	if !errors.Is(err, neterr.ErrKilled) || !errors.As(err, &k) || k.Reason != "the ledger failed" || k.Switch() != "the ledger failed" {
		t.Fatalf("Killed() = %v", err)
	}
}
