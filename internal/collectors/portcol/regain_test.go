package portcol

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/types"
)

func portsRow(row map[string]any, keep bool) types.Observation {
	raw, _ := json.Marshal(row)
	return types.Observation{Collector: Name, Kind: "ports", Payload: raw, ObservedAt: time.Now().UTC(), Keep: keep}
}

// The rows a scan writes are what a task run again in the same run goes on
// from: a stopped scan's partial row, a stopped block's, and the whole row
// that ends them; a checkpoint, written while the scan goes, is not.
func TestLearnReadsWhatAResumeWouldRead(t *testing.T) {
	c := New(nil, []int{80}, 0)
	c.WebCost = 8
	c.learn(portsRow(map[string]any{"host": "127.0.0.9", "ip": "127.0.0.9", "partial": true, "checkpoint": true, "asked_ports": "1-5", "open": []int{}}, true))
	if _, ok := c.priorOf("127.0.0.9"); ok {
		t.Fatal("a checkpoint was taken for a stopped scan")
	}
	c.learn(portsRow(map[string]any{"host": "127.0.0.9", "ip": "127.0.0.9", "partial": true, "asked_ports": "1-5,80", "open": []int{80}}, true))
	p, ok := c.priorOf("127.0.0.9")
	if !ok || len(p.Asked) != 6 {
		t.Fatalf("prior %+v, %v: want the 6 ports asked", p, ok)
	}
	c.learn(portsRow(map[string]any{"range": true, "prefix": "127.0.9.0/30", "stopped": true, "swept": "1-2", "open": []int{}}, true))
	if sw := c.sweptOf("127.0.9.0/30"); len(sw.Done) != 2 {
		t.Errorf("block swept %+v, want 2 addresses", sw)
	}
	if !c.Skip(types.Seed{Type: types.TypeIPAddress, Keys: map[string]string{"ip": "127.0.9.1", "from": "prefix"}}) {
		t.Error("an address the stopped block had finished is not skipped")
	}
	// The whole rows end both.
	c.learn(portsRow(map[string]any{"host": "127.0.0.9", "ip": "127.0.0.9", "scanned": 6, "open": []int{80}}, false))
	if _, ok := c.priorOf("127.0.0.9"); ok {
		t.Error("a whole scan left its prior")
	}
	c.learn(portsRow(map[string]any{"range": true, "prefix": "127.0.9.0/30", "addresses": 4, "open": []int{}}, false))
	if sw := c.sweptOf("127.0.9.0/30"); len(sw.Done) != 0 {
		t.Errorf("a whole block left its swept %+v", sw)
	}
}
