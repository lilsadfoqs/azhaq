package main

import (
	"encoding/json"

	"github.com/lilsadfoqs/azhaq/internal/collectors/jscol"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

// secretsLeftOut sums the generic-secret candidates the scripts of a run held
// and the rule left out (placeholders, parser words, short or plain values),
// as the line hunt prints; "" when none were.
func secretsLeftOut(obs []types.StoredObservation) string {
	var left webextract.Left
	for _, o := range obs {
		if o.Collector != jscol.Name || o.Kind != "note" {
			continue
		}
		var p struct {
			Left webextract.Left `json:"secrets_left_out"`
		}
		if json.Unmarshal(o.Payload, &p) == nil {
			left.Add(p.Left)
		}
	}
	return left.Line()
}
