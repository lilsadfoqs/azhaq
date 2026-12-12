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

// secretsLeftOutRuns is secretsLeftOut for a view of several runs: a script
// that more than one run read is counted once, by the newest run that read it.
func secretsLeftOutRuns(g *graphView) string {
	if len(g.parts) < 2 {
		return secretsLeftOut(g.obs)
	}
	var left webextract.Left
	seen := map[string]bool{} // the scripts a newer run already counted
	for i := len(g.parts) - 1; i >= 0; i-- {
		here := map[string]bool{}
		for _, o := range g.parts[i].obs {
			if o.Collector != jscol.Name || o.Kind != "note" || seen[o.EntityID] {
				continue
			}
			var p struct {
				Left webextract.Left `json:"secrets_left_out"`
			}
			if json.Unmarshal(o.Payload, &p) == nil {
				left.Add(p.Left)
				here[o.EntityID] = true
			}
		}
		for id := range here {
			seen[id] = true
		}
	}
	return left.Line()
}
