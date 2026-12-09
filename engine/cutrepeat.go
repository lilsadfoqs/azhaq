package engine

import (
	"encoding/json"
	"strconv"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/types"
)

// cutTextRE is the start of a cut read's error, in either form.
var cutTextRE = lazyre.New(`(?:closed after|cut at) (\d+(?: of \d+)?) bytes(?:, (?:twice|\d+ times))?`)

// repeatCut says in an error row of a cut read (it has `cut` and `received`)
// that the read was cut at the same length by the try before it: the server
// cuts it there every time, so the row says "cut at N of M bytes, twice"
// and keeps `cut_times`. A row of anything else is left as it is.
func (e *Engine) repeatCut(entityID, collector string, o *types.Observation) {
	if e == nil || e.Store == nil || o.Kind != "error" {
		return
	}
	var row map[string]any
	if json.Unmarshal(o.Payload, &row) != nil || row["cut"] != true {
		return
	}
	got, ok := row["received"].(float64)
	if !ok {
		return
	}
	want := float64(-1)
	if n, ok := row["length"].(float64); ok {
		want = n
	}
	url, _ := row["url"].(string)
	m, ok := e.Store.CutBefore(entityID, collector, url)
	if !ok || float64(m.Received) != got || float64(m.Length) != want {
		return
	}
	times := m.Times + 1
	if n, ok := row["cut_times"].(float64); ok {
		times = m.Times + int(n) // tries of its own that ended there too
	}
	word := "twice"
	if times > 2 {
		word = strconv.Itoa(times) + " times"
	}
	msg, _ := row["error"].(string)
	row["error"] = cutTextRE.ReplaceAllString(msg, "cut at $1 bytes, "+word)
	row["cut_times"] = times
	o.Payload, _ = json.Marshal(row)
}
