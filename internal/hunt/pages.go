package hunt

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/types"
)

// A page that describes or lets a reader try an API shows no flaw by itself:
// it is a lead until a control request shows an effect. `hunt` and `report
// -findings` read the same two predicates here.

// What a viewer page's lead says would prove it.
const (
	swaggerCheck = "GET a route its description lists that needs no parameter, with no credential: a finding when it answers 2xx with data (the description's own record, api-description)"
	graphqlCheck = "POST a query for a root field it lists, with no credential: a finding when the answer holds data (azhaq roles asks with each session)"
	// DescriptionCheck is what an API description's lead says would prove it.
	DescriptionCheck = "GET a route it lists that needs no parameter, with no credential: a finding when it answers 2xx with data (the run asks them; none answered so)"
)

// ViewerPage says a path verdict is of a page that only views an API's
// description: Swagger UI or a GraphQL IDE.
func ViewerPage(v proof.Verdict) bool {
	return v.Kind == "exposed-panel" && (v.What == "Swagger UI" || v.What == "a GraphQL IDE")
}

// Verdicts are proof.Judge's, except that a viewer page whose title shows it
// is a lead: the title shows a page, not an effect.
func Verdicts(answers []proof.Answer) map[string]proof.Verdict {
	out := proof.Judge(answers)
	for u, v := range out {
		if v.Tier != proof.TierFinding || !ViewerPage(v) {
			continue
		}
		check := swaggerCheck
		if v.What == "a GraphQL IDE" {
			check = graphqlCheck
		}
		out[u] = proof.Verdict{URL: v.URL, Tier: proof.TierLead, Kind: v.Kind, What: v.What, Severity: v.Severity, Status: v.Status,
			Reason: "its title shows a " + v.What + " page, which holds no data of the service", Check: check}
	}
	return out
}

// APIEffect is what a control request showed of an API description: a route
// it lists answered the run's plain GET, with no credential, with data.
type APIEffect struct {
	Description string // the description's URL
	Endpoint    string // the first route (by URL) that answered so
	Count       int    // routes of the description that answered so
	Status      int
	ContentType string
	Keys        []string
	Items       *int
	Secured     bool // the description asks for credentials on the route
	At          time.Time
	Collector   string
}

// APIEffects are the descriptions of a workspace with an effect, by URL. The
// routes are the ones the run asked for the description (a GET that needs no
// parameter): nothing is asked again here.
func APIEffects(obs []types.StoredObservation) map[string]APIEffect {
	type op struct {
		Method string `json:"method"`
		Auth   bool   `json:"auth"`
	}
	type route struct {
		desc    string
		secured bool
	}
	routes := map[string]route{} // endpoint URL → the description that lists it for GET
	for _, o := range obs {
		if o.Collector != "azhaq-openapi" || o.Kind != "url" {
			continue
		}
		var p struct {
			URL string `json:"url"`
			Ops []op   `json:"ops"`
		}
		if json.Unmarshal(o.Payload, &p) != nil || p.URL == "" {
			continue
		}
		for _, x := range p.Ops {
			if x.Method == "GET" {
				u, err := normalize.URL(p.URL)
				if err != nil {
					break
				}
				r := routes[u]
				if r.desc == "" {
					r.desc = o.Source
				}
				r.secured = r.secured || x.Auth
				routes[u] = r
				break
			}
		}
	}
	if len(routes) == 0 {
		return nil
	}
	out := map[string]APIEffect{}
	for _, o := range obs {
		if o.Collector != "azhaq-http" {
			continue
		}
		row, err := httprow.ParseRow(o.Payload)
		if err != nil || row.URL == "" || !holdsData(row) {
			continue
		}
		u, err := normalize.URL(row.URL)
		if err != nil {
			continue
		}
		r, ok := routes[u]
		if !ok {
			continue
		}
		e, seen := out[r.desc]
		e.Description = r.desc
		e.Count++
		if !seen || u < e.Endpoint {
			e.Endpoint, e.Status, e.ContentType, e.Keys, e.Items = u, row.Status, row.ContentType, row.JSONKeys, row.JSONItems
			e.Secured, e.At, e.Collector = r.secured, o.ObservedAt, o.Collector
		}
		out[r.desc] = e
	}
	return out
}

// holdsData says a stored answer is a 2xx that no credential was sent for, not a
// catch-all, whose body is JSON with a field or an item in it.
func holdsData(r httprow.Row) bool {
	if r.Status < 200 || r.Status > 299 || r.Auth != "" || r.Catchall || r.PrefixCatchall != nil || r.Truncated {
		return false
	}
	if !strings.Contains(strings.ToLower(r.ContentType), "json") || len(r.JSONKeys) == 0 {
		return false
	}
	if r.JSONItems != nil && *r.JSONItems == 0 {
		return false
	}
	return !(len(r.JSONKeys) == 1 && r.JSONKeys[0] == "[]")
}
