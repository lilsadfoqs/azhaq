package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/types"
)

// exposureRecords are the findings of the exposure pack: a file the sweep
// asked whose answer holds its template's own words or patterns. Each is
// labelled with the template's id and name; its excerpt is the masked one the
// sweep stored, never the raw body.
func exposureRecords(obs []types.StoredObservation, command string) []findingRecord {
	var out []findingRecord
	seen := map[string]bool{}
	for _, o := range obs {
		if o.Collector != pathscol.Name || o.Kind != pathscol.ExposureKind {
			continue
		}
		var p struct {
			URL         string    `json:"url"`
			Status      int       `json:"status"`
			Template    string    `json:"template"`
			Name        string    `json:"name"`
			Severity    string    `json:"severity"`
			Kind        string    `json:"exposure"`
			ContentType string    `json:"content_type"`
			Excerpt     string    `json:"excerpt"`
			AskedAt     time.Time `json:"asked_at"`
			// What a path that cannot exist got, which this answer differs from.
			AnswerControl *fetch.Control `json:"answer_control"`
		}
		if json.Unmarshal(o.Payload, &p) != nil || p.URL == "" || p.Template == "" || seen[p.URL+"\x00"+p.Template] {
			continue
		}
		seen[p.URL+"\x00"+p.Template] = true
		sev := p.Severity
		if sev == "" || sev == "unknown" {
			sev = "info"
		}
		at := p.AskedAt
		if at.IsZero() {
			at = o.ObservedAt
		}
		host, port := hostPort(p.URL)
		pr := &proof.Proof{ObservedAt: stamp(at), Method: "GET", Target: p.URL, Status: p.Status, ContentType: p.ContentType,
			Excerpt: p.Excerpt, ExcerptPart: "body", How: pathscol.Name, Reproduce: proof.Curl("GET", p.URL)}
		if pr.Excerpt == "" {
			pr.Excerpt = "(empty)"
		}
		pr.Control = proof.Against(p.AnswerControl, p.Status, "the words of template "+p.Template)
		out = append(out, findingRecord{Tier: proof.TierFinding, Kind: "exposed-file", Label: provedIf(pr), Severity: sev, Host: host, Port: port, URL: p.URL,
			Template: p.Template, Request: "GET " + p.URL, Collector: pathscol.Name, Command: command, Proof: pr,
			Evidence: fmt.Sprintf("HTTP %d %s, %s (template %s, %s): %s", p.Status, strings.TrimSpace(p.ContentType), p.Name, p.Template, p.Kind, p.Excerpt)})
	}
	return out
}
