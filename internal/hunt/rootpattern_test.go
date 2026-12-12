package hunt

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/types"
)

type rootMatch struct {
	Template string `json:"template"`
	Name     string `json:"name"`
	Severity string `json:"severity,omitempty"`
	Kind     string `json:"kind"`
	Match    string `json:"match,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
}

// rootObs is the stored answer of a site's root with the patterns the collector found.
func rootObs(url string, ms ...rootMatch) types.StoredObservation {
	payload, _ := json.Marshal(map[string]any{"url": url, "status": 200, "root_patterns": ms})
	return types.StoredObservation{Observation: types.Observation{Collector: "azhaq-http", Kind: "application", Payload: payload}}
}

var slackBot = rootMatch{Template: "slack-legacy-bot-token", Name: "Slack Legacy Bot Token", Severity: "info", Kind: "token", Match: "xoxb-0…AAAA", Secret: true}

func rootIn(obs ...types.StoredObservation) Input {
	return Input{DB: "w.db", Now: now, Since: 7 * 24 * time.Hour, Obs: obs}
}

// A pattern that holds in a root page is a lead, labelled with the template
// and the quoted match, with the check that would show it.
func TestRootPatternIsALeadWithTheTemplateAndTheMatch(t *testing.T) {
	rows := Build(rootIn(rootObs("https://a.example.com/", slackBot)))
	if len(rows) != 1 {
		t.Fatalf("rows %+v", rows)
	}
	r := rows[0]
	if r.Tier != "lead" || r.Score != rootPatternWeight["info"] || !has(&r, "root-pattern") {
		t.Errorf("row %+v", r)
	}
	d := r.Reasons[0].Detail
	for _, want := range []string{"Slack Legacy Bot Token", "slack-legacy-bot-token", "token", "xoxb-0…AAAA"} {
		if !strings.Contains(d, want) {
			t.Errorf("detail %q lacks %q", d, want)
		}
	}
	if r.Check != leadChecks["root-pattern"] || r.Check == "" {
		t.Errorf("check %q", r.Check)
	}
}

// The weight follows the template's own severity; none or unknown counts as info.
func TestRootPatternWeightFollowsTheTemplateSeverity(t *testing.T) {
	for sev, want := range map[string]int{"critical": 50, "high": 40, "medium": 30, "low": 20, "info": 15, "unknown": 15, "": 15} {
		m := rootMatch{Template: "t", Name: "T", Severity: sev, Kind: "config"}
		rows := Build(rootIn(rootObs("https://a.example.com/", m)))
		if len(rows) != 1 || rows[0].Score != want {
			t.Errorf("severity %q: %+v, want %d", sev, rows, want)
		}
	}
	// Several templates on one page: one reason, the strongest weight, none counted twice.
	rows := Build(rootIn(rootObs("https://a.example.com/",
		rootMatch{Template: "a", Name: "A", Severity: "low", Kind: "debug"},
		rootMatch{Template: "b", Name: "B", Severity: "high", Kind: "config", Match: "needle"})))
	if len(rows) != 1 || rows[0].Score != 40 || len(rows[0].Reasons) != 1 {
		t.Errorf("rows %+v", rows)
	}
}

// A lead from a pattern never ranks above a proved row, whatever its weight.
func TestRootPatternNeverOutranksAProvedRow(t *testing.T) {
	in := rootIn(rootObs("https://a.example.com/", rootMatch{Template: "x", Name: "X", Severity: "critical", Kind: "config"}))
	in.Secrets = []Secret{{Kind: "github-token", Severity: "info", Where: "https://b.example.com/app.js", Known: true}}
	rows := Build(in)
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	if rows[0].Tier != "finding" || rows[0].Key != "https://b.example.com/app.js" || rows[1].Score <= rows[0].Score {
		t.Errorf("a lead weighing %d must come after the proved row of %d: %+v", rows[1].Score, rows[0].Score, rows)
	}
	// On a URL that is a finding already, the lead adds nothing to its rank.
	in.Secrets = []Secret{{Kind: "github-token", Severity: "info", Where: "https://a.example.com/", Known: true}}
	rows = Build(in)
	if len(rows) != 1 || rows[0].Tier != "finding" || rows[0].Score != secretWeight["info"]+1 {
		t.Errorf("rows %+v", rows)
	}
}

// The same match is one entry: from two stored answers of one page, from two
// templates that read the same text, or already named by a secret row of the URL.
func TestRootPatternMatchIsListedOnce(t *testing.T) {
	url := "https://a.example.com/"
	two := Build(rootIn(rootObs(url, slackBot), rootObs(url, slackBot)))
	if len(two) != 1 || strings.Count(two[0].Reasons[0].Detail, "xoxb-0…AAAA") != 1 {
		t.Errorf("twice: %+v", two)
	}
	other := slackBot
	other.Template, other.Name = "bot-token-pattern", "Bot Token Pattern"
	rows := Build(rootIn(rootObs(url, slackBot, other)))
	d := rows[0].Reasons[0].Detail
	if len(rows) != 1 || strings.Count(d, "xoxb-0…AAAA") != 1 || !strings.Contains(d, "slack-legacy-bot-token") || !strings.Contains(d, "bot-token-pattern") {
		t.Errorf("two templates, one text: %q", d)
	}

	in := rootIn(rootObs(url, slackBot))
	in.Secrets = []Secret{{Kind: "generic-secret", Severity: "medium", Where: url, Preview: "xoxb-0…AAAA"}}
	rows = Build(in)
	if len(rows) != 1 || has(&rows[0], "root-pattern") || !has(&rows[0], "secret") {
		t.Errorf("a token a secret row names: %+v", rows)
	}
	// Another value on the page, or the same text at another URL, is not that row's.
	in.Secrets[0].Preview = "xoxb-1…BBBB"
	if rows = Build(in); len(rows) != 1 || !has(&rows[0], "root-pattern") {
		t.Errorf("another value: %+v", rows)
	}
	in.Secrets[0].Preview, in.Secrets[0].Where = "xoxb-0…AAAA", "https://b.example.com/"
	if rows = Build(in); !has(find(rows, "https://a.example.com/"), "root-pattern") {
		t.Errorf("another URL: %+v", rows)
	}
}

// Only the answers of azhaq-http are read, and a row with no pattern gives none.
func TestRootPatternIgnoresOtherRows(t *testing.T) {
	o := rootObs("https://a.example.com/", slackBot)
	o.Collector = "azhaq-paths"
	none := rootObs("https://a.example.com/")
	if rows := Build(rootIn(o, none)); len(rows) != 0 {
		t.Errorf("rows %+v", rows)
	}
}
