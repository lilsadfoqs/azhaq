package pathscol

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/statechange"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

// ExposureKind is the observation of a file the exposure pack found: a
// configuration, secret, backup, version-control or development file, a debug
// or status page, a log, an API description or a directory listing whose
// answer holds what its template's own words or patterns name.
const ExposureKind = "exposure"

var (
	exposureOnce  sync.Once
	exposureWords []string
)

// ExposureWords are the paths of the exposure pack (internal/detect/exposures),
// as the sweep words them, in the order a capped run asks them: the highest
// severity first, credentials and secrets before version-control files before
// configuration before backups before development files before debug pages,
// logs, API descriptions and listings. Left out: a path the
// built-in or product checks ask already (it is asked once), and one whose
// name or query declares a state change.
func ExposureWords() []string {
	exposureOnce.Do(func() {
		product := map[string]bool{}
		for _, w := range ProductWords() {
			product[w] = true
		}
		for _, p := range detect.ExposurePaths() {
			w := strings.TrimPrefix(p, "/")
			if w == "" || slices.Contains(DefaultWordlist, w) || product[w] {
				continue
			}
			if word, _ := statechange.OfTarget("/" + w); word != "" {
				continue
			}
			exposureWords = append(exposureWords, w)
		}
	})
	return exposureWords
}

// exposureHits are the pack's templates whose own matchers hold for the
// path's own answer, not a redirect's target.
func exposureHits(path string, res fetch.Result) []detect.Hit {
	own := res.Own()
	h := own.Header
	if h == nil {
		h = map[string][]string{}
	}
	var out []detect.Hit
	seen := map[string]bool{}
	for _, hit := range detect.MatchExposure(detect.Response{Path: "/" + path, Status: own.Status, Header: h, Body: own.Body}) {
		if !seen[hit.Template] {
			seen[hit.Template] = true
			out = append(out, hit)
		}
	}
	return out
}

const (
	excerptChars = 300
	kept         = "[kept out]"
)

var (
	// A value given to a name that says it is a secret, on a line of an
	// environment, ini, yaml, json or properties file.
	secretLine = lazyre.New(`(?im)^([ \t]*(?:export[ \t]+)?\$?["']?[\w.\-]*(?:pass|secret|token|key|credential|auth|private|salt|dsn|signature|cert)[\w.\-]*["']?[ \t]*[:=][ \t]*)(["']?)[^\r\n]*?(["']?,?)$`)
	pemBlock   = lazyre.New(`(?s)(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----).*?(-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
	urlSecret  = lazyre.New(`([a-z][a-z0-9+.\-]*://[^\s:/@]+:)[^\s@/]+(@)`)
	hashLine   = lazyre.New(`(?m)^([^:\s]+:)(?:\$(?:apr1|1|2[aby]|5|6)\$|\{SHA\})\S+`)
	jsonSecret = lazyre.New(`(?i)("[\w.\-]*(?:pass|secret|token|key|credential|auth|private|salt|dsn|signature|cert)[\w.\-]*"\s*:\s*)("(?:[^"\\]|\\.)*"|[^\s,}\]]+)`)
	phpPair    = lazyre.New(`(?i)(['"][\w.\-]*(?:pass|secret|token|key|credential|auth|private|salt|dsn|signature|cert)[\w.\-]*['"]\s*(?:,|=>)\s*)(['"])(?:[^'"\\]|\\.)*['"]`)
	xmlSecret  = lazyre.New(`(?i)(<[\w.\-]*(?:pass|secret|token|key|credential|auth|private|salt|dsn)[\w.\-]*>)[^<]*(</)`)
	sqlValues  = lazyre.New(`(?i)(\bVALUES\s*)\(.*`)
	// What a log, a status page or a debug page carries in the middle of a line.
	inlineSecret = lazyre.New(`(?i)(\b[\w.\-]*(?:pass|secret|token|key|credential|auth|pwd|salt|dsn|signature)[\w.\-]*\b[ \t]*[=:][ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s&,;"']+)`)
	bearer       = lazyre.New(`(?i)\b(bearer|basic)[ \t]+[A-Za-z0-9._~+/=\-]{12,}`)
	secretCell   = lazyre.New(`(?i)(<t[dh][^>]*>[ \t]*[\w.\-]*(?:pass|secret|token|key|credential|auth|pwd|salt|dsn)[\w.\-]*[ \t]*</t[dh]>[ \t]*<t[dh][^>]*>)[^<]*(</t[dh]>)`)
	mailbox      = lazyre.New(`[A-Za-z0-9._%+\-]+(@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})`)
)

// maskedExcerpt is the start of a body as evidence, with what a reader
// could use taken out: values of names that say secret, credentials in a URL,
// the body of a private key, password hashes, the values of an INSERT, the same
// names inside a line (a log's query string, a debug page's table cell), bearer
// tokens, mailboxes, and any value webextract finds to be a key of a known format (shown as
// webextract.Redact shows it). Names and structure stay: they are what shows
// the file is the one the template names. A body that is not text is
// described, not shown.
func maskedExcerpt(body []byte) string {
	head := body[:min(len(body), 4096)]
	if !isText(head) {
		return "binary, " + proof.Printable(head[:min(len(head), 8)], 40) + " …"
	}
	text := pemBlock.ReplaceAllString(strings.ReplaceAll(string(head), "\r", ""), "$1 "+kept+" $2")
	for _, s := range webextract.Secrets(text) {
		if !strings.HasPrefix(s.Kind, "private-key") {
			text = strings.ReplaceAll(text, s.Value, webextract.Redact(s.Value))
		}
	}
	text = urlSecret.ReplaceAllString(text, "${1}"+kept+"$2")
	text = hashLine.ReplaceAllString(text, "${1}"+kept)
	text = sqlValues.ReplaceAllString(text, "${1}("+kept+")")
	text = jsonSecret.ReplaceAllString(text, `${1}"`+kept+`"`)
	text = phpPair.ReplaceAllString(text, "${1}${2}"+kept+"${2}")
	text = xmlSecret.ReplaceAllString(text, "${1}"+kept+"${2}")
	text = secretLine.ReplaceAllString(text, "${1}${2}"+kept+"${3}")
	text = secretCell.ReplaceAllString(text, "${1}"+kept+"${2}")
	text = bearer.ReplaceAllString(text, "${1} "+kept)
	text = inlineSecret.ReplaceAllStringFunc(text, func(m string) string {
		sub := inlineSecret.FindStringSubmatch(m)
		if v := strings.ToLower(strings.TrimLeft(sub[2], `"'`)); strings.HasPrefix(v, "[kept") || v == "bearer" || v == "basic" {
			return m
		}
		return sub[1] + kept
	})
	text = mailbox.ReplaceAllString(text, kept+"${1}")
	return proof.Printable([]byte(text), excerptChars)
}

// isText says b is text: no NUL, valid UTF-8 but for a rune the cut left half at its end.
func isText(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	for i := 0; i < utf8.UTFMax && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	return utf8.Valid(b)
}

// exposureHit emits what the pack found at path, one observation for each
// template whose own matchers hold, unless the wildcard guard judges the
// answer to say nothing of the path. The row keeps the masked excerpt only:
// never the raw body.
func (c *Collector) exposureHit(ctx context.Context, client *http.Client, g *wildcard, path, target, raw string, res fetch.Result,
	mu *sync.Mutex, dropped map[string]int, meta *types.RunMeta, emit func(types.Observation) error) {
	hits := exposureHits(path, res)
	if len(hits) == 0 {
		return
	}
	if why := g.drop(ctx, client, res); why != "" {
		mu.Lock()
		dropped[why]++
		mu.Unlock()
		return
	}
	keep := g.settled(ctx, client, res) // kept when a limit stops the task, as a path check's row is
	reqURL := target
	if n, err := normalize.URL(target); err == nil {
		reqURL = n
	}
	own := res.Own()
	var ct string
	if own.Header != nil {
		ct = own.Header.Get("Content-Type")
	}
	excerpt := maskedExcerpt(own.Body)
	made := fetch.Compared(ctx, client, res) // the guard's control, on the row; nothing is asked
	for _, h := range hits {
		payload, _ := json.Marshal(map[string]any{
			"url": reqURL, "via": "paths", "path": "/" + path, "status": own.Status,
			"template": h.Template, "name": h.Product, "severity": h.Severity, "exposure": h.Kind,
			"content_type": ct, "body_length": len(own.Body), "excerpt": excerpt, "asked_at": own.At.UTC(),
			"answer_control": made,
		})
		mu.Lock()
		if emit(types.Observation{Collector: Name, Source: raw, Kind: ExposureKind, Payload: payload, Confidence: 0.9, ObservedAt: time.Now().UTC(), Keep: keep}) == nil {
			meta.EmitCount++
		}
		mu.Unlock()
	}
}
