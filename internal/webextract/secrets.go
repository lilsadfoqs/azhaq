package webextract

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/proof"
)

// Secret is a credential or key a script carries.
type Secret struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"` // high: works on its own; medium: needs a pair or context; info: public by design
	Value    string `json:"value"`
	Name     string `json:"name,omitempty"` // the property or variable it was assigned to
	// Rule is why it was listed: a known key format, a bundler's inlined
	// variable, or a name that says secret holding a value that looks random.
	Rule    string  `json:"rule,omitempty"`
	Entropy float64 `json:"entropy,omitempty"` // bits per character, of a generic-secret's value
	// Offset is where the value starts in the script, and Context the text
	// just before it with the value redacted: where to look, without the value.
	Offset  int    `json:"offset,omitempty"`
	Context string `json:"context,omitempty"`
	// at is Offset+1 when the pattern knew where the secret starts (a key
	// block that follows a bare marker of its own kind); 0 when it did not.
	at int
}

// The rules a Secret can name.
const (
	RuleFormat   = "known key format"
	RuleBuildVar = "variable a bundler inlined"
	RuleGeneric  = "name says secret, value looks random"
	// RuleMarker is a PEM begin line with no key after it: help text, a
	// pattern or a concatenation, not a key.
	RuleMarker = "begin line only, no key body after it"
)

// secretPatterns are tried only on a script that holds one of a pattern's
// literals: a regular expression over a megabyte of script is slow, and
// nearly every script holds none of these.
var secretPatterns = []struct {
	kind, severity string
	has            []string
	re             *lazyRegexp
}{
	{"aws-access-key-id", "medium", []string{"AKIA", "ASIA", "ABIA", "ACCA", "A3T"}, lazyRE(`\b((?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16})\b`)},
	{"google-api-key", "medium", []string{"AIza"}, lazyRE(`\b(AIza[0-9A-Za-z_-]{35})\b`)},
	{"github-token", "high", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, lazyRE(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,})\b`)},
	{"github-token", "high", []string{"github_pat_"}, lazyRE(`\b(github_pat_[A-Za-z0-9_]{60,})\b`)},
	{"gitlab-token", "high", []string{"glpat-"}, lazyRE(`\b(glpat-[A-Za-z0-9_-]{20})\b`)},
	{"slack-token", "high", []string{"xox"}, lazyRE(`\b(xox[baprs]-[0-9A-Za-z-]{10,})\b`)},
	{"slack-webhook", "high", []string{"hooks.slack.com"}, lazyRE(`(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})`)},
	{"discord-webhook", "high", []string{"/api/webhooks/"}, lazyRE(`(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,})`)},
	{"stripe-secret-key", "high", []string{"_live_"}, lazyRE(`\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b`)},
	{"stripe-publishable-key", "info", []string{"pk_live_"}, lazyRE(`\b(pk_live_[0-9a-zA-Z]{24,})\b`)},
	{"sendgrid-key", "high", []string{"SG."}, lazyRE(`\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`)},
	{"mailgun-key", "high", []string{"key-"}, lazyRE(`\b(key-[0-9a-f]{32})\b`)},
	{"twilio-key", "medium", []string{"SK"}, lazyRE(`\b(SK[0-9a-f]{32})\b`)},
	{"openai-key", "high", []string{"T3BlbkFJ"}, lazyRE(`\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})\b`)},
	{"anthropic-key", "high", []string{"sk-ant-"}, lazyRE(`\b(sk-ant-[A-Za-z0-9_-]{80,})\b`)},
	{"private-key", "high", []string{"-----BEGIN "}, lazyRE(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)`)},
	{"jwt", "info", []string{"eyJ"}, lazyRE(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)},
}

// holdsAny says whether s holds one of the literals.
func holdsAny(s string, lits []string) bool {
	for _, l := range lits {
		if strings.Contains(s, l) {
			return true
		}
	}
	return false
}

// envPrefixes start the names of the build variables a bundler inlines.
var envPrefixes = []string{"REACT_APP_", "NEXT_PUBLIC_", "VUE_APP_", "VITE_", "NUXT_ENV_", "GATSBY_"}

var (
	// awsSecretNear is a 40-character secret key next to an access key id.
	awsSecret = lazyRE(`["'` + "`" + `]([A-Za-z0-9/+]{40})["'` + "`" + `]`)
	// envVar is a build-time variable a bundler inlined.
	envVar = lazyRE(`["']?((?:REACT_APP|NEXT_PUBLIC|VUE_APP|VITE|NUXT_ENV|GATSBY)_[A-Z0-9_]+)["']?\s*:\s*["']([^"'\n]{4,200})["']`)
	// assigned is a value given to a name that sounds secret.
	// Any length of value matches, so that one under MinSecretLen is counted
	// as left out rather than not seen.
	assigned = lazyRE(`(?i)["']?([a-z0-9_.-]*(?:secret|token|passw(?:or)?d|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key)[a-z0-9_.-]*)["']?\s*[:=]\s*["']([^"'\s]{1,200})["']`)
)

// What a generic-secret's value must be: a credential's name is not enough.
const (
	// MinSecretLen is the shortest value that can pass MinSecretEntropy: nine
	// characters hold at most 3.17 bits.
	MinSecretLen = 10
	// MinSecretEntropy is in bits per character (Shannon, over the value's
	// characters): the floor of a value that is neither hex nor base64. The
	// words, runs and templates it leaves out stay under it.
	MinSecretEntropy = 3.2
)

// hexFloor and b64Floor are the entropy floors of a hex value and of a value
// of base64's characters (letters, digits, + / - _ =), by length from
// MinSecretLen: the entropy that 99.9% of uniformly random values of that
// alphabet and length reach, rounded down. A random value that short often
// measures under MinSecretEntropy (16 hex characters, 41% of them). Past the
// table a value needs MinSecretEntropy. TestEntropyFloorsKeepRandomValues
// computes each number again.
var (
	hexFloor = [...]float64{1.895, 2.040, 2.125, 2.199, 2.324, 2.389, 2.477, 2.536, 2.594, 2.649,
		2.703, 2.753, 2.794, 2.838, 2.871, 2.915, 2.950, 2.980, 3.012, 3.039, 3.069, 3.098, 3.123, 3.145, 3.169, 3.190}
	b64Floor = [...]float64{2.521, 2.663, 2.751, 2.873, 2.985, 3.106, 3.155}
)

// entropyFloor is the entropy a value must reach: by its alphabet (hex, or
// base64's characters) and length, MinSecretEntropy for any other.
func entropyFloor(v string) float64 {
	n := len([]rune(v))
	switch k := valueAlphabet(v); {
	case k == alphaHex && n-MinSecretLen < len(hexFloor):
		return hexFloor[n-MinSecretLen]
	case k == alphaBase64 && n-MinSecretLen < len(b64Floor):
		return b64Floor[n-MinSecretLen]
	}
	return MinSecretEntropy
}

const (
	alphaOther = iota
	alphaHex
	alphaBase64
)

// valueAlphabet is alphaHex for 0-9 with a-f or with A-F only, alphaBase64
// for letters, digits and + / - _ = only, alphaOther for any other.
func valueAlphabet(v string) int {
	lower, upper := true, true
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
			upper = false
		case r >= 'A' && r <= 'F':
			lower = false
		case r >= 'g' && r <= 'z', r >= 'G' && r <= 'Z':
			lower, upper = false, false
		case strings.ContainsRune("+/-_=", r):
			lower, upper = false, false
		default:
			return alphaOther
		}
	}
	if lower || upper {
		return alphaHex
	}
	return alphaBase64
}

// Left counts the generic-secret candidates (a credential's name assigned a
// string) that were left out, by why.
type Left struct {
	Placeholder int `json:"placeholder"` // a template, filler, a parser's word, a run of characters
	Short       int `json:"short"`       // fewer than MinSecretLen characters
	LowEntropy  int `json:"low_entropy"` // under MinSecretEntropy bits per character
	Label       int `json:"label"`       // a header, a class, a translation key, a path, words or a name, encoded data
}

// Total is every candidate left out.
func (l Left) Total() int { return l.Placeholder + l.Short + l.LowEntropy + l.Label }

// Add sums o into l.
func (l *Left) Add(o Left) {
	l.Placeholder += o.Placeholder
	l.Short += o.Short
	l.LowEntropy += o.LowEntropy
	l.Label += o.Label
}

// Line says in one line how many candidates were left out and why; "" when
// none were.
func (l Left) Line() string {
	n := l.Total()
	if n == 0 {
		return ""
	}
	noun := "candidates"
	if n == 1 {
		noun = "candidate"
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{{l.Placeholder, "placeholder or parser word"}, {l.Short, "too short"}, {l.LowEntropy, "low entropy"}, {l.Label, "label, name, path or odd characters"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", p.what, p.n))
		}
	}
	return fmt.Sprintf("%d generic-secret %s left out (%s)", n, noun, strings.Join(parts, ", "))
}

// Secrets lists the credentials in a script, each value once.
func Secrets(script string) []Secret {
	out, _ := SecretsCounted(script)
	return out
}

// SecretsCounted is Secrets and the generic-secret candidates it left out.
func SecretsCounted(script string) ([]Secret, Left) {
	var left Left
	dropped := map[string]bool{}
	seen := map[string]bool{}
	var out []Secret
	add := func(s Secret) {
		if !seen[s.Value] {
			seen[s.Value] = true
			out = append(out, s)
		}
	}
	for _, p := range secretPatterns {
		if !holdsAny(script, p.has) {
			continue
		}
		for _, m := range p.re.FindAllStringSubmatchIndex(script, 64) {
			v := script[m[2]:m[3]]
			s := Secret{Kind: p.kind, Severity: p.severity, Value: v, Rule: RuleFormat}
			if p.kind == "private-key" {
				if !pemBlock(script, m[0], m[1]) {
					// A begin line alone is a mention, never a key.
					if !seen["marker:"+v] {
						seen["marker:"+v] = true
						out = append(out, Secret{Kind: "private-key-marker", Severity: "info", Value: v, Rule: RuleMarker, at: m[0] + 1})
					}
					continue
				}
				s.at = m[0] + 1
			}
			if p.kind == "aws-access-key-id" {
				// A secret key within a few lines makes the pair usable.
				win := script[max(0, m[0]-300):min(len(script), m[1]+300)]
				if sk := awsSecret.FindStringSubmatch(win); sk != nil && entropy(sk[1]) > 4 {
					add(Secret{Kind: "aws-secret-access-key", Severity: "high", Value: sk[1], Rule: RuleFormat})
					s.Severity = "high"
				}
			}
			add(s)
		}
	}
	if holdsAny(script, envPrefixes) {
		for _, m := range envVar.FindAllStringSubmatch(script, 64) {
			add(Secret{Kind: "build-variable", Severity: "info", Name: m[1], Value: m[2], Rule: RuleBuildVar})
		}
	}
	for _, m := range assignedIn(script, 64) {
		name, v := m[1], m[2]
		if seen[v] {
			continue
		}
		var why *int
		switch {
		case notSecret(v):
			why = &left.Placeholder
		case len([]rune(v)) < MinSecretLen:
			why = &left.Short
		case entropy(v) < entropyFloor(v):
			why = &left.LowEntropy
		case isPath(v) || wordShaped(v) ||
			notSecretName.MatchString(name) || oddChars(v) || labelOf(name, v) || translationRef(v) || namesAName(name, v):
			why = &left.Label
		default:
			add(Secret{Kind: "generic-secret", Severity: "medium", Name: name, Value: v, Rule: RuleGeneric, Entropy: math.Round(entropy(v)*10) / 10})
			continue
		}
		if !dropped[v] { // a value repeated in a script is counted once
			dropped[v] = true
			*why++
		}
	}
	for i := range out {
		at := strings.Index(script, out[i].Value)
		if out[i].at > 0 {
			at = out[i].at - 1
		}
		if at >= 0 {
			out[i].Offset = at
			out[i].Context = proof.Printable([]byte(script[max(0, at-32):at]), 64) + Redact(out[i].Value)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i].Severity) < rank(out[j].Severity) })
	return out, left
}

// assignedWords are what makes a name sound secret (assigned's pattern,
// lower case, without its optional separators).
var assignedWords = []string{"secret", "token", "passw", "apikey", "api_key", "api-key", "accesskey", "access_key", "access-key",
	"privatekey", "private_key", "private-key", "authkey", "auth_key", "auth-key"}

// assignedIn is assigned's matches, found in the stretches of script around
// the words that make a name sound secret rather than in all of it.
func assignedIn(script string, n int) [][]string {
	low := asciiLower(script)
	var spans [][2]int
	for _, w := range assignedWords {
		for from := 0; ; {
			i := strings.Index(low[from:], w)
			if i < 0 {
				break
			}
			i += from
			from = i + len(w)
			start, end := max(0, i-assignedBefore), min(len(script), i+len(w)+assignedAfter)
			spans = append(spans, [2]int{start, end})
		}
	}
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	merged := spans[:1]
	for _, sp := range spans[1:] {
		if last := &merged[len(merged)-1]; sp[0] <= last[1] {
			last[1] = max(last[1], sp[1])
		} else {
			merged = append(merged, sp)
		}
	}
	// n caps the values long enough to be judged; the shorter ones are only
	// counted, so they cannot crowd the others out.
	var out [][]string
	long := 0
	for _, sp := range merged {
		for _, m := range assigned.FindAllStringSubmatch(script[sp[0]:sp[1]], -1) {
			out = append(out, m)
			if len(m[2]) >= MinSecretLen {
				long++
			}
		}
		if long >= n {
			break
		}
	}
	return out
}

// asciiLower lower-cases A-Z only, so that offsets in the result are the
// script's.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// assignedBefore and assignedAfter bound a name's text before its secret
// word and the value after it.
const (
	assignedBefore = 128
	assignedAfter  = 320
)

func rank(sev string) int {
	switch sev {
	case "high":
		return 0
	case "medium":
		return 1
	}
	return 2
}

// placeholder catches values that only look like secrets: field names,
// templates, translation keys.
// The last alternative is a constant's name in capitals (YOUR_API_KEY_HERE,
// CHANGEME), not a value of letters of both cases.
var placeholderRE = lazyRE(`(?i)^(true|false|null|undefined|password|secret|token|example|changeme|your[_-]|xxx|\*+|\$\{|\{\{|%s|<.*>|[a-z]+(\.[a-z]+){1,}$|(?-i:[A-Z_]+$))`)

// placeholderWord is a word of filler an author types where a credential goes,
// anywhere in the value (REPLACE_WITH_YOUR_TOKEN_1, dummy-secret-value-1).
var placeholderWord = lazyRE(`(?i)(your|example|sample|dummy|placeholder|changeme|replace|insert|redacted|goes[_-]?here)`)

// parserWord is a word of the language the script is written in, assigned to
// a name that only sounds secret (token: "function").
var parserWord = lazyRE(`(?i)^(undefined|function|object|string|number|boolean|null|nan|infinity|prototype|constructor|default|require|typeof|return|void|this|class)$`)

// A path or URL is made of words; a base64 value with a "/" is not. Each
// segment between slashes is lower-case (digits, . _ - : @ ~ { } $ allowed)
// or camel/Pascal-case words of three letters or more (getUsers, Content, V1); a "+" or "=" is not a
// path's.
var (
	pathLower = lazyRE(`^[a-z0-9{}:@~$.-][a-z0-9_{}:@~$.-]*$`)
	pathCamel = lazyRE(`^[:@~$.{]?(?:[A-Z]?[a-z]{2,}(?:[A-Z][a-z]{2,})*[0-9]*|[A-Z][0-9]+)(?:\.[a-z0-9]{1,5})?}?$`)
)

// isPath says v has the shape of a path or URL: a "/", no "+" or "=", and
// every segment between slashes is a word.
func isPath(v string) bool {
	if !strings.Contains(v, "/") || strings.ContainsAny(v, "+=") {
		return false
	}
	for _, seg := range strings.Split(v, "/") {
		if seg != "" && !pathLower.MatchString(seg) && !pathCamel.MatchString(seg) {
			return false
		}
	}
	return true
}

// twoLetter are the two-letter words a name is written with (signIn, goTo,
// NoLineTerminatorHere). A closed list: any capital and lower-case letter
// would let random letters through.
var twoLetter = map[string]bool{
	"An": true, "As": true, "At": true, "Be": true, "By": true, "Do": true, "Go": true, "Id": true,
	"If": true, "In": true, "Is": true, "It": true, "Me": true, "My": true, "No": true, "Of": true,
	"Ok": true, "On": true, "Or": true, "So": true, "To": true, "Up": true, "Us": true, "We": true,
}

// maxAcronym is the longest run of capitals read as an acronym (HTTPS, XHTML).
const maxAcronym = 5

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// wordRun says a run of letters is one word or name: lower case, capitals,
// or camel or Pascal case in which each capital starts two or more lower-case
// letters or a two-letter word, with an acronym only where the run ends
// (InterpolationInJSX, loadFromRemoteURL).
func wordRun(r string) bool {
	i := 0
	for i < len(r) && isLower(r[i]) {
		i++
	}
	if i == len(r) {
		return true
	}
	caps := i
	for caps < len(r) && isUpper(r[caps]) {
		caps++
	}
	if caps == len(r) {
		// All capitals, or a lower-case word and an acronym that ends the run.
		return i == 0 || caps-i >= 2 && caps-i <= maxAcronym
	}
	for i < len(r) {
		j := i + 1
		for j < len(r) && isLower(r[j]) {
			j++
		}
		switch n := j - i - 1; {
		case n >= 2, n == 1 && twoLetter[r[i:j]]:
		case n == 0:
			// Capitals from here on: an acronym that ends the run.
			k := i
			for k < len(r) && isUpper(r[k]) {
				k++
			}
			return k == len(r) && k-i >= 2 && k-i <= maxAcronym
		default:
			return false
		}
		i = j
	}
	return true
}

// wordShaped says v reads as words or names, not as a random value: it has no
// digit and each run of letters is a wordRun (accessToken, whitespace,
// permissions.api_keys.manage, signInWithPassword). Random letters of both
// cases rarely do.
func wordShaped(v string) bool {
	parts := 0
	for i := 0; i < len(v); {
		c := v[i]
		if c >= '0' && c <= '9' || c >= 0x80 {
			return false
		}
		if !isLower(c) && !isUpper(c) {
			i++
			continue
		}
		j := i
		for j < len(v) && (isLower(v[j]) || isUpper(v[j])) {
			j++
		}
		if !wordRun(v[i:j]) {
			return false
		}
		parts++
		i = j
	}
	return parts > 0
}

// minRun is how many characters in a row that step by one (abcdefgh, 12345678)
// make a value a sequence an author typed, not a random string.
const minRun = 8

// sequential says v holds minRun characters in a row that go up or down by one.
func sequential(v string) bool {
	run, dir := 1, 0
	prev := rune(-1)
	for _, r := range v {
		switch d := int(r - prev); {
		case prev < 0:
		case (d == 1 || d == -1) && (dir == 0 || d == dir):
			run++
			dir = d
		case d == 1 || d == -1:
			run, dir = 2, d
		default:
			run, dir = 1, 0
		}
		if run >= minRun {
			return true
		}
		prev = r
	}
	return false
}

func notSecret(v string) bool {
	return placeholderRE.MatchString(v) || placeholderWord.MatchString(v) || parserWord.MatchString(v) || sequential(v)
}

// notSecretName: names with "token" in them that hold a parser's tables
// (Lezer's tokenData, tokenPrec), not a credential.
var notSecretName = lazyRE(`(?i)token(data|prec|izers?|types?|s|ize|ized|ization|count|length|index)$`)

// cssModuleClass is a class name a CSS module made: name, a short hash and
// a counter (_tokensUsage_dypaw_41).
var cssModuleClass = lazyRE(`^_?[A-Za-z][A-Za-z0-9]*_[a-z0-9]{4,8}_[0-9]+$`)

// labelOf: a value that repeats its own name (a class a build tool made
// from the property, a translation key) or is a class name of a CSS module
// is a label, not a credential.
func labelOf(name, v string) bool {
	if cssModuleClass.MatchString(v) {
		return true
	}
	n := alnumLower(name)
	return len(n) >= 5 && strings.Contains(alnumLower(v), n)
}

// nameHolder is an assigned name that says its value is a name (a header's,
// a field's): tokenHeaderName, authHeader, csrfField.
var nameHolder = lazyRE(`(?i)(name|header|field|label|param)s?$`)

// headerName is the shape of an HTTP header name: capitalised letter-only
// words joined by "-" (X-Api-Token, X-GuestToken). A credential carries digits.
var headerName = lazyRE(`^[A-Z][A-Za-z]*(?:-[A-Z][A-Za-z]*)+$`)

// namesAName says v is a label that names a header or a field, not a secret.
func namesAName(name, v string) bool {
	return nameHolder.MatchString(name) || headerName.MatchString(v)
}

// textKey is a translation key or a reference to one: an optional @, then
// two or more capitalised or lower-case letter-only words joined by _ or -
// (@Button_Cancel, Save_Changes). A credential carries digits or mixed case
// inside its words.
var textKey = lazyRE(`^@?[A-Za-z][a-z]+(?:[_-][A-Za-z][a-z]+)+$`)

// translationRef says v is such a key: every word has a vowel, as words do.
func translationRef(v string) bool {
	if !textKey.MatchString(v) {
		return false
	}
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return r == '@' || r == '_' || r == '-' }) {
		if !strings.ContainsAny(strings.ToLower(w), "aeiouy") {
			return false
		}
	}
	return true
}

func alnumLower(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + 'a' - 'A')
		}
	}
	return b.String()
}

// oddChars: keys and tokens are letters, digits and a few separators; a
// value full of other punctuation is encoded data.
func oddChars(v string) bool {
	odd := 0
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_-+/=.:@~", r):
		default:
			odd++
		}
	}
	return odd*10 > len(v)
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	n := float64(len([]rune(s)))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// Redact keeps the start and end of a value: enough to recognise it in a
// report without repeating it.
func Redact(v string) string {
	if len(v) <= 12 {
		return strings.Repeat("•", len(v))
	}
	return v[:6] + "…" + v[len(v)-4:]
}
