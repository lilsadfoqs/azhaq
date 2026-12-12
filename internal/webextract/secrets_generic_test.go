package webextract

import (
	"fmt"
	"io/fs"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Made-up strings of the shapes keys come in; none is a real credential or
// has a vendor's prefix.
var realLooking = []string{
	// hex
	"de44e37966ce7870283770ec", "97cce5f27baf9729f1ca3e789c5c00a4", "286be2d7e51c656f50bbb98974a3518d",
	"d94106278422d2a0dfeb5057336be2eb182a95ad", "75153986ae377f5c14d157d052c43b4169b36812141b2d44",
	"436aa9fe3c292d8d2d82c396eee323de05523594e2c7ecf38972b1579e685e2d", "09cd2384f2cbedf1a440ef9816fc272e",
	// mixed-case alphanumerics
	"etk01Vo9WSHDDnAY", "qfokuA4wEY7iLbaU", "OODMMSuPvd4kSXS60ekB", "MMkhut0xOlP6ojWSDNTfQT9z",
	"AWeTS5NKEquEGNXdfhhgz2tmJSBg", "vskxkOKod7jEsaBoMXsm8EkudMmpntVq",
	"DZO9SmiJq0YQX7j03a9DZFXFlZ6FFYbfj9JyzvkhErITGnkL",
	"6EMYdDhgTVFu1ilirKEcP8AwyMAWsDiSl7HIJBRzEHaf8OZSGKHuXvs1OSYQmww2", "9O0UAmf00XZvikSvBVzobvYfrI49CORtBxo4",
	// base64url
	"Sfj_s7syINYCE7Fl", "zBV2uLKIsHx90sVb3UXr", "usFJWZ_jBgWh0nd787qFjUIo", "otB-di8J1gOFTLE16EWNfUfh_EC_hBJO",
	"ZyIv9_-rj78NxJmRrB2iOoyZSHwh5hKzQO8O_AsA", "tR3FiVfCTMfCz2rCpiOCaOrOoWHTAcxfA4-_--ysWOr",
	"5Mzp8LIHZ_J9vmsISX3CWiIKLmkfNuKeLZ6bOdke98LBBunf",
	"Vnr2uIDf_c1OtngXMVkwFUwID_uIIJjbgownir5SwhO8fPTmth2v2R2jYk0MwQtk",
	// base64 of random bytes
	"S0uGNSklnv0Q2EBO8SOHwQ==", "bAOpRpivzi5GlnpfnZrxQfSmB3w=", "pMj/Bjv3rfKMCf3OzdtrC+rOpXJ+M3d+",
	"/Rxs595KP0LaMzcpKttV3ssd8voEXnYssKu+O8/lBMw=", "7FrdgOcqghGvbJapGNILSL/1vILetD7fHLMrWWVSNdM=",
	"f03+oDTibbrmHIHkJe725rfOkIhyfZM1ngZUSIg9W0WmblTNdsS5bU0cU3s+AyWZ",
}

// Values an author types where a credential goes: templates, filler, the
// parser's own words, runs of one character or of the alphabet.
var placeholders = []string{
	"YOUR_TOKEN", "changeme", "xxxxxxxx", "example", "<token>", "undefined", "function", "password",
	"YOUR_API_KEY_HERE", "<your-api-key>", "{{apiToken}}", "${SECRET_KEY}", "REPLACE_WITH_YOUR_TOKEN_1",
	"changeme123", "xxxxxxxxxxxxxxxxxxxx", "your-secret-here-42", "abcdef1234567890", "1234567890123456",
	"abcdefghijklmnopqrstuvwxyz", "placeholder_token_7", "dummy-secret-value-1", "sample_api_key_123",
	"insert-token-here", "********", "null", "true", "Password123", "00000000-0000-0000-0000-000000000000",
	"this.props.apiToken", "TOKEN_GOES_HERE_2",
}

// randomValues are made with a fixed generator, so each run is the same: n
// values of lengths lo to hi over the alphabet; need, when set, must be in
// each value.
func randomValues(seed int64, n, lo, hi int, alphabet, need string) []string {
	rng := rand.New(rand.NewSource(seed))
	var out []string
	for len(out) < n {
		b := make([]byte, lo+rng.Intn(hi-lo+1))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		if need == "" || strings.ContainsAny(string(b), need) {
			out = append(out, string(b))
		}
	}
	return out
}

const (
	hexLower     = "0123456789abcdef"
	mixedLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b64          = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// The shapes the filters once left out: 30 hex of 16 to 32 characters (every
// third in capitals), 30 of letters only, 30 of base64 with a "/" (half with
// no "+" or "=", the case the path filter took).
func moreRandomValues() map[string][]string {
	hex := randomValues(1, 30, 16, 32, hexLower, "")
	for i := 0; i < len(hex); i += 3 {
		hex[i] = strings.ToUpper(hex[i])
	}
	return map[string][]string{
		"hex":          hex,
		"letters":      randomValues(2, 30, 16, 32, mixedLetters, ""),
		"base64-slash": append(randomValues(3, 15, 20, 40, b64+"/", "/"), randomValues(4, 15, 20, 40, b64+"+/", "/")...),
	}
}

var credNames = []string{"apiKey", "clientSecret", "authToken", "access_token", "password", "secret_key", "API_KEY", "privateKey"}

func genericLine(i int, v string) string {
	return `var c={` + credNames[i%len(credNames)] + `:"` + v + `"};`
}

// 30 real-looking values are all listed as generic secrets; 30 placeholders
// are none, and each is counted once.
func TestGenericSecretKeepsRealLookingValuesAndDropsPlaceholders(t *testing.T) {
	if len(realLooking) != 30 || len(placeholders) != 30 {
		t.Fatalf("%d real-looking, %d placeholders: want 30 each", len(realLooking), len(placeholders))
	}
	kept := 0
	for i, v := range realLooking {
		got, left := SecretsCounted(genericLine(i, v))
		if len(got) == 1 && got[0].Kind == "generic-secret" && got[0].Value == v && got[0].Rule == RuleGeneric && left.Total() == 0 {
			kept++
			continue
		}
		t.Errorf("real-looking %q (entropy %.2f, %d chars) lost: %+v, left out %+v", v, entropy(v), len(v), got, left)
	}
	var perShape []string
	for _, shape := range []string{"hex", "letters", "base64-slash"} {
		vs := moreRandomValues()[shape]
		if len(vs) != 30 {
			t.Fatalf("%s: %d values, want 30", shape, len(vs))
		}
		n := 0
		for i, v := range vs {
			got, left := SecretsCounted(genericLine(i, v))
			if len(got) == 1 && got[0].Kind == "generic-secret" && got[0].Value == v && left.Total() == 0 {
				n++
				continue
			}
			t.Errorf("random %s %q (entropy %.2f, %d chars) lost: %+v, left out %+v", shape, v, entropy(v), len(v), got, left)
		}
		perShape = append(perShape, fmt.Sprintf("%s %d of 30", shape, n))
	}
	t.Logf("random values kept: %s", strings.Join(perShape, ", "))
	var total Left
	listed := 0
	for i, v := range placeholders {
		got, left := SecretsCounted(genericLine(i, v))
		listed += len(got)
		if len(got) != 0 || left.Total() != 1 {
			t.Errorf("placeholder %q listed %+v or not counted once: %+v", v, got, left)
		}
		total.Add(left)
	}
	t.Logf("real-looking kept %d of %d; placeholders dropped %d of %d; %s", kept, len(realLooking), len(placeholders)-listed, len(placeholders), total.Line())
}

// The two numbers: the floor of length and of entropy that a value passes.
func TestGenericSecretNumbersAreTheDocumentedOnes(t *testing.T) {
	if MinSecretLen != 10 || MinSecretEntropy != 3.2 {
		t.Fatalf("length %d, entropy %v: docs/commands/hunt.md names 10 and 3.2", MinSecretLen, MinSecretEntropy)
	}
	// Every value of fewer characters than MinSecretLen has entropy below
	// MinSecretEntropy, however random: the length is the floor, not a guess.
	if max := math.Log2(float64(MinSecretLen - 1)); max >= MinSecretEntropy {
		t.Errorf("a %d-character value can reach %.2f bits: the length floor is too low", MinSecretLen-1, max)
	}
}

// A drop is counted by its reason, and the count reads as one line.
func TestGenericSecretDropsAreCountedByReason(t *testing.T) {
	js := `var c={apiToken:"YOUR_TOKEN", secret:"undefined", token:"ab1", apiKey:"a1a1a1a1a1a1a1a1",` +
		`tokenHeaderName:"Zx81QpLm2Vt9Rr4Nc7Ks", authToken:"Zx81QpLm2Vt9Rr4Nc7Ks"};`
	got, left := SecretsCounted(js)
	if len(got) != 1 || got[0].Name != "authToken" {
		t.Fatalf("%+v", got)
	}
	want := Left{Placeholder: 2, Short: 1, LowEntropy: 1, Label: 1}
	if left != want {
		t.Fatalf("left out %+v, want %+v", left, want)
	}
	line := left.Line()
	for _, w := range []string{"5 generic-secret candidates left out", "placeholder or parser word 2", "too short 1", "low entropy 1", "label, name, path or odd characters 1"} {
		if !strings.Contains(line, w) {
			t.Errorf("%q lacks %q", line, w)
		}
	}
	if (Left{}).Line() != "" {
		t.Error("nothing left out, nothing said")
	}
}

// A key of a known format is listed by its own format whatever it is
// assigned to, and whatever the generic rule would say of its value.
func TestKnownFormatsAreNotTouchedByTheGenericRule(t *testing.T) {
	cases := []struct{ kind, sev, value string }{
		{"aws-access-key-id", "medium", "AKIA" + "ZQ7XN2LM4PRT6VWY"},
		{"google-api-key", "medium", "AIza" + "SyDq2q7Z0v9nV5aYbB1kQ8wL3mN4pR6tUeX"},
		{"github-token", "high", "ghp" + "_Z8xQm2Lr7Vb4Tn9Wc1Ks6Jd3Hf5Gy0Pa2Ue4R"},
		{"gitlab-token", "high", "glpat" + "-Zx81QpLm2Vt9Rr4Nc7Ks"},
		{"slack-token", "high", "xoxb" + "-1234567890-Zx81QpLm2Vt9"},
		{"stripe-secret-key", "high", "sk_live" + "_Zx81QpLm2Vt9Rr4Nc7KsPq3W"},
		{"sendgrid-key", "high", "SG" + ".bQ7rT2mX9vL4kP8nW3yZ6a.Zx8Qm2Lr7Vb4Tn9Wc1Ks6Jd3Hf5Gy0Pa2Ue4RqTsYuW"},
		{"mailgun-key", "high", "key" + "-0123456789abcdef0123456789abcdef"},
		{"twilio-key", "medium", "SK" + "0123456789abcdef0123456789abcdef"},
		{"jwt", "info", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhemhhcS1iZW5jaCJ9.c2lnbmF0dXJlLW5vdC1yZWFs"},
	}
	for _, name := range []string{"x", "apiToken", "password", "secret"} {
		for _, c := range cases {
			got := Secrets(`var c={` + name + `:"` + c.value + `"};`)
			if len(got) != 1 || got[0].Kind != c.kind || got[0].Severity != c.sev || got[0].Value != c.value || got[0].Rule != RuleFormat || got[0].Entropy != 0 {
				t.Errorf("%s as %s: %+v", c.kind, name, got)
			}
		}
	}
}

// What the repository's own scripts and pages hold: how many generic-secret
// candidates the rule keeps. The numbers are logged, not pinned: a new
// fixture moves them.
func TestGenericSecretOnTheRepositoryFixtures(t *testing.T) {
	var kept, files int
	var left Left
	filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".work", ".scratch", ".archify":
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".js", ".mjs", ".html", ".htm":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		files++
		got, l := SecretsCounted(string(b))
		left.Add(l)
		for _, s := range got {
			if s.Kind == "generic-secret" {
				kept++
			}
		}
		return nil
	})
	if files == 0 {
		t.Fatal("no fixtures found")
	}
	t.Logf("kept %d of %d generic leads in %d fixture files; %s", kept, kept+left.Total(), files, left.Line())
}

// The letters-only alternative of placeholderRE is a constant's name in
// capitals; a value of letters of both cases, or lower case, is not one.
func TestPlaceholderLettersOnlyIsAConstantName(t *testing.T) {
	for _, v := range []string{"YOUR_API_KEY_HERE", "CHANGEME", "SOME_CONSTANT_NAME", "PLACEHOLDER", "_TOKEN_"} {
		if !placeholderRE.MatchString(v) {
			t.Errorf("%q is a constant's name: want a placeholder", v)
		}
	}
	for _, v := range randomValues(5, 30, 16, 32, mixedLetters, "") {
		if placeholderRE.MatchString(v) {
			t.Errorf("random letters %q taken for a placeholder", v)
		}
	}
	for _, v := range []string{"kQzXvNbWlPmRtYuIo", "qzxvnbwlpmrtyuiokj", "Zx81QpLm2Vt9Rr4Nc7Ks"} {
		if placeholderRE.MatchString(v) {
			t.Errorf("%q taken for a placeholder", v)
		}
	}
}

// A value is a path when each segment between its slashes is a word
// (lower case, or camel or Pascal case), and has no "+" or "=": a base64
// value with a "/" is not.
func TestPathShape(t *testing.T) {
	for _, v := range []string{"/api/v1/users", "assets/img/logo", "application/json", "/Content/Scripts/app.js",
		"https://example.com/oauth/token", "./lib/auth/token", "/api/getUserToken", "/Api/V1/Users",
		"/auth/refresh_token", "secret/data/myapp", "/path/to/secret-key.pem", "/api/Account/GetToken", "/users/{id}/tokens"} {
		if !isPath(v) {
			t.Errorf("%q has the shape of a path", v)
		}
	}
	for _, v := range []string{"pMj/Bjv3rfKMCf3OzdtrC+rOpXJ+M3d+", "7FrdgOcqghGvbJapGNILSL/1vILetD7fHLMrWWVSNdM=",
		"Zx81QpLm2Vt9/Rr4Nc7KsPq3Wd", "a8Kf/Qm2xZ/v7LpRt3NwYb", "image/svg+xml"} {
		if isPath(v) {
			t.Errorf("%q is taken for a path", v)
		}
	}
	// Random base64 with a "/" and no "+" or "=", 20 to 40 characters, 100,000
	// values: at most 0.1% are taken for a path.
	vs := randomValues(6, 100000, 20, 40, b64+"/", "/")
	n := 0
	for _, v := range vs {
		if isPath(v) {
			n++
		}
	}
	t.Logf("%d of %d random base64 values with a slash taken for a path", n, len(vs))
	if n*1000 > len(vs) {
		t.Errorf("%d of %d random values taken for a path: more than 0.1%%", n, len(vs))
	}
}

// A name or a word assigned to a credential's name is not a credential: the
// value reads as words. A word that carries digits is judged as any value is.
func TestGenericSecretLeavesOutNamesAndWords(t *testing.T) {
	for _, x := range []struct{ name, v string }{
		{"tokenKey", "accessToken"}, {"refreshTokenKey", "refreshToken"}, {"passwordInput", "currentPassword"},
		{"secretId", "clientSecret"}, {"tokenStorage", "localStorage"}, {"passwordPolicy", "strongPassword"},
		{"csrfToken", "csrfmiddlewaretoken"}, {"passwordStrength", "veryStrongPassword"}, {"tokenEvent", "onTokenRefreshed"},
		{"apiKeyStorage", "sessionStorage"}, {"passwordMode", "showPassword"}, {"token", "authentication"},
		{"password", "administrator"}, {"apiKey", "development"}, {"secret", "notconfigured"},
		{"token.type", "whitespace"}, {"ManageApiKeys", "permissions.api_keys.manage"}, {"API_TOKEN_FILE", ".oauth-token-cache"},
	} {
		got, left := SecretsCounted(fmt.Sprintf("var c = {%q: %q};", x.name, x.v))
		if len(got) != 0 || left.Total() != 1 {
			t.Errorf("%s: %q is listed or not counted: %+v, left %+v", x.name, x.v, got, left)
		}
	}
	for _, x := range []struct{ name, v string }{{"password", "Summer2024"}, {"password", "Welcome123"}, {"token", "a1b2c3d4e5"}} {
		if got := Secrets(fmt.Sprintf("var c = {%q: %q};", x.name, x.v)); len(got) != 1 || got[0].Value != x.v {
			t.Errorf("%s: %q is not listed: %+v", x.name, x.v, got)
		}
	}
}

// Random letters of both cases rarely read as words. Every pattern of capitals
// and lower-case letters of a length is tried: the share that reads as words
// is the share of random letters-only values of that length left out.
func TestWordShapeKeepsRandomLetters(t *testing.T) {
	for _, n := range []int{16, 20} {
		words := 0
		b := make([]byte, n)
		for p := 0; p < 1<<n; p++ {
			for i := range b {
				b[i] = 'a'
				if p>>i&1 == 1 {
					b[i] = 'A'
				}
			}
			if wordShaped(string(b)) {
				words++
			}
		}
		share := float64(words) / float64(int(1)<<n)
		t.Logf("%d letters: %d of %d patterns read as words (%.3f%%)", n, words, 1<<n, 100*share)
		if share > 0.01 {
			t.Errorf("%d letters: %.2f%% of random values read as words, want at most 1%%", n, 100*share)
		}
	}
}

// A name written with a two-letter word or an acronym reads as words too: a
// tokenizer's state (js-tokens, which build tools bundle) and application
// names under a property that sounds secret are left out and counted.
func TestGenericSecretLeavesOutTwoLetterWordsAndAcronyms(t *testing.T) {
	for _, x := range []struct{ name, v string }{
		{"nextLastSignificantToken", "?NoLineTerminatorHere"}, {"lastSignificantToken", "?InterpolationInTemplate"},
		{"lastSignificantToken", "?InterpolationInJSX"}, {"tokenAction", "signInWithPassword"},
		{"passwordRoute", "goToCheckoutPage"}, {"tokenState", "isLoggedInAlready"},
		{"secretSource", "loadFromRemoteURL"},
	} {
		got, left := SecretsCounted(fmt.Sprintf("var c = {%q: %q};", x.name, x.v))
		if len(got) != 0 || left.Total() != 1 {
			t.Errorf("%s: %q is listed or not counted: %+v, left %+v", x.name, x.v, got, left)
		}
	}
	// Not words: a capital with one letter that is no word, an acronym before
	// the end, a lone capital at the end.
	for _, v := range []string{"QzWxEcRvTbYnUmIk", "aBcDeFgHiJkLmNoP", "getHTTPSResponseXY", "planBvitaminCzzQ", "XKCDQWERTYtoken", "JSXElementOpening"} {
		if wordShaped(v) {
			t.Errorf("%q reads as words", v)
		}
	}
}

// The two-letter words are real letters, so the patterns of capitals alone do
// not measure them: 100,000 random values of 16 and of 20 letters (a fixed
// source) are tried, and the share read as words is what the check leaves out.
// Every pattern of capitals (the test above) gives 0.91% of 16 letters and
// 0.26% of 20 with the acronym that may end a run.
func TestWordShapeKeepsRandomLettersOfBothCases(t *testing.T) {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	rng := rand.New(rand.NewSource(1031))
	// The counts docs/commands/hunt.md states.
	for _, x := range []struct{ n, want int }{{16, 953}, {20, 266}} {
		words := 0
		b := make([]byte, x.n)
		for i := 0; i < 100000; i++ {
			for j := range b {
				b[j] = letters[rng.Intn(len(letters))]
			}
			if wordShaped(string(b)) {
				words++
			}
		}
		if words != x.want || words > 1000 {
			t.Errorf("%d letters: %d of 100000 random values read as words, want %d (the page says so) and at most 1%%", x.n, words, x.want)
		}
	}
}
