package webextract

import (
	"io/fs"
	"math"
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
	for _, w := range []string{"5 generic-secret candidates left out", "placeholder or parser word 2", "too short 1", "low entropy 1", "label, path or odd characters 1"} {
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
