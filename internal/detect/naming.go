package detect

import "strings"

// noiseWords end a template title without being part of the product name.
// Longer phrases come first so "- Detect" goes before "Detect".
var noiseWords = []string{
	"- detect", "detection template", "detect test", "detection", "detected", "detect",
	"instance default", "instances", "instance",
	"panel", "login", "page", "exposure", "exposed", "version", "fingerprint", "dashboard",
}

// keep are names that end in a noise word that is part of the product: the
// word stays when it is all that would be cut.
var keep = []string{"azure container instance"}

// glued are the check words a title may run onto the word before it
// ("PanelDetection"); they are split off before the trailing words go.
var glued = []string{"Detection", "Detected"}

// splitGlued puts a space before a trailing "Detection" that a lower-case
// letter runs into: "WebMail PanelDetection" is "WebMail Panel Detection".
func splitGlued(name string) string {
	for _, g := range glued {
		i := len(name) - len(g)
		if i > 0 && strings.HasSuffix(name, g) && name[i-1] >= 'a' && name[i-1] <= 'z' {
			return name[:i] + " " + g
		}
	}
	return name
}

// dropAcronym removes a trailing "(NRM)" style group: once the words after it
// are gone it only repeats the name.
func dropAcronym(name string) string {
	if !strings.HasSuffix(name, ")") {
		return name
	}
	i := strings.LastIndex(name, " (")
	if i <= 0 {
		return name
	}
	for _, c := range name[i+2 : len(name)-1] {
		if c < 'A' || c > 'Z' {
			return name
		}
	}
	return strings.TrimSpace(name[:i])
}

// Product turns a template title into a product name: trailing noise words
// are removed repeatedly (case-insensitive, whole words), along with stray
// dashes and spaces. A title that is only noise is returned unchanged.
func Product(title string) string {
	name := splitGlued(strings.TrimSpace(title))
	stripped := false
	for {
		before := name
		name = strings.TrimRight(name, " -\t")
		lower := strings.ToLower(name)
		for _, w := range noiseWords {
			if !strings.HasSuffix(lower, w) {
				continue
			}
			cut := len(name) - len(w)
			if cut > 0 && !isBreak(name[cut-1]) {
				continue
			}
			for _, k := range keep {
				if strings.HasPrefix(lower, k) && cut < len(k) {
					cut = len(k)
				}
			}
			if cut == len(name) {
				continue
			}
			name = name[:cut]
			stripped = stripped || strings.Contains(w, "detect") || strings.HasPrefix(w, "instance")
			break
		}
		name = strings.TrimRight(name, " -\t")
		if name == before {
			break
		}
	}
	if stripped {
		name = dropAcronym(name)
	}
	// A title can lead with the noise too: "Detect Springboot Actuators".
	for _, lead := range []string{"detect ", "detection of ", "exposed "} {
		if len(name) > len(lead) && strings.EqualFold(name[:len(lead)], lead) {
			name = strings.TrimSpace(name[len(lead):])
		}
	}
	if name == "" {
		return strings.TrimSpace(title)
	}
	return name
}

func isBreak(c byte) bool { return c == ' ' || c == '-' || c == '\t' }

var spacer = strings.NewReplacer("-", " ", "_", " ")

// Humanise makes a matcher name readable: "-" and "_" become spaces.
func Humanise(name string) string {
	return strings.TrimSpace(spacer.Replace(name))
}

// MatcherNamed reports whether a template names its products through matcher
// names: an or-template with at least this many distinct matcher names is a
// shared detector (tech-detect, favicon-detect, a CMS plugin list) whose
// title is generic.
const MatcherNamed = 5
