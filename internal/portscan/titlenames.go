package portscan

import (
	_ "embed"
	"strings"
	"sync"
	"unicode"
)

// titlenames.tsv holds the product names a front page's title is read as,
// built from the shipped detection pack and advisory index by
// scripts/titlenames (a test there fails when the file is stale). One name a
// line: the folded name, the product as it is written, and the sources.
//
//go:embed titlenames.tsv
var titleNamesData string

// TitleNameMin is the fewest characters a folded name may have to be read.
const TitleNameMin = 4

// TitleNameKey folds a title or a name for comparison: lower case, each run of
// characters that are not letters or digits one space, trimmed.
func TitleNameKey(s string) string {
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
		} else {
			space = true
		}
	}
	return b.String()
}

var (
	titleNamesOnce sync.Once
	titleNames     map[string]bool // folded names
)

func titleNameTable() map[string]bool {
	titleNamesOnce.Do(func() {
		titleNames = map[string]bool{}
		for _, line := range strings.Split(titleNamesData, "\n") {
			if line == "" || line[0] == '#' {
				continue
			}
			f := strings.Split(line, "\t")
			if len(f) >= 2 && len(f[0]) >= TitleNameMin {
				titleNames[f[0]] = true
			}
		}
	})
	return titleNames
}

// titleSeparators split a title into the parts a site puts its name beside.
var titleSeparators = strings.NewReplacer(" - ", "\x00", " | ", "\x00", " :: ", "\x00", " \u2014 ", "\x00",
	" \u00b7 ", "\x00", ": ", "\x00")

// dataTitleProduct names the product a title is the name of, as the page
// writes it: the whole title, or the one part of it a separator leaves that is
// a name. Two parts that are different names name none. A title that only
// starts with a name ("Mautic vs Wekan") is no name: read as one it names a
// wrong product.
func dataTitleProduct(title string) string {
	names := titleNameTable()
	if t := strings.TrimSpace(title); names[TitleNameKey(t)] {
		return t
	}
	var found string
	for _, part := range strings.Split(titleSeparators.Replace(title), "\x00") {
		part = strings.TrimSpace(part)
		if !names[TitleNameKey(part)] {
			continue
		}
		if found != "" && TitleNameKey(found) != TitleNameKey(part) {
			return ""
		}
		if found == "" {
			found = part
		}
	}
	return found
}
