package webextract

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// patterns made from a name are compiled once per name: a script names
// the same few hundred, and each is asked about at every call.
var (
	namedRE    sync.Map
	namedCount int64
	namedMu    sync.Mutex
)

// namedPattern is regexp.Compile with the answer kept, up to a cap.
func namedPattern(src string) (*regexp.Regexp, error) {
	if re, ok := namedRE.Load(src); ok {
		return re.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(src)
	if err != nil {
		return nil, err
	}
	namedMu.Lock()
	if namedCount < 4096 {
		namedCount++
		namedRE.Store(src, re)
	}
	namedMu.Unlock()
	return re, nil
}

// lastAssignment is where the one character after the "=" is, in the last
// match in s of  (?:^|[^\w$.]|this\.)FIELD\s*=([^=>])  as the pattern's
// FindAll takes the matches (none starts inside another), or false when
// there is none. In plain ASCII text it looks only at the places field is;
// any other text is given to the pattern itself.
func lastAssignment(s, field string) (int, bool) {
	if field == "" || !isASCII(s) {
		re, err := namedPattern(`(?:^|[^\w$.]|this\.)` + regexp.QuoteMeta(field) + `\s*=([^=>])`)
		if err != nil {
			return 0, false
		}
		locs := re.FindAllStringSubmatchIndex(s, -1)
		if len(locs) == 0 {
			return 0, false
		}
		return locs[len(locs)-1][2], true
	}
	type cand struct{ start, value, end int }
	var cands []cand
	for from := 0; ; {
		i := strings.Index(s[from:], field)
		if i < 0 {
			break
		}
		f := from + i
		from = f + 1
		var start int
		switch {
		case f == 0:
			start = 0
		case f >= 5 && s[f-5:f] == "this.":
			start = f - 5
		case !isNameByte(s[f-1]):
			start = f - 1
		default:
			continue
		}
		j := skipReSpace(s, f+len(field))
		if j+1 >= len(s) || s[j] != '=' || s[j+1] == '=' || s[j+1] == '>' {
			continue
		}
		cands = append(cands, cand{start, j + 1, j + 2})
	}
	sort.SliceStable(cands, func(a, b int) bool { return cands[a].start < cands[b].start })
	cursor, last := 0, -1
	for _, c := range cands {
		if c.start >= cursor {
			last, cursor = c.value, c.end
		}
	}
	return last, last >= 0
}

// isNameByte is [\w$.].
func isNameByte(c byte) bool { return c == '.' || isIdentByte(c) }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
