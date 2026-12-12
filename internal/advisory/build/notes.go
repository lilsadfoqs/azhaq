package build

import (
	"bufio"
	"io"
	"strings"
)

// MapNotes are the names the header of the product map gives a reason for,
// each as name to reason: a name left out on purpose, a name NVD has no
// record for, and a mapped name whose greeting states no release.
type MapNotes struct {
	LeftOut, NoRecord, NoVersion map[string]string
}

// ParseMapNotes reads the `# left-out: NAME: reason`, `# no-record: NAME: reason`
// and `# no-version: NAME: reason` lines of the product map.
func ParseMapNotes(r io.Reader) (MapNotes, error) {
	n := MapNotes{LeftOut: map[string]string{}, NoRecord: map[string]string{}, NoVersion: map[string]string{}}
	tags := map[string]map[string]string{"# left-out: ": n.LeftOut, "# no-record: ": n.NoRecord, "# no-version: ": n.NoVersion}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		for tag, into := range tags {
			if rest, ok := strings.CutPrefix(sc.Text(), tag); ok {
				name, reason, _ := strings.Cut(rest, ": ")
				into[name] = reason
			}
		}
	}
	return n, sc.Err()
}
