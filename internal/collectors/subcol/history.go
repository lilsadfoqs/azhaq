package subcol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// historyName is the source that gives back the names earlier runs found:
// passive sources answer differently each time (subdomain.center returns a
// random 500 of 6,300), so what one run found is kept for the next.
const historyName = "history"

// maxHistory caps the names kept per apex; the oldest last_seen go first.
var maxHistory = 200000

var now = time.Now

// seenName is what is kept about one name.
type seenName struct {
	First   string   `json:"first_seen"`
	Last    string   `json:"last_seen"`
	Sources []string `json:"sources,omitempty"`
}

// dataDirKey carries the data directory of a run to the history source.
type dataDirKey struct{}

// dataDir is where this run keeps the name history: Options.DataDir, else
// $AZHAQ_DATA_DIR, else nowhere: a history is shared between runs only
// when the user names its directory.
func (o Options) dataDir() string {
	if o.DataDir != "" {
		return o.DataDir
	}
	return os.Getenv("AZHAQ_DATA_DIR")
}

// historyPath is the file of an apex under dir, or "" when there is no place for it.
func historyPath(dir, apex string) string {
	if dir == "" || apex == "" || strings.ContainsAny(apex, `/\`) || strings.HasPrefix(apex, ".") {
		return ""
	}
	return filepath.Join(dir, "names", apex+".json")
}

var historyMu sync.Mutex // one read-modify-write at a time in this process

func loadHistory(path string) (map[string]seenName, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]seenName{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]seenName{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// historySource returns the stored names of the apex. It is a verify source:
// a stored name counts only if it resolves now.
func historySource() source {
	return source{
		name: historyName, need: noKey, deflt: true, verify: true,
		collect: func(ctx context.Context, domain string, _ []string, _ *subscraping.Session) ([]string, error) {
			dir, _ := ctx.Value(dataDirKey{}).(string)
			path := historyPath(dir, domain)
			if path == "" {
				return nil, nil
			}
			historyMu.Lock()
			m, err := loadHistory(path)
			historyMu.Unlock()
			if err != nil {
				return nil, err
			}
			names := make([]string, 0, len(m))
			for n := range m {
				names = append(names, n)
			}
			sort.Strings(names)
			return names, nil
		},
	}
}

// remember stores the names a run kept (foundBy gives each one's sources),
// through a temp file and a rename so a crash leaves the old file whole.
// A name in unverified was never seen to resolve and is not stored. It
// returns how many names it wrote.
func remember(dir, domain string, names []string, foundBy map[string][]string, unverified map[string]bool) (int, error) {
	path := historyPath(dir, domain)
	if path == "" || len(names) == 0 {
		return 0, nil
	}
	historyMu.Lock()
	defer historyMu.Unlock()
	m, err := loadHistory(path)
	if err != nil {
		// A file that does not parse is set aside, not overwritten.
		if rerr := os.Rename(path, path+".bad"); rerr != nil {
			return 0, err
		}
		m = map[string]seenName{}
	}
	stamp := now().UTC().Format(time.RFC3339)
	stored := 0
	for _, n := range names {
		by := foundBy[n]
		if unverified[n] {
			continue
		}
		stored++
		e, ok := m[n]
		if !ok {
			e.First = stamp
		}
		e.Last = stamp
		for _, s := range by {
			if s != historyName && !has(e.Sources, s) {
				e.Sources = append(e.Sources, s)
			}
		}
		sort.Strings(e.Sources)
		m[n] = e
	}
	if stored == 0 {
		return 0, nil // nothing new to keep: the file is not written
	}
	if len(m) > maxHistory {
		old := make([]string, 0, len(m))
		for n := range m {
			old = append(old, n)
		}
		sort.Slice(old, func(i, j int) bool {
			if m[old[i]].Last != m[old[j]].Last {
				return m[old[i]].Last < m[old[j]].Last
			}
			return old[i] < old[j]
		})
		for _, n := range old[:len(m)-maxHistory] {
			delete(m, n)
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return stored, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return stored, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return stored, err
	}
	_, werr := tmp.Write(raw)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(tmp.Name()) //nolint:errcheck // Best-effort cleanup of temporary data.
		return stored, werr
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name()) //nolint:errcheck // Best-effort cleanup of temporary data.
		return stored, err
	}
	return stored, nil
}

func has(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
