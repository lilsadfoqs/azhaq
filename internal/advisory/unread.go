package advisory

import "github.com/lilsadfoqs/azhaq/types"

// Unread are the listeners a stage named by product alone, with no version
// read: nothing could be matched to them, and a reader must not take that for
// "no advisory". withVersion is what Services gave for the same observations;
// a product that one of its services names on the same listener (a name and
// its address are one) is not unread.
func Unread(obs []types.StoredObservation, withVersion []Service) []Service {
	listenerOf := listenerFn(NameAddrs(obs))
	has := map[string]bool{}
	for _, s := range withVersion {
		has[listenerOf(s)+"|"+identity(s.Product)] = true
	}
	var out []Service
	seen := map[string]bool{}
	for _, s := range ServicesAnyVersion(obs) {
		k := listenerOf(s) + "|" + identity(s.Product)
		if s.Product == "" || s.Version != "" || has[k] || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}
