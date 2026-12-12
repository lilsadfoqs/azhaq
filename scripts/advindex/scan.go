package main

import (
	"github.com/lilsadfoqs/azhaq/internal/advisory/build"
	"github.com/lilsadfoqs/azhaq/internal/productname"
)

// scanUnmapped are the names the port scan reports that no line of the built
// index reaches and the map's header gives no reason for: names holds the
// index's reachable names (ProductKey to products).
func scanUnmapped(scanNames []string, names map[string][]string, notes build.MapNotes) []string {
	var out []string
	for _, n := range scanNames {
		if _, ok := notes.LeftOut[n]; ok {
			continue
		}
		if _, ok := notes.NoRecord[n]; ok {
			continue
		}
		reached := false
		for _, k := range productname.Keys(n) {
			if len(names[k]) > 0 {
				reached = true
				break
			}
		}
		if !reached {
			out = append(out, n)
		}
	}
	return out
}
