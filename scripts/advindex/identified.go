package main

import (
	"github.com/lilsadfoqs/azhaq/internal/advisory/build"
	"github.com/lilsadfoqs/azhaq/internal/productname"
)

// identifiedUnmapped are the names a detection template, a wappalyzer rule or the
// port scan reports that fold to a product the NVD feeds hold records for (held:
// vendor:product to record count), that no line of the built index reaches
// (names: ProductKey to products) and that the header gives no reason for. The
// -cpe catalogue's names are listed apart, by the catalogue section.
func identifiedUnmapped(reported []build.Reported, held map[string]int, names map[string][]string, notes build.MapNotes) []build.Unreached {
	var own []build.Reported
	for _, r := range reported {
		if r.From != build.FromCatalogue {
			own = append(own, r)
		}
	}
	products := make([]string, 0, len(held))
	for c := range held {
		products = append(products, c)
	}
	reach := func(name string) bool {
		for _, k := range productname.Keys(name) {
			if len(names[k]) > 0 {
				return true
			}
		}
		return false
	}
	return build.UnreachedNames(own, products, reach, notes)
}
