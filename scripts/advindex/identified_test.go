package main

import (
	"slices"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/advisory/build"
)

// A reported name is listed when it folds to a product the feeds hold records for and
// nothing reaches it or explains it; a line that reaches, a reason, a catalogue name
// and a name of no product the feeds hold take it off.
func TestIdentifiedUnmapped(t *testing.T) {
	reported := []build.Reported{
		{Name: "W3 Total Cache", From: build.FromWappalyzer},
		{Name: "Directorist", From: build.FromWappalyzer},
		{Name: "Backdrop CMS", From: build.FromDetect},
		{Name: "Riak", From: build.FromPortScan},
		{Name: "Nothing In The Feeds", From: build.FromDetect},
		{Name: "w3_total_cache", From: build.FromCatalogue},
		{Name: "Zerof Web Server", From: build.FromDetect}, // vendor and product together: zerof web_server
	}
	held := map[string]int{"boldgrid:w3_total_cache": 14, "backdropcms:backdrop_cms": 16, "wpwax:directorist": 13, "zerof:web_server": 3, "basho:riak": 4}
	names := map[string][]string{advisory.ProductKey("Directorist"): {"wpwax:directorist"}}
	notes := build.MapNotes{NoRecord: map[string]string{"Riak": "none"}}
	var got []string
	for _, u := range identifiedUnmapped(reported, held, names, notes) {
		got = append(got, u.Name)
	}
	if want := []string{"W3 Total Cache", "Backdrop CMS", "Zerof Web Server"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
