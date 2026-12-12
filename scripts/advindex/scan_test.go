package main

import (
	"slices"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/advisory/build"
)

// A scan name is listed when no line of the index reaches it and the header
// gives no reason; a reason, or a line that reaches records, takes it off.
func TestScanUnmapped(t *testing.T) {
	names := map[string][]string{advisory.ProductKey("Pure-FTPd"): {"pureftpd:pure-ftpd"}, advisory.ProductKey("Tomcat"): {"apache:tomcat"}}
	notes := build.MapNotes{
		LeftOut:   map[string]string{"Java RMI": "a protocol"},
		NoRecord:  map[string]string{"Riak": "no record"},
		NoVersion: map[string]string{"Mailpit": "no version"},
	}
	got := scanUnmapped([]string{"Apache Tomcat", "Java RMI", "Minecraft", "Pure-FTPd", "Riak", "Ubiquiti"}, names, notes)
	if want := []string{"Minecraft", "Ubiquiti"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
