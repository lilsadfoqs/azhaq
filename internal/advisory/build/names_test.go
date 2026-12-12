package build

import (
	"slices"
	"testing"
)

func TestProductKeysAreTheProductAndTheVendorWithIt(t *testing.T) {
	for cpe, want := range map[string][]string{
		"boldgrid:w3_total_cache":      {"w3totalcache", "boldgridw3totalcache"},
		`tiki:tikiwiki_cms\/groupware`: {"tikiwikicms/groupware", "tikitikiwikicms/groupware"},
	} {
		if got := ProductKeys(cpe); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", cpe, got, want)
		}
	}
}

// The names are read from the data: a detection template's product, a wappalyzer
// rule, a catalogue entry and a scan name each come with their place.
func TestReportedNamesComeFromTheDataTheBinaryCarries(t *testing.T) {
	r, err := ReportedNames("../../detect/templates.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	want := map[Reported]bool{
		{"Jenkins API", FromDetect}: true, {"W3 Total Cache", FromWappalyzer}: true,
		{"pandora_fms", FromCatalogue}: true, {"Pure-FTPd", FromPortScan}: true,
	}
	for _, x := range r {
		delete(want, x)
	}
	if len(want) > 0 {
		t.Errorf("not reported: %v", want)
	}
}

func TestUnreachedNamesFoldToAProductAndSkipWhatReachesOrIsExplained(t *testing.T) {
	rep := []Reported{{"Directorist", FromWappalyzer}, {"Apache Tika", FromDetect}, {"Riak", FromPortScan}, {"Nothing", FromDetect}, {"directorist", FromCatalogue}}
	products := []string{"wpwax:directorist", "apache:tika", "basho:riak"}
	reach := func(n string) bool { return n == "Apache Tika" }
	notes := MapNotes{NoRecord: map[string]string{"Riak": "none"}}
	var got []string
	for _, u := range UnreachedNames(rep, products, reach, notes) {
		got = append(got, u.Name+"="+u.Products[0])
	}
	if want := []string{"Directorist=wpwax:directorist", "directorist=wpwax:directorist"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
