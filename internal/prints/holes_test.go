package prints

import (
	"slices"
	"testing"
)

func TestCompare(t *testing.T) {
	up := []string{"1.2-alpha1", "1.2-beta2", "1.2-rc1", "1.2-rc2", "1.2", "1.2a", "1.2p1", "1.2p2", "1.2.1", "1.10", "2.0"}
	for i, a := range up {
		for j, b := range up {
			if got, want := compare(a, b), min(1, max(-1, i-j)); got != want {
				t.Errorf("%s and %s: %d, want %d", a, b, got, want)
			}
		}
	}
	if compare("1.2", "1.2.0") != 0 {
		t.Error("1.2 is 1.2.0")
	}
}

func TestHoles(t *testing.T) {
	s := Load()
	for _, c := range []struct {
		product, version, cve string
		want                  bool
	}{
		{"Apache HTTP Server", "2.4.49", "CVE-2021-41773", true},
		{"Apache HTTP Server", "2.4.51", "CVE-2021-41773", false},
		{"PHP", "7.2.10", "CVE-2019-11043", true},
		{"PHP", "7.2.24", "CVE-2019-11043", false},
		{"Samba", "4.6.3", "CVE-2017-7494", true},
		{"Samba", "4.6.4", "CVE-2017-7494", false},
		{"phpMyAdmin", "4.8.1", "CVE-2018-12613", true},
		{"PHP", "7", "CVE-2019-11043", false},
		{"No Such Thing", "1.0", "", false},
		{"Server", "1.0", "", false},
		{"Shopware", "6.3.5.1", "CVE-2021-32710", true}, // not in the data of names, but in that of holes
		{"Shopware", "6.3.5.2", "CVE-2021-32710", false},
		{"contact-form-7" + Plugin, "5.3.1", "CVE-2020-35489", true},
		{"contact-form-7" + Plugin, "5.3.2", "CVE-2020-35489", false},
	} {
		got := s.Holes(c.product, c.version)
		if has := slices.ContainsFunc(got, func(h Hole) bool { return h.CVE == c.cve }); has != c.want {
			t.Errorf("%s %s: %s is %v, want %v; %d holes, identifiers %v", c.product, c.version, c.cve, has, c.want, len(got), s.ids(c.product))
		}
	}
	if got := s.Holes("Apache HTTP Server", "2.4.49"); len(got) == 0 || !got[0].Exploited {
		t.Errorf("those that were used come first: %v", got)
	}
}
