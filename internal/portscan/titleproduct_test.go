package portscan

import "testing"

// A title names a product only when it is the product's own whole word for
// itself; a title that mentions one names none (#655).
func TestTitleProductNamesOnlyAWholeTitle(t *testing.T) {
	for title, want := range map[string]string{
		"ownCloud":                          "ownCloud", // the sign-in page of ownCloud 10, recorded
		"OwnCloud":                          "ownCloud",
		"Welcome to nginx!":                 "nginx",
		"How to install ownCloud on Debian": "",
		"ownCloud vs Nextcloud":             "",
		"Files":                             "",
	} {
		if got, _ := TitleProduct(title); got != want {
			t.Errorf("%q: %q, want %q", title, got, want)
		}
	}
}
