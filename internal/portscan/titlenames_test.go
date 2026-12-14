package portscan

import (
	"strings"
	"testing"
)

// A front-page title that is a product's name, as the shipped data knows it, names that product, as the page writes it, and
// no version, with or without a generic word beside it.
func TestTitleNamesProductByItsName(t *testing.T) {
	for title, want := range map[string]string{
		"Dockge":                 "Dockge",        // a detection template's product
		"DOCKGE":                 "DOCKGE",        // the product as the page writes it
		"Login - Dockge":         "Dockge",        // a generic word beside the name
		"Wekan | Admin":          "Wekan",         // either side of a separator
		"Home :: Typesense":      "Typesense",     // two colons
		"Admin \u2014 Wekan":     "Wekan",         // an em dash
		"Sign in: Vaultwarden":   "Vaultwarden",   // a colon and a space
		"  Asgaros FORUM  ":      "Asgaros FORUM", // an advisory index's two-word product
		"Dockge | dockge":        "Dockge",        // one product twice
		"Dockge Dashboard Login": "",              // one word of a name is not a name's end
	} {
		p, v := TitleProduct(title)
		if p != want || v != "" {
			t.Errorf("TitleProduct(%q) = %q, %q; want %q with no version", title, p, v, want)
		}
	}
}

// The data names a product only where no written rule does, so a caller can rank it last.
func TestTitleNamesDataIsSeparateFromTheRules(t *testing.T) {
	if p, _ := RuleTitleProduct("Dockge"); p != "" {
		t.Errorf("RuleTitleProduct(Dockge) = %q, want none", p)
	}
	if p := DataTitleProduct("Dockge"); p != "Dockge" {
		t.Errorf("DataTitleProduct(Dockge) = %q", p)
	}
	if p, _ := RuleTitleProduct("Apache Tomcat/9.0.1"); p != "Apache Tomcat" {
		t.Errorf("RuleTitleProduct(Tomcat) = %q", p)
	}
}

// A title that holds only generic words, an error page's title, or a word that is no whole product
// names no product.
func TestTitleNamesGenericTitleNamesNothing(t *testing.T) {
	for _, title := range []string{
		"Home", "Home Page", "Login", "Login Page", "Sign in", "Dashboard", "Admin Dashboard", "Admin",
		"Index of /", "Welcome", "404 Not Found", "HTTP Status 404 – Not Found", "Error", "Document",
		"Test Page", "API", "Swagger UI", "Example Domain", "Untitled", "Status", "Console", "Portal",
		"Search", "Settings", "Monitor", "Manager", "Server", "Web Server", "Default Page", "It works!", "",
	} {
		if p, _ := TitleProduct(title); p != "" {
			t.Errorf("TitleProduct(%q) = %q, want none", title, p)
		}
	}
}

// Two parts that are different products name none, and a name of fewer than four characters names
// nothing.
func TestTitleNamesTwoProductsAndShortNames(t *testing.T) {
	for _, title := range []string{"Dockge | Wekan", "Wekan - Typesense", "Dockge: Wekan"} {
		if p, _ := TitleProduct(title); p != "" {
			t.Errorf("TitleProduct(%q) = %q, want none: two products answer to it", title, p)
		}
	}
	// "Aim", "CAS" and "EMS" are products of the detection pack.
	for _, title := range []string{"Aim", "CAS", "EMS", "Login - Aim"} {
		if p, _ := TitleProduct(title); p != "" {
			t.Errorf("TitleProduct(%q) = %q, want none: the name is shorter than %d", title, p, TitleNameMin)
		}
	}
	for name := range titleNameTable() {
		if len(name) < TitleNameMin {
			t.Errorf("the table holds %q, shorter than %d", name, TitleNameMin)
		}
	}
}

// A title that only starts with a name, or says "Welcome to" one, names nothing: "Mautic vs
// Wekan" was measured to name a wrong product when it did.
func TestTitleNamesStartOfATitleIsNoName(t *testing.T) {
	for _, title := range []string{
		"Asgaros Forum Login", "Welcome to Asgaros Forum!", "Welcome to Mautic", "Mautic vs Wekan",
		"Dockge Dashboard", "Dockgey",
	} {
		if p, _ := TitleProduct(title); p != "" {
			t.Errorf("TitleProduct(%q) = %q, want none", title, p)
		}
	}
}

// The ten rules written by hand still win, with the version they read.
func TestTitleNamesHandRulesStillWin(t *testing.T) {
	if p, v := titleProduct("Mailpit", []byte(`<link href="/dist/app.css?v1.20.7">`)); p != "Mailpit" || v != "1.20.7" {
		t.Errorf("Mailpit = %q, %q", p, v)
	}
	if p, v := titleProduct("Apache Tomcat/9.0.1", nil); p != "Apache Tomcat" || v != "9.0.1" {
		t.Errorf("Tomcat = %q, %q", p, v)
	}
	if p, _ := titleProduct("RabbitMQ Management", nil); p != "RabbitMQ Management" {
		t.Errorf("RabbitMQ Management = %q", p)
	}
	if p, _ := titleProduct("Welcome to nginx!", nil); p != "nginx" {
		t.Errorf("nginx = %q", p)
	}
}

// A realm is read by the written rules only: a realm that is a product's name by the data is not
// a product's.
func TestTitleNamesRealmIsNotReadByTheData(t *testing.T) {
	if p := RealmProduct("Dockge"); p != "" {
		t.Errorf("RealmProduct(Dockge) = %q, want none", p)
	}
	if p := RealmProduct("Jenkins"); p != "Jenkins" {
		t.Errorf("RealmProduct(Jenkins) = %q", p)
	}
}

func TestTitleNameKey(t *testing.T) {
	for in, want := range map[string]string{
		"  Login -- Dockge!  ": "login dockge",
		"Wiki.js":              "wiki js",
		"S2-059 demo":          "s2 059 demo",
		"":                     "",
		"***":                  "",
	} {
		if got := TitleNameKey(in); got != want {
			t.Errorf("TitleNameKey(%q) = %q, want %q", in, got, want)
		}
	}
	if strings.ToLower(TitleNameKey("ÄB cd")) != TitleNameKey("ÄB cd") {
		t.Error("the folded text is not lower case")
	}
}
