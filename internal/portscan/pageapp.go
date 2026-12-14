package portscan

// The readers of a page's own words, for a caller that holds a stored answer
// (its title, its generator meta, its headers) and not the connection: the
// same rules the port scan names a web service by, so `ports` and `run` name
// one page alike.

// TitleProduct names the application a page's <title> names, by the title
// rules the port scan reads a page with, and the version the title itself
// states (Apache Tomcat/9.0.1).
func TitleProduct(title string) (product, version string) { return titleProduct(title, nil) }

// RuleTitleProduct is TitleProduct by the written title rules only, which a
// header, a technology or a template of the same product does not outrank.
func RuleTitleProduct(title string) (product, version string) { return ruleTitleProduct(title, nil) }

// DataTitleProduct names the product a title is the name of by the shipped
// data (see titlenames.go), as the page writes it. It is the weakest source:
// a caller lets every other source of the same product win over it.
func DataTitleProduct(title string) string { return dataTitleProduct(title) }

// GeneratorProduct reads the content of a generator meta tag: the product and
// the version its last word states.
func GeneratorProduct(content string) (product, version string) { return generatorContent(content) }

// HeaderProduct reads the product and version a Server or X-Powered-By value
// names, as the port scan does.
func HeaderProduct(value string) (product, version string) { return serverProduct(value) }

// RealmProduct names the product a WWW-Authenticate realm names ("ActiveMQRealm"
// is ActiveMQ's), by the table of realms and the title rules; a realm states
// no version.
func RealmProduct(realm string) string { return realmProduct(realm) }
