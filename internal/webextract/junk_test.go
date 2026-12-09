package webextract

import (
	"math/rand"
	"strings"
	"testing"
)

func TestJunkURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://app/rest/basket/NaN":                          true,
		"http://app/api/user/undefined/orders":                true,
		"http://testphp.vulnweb.com/login.ph%E2%80%A6":        true,
		"http://testphp.vulnweb.com/login.php).":              true,
		"http://testphp.vulnweb.com/cart.php.%5B":             true,
		"http://demo.testfire.net/1234567890*~1*/index.jsp":   true,
		"http://app/search/%3Cscript%3Ealert(1)%3C/script%3E": true,
		"http://app/rest/basket/6":                            false,
		"http://app/index.jsp?content=inside_contact.htm":     false,
		"http://app/products/(category)":                      false,
		"http://app/a/b.php":                                  false,
		"http://app/":                                         false,
	} {
		if got := JunkURL(raw); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestListingSort(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://dvwa/dvwa/css/?C=N;O=D":          true,
		"http://dvwa/dvwa/css/?C=M;O=A":          true,
		"http://dvwa/docs/?C=S&O=D":              true, // nginx fancyindex
		"http://dvwa/docs/?C=D;O=A;F=2;V=1;P=*":  true,
		"http://dvwa/docs/?C=N":                  false,
		"http://dvwa/docs/?C=X;O=D":              false,
		"http://dvwa/docs/?C=N;O=D;page=2":       false,
		"http://app/search?c=n&o=d":              false,
		"http://app/product?C=N&O=D&id=3":        false,
		"http://dvwa/dvwa/css/":                  false,
		"http://dvwa/vulnerabilities/fi/?page=1": false,
	} {
		if got := ListingSort(raw); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
		if JunkURL(raw) != want {
			t.Errorf("JunkURL(%s) != %v", raw, want)
		}
	}
}

func TestJunkURLPayloads(t *testing.T) {
	for _, raw := range []string{
		"http://testfire.net/__weave/file/etc/passwd",
		"http://testfire.net/api/v1/license/keys-status/;curl%20d9q3n.oast.live",
		"http://a.test/x?q=%27%20or%201%3D1--",
		"http://a.test/x?name=%7B%7B7*7%7D%7D",
		"http://a.test/redirect?to=javascript:alert(1)",
		"http://a.test/..%2f..%2fwin.ini",
		"http://a.test/x?u=%2524%257Bjndi:ldap://x%257D",
	} {
		if !JunkURL(raw) {
			t.Errorf("JunkURL(%s) = false", raw)
		}
	}
	for _, raw := range []string{
		"http://a.test/rest/products/search?q=apple",
		"http://a.test/index.jsp?content=inside_about.htm",
		"http://a.test/api/v1/license/keys-status",
		"http://a.test/blog/post?postId=3",
	} {
		if JunkURL(raw) {
			t.Errorf("JunkURL(%s) = true", raw)
		}
	}
}

func TestJunkURLDotSegments(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://ginandjuice.shop/..":     true, // an archive kept it as written
		"http://a.test/a/./b":            true,
		"http://a.test/a/%2e%2e/b":       true,
		"http://a.test/.well-known/csaf": false,
		"http://a.test/a/b.c/d":          false,
		"http://a.test/..x/y":            false,
	} {
		if got := JunkURL(raw); got != want {
			t.Errorf("JunkURL(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestStringNoise(t *testing.T) {
	for p, want := range map[string]bool{
		// Cut out of a parser table or a minified bundle.
		"/pQ": true, "/SQ": true, "/A": true, "http://a.test/Xy": true,
		// A package named after its owner.
		"/juice-shop/juice-shop": true, "/socket.io/socket.io?x=1": true,
		// A word twice is a route like any other.
		"/admin/admin": false, "/api/api": false, "/test/test": false, "/lodash/lodash": false,
		// Short routes, and anything with a longer segment.
		"/v1": false, "/v3": false, "/api": false, "/me": false, "/id": false, "/go": false,
		"/en/us": false, "/en/US": false, "/v2/Me": false, "/aB/c": false, "/s/1": false, "/api/Q": false, "/Users": false, "/IO/stream": false,
		"/admin/users": false, "/a/a": false, "/": false, "/api/api/v1": false,
	} {
		if got := StringNoise(p); got != want {
			t.Errorf("StringNoise(%s) = %v, want %v", p, got, want)
		}
	}
}

func TestVersionPrefix(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://a.test/v3": true, "http://a.test/v1/": true, "http://a.test/api/v2": true, "http://a.test/V2.1": true,
		"http://a.test/v3/users": false, "http://a.test/api": false, "http://a.test/vue": false, "http://a.test/docs/v2": false,
	} {
		if got := VersionPrefix(raw); got != want {
			t.Errorf("VersionPrefix(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestPayloadKeepsLegitimateURLs(t *testing.T) {
	for _, raw := range []string{
		"http://a.test/loader.js?onload=init",
		"http://a.test/page?x=1&curlang=en",
		"http://a.test/login?next=../dashboard",
		"https://requestbin.example.org/api/items",
		"http://a.test/search?q=rock%20or%20pop",
		"http://a.test/docs/sleep-tracking",
	} {
		if Payload(raw) {
			t.Errorf("Payload(%s) = true", raw)
		}
	}
}

// A scanner's own files and tags, and its random executables, kept by
// an archive, never enter the map; a product page or a file a person
// named does.
func TestJunkURLScannerArtifacts(t *testing.T) {
	for _, raw := range []string{
		"http://testphp.vulnweb.com/acunetix_xsl_inclusion_test.xsl",
		"http://a.test/acunetix-wvs-test-for-some-inexistent-file",
		"http://a.test/netsparker(0).txt",
		"http://a.test/x?invicti=1",
		"http://a.test/search?q=bxss.me/t/xss.html",
		"http://a.test/x?name=appscan_fingerprint",
		"http://a.test/nessus_test.php",
		"http://a.test/qualystest",
		"http://a.test/x?u=http://xss.rocks/x.js",
		"http://testphp.vulnweb.com/7zSo1DIz.exe",
		"http://testphp.vulnweb.com/NhYzAp8A.exe",
		"http://a.test/aB3dEf.dll",
	} {
		if !JunkURL(raw) {
			t.Errorf("JunkURL(%s) = false", raw)
		}
	}
	for _, raw := range []string{
		"http://tenable.test/products/nessus",
		"http://a.test/nessus",
		"http://a.test/docs/qualys-integration",
		"http://a.test/blog/appscan",
		"http://a.test/downloads/Setup64.exe",
		"http://a.test/winrar.exe",
		"http://a.test/files/7zSo1DIz.exe",
		"http://a.test/putty.exe",
		"http://a.test/x?q=netsparker",
	} {
		if JunkURL(raw) {
			t.Errorf("JunkURL(%s) = true", raw)
		}
	}
}

// JunkReason says which kind of junk a URL is, and agrees with JunkURL.
func TestJunkReason(t *testing.T) {
	for raw, want := range map[string]string{
		"http://example.org/page?x=<script>alert(1)</script>": JunkPayload,
		"http://example.org/?q=../../../../etc/passwd":        JunkPayload,
		"http://example.org/acunetix_xsl_inclusion_test.xsl":  JunkScanner,
		"http://example.org/7zSo1DIz.exe":                     JunkScanner,
		"http://example.org/files/?C=N;O=D":                   JunkListing,
		"http://example.org/rest/basket/NaN":                  JunkPlaceholder,
		"http://example.org/a/../b":                           JunkDot,
		"http://example.org/1234567890*~1*/x":                 JunkMalformed,
		"http://example.org/login.php).":                      JunkSentence,
		"http://example.org/reports/2307813.":                 JunkSentence,
		"http://example.org/search?q=cats.":                   JunkSentence,
		"http://example.org/reports/...":                      JunkMalformed,
		"http://example.org/.../x":                            JunkMalformed,
		"http://example.org/reports/abc...":                   JunkMalformed,
		"http://example.org/FUZZ":                             JunkTemplate,
		"http://example.org/FUZZ/FUZ2Z":                       JunkTemplate,
		"http://example.org/admin/FUZZ.php":                   JunkTemplate,
		"http://example.org/HTTP/1.1":                         JunkTemplate,
		"http://example.org/index.php%20HTTP/1.1":             JunkTemplate,
		"http://example.org/{payload}/admin/testing":          JunkTemplate,
		"http://example.org/%7Bpayload%7D/admin/testing":      JunkTemplate,
		"http://example.org/v1.2/a.b":                         "",
		"http://example.org/login.php":                        "",
		"http://example.org/products/nessus":                  "",
	} {
		got := JunkReason(raw)
		if got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
		if JunkURL(raw) != (want != "") {
			t.Errorf("%s: JunkURL disagrees", raw)
		}
	}
}

// A query no page was given, and a NUL byte, are a scanner's probes: the
// archive keeps them beside the clean URL. A query with a name and value, a
// dotted value or a bare word stays.
func TestJunkURLScannerProbeQueries(t *testing.T) {
	for _, raw := range []string{
		"http://testasp.vulnweb.com/t/fit.txt?.",
		"http://testasp.vulnweb.com/t/fit.txt?.tst",
		"http://testasp.vulnweb.com/t/fit.txt?.bak",
		"http://testasp.vulnweb.com/t/fit.txt?.old",
		"http://testasp.vulnweb.com/t/fit.txt?%00",
		"http://testasp.vulnweb.com/t/fit.txt%00.php",
		"http://testasp.vulnweb.com/t/fit.txt?id=1%00",
		"http://testasp.vulnweb.com/t/fit.txt?id=1%2500",
		"http://testasp.vulnweb.com/t/fit.txt?%00=1",
		"http://testasp.vulnweb.com/a%00/b",
		"http://testasp.vulnweb.com/t/fit.txt?..",
		"http://testasp.vulnweb.com/t/fit.txt?;",
		"http://testasp.vulnweb.com/t/fit.txt?*",
		"http://testasp.vulnweb.com/t/fit.txt?-",
		"http://testasp.vulnweb.com/t/fit.txt?%2e",
		"http://testasp.vulnweb.com/t/fit.txt?%2etst",
	} {
		if got := JunkReason(raw); got != JunkScanner {
			t.Errorf("JunkReason(%s) = %q, want %q", raw, got, JunkScanner)
		}
	}
	for _, raw := range []string{
		"http://testasp.vulnweb.com/t/fit.txt",
		"http://testasp.vulnweb.com/t/fit.txt?",
		"http://a.test/x?v=1.2",
		"http://a.test/x?v=.tst",
		"http://a.test/x?file=a.bak",
		"http://a.test/x?id=1",
		"http://a.test/x?id=",
		"http://a.test/x?1.2",
		"http://a.test/style.css?v1.2.3",
		"http://a.test/x?search",
		"http://a.test/x?a=1&.tst",
		"http://a.test/x?q=caf%C3%A9",
		"http://a.test/x?.tst=1",
		"http://a.test/x?100%25",
		"http://a.test/docs/v1.0.0/index.html",
		"http://a.test/files/archive.tar.gz?download",
		"http://a.test/x?.toolongextension1",
	} {
		if got := JunkReason(raw); got != "" {
			t.Errorf("JunkReason(%s) = %q, want none", raw, got)
		}
	}
}

// Real paths close to the fuzzing and request-line junk stay.
func TestJunkTemplateKeepsRealPaths(t *testing.T) {
	for _, raw := range []string{
		"http://a.test/fuzz",
		"http://a.test/fuzzing/FUZZY",
		"http://a.test/docs/http/1.1",
		"http://a.test/docs/HTTP/2",
		"http://a.test/HTTP/Status",
		"http://a.test/users/{id}",
		"http://a.test/api/{version}/orders",
		"http://a.test/payload/admin",
		"http://a.test/payloads",
		"http://a.test/FUZZ-list.txt",
	} {
		if why := JunkReason(raw); why != "" {
			t.Errorf("JunkReason(%s) = %q", raw, why)
		}
	}
}

// A fuzzing keyword or a pasted request line in a query is junk like one in
// a path; real values close to them stay.
func TestJunkTemplateInQuery(t *testing.T) {
	for _, raw := range []string{
		"http://a.test/artists.php?artist=FUZZ",
		"http://a.test/artists.php?artist=FUZZFUZ2Z",
		"http://a.test/artists.php?artist=FUZ2Z",
		"http://a.test/listproducts.php?artist={payload}",
		"http://a.test/listproducts.php?artist=%7Bpayload%7D",
		"http://a.test/a.php?artist=1HTTP/1.1",
		"http://a.test/a.php?artist=1%20HTTP/1.1",
		"http://a.test/a.php?id=2&artist=1+HTTP/1.0",
		"http://a.test/a.php?FUZZ=1",
		"http://a.test/a.php?q=FUZZ.php",
	} {
		if why := JunkReason(raw); why != JunkTemplate {
			t.Errorf("JunkReason(%s) = %q, want %q", raw, why, JunkTemplate)
		}
	}
	for _, raw := range []string{
		"http://a.test/a.php?q=fuzz",
		"http://a.test/a.php?q=FUZZY",
		"http://a.test/a.php?q=fuzzing&x=payload",
		"http://a.test/a.php?q=HTTP/2",
		"http://a.test/a.php?proto=HTTP/1.1",
		"http://a.test/a.php?q=http/1.1",
		"http://a.test/a.php?id={id}",
		"http://a.test/a.php?q=MyHTTP/1.1",
		"http://a.test/a.php?q=a=FUZZ-list",
	} {
		if why := JunkReason(raw); why != "" {
			t.Errorf("JunkReason(%s) = %q, want none", raw, why)
		}
	}
}

// A fuzzer keyword followed by stray symbols (a bullet, a bracket fragment,
// a run of stars), encoded or not, in a path or a query, is the same junk as
// the bare keyword; a word that goes on with letters or digits stays.
func TestJunkTemplateKeywordWithTrailingSymbols(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/FUZZ%E2%80%A2",
		"http://example.com/FUZZ[url",
		"http://example.com/FUZZ[url]",
		"http://example.com/FUZZ%5Burl",
		"http://example.com/FUZZ*****",
		"http://example.com/FUZ2Z%E2%80%A2",
		"http://example.com/FUZZ000003:C=200%E2%80%A2",
		"http://example.com/FUZZ.php%E2%80%A2",
		"http://example.com/FUZZ%E2%80%A2.php",
		"http://example.com/%E2%86%92FUZZ%E2%80%A2",
		"http://example.com/{payload}%E2%80%A2",
		"http://example.com/{FUZZ}[url",
		"http://example.com/a.php?cat=FUZZ*****",
		"http://example.com/a.php?cat=FUZZ***",
		"http://example.com/a.php?cat=FUZZ%E2%80%A2",
		"http://example.com/a.php?cat=FUZZ[url",
		"http://example.com/a.php?cat=FUZZFUZ2Z%E2%80%A2",
		"http://example.com/a.php?cat={payload}%E2%80%A2",
		"http://example.com/a.php?FUZZ%E2%80%A2=1",
		"http://example.com/a.php?FUZZ[url=1",
	} {
		if why := JunkReason(raw); why != JunkTemplate {
			t.Errorf("JunkReason(%s) = %q, want %q", raw, why, JunkTemplate)
		}
	}
	for _, raw := range []string{
		"http://example.com/FUZZY",
		"http://example.com/FUZZ-list",
		"http://example.com/FUZZ-list.txt",
		"http://example.com/FUZZ_list",
		"http://example.com/FUZZ%E2%80%A2list",
		"http://example.com/FUZZ[url]x",
		"http://example.com/FUZZ.php.bak",
		"http://example.com/a.php?cat=FUZZY",
		"http://example.com/a.php?cat=FUZZ-list",
		"http://example.com/a.php?cat=FUZZ[1]x",
		"http://example.com/a.php?cat=fuzz*",
	} {
		if why := JunkReason(raw); why == JunkTemplate {
			t.Errorf("JunkReason(%s) = %q, want a word", raw, why)
		}
	}
}

// The shapes of a pasted fuzzer log, a traversal probe in a query name and
// an injection glued to a value are junk with a reason; the words close to
// them stay.
func TestJunkFuzzerLogsTraversalAndGluedSQL(t *testing.T) {
	for raw, want := range map[string]string{
		"http://vulnweb.com/FUZZMultiple":                                                 JunkTemplate,
		"http://vulnweb.com/FUZZ000003:C=200":                                             JunkTemplate,
		"http://testphp.vulnweb.com/%CB%93%E2%86%92FUZZ":                                  JunkTemplate,
		"http://testphp.vulnweb.com/a/%CB%93%E2%86%92FUZZ.php":                            JunkTemplate,
		"http://testphp.vulnweb.com/a.php?%CB%93%E2%86%92artist=FUZZ000003:C=200":         JunkTemplate,
		"http://testphp.vulnweb.com/a.php?artist=FUZZMultiple":                            JunkTemplate,
		"http://testasp.vulnweb.com/t/fit.txt?.tst5-ExcellenthdghrvubMaleSanskrit/../Gen": JunkPayload,
		"http://a.test/a.php?x/../y=1":                                                    JunkPayload,
		"http://testphp.vulnweb.com/artists.php?artist=1union%20select%20group_concat%28schema_name%29%20from%20information_schema.schemata": JunkPayload,
		"http://a.test/a.php?q=1+union+all+select+1,2":               JunkPayload,
		"http://a.test/a.php?q=x%20from%20information_schema.tables": JunkPayload,
		// as today
		"http://vulnweb.com/listproducts.php?cat=FUZZ": JunkTemplate,
		"http://a.test/fuzz":                           "",
		"http://a.test/a.php?q=fuzz":                   "",
		"http://a.test/FUZZY":                          "",
		"http://a.test/FUZZ-list.txt":                  "",
		"http://a.test/a.php?next=../home":             "",
		"http://a.test/a.php?q=reunion+select+a+seat":  "",
		"http://a.test/docs/information_schema.html":   "",
		"http://a.test/a.php?path=a/b/c":               "",
	} {
		if got := JunkReason(raw); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

// A second URL that follows a character that is no separator is two
// archive records run into one; after / = ? & ; , | or a space it is a
// redirect, a parameter or a list.
func TestJunkGluedURL(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		inner string // "" when the URL is not junk
	}{
		{"http://h/admin/create.sqlA01http://h/artists.php", "http://h/artists.php"},
		{"http://h/a.phpA01http://h/b", "http://h/b"},
		{"http://h/a.php1https://h/b?x=1", "https://h/b?x=1"},
		{"http://h/a.phpHTTP://h/b", "HTTP://h/b"},
		{"http://h/a.phpA01Http://h/b", "Http://h/b"},
		{"http://h/x%3Ahttp://h/b", "http://h/b"}, // %3A is a colon: not a separator
		{"http://h/x:http://h/b", "http://h/b"},
		{"http://h/a?id=1http://h/b", "http://h/b"},
		{"http://h/a?id=1&u=2https://h/b", "https://h/b"},
		{"http://h/a?q=x+http://h/b", ""},
		{"http://h/a?q=1+2http://h/b", "http://h/b"},
		{"http://h/go/http://h/b", ""},
		{"http://h/go/HTTP://h/b", ""},
		{"http://h/go%2Fhttp://h/b", ""},
		{"http://h/go=http://h/b", ""},
		{"http://h/?u=http://h", ""},
		{"http://h/?u=http%3A%2F%2Fh", ""},
		{"http://h/a?x=1&next=https://h/b", ""},
		{"http://h/a?urls=http://h/b,http://h/c", ""},
		{"http://h/a?q=see%20http://h/b", ""},
		{"http://h/a.php#A01http://h/b", ""},
		{"http://h/a.php?x=1#frag/http://h/b", ""},
		// a comma or a space in the path is a second record run in
		{"http://example.com/%20,%20http://example.com/guestbook.php", "http://example.com/guestbook.php"},
		{"http://example.com/,http://example.com/guestbook.php", "http://example.com/guestbook.php"},
		{"http://example.com/a%2Chttp://example.com/b", "http://example.com/b"},
		{"http://example.com/a%20http://example.com/b", "http://example.com/b"},
		{"http://example.com/a,%20https://example.com/b?x=1", "https://example.com/b?x=1"},
		// a comma or an encoded space in a path with no second URL is a page
		{"http://example.com/a,b/c.php", ""},
		{"http://example.com/a%20b,c.php", ""},
		{"http://example.com/a%20b/c%2Cd?x=1", ""},
		{"http://example.com/list,of,pages%20and%20more/index.php", ""},
		{"http://example.com/a,b/c?q=see%20http://example.com/b", ""},
		{"http://example.com/a,b/c?urls=http://example.com/b,http://example.com/c", ""},
		{"http://h/go/http://h/b2http://h/c", "http://h/c"}, // the first is a redirect, the second is glued
		{"http://h/httpd/index.html", ""},
		{"http://h/a.php?next=http", ""},
		{"http://h/", ""},
		{"http://h", ""},
	} {
		if got := GluedURL(tc.raw); got != tc.inner {
			t.Errorf("GluedURL(%s) = %q, want %q", tc.raw, got, tc.inner)
		}
		want := ""
		if tc.inner != "" {
			want = JunkGlued
		}
		if got := JunkReason(tc.raw); got != want {
			t.Errorf("JunkReason(%s) = %q, want %q", tc.raw, got, want)
		}
	}
}

// Boolean SQL fragments, a bare quote after digits, a scanner's name as a
// value and a second URL after a comma are junk, each with its reason.
func TestJunkURLBooleanQuoteScannerAndCommaClasses(t *testing.T) {
	for raw, want := range map[string]string{
		"http://example.org/q1.php?id=1 and 1=1":                      JunkPayload,
		"http://example.org/q4.php?x=1)))and(1=1":                     JunkPayload,
		"http://example.org/q5.php?artist=1 or 1=1":                   JunkPayload,
		"http://example.org/q11.php?x=1%20AND%201=1":                  JunkPayload,
		"http://example.org/q.php?x=1+and+1=2":                        JunkPayload,
		"http://example.org/q.php?x=1%2520or%25201=1":                 JunkPayload,
		"http://example.org/q.php?x=1/**/and/**/1=1--":                JunkPayload,
		"http://example.org/q.php?x=5)%20or%20(7=7":                   JunkPayload,
		"http://example.org/q3.php?id=1'":                             JunkPayload,
		"http://example.org/q.php?id=1%27&b=2":                        JunkPayload,
		"http://example.org/q.php?id=12\"":                            JunkPayload,
		"http://example.org/q12.php?x=acunetix":                       JunkScanner,
		"http://example.org/q.php?a=1&x=Acunetix_WVS_test":            JunkScanner,
		"http://example.org/q.php?ua=sqlmap/1.4":                      JunkScanner,
		"http://example.org/q15.php?x=1&y=2,http://example.org/o.php": JunkGlued,
		"http://example.org/q.php?y=a%2Chttps%3A%2F%2Fother.test%2F":  JunkGlued,
	} {
		if got := JunkReason(raw); got != want {
			t.Errorf("JunkReason(%s) = %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{
		"http://a.test/s?q=rock and roll",
		"http://a.test/s?q=rock%20and%20roll",
		"http://a.test/s?name=O'Brien",
		"http://a.test/s?next=/a,b",
		"http://a.test/s?id=1&b=2",
		"http://a.test/s?year=1999 and later",
		"http://a.test/s?ids=1,2,3&or=5",
		"http://a.test/s?urls=http://a.test/,http://b.test/",
		"http://a.test/s?next=https://other.test/x",
		"http://a.test/s?q=netsparker",
		"http://a.test/s?query=acunetix",
		"http://a.test/s?vendor=nessus",
		"http://a.test/s?tool=acunetixer",
		"http://a.test/s?label=1'x",
		"http://a.test/s?rating=5 or 6 stars",
	} {
		if r := JunkReason(raw); r != "" {
			t.Errorf("JunkReason(%s) = %q, want none", raw, r)
		}
	}
}

// A payload inside an encoded query is dropped as the plain one is: the
// query is read decoded, a ? encoded inside it too, even past a stray %.
func TestJunkPayloadInEncodedQuery(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/?%3Fcmd=shell_exec(%27cat%20%2Fetc%2Fissue%27)",
		"http://example.com/?%3Fid=1%20AND%20%28SELECT%20halfMD5%28NULL%29%20IS%20NULL%29%20IS%20NULL",
		"http://example.com/?%3Fid=1%27%29%3BSELECT%20PG_SLEEP%285%29--",
		"http://example.com/?id=1%27%29%3BSELECT%20PG_SLEEP%285%29--",
		"http://example.com/?id=EXTRACTVALUE(1,CONCAT(0x5c,version()))",
		"http://example.com/?id=1%20AND%20EXTRACTVALUE%281%2CCONCAT%280x5c%2Cversion%28%29%29%29",
		"http://example.com/?id=1%20AND%20UPDATEXML(1,concat(0x7e,user()),1)",
		"http://example.com/?x=1&cmd=system(%27id%27)",
		"http://example.com/?cmd=passthru($_GET[1])",
		"http://example.com/?cmd=cat%20/etc/issue",
		"http://example.com/?id=1+AND+(SELECT+1+FROM+users)",
		"http://example.com/?id=1);SELECT+pg_sleep(5)--",
		// encoded twice, and with a bad escape beside it
		"http://example.com/?%253Fid=1%2527%2529%253BSELECT%2520PG_SLEEP%25285%2529--",
		"http://example.com/?note=100%&id=1%27%29%3BSELECT%20PG_SLEEP%285%29--",
	} {
		if got := JunkReason(raw); got != JunkPayload {
			t.Errorf("JunkReason(%s) = %q, want %q", raw, got, JunkPayload)
		}
	}
}

// A query with an encoded character, SQL words in prose or a parameter
// that is only named like a payload's is a URL a person asked for.
func TestJunkEncodedQueryFalsePositives(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/shop?q=select%20a%20size",
		"http://example.com/shop?q=select+a+size&order=desc",
		"http://example.com/shop?order=desc&sort=name",
		"http://example.com/shop?q=please%20select%20one%20from%20the%20list",
		"http://example.com/shop?note=drop%20me%20a%20line&q=update%20xml%20feed",
		"http://example.com/run?cmd=start",
		"http://example.com/run?cmd=save&id=7",
		"http://example.com/run?cmd=ls%20-la",
		"http://example.com/run?%3Fcmd=start",
		"http://example.com/?q=%C3%A9t%C3%A9&page=2",
		"http://example.com/?q=operating%20system(s)&exec=1",
		"http://example.com/?q=system%20and%20(select%20few)",
		"http://example.com/?q=a%3Bb&r=sleep%20well",
		"http://example.com/?title=C%2B%2B%20%26%20Go&note=100%25",
		"http://example.com/?next=%2Fetc%2Fsettings",
		"http://example.com/?id=1%20%26%20name",
	} {
		if got := JunkReason(raw); got != "" {
			t.Errorf("JunkReason(%s) = %q, want none", raw, got)
		}
	}
}

// The text a mark is matched against is the decoded one: the gate lets
// each one through that the marks match, after the same decoding.
func TestPayloadGateNeverRefusesADecodedMark(t *testing.T) {
	pieces := []string{"pg_sleep(5)", "PG_SLEEP(", "extractvalue(", "UPDATEXML(", "shell_exec(", "passthru(", "proc_open(", "popen(", "system('", "exec($", "eval(\"", "/etc/issue", "';", ");", " select ", "SELECT", "(", " and ", " or ", "1", "=", " ", "%20", "%27", "%28", "%29", "%3B", "%3F", "%25", "%", "+", "?", "&", "x", "id", "cmd"}
	r := rand.New(rand.NewSource(641))
	found := 0
	for n := 0; n < 60000; n++ {
		var b strings.Builder
		for i := r.Intn(10); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		d := decodeForMarks(b.String())
		if payloadMarks.get().MatchString(d) {
			found++
			if !maybePayload(d) {
				t.Fatalf("payloadMarks matches %q (from %q) and its gate refuses it", d, b.String())
			}
		}
	}
	if found < 1500 {
		t.Errorf("only %d of the random texts hold a mark; the test says too little", found)
	}
	// Encoded, the mark is found in the URL by the same rules.
	for _, raw := range []string{"/a?%3Fid=1%27%29%3BSELECT%20PG_SLEEP%285%29--", "/a?x=%65xtractvalue(1,2)"} {
		if payloadKind("http://example.com"+raw) != JunkPayload {
			t.Errorf("%s is not a payload", raw)
		}
	}
}
