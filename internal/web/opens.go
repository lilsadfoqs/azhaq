package web

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

// kinds are things that should not stand open, told by what an answer holds,
// wherever it is. The severities are a choice.
var kinds = []struct {
	id, name, severity string
	page               bool // may be a web page; else only what is none
	re                 *regexp.Regexp
}{
	{"directory-listing", "Directory listing", "low", true, regexp.MustCompile(`(?i)<title>\s*(?:Index of|Directory:|Directory listing (?:for|of)|Listing directory)\s*[\[/]|<A HREF="[^"]*">\[To Parent Directory\]</A>|<h1>Index of /`)},
	{"private-key", "Private key", "high", false, regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----`)},
	{"environment-file", "Environment file", "high", false, regexp.MustCompile(`(?m)\A(?:\s*(?:#[^\n]*)?\n)*(?:export )?[A-Za-z_]\w*=[^\n<]*\n(?:[^\n<]*\n)*?(?:export )?[A-Z][A-Z0-9_]*(?:KEY|SECRET|PASS(?:WORD)?|TOKEN|HOST|URL|USER(?:NAME)?)=`)},
	{"database-dump", "Database dump", "high", false, regexp.MustCompile(`(?i)\A.{0,300}\s?-- (?:MySQL|MariaDB|PostgreSQL|phpMyAdmin|SQLite|Adminer)[^\n]*(?:dump|\d)|(?im)^(?:CREATE TABLE|INSERT INTO) [^\n]{3,}`)},
	{"heap-dump", "Java heap dump", "high", false, regexp.MustCompile(`\AJAVA PROFILE 1\.0`)},
	{"password-in-file", "Password in a configuration file", "high", false, regexp.MustCompile(`(?im)^\s*[$"'<]?[\w.\[\]'"-]*(?:password|passwd|secret|api_?key)["'\]]*\s*(?:=>|=|:|>)\s*["']?([^\s"'<>{}()$*]{4,})["']?\s*(?:[,;]|</\w+>)?\s*$`)},
	{"version-control", "Version control data", "medium", false, regexp.MustCompile(`\A(?:ref: refs/|\[core\]\s|DIRC\x00\x00\x00|SQLite format 3\x00(?s:.*?)wc\.db|\d{1,2}\n\ndir\n)`)},
	{"phpinfo", "PHP information", "low", true, regexp.MustCompile(`(?i)<title>[^<]*phpinfo\(\)|<h1 class="p">PHP Version`)},
	{"api-description", "Description of an API", "info", true, regexp.MustCompile(`(?i)\A\s*\{(?s:.*?)"(?:swagger|openapi)"\s*:\s*"\d|\A(?:swagger|openapi):\s*["']?\d|swagger-ui(?:-bundle|-standalone-preset)?(?:\.min)?\.js|<(?:wsdl:)?definitions\s[^>]*schemas\.xmlsoap\.org/wsdl`)},
	{"graphql-console", "GraphQL console", "low", true, regexp.MustCompile(`(?i)<title>[^<]*(?:graphi?ql|graphql playground|altair)`)},
	{"server-status", "Status page of the server", "low", true, regexp.MustCompile(`(?i)<title>(?:Apache Status|Server Information|Tomcat Status)|\AActive connections: \d+ ?\n`)},
	{"actuator", "Management address of an application", "medium", true, regexp.MustCompile(`\A\s*\{\s*"(?:_links"\s*:\s*\{\s*"self|activeProfiles"\s*:|contexts"\s*:\s*\{|propertySources"\s*:|status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE)"\s*[,}])`)},
	{"metrics", "Metrics", "low", false, regexp.MustCompile(`(?m)^# (?:HELP|TYPE) \w+ `)},
	{"debug-page", "Debugger", "medium", true, regexp.MustCompile(`Werkzeug Debugger|because you have <code>DEBUG = True|(?i:<title>[^<]*(?:Whoops!|Ignition|Symfony Profiler|Django Debug))|Action Controller: Exception|<title>[^<]*Yii Debugger`)},
	{"stack-trace", "Inner error with its place in the code", "low", true, regexp.MustCompile(`Traceback \(most recent call last\):|(?s:\bat [\w$.]+\([\w$]+\.(?:java|kt|scala|groovy):\d+\).{0,300}?\bat [\w$.<>]+\([\w$]+\.(?:java|kt|scala|groovy):\d+\))|(?:Fatal error|Warning|Parse error)</b>: .{0,300}? on line <b>\d+|SQLSTATE\[\w+\]|ORA-\d{5}:|\bat [\w.<>]+\([^)\n]{0,200}\) in [A-Za-z]:\\[^\n]{3,200}:line \d+`)},
	{"log-file", "Log", "medium", false, regexp.MustCompile(`(?m)(?:^[\[(]?(?:[A-Z]+[ :\]]+\[?)?\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[^\n]*\n){3}|(?:^\S+ \S+ \S+ \[\d\d/\w{3}/\d{4}:[^\n]*\n){3}`)},
	{"backup-archive", "Archive or database, as a file", "medium", false, nil},
	{"database-open", "Database that answers anybody", "high", false, regexp.MustCompile(`\A\s*\{(?s:.{0,500})(?:"cluster_name"\s*:\s*"(?s:.{0,800})"lucene_version"|"couchdb"\s*:\s*"Welcome")`)},
}

var (
	// What a translation or a form says of a password, not one.
	reNoValue = regexp.MustCompile(`(?i)^(?:\w*pass\w*|string|text|true|false|null|none|input|hidden|required|optional|secret|token|\w*api_?key)$`)
	reShop    = regexp.MustCompile(`(?i)\.(?:zip|gz|tgz|7z|rar|bz2|xz|lz|z|tar|db|sqlite3?|sqlitedb|jar|war|docx|xlsx|pptx|odt|apk|epub)$`)
	reCode    = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|md|markdown|ts|tsx|svg|po|pot)$`)
)

// opens tells what stands open and should not.
func (r *Run) opens(a *Answer) {
	if r.Prints == nil {
		return
	}
	tell := func(id, name, severity string) {
		r.Sink.Add(id+" "+Route(a.URL), Fact{Kind: "open", URL: a.URL.String(), Status: a.Status, Name: name, Severity: severity, Rule: id, Check: "curl -ski '" + strings.ReplaceAll(a.URL.String(), "'", "%27") + "'"})
	}
	page := strings.Contains(a.Type, "html") || a.Type == "" && looksHTML(a.Body)
	body, is := a.Body[:min(len(a.Body), 64<<10)], -1
	for i, k := range kinds {
		m := [][]byte(nil)
		switch {
		case page && !k.page, a.Status != 200 && k.id != "stack-trace" && k.id != "debug-page":
		case k.id == "backup-archive":
			if reBackup(a.URL) && packed(body) {
				m = [][]byte{nil}
			}
		case !k.page && reCode.MatchString(a.URL.Path):
		default:
			m = k.re.FindSubmatch(body)
		}
		if m != nil && (len(m) < 2 || !reNoValue.Match(m[1])) {
			is = i
			break
		}
	}
	if is >= 0 && whole[kinds[is].id] { // several templates know some of these
		tell(kinds[is].id, kinds[is].name, kinds[is].severity)
		return
	}
	all := r.Prints.Opens(prints.Answer{Path: a.URL.RequestURI(), Status: a.Status, Header: a.Header, Body: a.Body})
	for _, o := range all {
		tell(o.ID, o.Name, o.Severity)
	}
	if len(all) == 0 && is >= 0 { // else a template knows it by its place
		tell(kinds[is].id, kinds[is].name, kinds[is].severity)
	}
}

// whole are the kinds that say all there is to say.
var whole = map[string]bool{"private-key": true, "environment-file": true, "database-dump": true, "phpinfo": true, "api-description": true, "backup-archive": true, "log-file": true}

// packed knows an archive or the file of a database by how it begins.
func packed(b []byte) bool {
	for _, m := range []string{"PK\x03\x04", "\x1f\x8b\x08", "7z\xbc\xaf\x27\x1c", "Rar!\x1a\x07", "BZh", "\xfd7zXZ\x00", "\x1f\x9d", "\x1f\xa0", "LZIP", "SQLite format 3\x00"} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return len(b) > 262 && string(b[257:262]) == "ustar"
}

func looksHTML(b []byte) bool {
	s := strings.ToLower(string(b[:min(len(b), 512)]))
	return strings.Contains(s, "<html") || strings.Contains(s, "<!doctype html")
}

// reBackup: an archive a site offers for download has a name of its own; a
// copy of the site is named as one, or after the host.
func reBackup(u *url.URL) bool {
	name := strings.ToLower(u.Path[strings.LastIndexByte(u.Path, '/')+1:])
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	own, _, _ := strings.Cut(host, ".")
	return reShop.MatchString(name) && (reCopy.MatchString(name) || len(own) > 2 && strings.HasPrefix(name, own))
}

var reCopy = regexp.MustCompile(`(?i)back|bak|dump|db|sql|old|www|htdocs|site|web|public|copy|archive|src|source|\d{4}-?\d\d`)
