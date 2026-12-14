package main

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/detect"
)

// plantedRow is what the exposure checks find on an app that serves such
// files. The apps of the other rows serve none, so there the requests only
// cost time and the row cannot show what they are for. The stand-in below
// serves files written the way the real ones look, and pages that only look
// like them; a run names the files it finds by an exposed-file finding.
type plantedRow struct {
	URL      string       `json:"url"`
	Planted  int          `json:"planted"`
	Decoys   int          `json:"decoys"`
	InPack   int          `json:"planted_on_pack_paths"` // planted files at a path the exposure pack asks
	Runs     []plantedRun `json:"runs"`
	NotNamed []string     `json:"not_named,omitempty"` // of the default run
}

// plantedRun is one run of the whole map of the stand-in.
type plantedRun struct {
	Flags    string   `json:"flags"` // "" for the default run
	Requests int      `json:"requests"`
	Seconds  float64  `json:"seconds"`
	Named    int      `json:"planted_named"`          // planted files an exposed-file finding names
	Decoy    []string `json:"decoys_named,omitempty"` // decoy paths an exposed-file finding names
	Other    []string `json:"named_by_another_kind,omitempty"`
	Findings int      `json:"findings"`
}

// plantedFile is a file the stand-in serves at its usual path. Body is built
// when it is served, so a value of a secret's shape is never one literal in
// the tree.
type plantedFile struct {
	Path string
	Kind string // configuration and secrets, backups and dumps, version control, development and CI, debug and status, logs, API descriptions
	What string
	Type string // Content-Type of a page a program writes; "" for a file served from disk, typed by staticType
	Body func() string
}

// staticType is the type a web server gives a file on disk by its extension,
// as nginx's default mime.types does; any other extension is a download.
func staticType(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return "text/html"
	case ".xml":
		return "text/xml"
	case ".json":
		return "application/json"
	case ".txt":
		return "text/plain"
	case ".js":
		return "application/javascript"
	}
	return "application/octet-stream"
}

// plantedDecoy is a path the exposure pack asks that answers 200 with
// something that is not the file.
type plantedDecoy struct {
	Path string
	Why  string
	Type string
	Body string
}

// plantedPad builds a secret-shaped value from harmless pieces: n hex digits
// of a SHA-512 chain over tag.
func plantedPad(tag string, n int) string {
	sum := sha512.Sum512([]byte(tag))
	h := hex.EncodeToString(sum[:])
	for len(h) < n {
		sum = sha512.Sum512(sum[:])
		h += hex.EncodeToString(sum[:])
	}
	return h[:n]
}

// plantedPEM is a private PEM file: the lines are a fixed arithmetic
// sequence in base64 and the marker lines are put together here.
func plantedPEM() string {
	raw := make([]byte, 1190)
	for i := range raw {
		raw[i] = byte((i*7 + 13) % 251)
	}
	b := base64.StdEncoding.EncodeToString(raw)
	var sb strings.Builder
	sb.WriteString("-----" + "BEGIN RSA " + "PRIVATE KEY" + "-----\n")
	for len(b) > 64 {
		sb.WriteString(b[:64] + "\n")
		b = b[64:]
	}
	sb.WriteString(b + "\n")
	sb.WriteString("-----" + "END RSA " + "PRIVATE KEY" + "-----\n")
	return sb.String()
}

func plantedFiles() []plantedFile {
	return []plantedFile{
		{"/.netrc", "configuration and secrets", "an ftp and git client's .netrc with a machine, a login and a password", "", func() string {
			return "machine git.example.com\nlogin deploy\npassword " + plantedPad("netrc", 18) + "\n\nmachine ftp.example.com\nlogin shop\npassword " + plantedPad("netrc2", 14) + "\n"
		}},
		{"/.git/logs/HEAD", "version control", "a git repository's reflog: a clone and a commit", "", func() string {
			zero, a, b := strings.Repeat("0", 40), plantedPad("sha1", 40), plantedPad("sha2", 40)
			return zero + " " + a + " Deploy Bot <deploy@example.com> 1700000000 +0000\tclone: from https://git.example.com/shop/shop.git\n" + a + " " + b + " Deploy Bot <deploy@example.com> 1700086400 +0000\tpull: Fast-forward\n"
		}},
		{"/.git-credentials", "version control", "git's credential store: one URL with a user and a password", "", func() string {
			return "https://deploy:" + plantedPad("git", 18) + "@git.example.com\n"
		}},
		{"/.npmrc", "configuration and secrets", "an npm client config with a registry and an auth token", "", func() string {
			h := plantedPad("npm", 32)
			return "registry=https://npm.example.com/\n//npm.example.com/:_authToken=" + h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32] + "\nalways-auth=true\n"
		}},
		{"/.pgpass", "configuration and secrets", "a PostgreSQL password file: host:port:database:user:password", "", func() string {
			return "db.example.com:5432:shop:shop_app:" + plantedPad("pg", 18) + "\n"
		}},
		{"/sftp-config.json", "configuration and secrets", "an editor's SFTP deployment config with a host, a user and a password", "", func() string {
			return "{\n    // The tab character is used to indent\n    \"type\": \"sftp\",\n    \"save_before_upload\": true,\n    \"upload_on_save\": false,\n    \"sync_down_on_open\": false,\n    \"sync_skip_deletes\": false,\n    \"confirm_downloads\": false,\n\n    \"host\": \"ftp.example.com\",\n    \"user\": \"deploy\",\n    \"password\": \"" + plantedPad("sftp", 16) + "\",\n    \"port\": \"22\",\n\n    \"remote_path\": \"/var/www/shop/\",\n    \"ignore_regexes\": [\"\\\\.sublime-(project|workspace)\", \"sftp-config(-alt\\\\d?)?\\\\.json\", \"node_modules/\", \"\\\\.git/\"],\n    \"connect_timeout\": 30\n}\n"
		}},
		{"/.m2/settings.xml", "configuration and secrets", "a Maven settings.xml with a repository login", "", func() string {
			return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\"\n          xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n          xsi:schemaLocation=\"http://maven.apache.org/SETTINGS/1.0.0 http://maven.apache.org/xsd/settings-1.0.0.xsd\">\n  <servers>\n    <server>\n      <id>internal-releases</id>\n      <username>deploy</username>\n      <password>" + plantedPad("m2", 16) + "</password>\n    </server>\n  </servers>\n  <mirrors>\n    <mirror>\n      <id>internal</id>\n      <url>https://repo.example.com/maven</url>\n      <mirrorOf>*</mirrorOf>\n    </mirror>\n  </mirrors>\n</settings>\n"
		}},
		{"/secrets.yml", "configuration and secrets", "a Rails secrets.yml with a secret_key_base for each environment", "", func() string {
			return "# Be sure to restart your server when you modify this file.\n\ndevelopment:\n  secret_key_base: " + plantedPad("dev", 128) + "\n\ntest:\n  secret_key_base: " + plantedPad("test", 128) + "\n\nproduction:\n  secret_key_base: " + plantedPad("prod", 128) + "\n"
		}},
		{"/storage/oauth-private.key", "configuration and secrets", "a Laravel Passport RSA private PEM file", "", plantedPEM},
		{"/config/database.yml", "configuration and secrets", "a Rails database.yml with a production login", "", func() string {
			return "default: &default\n  adapter: mysql2\n  encoding: utf8mb4\n  pool: <%= ENV.fetch(\"RAILS_MAX_THREADS\") { 5 } %>\n  host: db.example.com\n\ndevelopment:\n  <<: *default\n  database: shop_development\n  username: root\n\nproduction:\n  <<: *default\n  database: shop_production\n  username: shop\n  password: " + plantedPad("rails", 20) + "\n"
		}},
		{"/appsettings.json", "configuration and secrets", "an ASP.NET Core appsettings.json with a connection string", "", func() string {
			return "{\n  \"Logging\": {\n    \"LogLevel\": {\n      \"Default\": \"Information\",\n      \"Microsoft.AspNetCore\": \"Warning\"\n    }\n  },\n  \"AllowedHosts\": \"*\",\n  \"ConnectionStrings\": {\n    \"DefaultConnection\": \"Server=db.example.com;Database=Shop;User Id=shop_app;Password=" + plantedPad("net", 18) + ";TrustServerCertificate=True\"\n  }\n}\n"
		}},
		{"/.my.cnf", "configuration and secrets", "a MySQL client option file with a user and a password", "", func() string {
			return "[client]\nuser=root\npassword=" + plantedPad("my", 18) + "\nhost=db.example.com\n"
		}},
		{"/composer.json", "development and CI", "a PHP project's composer.json with its requirements", "", func() string {
			return "{\n    \"name\": \"example/shop\",\n    \"description\": \"The shop.\",\n    \"type\": \"project\",\n    \"require\": {\n        \"php\": \"^8.1\",\n        \"guzzlehttp/guzzle\": \"^7.2\",\n        \"laravel/framework\": \"^10.10\"\n    },\n    \"require-dev\": {\n        \"phpunit/phpunit\": \"^10.1\"\n    },\n    \"autoload\": {\n        \"psr-4\": {\n            \"App\\\\\": \"app/\"\n        }\n    },\n    \"config\": {\n        \"optimize-autoloader\": true,\n        \"sort-packages\": true\n    },\n    \"minimum-stability\": \"stable\"\n}\n"
		}},
		{"/.travis.yml", "development and CI", "a Travis CI build file with a deploy step", "", func() string {
			return "language: node_js\nnode_js:\n  - \"18\"\ncache: npm\nscript:\n  - npm ci\n  - npm test\nbranches:\n  only:\n    - main\ndeploy:\n  provider: script\n  script: bash scripts/deploy.sh\n  on:\n    branch: main\nnotifications:\n  email: false\n"
		}},
		{"/.gitlab-ci.yml", "development and CI", "a GitLab CI pipeline with stages and variables", "", func() string {
			return "image: node:18\n\nstages:\n  - build\n  - test\n  - deploy\n\nvariables:\n  NPM_CONFIG_CACHE: \"$CI_PROJECT_DIR/.npm\"\n\nbuild:\n  stage: build\n  script:\n    - npm ci\n    - npm run build\n  artifacts:\n    paths:\n      - dist/\n\ntest:\n  stage: test\n  script:\n    - npm test\n\ndeploy:\n  stage: deploy\n  script:\n    - ./scripts/deploy.sh\n  only:\n    - main\n"
		}},
		{"/.idea/workspace.xml", "development and CI", "a JetBrains IDE workspace file", "", func() string {
			return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project version=\"4\">\n  <component name=\"ChangeListManager\">\n    <list default=\"true\" id=\"" + "0b7e5a52-8f0c-4c2e-9d41-3f6a1b2c9d10" + "\" name=\"Changes\" comment=\"\" />\n    <option name=\"SHOW_DIALOG\" value=\"false\" />\n  </component>\n  <component name=\"FileEditorManager\">\n    <leaf>\n      <file leaf-file-name=\"index.php\" pinned=\"false\" current-in-tab=\"true\">\n        <entry file=\"file://$PROJECT_DIR$/public/index.php\" />\n      </file>\n    </leaf>\n  </component>\n  <component name=\"ProjectId\" id=\"2bXk3Zp1Qw8tY5uV7nR4mLs9EaD\" />\n</project>\n"
		}},
		{"/config.php.bak", "backups and dumps", "the editor backup of a PHP config file, served as text", "", func() string {
			return "<?php\n// Database settings\ndefine('DB_HOST', 'db.example.com');\ndefine('DB_NAME', 'shop');\ndefine('DB_USER', 'shop_app');\ndefine('DB_PASSWORD', '" + plantedPad("php", 18) + "');\ndefine('SITE_URL', 'https://shop.example.com');\n"
		}},
		{"/mysql.initial.sql", "backups and dumps", "the schema file Roundcube Webmail ships for MySQL", "", func() string {
			return "-- Roundcube Webmail initial database structure\n\n/*!40014  SET FOREIGN_KEY_CHECKS=0 */;\n\n-- Table structure for table `session`\n\nCREATE TABLE `session` (\n `sess_id` varchar(128) NOT NULL,\n `changed` datetime NOT NULL DEFAULT '1000-01-01 00:00:00',\n `ip` varchar(40) NOT NULL,\n `vars` mediumtext NOT NULL,\n PRIMARY KEY(`sess_id`),\n INDEX `changed_index` (`changed`)\n) ROW_FORMAT=DYNAMIC ENGINE=INNODB CHARACTER SET utf8 COLLATE utf8_general_ci;\n\n\n-- Table structure for table `users`\n\nCREATE TABLE `users` (\n `user_id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT,\n `username` varchar(128) BINARY NOT NULL,\n `mail_host` varchar(128) NOT NULL,\n `created` datetime NOT NULL DEFAULT '1000-01-01 00:00:00',\n `last_login` datetime DEFAULT NULL,\n `language` varchar(16),\n `preferences` longtext,\n PRIMARY KEY(`user_id`),\n UNIQUE `username` (`username`, `mail_host`)\n) ROW_FORMAT=DYNAMIC ENGINE=INNODB CHARACTER SET utf8 COLLATE utf8_general_ci;\n"
		}},
		{"/db/schema.rb", "backups and dumps", "a Rails db/schema.rb with its tables", "", func() string {
			return "# This file is auto-generated from the current state of the database. Instead\n# of editing this file, please use the migrations feature of Active Record to\n# incrementally modify your database, and then regenerate this schema definition.\n\nActiveRecord::Schema[7.0].define(version: 2023_09_14_101522) do\n  create_table \"orders\", force: :cascade do |t|\n    t.integer \"user_id\", null: false\n    t.decimal \"total\", precision: 10, scale: 2\n    t.datetime \"created_at\", null: false\n    t.datetime \"updated_at\", null: false\n  end\n\n  create_table \"users\", force: :cascade do |t|\n    t.string \"email\", null: false\n    t.string \"encrypted_password\", default: \"\", null: false\n    t.datetime \"created_at\", null: false\n    t.datetime \"updated_at\", null: false\n    t.index [\"email\"], name: \"index_users_on_email\", unique: true\n  end\nend\n"
		}},
		{"/MAMP/phpinfo.php", "debug and status", "the output of PHP's phpinfo() call on a MAMP install", "text/html; charset=UTF-8", func() string {
			rows := [][2]string{{"System", "Darwin macbook.local 22.6.0 Darwin Kernel Version 22.6.0 x86_64"}, {"Build Date", "Sep 22 2023 10:11:12"}, {"Server API", "Apache 2.0 Handler"}, {"Virtual Directory Support", "disabled"}, {"Configuration File (php.ini) Path", "/Applications/MAMP/bin/php/php8.2.0/conf"}, {"Loaded Configuration File", "/Applications/MAMP/bin/php/php8.2.0/conf/php.ini"}, {"PHP API", "20220829"}, {"PHP Extension", "20220829"}, {"Zend Extension", "420220829"}, {"Debug Build", "no"}, {"Thread Safety", "disabled"}}
			var sb strings.Builder
			sb.WriteString("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n<style type=\"text/css\">\nbody {background-color: #fff; color: #222; font-family: sans-serif;}\ntable {border-collapse: collapse; border: 0; width: 934px;}\n.e {background-color: #ccf; width: 300px; font-weight: bold;}\n.v {background-color: #ddd; max-width: 300px; overflow-x: auto;}\n</style>\n<title>phpinfo()</title><meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head>\n<body><div class=\"center\">\n<table>\n<tr class=\"h\"><td>\n<a href=\"http://www.php.net/\"><img border=\"0\" src=\"data:image/png;base64,\" alt=\"PHP logo\" /></a><h1 class=\"p\">PHP Version 8.2.0</h1>\n</td></tr>\n</table>\n<table>\n")
			for _, r := range rows {
				fmt.Fprintf(&sb, "<tr><td class=\"e\">%s </td><td class=\"v\">%s </td></tr>\n", r[0], r[1])
			}
			sb.WriteString("</table>\n<h2>Environment</h2>\n<table>\n<tr class=\"h\"><th>Variable</th><th>Value</th></tr>\n<tr><td class=\"e\">DOCUMENT_ROOT </td><td class=\"v\">/Applications/MAMP/htdocs </td></tr>\n<tr><td class=\"e\">PATH </td><td class=\"v\">/usr/bin:/bin:/usr/sbin:/sbin </td></tr>\n</table>\n</div></body></html>\n")
			return sb.String()
		}},
		{"/haproxy-status", "debug and status", "HAProxy's statistics report page", "text/html", func() string {
			return "<html><head><title>Statistics Report for pid 7</title>\n<meta http-equiv=\"content-type\" content=\"text/html; charset=UTF-8\">\n<style type=\"text/css\"><!--\nbody { font-family: arial, helvetica, sans-serif; font-size: 12px; font-weight: normal; color: black; background: white; }\nth,td { font-size: 10px; }\n--></style></head>\n<body>\n<h1><a href=\"http://www.haproxy.org/\" style=\"text-decoration: none;\">HAProxy version 2.6.14-1, released 2023/07/19</a></h1>\n<h2>Statistics Report for pid 7</h2>\n<hr width=\"100%\" class=\"hr\">\n<h3>&gt; General process information</h3>\n<table border=0><tr><td align=\"left\" nowrap width=\"1%\">\n<p><b>pid = 7 (process #1, nbproc = 1, nbthread = 4)</b><br>\n<b>uptime = 1d 4h41m06s</b><br>\n<b>system limits:</b> memmax = unlimited; ulimit-n = 8034<br>\n<b>maxsock = 8034</b>; <b>maxconn = 4000</b>; <b>maxpipes = 0</b><br>\ncurrent conns = 3; current pipes = 0/0; conn rate = 1/sec; bit rate = 12.400 kbps<br>\nRunning tasks: 1/12; idle = 100 %<br></p>\n</td></tr></table>\n</body></html>\n"
		}},
		{"/actuator/configprops", "debug and status", "a Spring Boot actuator /configprops answer", "application/vnd.spring-boot.actuator.v3+json", func() string {
			return `{"contexts":{"application":{"beans":{"management.endpoint.configprops-org.springframework.boot.actuate.autoconfigure.context.properties.ConfigurationPropertiesReportEndpointProperties":{"prefix":"management.endpoint.configprops","properties":{"keysToSanitize":["password","secret","token"],"enabled":true},"inputs":{"keysToSanitize":[{},{},{}]}},"spring.datasource-org.springframework.boot.autoconfigure.jdbc.DataSourceProperties":{"prefix":"spring.datasource","properties":{"url":"jdbc:mysql://db.example.com:3306/shop","username":"shop_app","password":"******","driverClassName":"com.mysql.cj.jdbc.Driver"},"inputs":{"url":{"value":"jdbc:mysql://db.example.com:3306/shop","origin":"class path resource [application.yml] - 4:10"}}},"server-org.springframework.boot.autoconfigure.web.ServerProperties":{"prefix":"server","properties":{"port":8080,"address":"0.0.0.0"},"inputs":{"port":{}}}}}}}`
		}},
		{"/nginx_status", "debug and status", "nginx's stub_status page", "text/plain", func() string {
			return "Active connections: 3 \nserver accepts handled requests\n 18211 18211 40876 \nReading: 0 Writing: 1 Waiting: 2 \n"
		}},
		{"/debug/vars", "debug and status", "a Go program's expvar page", "application/json; charset=utf-8", func() string {
			return "{\n\"cmdline\": [\"/usr/local/bin/shop\",\"-addr\",\":8080\"],\n\"memstats\": {\"Alloc\":3856512,\"TotalAlloc\":12847304,\"Sys\":21709832,\"Lookups\":0,\"Mallocs\":38211,\"Frees\":30114,\"HeapAlloc\":3856512,\"HeapSys\":7733248,\"HeapIdle\":2490368,\"HeapInuse\":5242880,\"NumGC\":4,\"GCCPUFraction\":0.00012}\n}\n"
		}},
		{"/storage/logs/laravel.log", "logs", "a Laravel application log with an exception and its stack trace", "", func() string {
			return "[2023-12-11 06:12:33] production.ERROR: SQLSTATE[HY000] [2002] Connection refused (SQL: select * from `users` where `id` = 1 limit 1) {\"exception\":\"[object] (Illuminate\\\\Database\\\\QueryException(code: 2002): SQLSTATE[HY000] [2002] Connection refused at /var/www/shop/vendor/laravel/framework/src/Illuminate/Database/Connection.php:760)\n[stacktrace]\n#0 /var/www/shop/vendor/laravel/framework/src/Illuminate/Database/Connection.php(720): Illuminate\\\\Database\\\\Connection->runQueryCallback('select * from `...', Array, Object(Closure))\n#1 /var/www/shop/vendor/laravel/framework/src/Illuminate/Database/Connection.php(401): Illuminate\\\\Database\\\\Connection->run('select * from `...', Array, Object(Closure))\n#2 {main}\n\"} []\n[2023-12-11 06:12:35] production.ERROR: Unauthenticated. {\"exception\":\"[object] (Illuminate\\\\Auth\\\\AuthenticationException(code: 0): Unauthenticated. at /var/www/shop/vendor/laravel/framework/src/Illuminate/Auth/Middleware/Authenticate.php:82)\n\"} []\n"
		}},
		{"/npm-debug.log", "logs", "the log npm writes after a failed command", "", func() string {
			return "0 info it worked if it ends with ok\n1 verbose cli [ '/usr/bin/node', '/usr/bin/npm', 'install' ]\n2 info using npm@6.14.4\n3 info using node@v12.16.1\n4 verbose config Skipping project config: /home/deploy/.npmrc. (matches userconfig)\n5 verbose npm-session 4d5f0a9c1e7b2a63\n6 silly install loadCurrentTree\n7 silly fetch manifest left-pad@^1.3.0\n8 http fetch GET 404 https://npm.example.com/left-pad 112ms\n9 verbose stack Error: 404 Not Found - GET https://npm.example.com/left-pad - Not found\n10 verbose cwd /var/www/shop\n11 verbose Linux 5.15.0-91-generic\n12 verbose argv \"/usr/bin/node\" \"/usr/bin/npm\" \"install\"\n13 error code E404\n14 error 404 Not Found - GET https://npm.example.com/left-pad - Not found\n15 verbose exit [ 1, true ]\n"
		}},
		{"/.psql_history", "logs", "psql's command history", "", func() string {
			return "\\c shop\n\\dt\nselect count(*) from orders;\nselect * from users where email = 'admin@example.com';\nupdate users set role = 'admin' where id = 2;\n\\q\n"
		}},
		{"/access.log", "logs", "a web server's access log in the combined format", "", func() string {
			return "10.0.0.5 - - [11/Dec/2023:06:12:30 +0000] \"GET / HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\"\n10.0.0.5 - - [11/Dec/2023:06:12:31 +0000] \"GET /products?id=3 HTTP/1.1\" 200 2310 \"https://shop.example.com/\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\"\n10.0.0.9 - - [11/Dec/2023:06:12:44 +0000] \"POST /login HTTP/1.1\" 302 0 \"https://shop.example.com/login\" \"curl/7.88.1\"\n"
		}},
		{"/postman_collection.json", "API descriptions", "a Postman collection (v2.1) of the shop's API", "", func() string {
			return "{\n\t\"info\": {\n\t\t\"_postman_id\": \"6f1c2b7e-3d5a-4a0e-9a57-0c8d1f2e4b36\",\n\t\t\"name\": \"Shop API\",\n\t\t\"schema\": \"https://schema.getpostman.com/json/collection/v2.1.0/collection.json\"\n\t},\n\t\"item\": [\n\t\t{\n\t\t\t\"name\": \"List orders\",\n\t\t\t\"request\": {\n\t\t\t\t\"method\": \"GET\",\n\t\t\t\t\"header\": [],\n\t\t\t\t\"url\": {\n\t\t\t\t\t\"raw\": \"{{baseUrl}}/api/v1/orders\",\n\t\t\t\t\t\"host\": [\"{{baseUrl}}\"],\n\t\t\t\t\t\"path\": [\"api\", \"v1\", \"orders\"]\n\t\t\t\t}\n\t\t\t},\n\t\t\t\"response\": []\n\t\t}\n\t]\n}\n"
		}},
		{"/openapi.json", "API descriptions", "an OpenAPI 3 description of the shop's API", "", func() string {
			return "{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"Shop API\",\"version\":\"1.4.0\"},\"servers\":[{\"url\":\"https://shop.example.com/api\"}],\"paths\":{\"/v1/orders\":{\"get\":{\"summary\":\"List orders\",\"operationId\":\"listOrders\",\"responses\":{\"200\":{\"description\":\"A page of orders\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/components/schemas/Order\"}}}}}}}},\"/v1/orders/{id}\":{\"get\":{\"summary\":\"Get one order\",\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\"}}],\"responses\":{\"200\":{\"description\":\"The order\"}}}}},\"components\":{\"schemas\":{\"Order\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"total\":{\"type\":\"number\"}}}}}}"
		}},
	}
}

// plantedDecoys answer 200 at paths the exposure pack asks, with a page that
// is not the file: an ordinary page, an empty JSON object, a "not found" page
// that says 200. A decoy named is a false positive.
func plantedDecoys() []plantedDecoy {
	page := func(title, text string) string {
		return "<!doctype html><html><head><meta charset=\"utf-8\"><title>" + title + "</title></head><body><h1>" + title + "</h1><p>" + text + "</p></body></html>\n"
	}
	notFound := page("Not found", "The file you requested was not found on this server.")
	return []plantedDecoy{
		{"/.git/", "an ordinary page", "text/html", page("Photo gallery", "Pictures of the shop's opening day.")},
		{"/.hg/hgrc", "an ordinary page", "text/html", page("Hungarian recipes", "Soups, stews and pastries.")},
		{"/.circleci/config.yml", "an ordinary page", "text/html", page("Settings", "Change how the shop writes to you.")},
		{"/Gemfile", "an ordinary page", "text/html", page("Gem catalogue", "Cut and polished stones, by weight.")},
		{"/telescope/requests", "an ordinary page", "text/html", page("Telescopes", "Refractors and reflectors for the night sky.")},
		{"/jolokia", "an empty JSON object", "application/json", "{}"},
		{"/env.js", "an empty JSON object", "application/json", "{}"},
		{"/composer.lock", "an empty JSON object", "application/json", "{}"},
		{"/_ignition/health-check", "an empty JSON object", "application/json", "{}"},
		{"/loggers", "a not-found page that answers 200", "text/html", notFound},
		{"/yarn.lock", "a not-found page that answers 200", "text/html", notFound},
		{"/elmah.axd", "a not-found page that answers 200", "text/html", notFound},
	}
}

// plantedApp is the stand-in: the planted files and the decoys, a front page
// that links to neither, and a plain 404 for every other path.
func plantedApp() http.Handler {
	files := map[string]plantedFile{}
	for _, f := range plantedFiles() {
		files[f.Path] = f
	}
	decoys := map[string]plantedDecoy{}
	for _, d := range plantedDecoys() {
		decoys[d.Path] = d
	}
	front := "<!doctype html><html><head><meta charset=\"utf-8\"><title>Example Shop</title></head><body><h1>Example Shop</h1><p>Welcome. See the <a href=\"/about\">about</a> page.</p></body></html>\n"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := files[r.URL.Path]; ok {
			ct := f.Type
			if ct == "" {
				ct = staticType(f.Path)
			}
			w.Header().Set("Content-Type", ct)
			fmt.Fprint(w, f.Body()) //nolint:errcheck // The client can disconnect before reading the fixture response.
			return
		}
		if d, ok := decoys[r.URL.Path]; ok {
			w.Header().Set("Content-Type", d.Type)
			fmt.Fprint(w, d.Body) //nolint:errcheck // The client can disconnect before reading the fixture response.
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, front) //nolint:errcheck // The client can disconnect before reading the fixture response.
		case "/about":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<!doctype html><html><head><title>About</title></head><body><p>A small shop.</p></body></html>\n") //nolint:errcheck // The client can disconnect before reading the fixture response.
		default:
			http.NotFound(w, r)
		}
	})
}

// namedPaths reads `azhaq export -format findings` and returns the URL path of
// each exposed-file finding, and of each finding of another kind that has a path.
func namedPaths(findings []byte) (files map[string]bool, other map[string]string, n int) {
	files, other = map[string]bool{}, map[string]string{}
	for _, l := range lines(findings) {
		var f struct {
			Type string `json:"type"`
			Kind string `json:"kind"`
			URL  string `json:"url"`
		}
		if json.Unmarshal([]byte(l), &f) != nil || f.Type != "finding" {
			continue
		}
		n++
		u, err := url.Parse(f.URL)
		if err != nil || u.Path == "" {
			continue
		}
		if f.Kind == "exposed-file" {
			files[u.Path] = true
		} else {
			other[u.Path] = f.Kind
		}
	}
	return files, other, n
}

// tallyPlanted says how many planted files a run named, which decoys, and the
// planted files only another kind of finding names (as "path (kind)").
func tallyPlanted(files map[string]bool, other map[string]string) (named int, decoys, another, notNamed []string) {
	for _, f := range plantedFiles() {
		switch {
		case files[f.Path]:
			named++
		case other[f.Path] != "":
			another = append(another, f.Path+" ("+other[f.Path]+")")
			notNamed = append(notNamed, f.Path)
		default:
			notNamed = append(notNamed, f.Path)
		}
	}
	for _, d := range plantedDecoys() {
		if files[d.Path] {
			decoys = append(decoys, d.Path)
		}
	}
	return named, decoys, another, notNamed
}

// measurePlanted maps base once with bin (flags as given) and reads what the
// run sent and which planted files it named.
func measurePlanted(bin, dir, base, flags string) (plantedRun, []string) {
	db := filepath.Join(dir, "planted"+strings.NewReplacer("-", "", " ", "").Replace(flags)+".db")
	for _, f := range []string{db, db + ".ledger.jsonl", db + ".stop"} {
		_ = os.Remove(f)
	}
	args := []string{"run", "-url", base, "-db", db, "-json", "-quiet"}
	if flags != "" {
		args = append(args, flags)
	}
	stderr, seconds := runStderr(dir, 10*time.Minute, bin, args...)
	p := summaryPart(flags, stderr, seconds)
	out, _ := exec.Command(bin, "export", "-db", db, "-format", "findings").Output()
	files, other, n := namedPaths(out)
	run := plantedRun{Flags: flags, Requests: p.Requests, Seconds: seconds, Findings: n}
	var notNamed []string
	run.Named, run.Decoy, run.Other, notNamed = tallyPlanted(files, other)
	return run, notNamed
}

// benchPlanted takes the row: the stand-in mapped with the default flags and
// with -no-paths.
func benchPlanted() *plantedRow {
	row := &plantedRow{Planted: len(plantedFiles()), Decoys: len(plantedDecoys())}
	pack := detect.ExposurePaths()
	for _, f := range plantedFiles() {
		if slices.Contains(pack, f.Path) {
			row.InPack++
		}
	}
	const name = "planted files: no decoy is named, and -no-paths names no planted file"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		addCheck(name, false, "%v", err)
		return row
	}
	srv := &http.Server{Handler: plantedApp()}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close() //nolint:errcheck // Best-effort resource teardown.
	dir, err := os.MkdirTemp(work, "planted")
	if err != nil {
		addCheck(name, false, "%v", err)
		return row
	}
	defer os.RemoveAll(dir) //nolint:errcheck // Best-effort cleanup of temporary data.
	row.URL = "http://" + ln.Addr().String() + "/"
	for _, flags := range []string{"", "-no-paths"} {
		run, notNamed := measurePlanted(azhaq, dir, row.URL, flags)
		row.Runs = append(row.Runs, run)
		if flags == "" {
			row.NotNamed = notNamed
		}
	}
	def, off := row.Runs[0], row.Runs[1]
	addCheck(name, len(def.Decoy) == 0 && off.Named == 0 && def.Requests > 0,
		"default %d of %d planted named, decoys named %s; -no-paths %d of %d, %d decoys named; not named %s | %s",
		def.Named, row.Planted, clipList(def.Decoy, 6), off.Named, row.Planted, len(off.Decoy), clipList(row.NotNamed, 8), cmdLine(azhaq, "run", "-url", row.URL, "-quiet"))
	return row
}

// printPlanted writes the row's lines.
func printPlanted(w interface{ Write([]byte) (int, error) }, d *plantedRow) {
	fmt.Fprintf(w, "\nrun, what the exposure checks find (%d planted files and %d decoys on a local app)\trequests\ttime\tplanted files named\tdecoys named\n", d.Planted, d.Decoys) //nolint:errcheck // The client can disconnect before reading the fixture response.
	for _, r := range d.Runs {
		name := "azhaq run"
		if r.Flags != "" {
			name += " " + r.Flags
		}
		fmt.Fprintf(w, "%s\t%d\t%.1fs\t%d of %d\t%d\n", name, r.Requests, r.Seconds, r.Named, d.Planted, len(r.Decoy)) //nolint:errcheck // The client can disconnect before reading the fixture response.
	}
	if len(d.NotNamed) > 0 {
		fmt.Fprintf(w, "planted, not named\t%s\n", strings.Join(d.NotNamed, " ")) //nolint:errcheck // The client can disconnect before reading the fixture response.
	}
	if len(d.Runs) > 0 && len(d.Runs[0].Decoy) > 0 {
		fmt.Fprintf(w, "decoys named\t%s\n", strings.Join(d.Runs[0].Decoy, " ")) //nolint:errcheck // The client can disconnect before reading the fixture response.
	}
	if len(d.Runs) > 0 && len(d.Runs[0].Other) > 0 {
		fmt.Fprintf(w, "named by another kind of finding\t%s\n", strings.Join(d.Runs[0].Other, " ")) //nolint:errcheck // The client can disconnect before reading the fixture response.
	}
}
