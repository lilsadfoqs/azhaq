package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
)

// Stand-in pages for ThinkPHP, YApi and Apache Struts, and for apps that look
// like them. Each is the product's own text, with the URL it comes from. A
// stylesheet the page carries is left out (the rules never read it).

// ThinkPHP 5.1 welcome page: the string index() returns in
// https://raw.githubusercontent.com/top-think/think/5.1/application/index/controller/Index.php
// The "V5.1" is written in that file, so it is the skeleton's text and not the
// installed version.
const thinkphp51Welcome = `<style type="text/css">*{ padding: 0; margin: 0; } div{ padding: 4px 48px;} a{color:#2E5CD5;cursor: pointer;text-decoration: none} a:hover{text-decoration:underline; } body{ background: #fff; font-family: "Century Gothic","Microsoft yahei"; color: #333;font-size:18px;} h1{ font-size: 100px; font-weight: normal; margin-bottom: 12px; } p{ line-height: 1.6em; font-size: 42px }</style><div style="padding: 24px 48px;"> <h1>:) </h1><p> ThinkPHP V5.1<br/><span style="font-size:30px">16载初心不改（2006-2022） - 你值得信赖的PHP框架</span></p></div><script type="text/javascript" src="https://e.topthink.com/Public/static/client.js"></script><think id="eab4b9f840753f8e7"></think>`

// ThinkPHP 6.0 welcome page: index() of
// https://raw.githubusercontent.com/top-think/think/6.0/app/controller/Index.php
// with App::version() filled in: VERSION is '6.0.14LTS' in
// https://raw.githubusercontent.com/top-think/framework/v6.0.14/src/think/App.php
const thinkphp60Welcome = `<style type="text/css">*{ padding: 0; margin: 0; } div{ padding: 4px 48px;} a{color:#2E5CD5;cursor: pointer;text-decoration: none} a:hover{text-decoration:underline; } body{ background: #fff; font-family: "Century Gothic","Microsoft yahei"; color: #333;font-size:18px;} h1{ font-size: 100px; font-weight: normal; margin-bottom: 12px; } p{ line-height: 1.6em; font-size: 42px }</style><div style="padding: 24px 48px;"> <h1>:) </h1><p> ThinkPHP V6.0.14LTS<br/><span style="font-size:30px;">16载初心不改 - 你值得信赖的PHP框架</span></p><span style="font-size:25px;">[ V6.0 版本由 <a href="https://www.yisu.com/" target="yisu">亿速云</a> 独家赞助发布 ]</span></div><script type="text/javascript" src="https://e.topthink.com/Public/static/client.js"></script><think id="ee9b1aa918103c4fc"></think>`

// ThinkPHP 8.0 welcome page: index() of
// https://raw.githubusercontent.com/top-think/think/8.0/app/controller/Index.php
// with App::version() filled in (the installed topthink/framework, here 8.0.4).
const thinkphp80Welcome = `<style>*{ padding: 0; margin: 0; }</style><iframe src="https://www.thinkphp.cn/welcome?version=8.0.4" width="100%" height="100%" frameborder="0" scrolling="auto"></iframe>`

// ThinkPHP 5.0 error page with debug off: the template
// https://raw.githubusercontent.com/top-think/framework/v5.0.24/tpl/think_exception.tpl
// (the branch with no debug), with THINK_VERSION '5.0.24'
// (https://raw.githubusercontent.com/top-think/framework/v5.0.24/base.php) and
// the message of error_message in
// https://raw.githubusercontent.com/top-think/think/5.0/application/config.php
const thinkphp50Error = `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>系统发生错误</title>
    <meta name="robots" content="noindex,nofollow" />
    <style>/* stylesheet left out */</style>
</head>
<body>
    <div class="echo">
        
    </div>
    <div class="exception">
        
            <div class="info"><h1>页面错误！请稍后再试～</h1></div>
        
    </div>
    
    <div class="copyright">
        <a title="官方网站" href="http://www.thinkphp.cn">ThinkPHP</a> 
        <span>V5.0.24</span> 
        <span>{ 十年磨一剑-为API开发设计的高性能框架 }</span>
    </div>
</body>
</html>
`

// ThinkPHP 5.1 error page: the same template in the 5.1 branch
// (https://raw.githubusercontent.com/top-think/framework/v5.1.39/tpl/think_exception.tpl),
// which prints \think\facade\App::version(): VERSION is '5.1.39 LTS' in
// https://raw.githubusercontent.com/top-think/framework/v5.1.39/src/think/App.php
const thinkphp51Error = `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>系统发生错误</title>
    <meta name="robots" content="noindex,nofollow" />
    <style>/* stylesheet left out */</style>
</head>
<body>
    <div class="echo">
        
    </div>
    <div class="exception">
        
            <div class="info"><h1>页面错误！请稍后再试～</h1></div>
        
    </div>
    
    <div class="copyright">
        <a title="官方网站" href="http://www.thinkphp.cn">ThinkPHP</a> 
        <span>V5.1.39 LTS</span> 
        <span>{ 十年磨一剑-为API开发设计的高性能框架 }</span>
    </div>
</body>
</html>
`

// CodeIgniter 4 welcome page (another PHP framework's default page): the
// file https://raw.githubusercontent.com/codeigniter4/CodeIgniter4/develop/app/Views/welcome_message.php
// with its PHP tags filled in, and its stylesheet and script left out.
const codeigniterWelcome = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Welcome to CodeIgniter 4!</title>
    <meta name="description" content="The small framework with powerful features">
    <meta name="robots" content="noindex">
    <link rel="shortcut icon" type="image/png" href="/favicon.ico">
</head>
<body>

<!-- HEADER: MENU + HEROE SECTION -->
<header>
    <div class="menu">
        <ul>
            <li class="logo">
                <a href="https://codeigniter.com" target="_blank">
                </a>
            </li>
            <li class="menu-toggle">
                <button onclick="toggleMenu();">&#9776;</button>
            </li>
            <li class="menu-item hidden"><a href="#">Home</a></li>
            <li class="menu-item hidden"><a href="https://codeigniter.com/user_guide/" target="_blank">Docs</a></li>
            <li class="menu-item hidden"><a href="https://forum.codeigniter.com/" target="_blank">Community</a></li>
        </ul>
    </div>

    <div class="heroe">
        <h1>Welcome to CodeIgniter 4.5.1</h1>
        <h2>The small framework with powerful features</h2>
    </div>
</header>

</body>
</html>
`

// A page that only talks about ThinkPHP: its name and a version in running
// text, none of the product's own markup.
const thinkphpMention = `<html><head><title>Notes on moving a shop</title></head><body><p>We moved the shop from ThinkPHP V5.1 to Laravel last spring. ThinkPHP 5.0.24 was the last release we ran.</p></body></html>`

// YApi front page: static/index.html of
// https://raw.githubusercontent.com/YMFE/yapi/master/static/index.html
// (the file the YApi server gives for "/" and every front-end route).
const yapiIndex = `<!DOCTYPE html>
<html>
<head>
<meta  id="cross-request-sign"  charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
<meta name="keywords" content="yapi接口管理,api管理,接口管理,api,接口,接口文档,api文档,接口管理系统" />
<meta name="description" content="YApi 是高效、易用、功能强大的 api 管理平台，旨在为开发、产品、测试人员提供更优雅的接口管理服务。可以帮助开发者轻松创建、发布、维护 API，YApi 还为用户提供了优秀的交互体验，开发人员只需利用平台提供的接口数据写入工具以及简单的点击操作就可以实现接口的管理。" />
<title>YApi-高效、易用、功能强大的可视化接口管理平台</title>
<link rel="icon" type="image/png" sizes="192x192" href="/image/favicon.png">
<script>
    document.write('<script src="/prd/assets.js?v=' + Math.random() + '"><\/script>');
</script>

<script>
    document.write('<link rel="stylesheet"  href="/prd/' + window.WEBPACK_ASSETS['index.js'].css + '" />');
</script>

</head>
<body>
<div id="yapi" style="height: 100%;"></div>


<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['manifest'].js + '"><\/script>');
</script>
<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['lib3'].js + '"><\/script>');
</script>
<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['lib2'].js + '"><\/script>');
</script>
<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['lib'].js + '"><\/script>');
</script>

<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['index.js'].js + '"><\/script>');
</script>
</body>
</html>
`

// The same page with the title changed, as an installation that renamed its
// site gives it (derived from yapiIndex by replacing the <title> text).
const yapiRetitled = `<!DOCTYPE html>
<html>
<head>
<meta  id="cross-request-sign"  charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
<meta name="keywords" content="yapi接口管理,api管理,接口管理,api,接口,接口文档,api文档,接口管理系统" />
<meta name="description" content="YApi 是高效、易用、功能强大的 api 管理平台，旨在为开发、产品、测试人员提供更优雅的接口管理服务。可以帮助开发者轻松创建、发布、维护 API，YApi 还为用户提供了优秀的交互体验，开发人员只需利用平台提供的接口数据写入工具以及简单的点击操作就可以实现接口的管理。" />
<title>Acme 接口平台</title>
<link rel="icon" type="image/png" sizes="192x192" href="/image/favicon.png">
<script>
    document.write('<script src="/prd/assets.js?v=' + Math.random() + '"><\/script>');
</script>

<script>
    document.write('<link rel="stylesheet"  href="/prd/' + window.WEBPACK_ASSETS['index.js'].css + '" />');
</script>

</head>
<body>
<div id="yapi" style="height: 100%;"></div>


<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['manifest'].js + '"><\/script>');
</script>
<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['lib3'].js + '"><\/script>');
</script>
<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['lib2'].js + '"><\/script>');
</script>
<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['lib'].js + '"><\/script>');
</script>

<script>
    document.write('<script src="/prd/' + window.WEBPACK_ASSETS['index.js'].js + '"><\/script>');
</script>
</body>
</html>
`

// Swagger UI front page (another API tool's page): dist/index.html of
// https://raw.githubusercontent.com/swagger-api/swagger-ui/master/dist/index.html
const swaggerIndex = `<!-- HTML for static distribution bundle build -->
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8">
    <title>Swagger UI</title>
    <link rel="stylesheet" type="text/css" href="./swagger-ui.css" />
    <link rel="stylesheet" type="text/css" href="index.css" />
    <link rel="icon" type="image/png" href="./favicon-32x32.png" sizes="32x32" />
    <link rel="icon" type="image/png" href="./favicon-16x16.png" sizes="16x16" />
  </head>

  <body>
    <div id="swagger-ui"></div>
    <script src="./swagger-ui-bundle.js" charset="UTF-8"> </script>
    <script src="./swagger-ui-standalone-preset.js" charset="UTF-8"> </script>
    <script src="./swagger-initializer.js" charset="UTF-8"> </script>
  </body>
</html>
`

// Struts problem report of devMode: the page the template
// https://raw.githubusercontent.com/apache/struts/main/core/src/main/resources/org/apache/struts2/dispatcher/error.ftl
// writes (the same title, heading and footer in the STRUTS_2_5_25 tag), for one
// exception with a location.
const strutsProblemReport = `<html>
<head>
    <title>Struts Problem Report</title>
    <style>
    	pre {
	    	margin: 0;
	        padding: 0;
	    }    
    </style>
</head>
<body>
    <h2>Struts Problem Report</h2>
    <p>
    Struts has detected an unhandled exception:
    </p>

<div id="exception-info">
<table>
    <tr>
        <td><strong>Messages</strong>:</td>
        <td>
                    <li>No result defined for action example.HelloAction and result input</li>
        </td>
    </tr>
    <tr>
        <td><strong>File</strong>:</td>
        <td>file:/opt/app/WEB-INF/classes/struts.xml</td>
    </tr>
    <tr>
        <td><strong>Line number</strong>:</td>
        <td>12</td>
    </tr>
</table>
</div>

<div id="stacktraces">
<hr />
<h3>Stacktraces</h3>
<div class="stacktrace" style="padding-left: 0em">
    <strong>example.NoResultError - No result defined for action example.HelloAction and result input</strong>
    <div>
    <pre>
    </pre>
    </div>
</div>
</div>

<div class="footer">
<hr />
<p>
You are seeing this page because development mode is enabled.  Development mode, or devMode, enables extra
debugging behaviors and reports to assist developers.  To disable this mode, set:
<pre>
  struts.devMode=false
</pre>
in your <code>WEB-INF/classes/struts.properties</code> file.
</p>
</div>
</body>
</html>`

// An unmapped action under Tomcat: Struts sends 404 with the message
// struts.exception.missing-package-action.with-context of
// https://raw.githubusercontent.com/apache/struts/STRUTS_2_5_25/core/src/main/resources/org/apache/struts2/struts-messages.properties
// (StrutsActionProxy.getErrorMessage fills in the namespace, the action name
// and the context path), and Tomcat prints it in the page of
// https://raw.githubusercontent.com/apache/tomcat/9.0.x/java/org/apache/catalina/valves/ErrorReportValve.java
// (its stylesheet left out; the texts are from its LocalStrings.properties).
const strutsNoAction = `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title><style type="text/css"></style></head><body><h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p><p><b>Message</b> There is no Action mapped for namespace [/] and action name [hello] associated with context path [/app].</p><p><b>Description</b> The origin server did not find a current representation for the target resource or is not willing to disclose that one exists.</p><hr class="line" /><h3>Apache Tomcat/9.0.50</h3></body></html>`

// A Tomcat 404 for a file that is not there (a plain Java web app): the page of
// ErrorReportValve above with the message of defaultServlet.missingResource in
// https://raw.githubusercontent.com/apache/tomcat/9.0.x/java/org/apache/catalina/servlets/LocalStrings.properties
const tomcatNotFound = `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title><style type="text/css"></style></head><body><h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p><p><b>Message</b> The requested resource [/app/hello] is not available</p><p><b>Description</b> The origin server did not find a current representation for the target resource or is not willing to disclose that one exists.</p><hr class="line" /><h3>Apache Tomcat/9.0.50</h3></body></html>`

// A Tomcat exception report of a plain servlet (no Struts in it), from the same
// ErrorReportValve: the "Exception Report" type, an exception and its note.
const tomcatException = `<!doctype html><html lang="en"><head><title>HTTP Status 500 – Internal Server Error</title><style type="text/css"></style></head><body><h1>HTTP Status 500 – Internal Server Error</h1><hr class="line" /><p><b>Type</b> Exception Report</p><p><b>Message</b> Cannot invoke "String.length()" because "name" is null</p><p><b>Description</b> The server encountered an unexpected condition that prevented it from fulfilling the request.</p><p><b>Exception</b></p><pre>java.lang.NullPointerException: Cannot invoke &quot;String.length()&quot; because &quot;name&quot; is null
</pre><p><b>Note</b> The full stack trace of the root cause is available in the server logs.</p><hr class="line" /><h3>Apache Tomcat/9.0.50</h3></body></html>`

// standIn answers every path the way a product does: page at the front page and
// 404 elsewhere, or (everywhere) for an app that answers all paths with it.
type standIn struct {
	status    int
	ctype     string
	powered   string
	body      string
	everyPath bool
	// serve, when set, answers in place of the fields above, and start is the path the run starts
	// at ("/" when empty).
	serve http.HandlerFunc
	start string
}

// huntRowsOf runs a run against a stand-in and returns the rows hunt lists for
// it, one for each listener and product (hunt -json prints a row a line).
func huntRowsOf(t *testing.T, s standIn) (rows []hunt.Row, base string) {
	t.Helper()
	useBuiltinIndex(t)
	start := s.start
	if start == "" {
		start = "/"
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && !s.everyPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", s.ctype)
		if s.powered != "" {
			w.Header().Set("X-Powered-By", s.powered)
		}
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(s.body))
	})
	if s.serve != nil {
		handler = s.serve
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	egress.Reset()
	db := filepath.Join(t.TempDir(), "w.db")
	if _, errOut, err := captureBoth(t, func() error {
		return cmdRun([]string{"-url", srv.URL + start, "-db", db, "-depth", "0", "-no-favicon"})
	}); err != nil && exitCode(err) != exitPartial {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	out, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json"}) })
	if err != nil {
		t.Fatalf("hunt: %v\n%s", err, errOut)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r hunt.Row
		if json.Unmarshal([]byte(line), &r) == nil && r.Ident != nil {
			rows = append(rows, r)
		}
	}
	return rows, srv.URL + start
}

// named is the row hunt lists for a product, nil when there is none.
func named(rows []hunt.Row, product string) *hunt.Row {
	for i, r := range rows {
		if strings.EqualFold(r.Product, product) {
			return &rows[i]
		}
	}
	return nil
}

func checkNamed(t *testing.T, s standIn, product, version string) {
	t.Helper()
	rows, page := huntRowsOf(t, s)
	r := named(rows, product)
	if r == nil {
		t.Fatalf("hunt does not name %s: %+v", product, rows)
	}
	if r.Version != version {
		t.Errorf("%s is named with version %q, want %q", product, r.Version, version)
	}
	if r.Proof == nil || r.Proof.Target != page {
		t.Errorf("%s: the row does not say the page it came from (%s): %+v", product, page, r.Proof)
	}
}

func checkNotNamed(t *testing.T, s standIn, products ...string) {
	t.Helper()
	rows, _ := huntRowsOf(t, s)
	for _, p := range products {
		if r := named(rows, p); r != nil {
			t.Errorf("hunt names %s from another app's page: %+v", p, r.Ident)
		}
	}
}

// ThinkPHP's welcome and error pages name it, with the version only where the
// page prints the installed one; a host that sends X-Powered-By: PHP/7.2.31
// alone is named PHP and ThinkPHP both.
func TestHuntNamesThinkPHPFromItsPages(t *testing.T) {
	for name, c := range map[string]struct{ body, version string }{
		"5.1 welcome (the skeleton's V5.1 is no installed version)": {thinkphp51Welcome, ""},
		"6.0 welcome":               {thinkphp60Welcome, "6.0.14"},
		"8.0 welcome":               {thinkphp80Welcome, "8.0.4"},
		"5.0 error page, debug off": {thinkphp50Error, "5.0.24"},
		"5.1 error page, debug off": {thinkphp51Error, "5.1.39"},
	} {
		t.Run(name, func(t *testing.T) {
			s := standIn{status: 200, ctype: "text/html; charset=utf-8", powered: "PHP/7.2.31", body: c.body}
			checkNamed(t, s, "ThinkPHP", c.version)
			if rows, _ := huntRowsOf(t, s); named(rows, "PHP") == nil || named(rows, "PHP").Version != "7.2.31" {
				t.Errorf("PHP 7.2.31 from the header is no longer named: %+v", rows)
			}
		})
	}
}

// YApi's front page names it, by its detection template and by the markup of
// the page, so an installation with another title is named too. The YApi
// server gives this page for every front-end route (server/app.js of
// https://raw.githubusercontent.com/YMFE/yapi/master/server/app.js rewrites
// any path of letters, digits, "/", "-" and "_" to "/"), which one case does.
func TestHuntNamesYApiFromItsPage(t *testing.T) {
	html := "text/html; charset=utf-8"
	for name, s := range map[string]standIn{
		"front page":                     {status: 200, ctype: html, body: yapiIndex},
		"front page for every route":     {status: 200, ctype: html, body: yapiIndex, everyPath: true},
		"front page with another title":  {status: 200, ctype: html, body: yapiRetitled},
		"another title, for every route": {status: 200, ctype: html, body: yapiRetitled, everyPath: true},
	} {
		t.Run(name, func(t *testing.T) { checkNamed(t, s, "YApi", "") })
	}
}

// YApi's own routing, from server/app.js of https://raw.githubusercontent.com/YMFE/yapi/master/server/app.js:
// a path of letters, digits, "/", "-" and "_" that does not start with /api is the front page, a
// path under /api is its JSON API, and every other path is a static file (here: none, so 404).
func yapiServer(prefix string) http.HandlerFunc {
	route := regexp.MustCompile(`^/[a-zA-Z0-9/\-_]*$`) // the /api paths are taken before it, as the lookahead of the original does
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := strings.CutPrefix(r.URL.Path, strings.TrimSuffix(prefix, "/"))
		switch {
		case !ok || p == "":
			http.NotFound(w, r)
		case strings.HasPrefix(p, "/api"):
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"errcode":40011,"errmsg":"请登录...","data":null}`))
		case route.MatchString(p):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(yapiIndex))
		default:
			http.NotFound(w, r)
		}
	}
}

// The detection template reads the title at "/" only, so a YApi that a proxy serves under a path
// is named by the rule for the markup its client mounts on: the run starts at that path, or at
// a root that redirects to it (the page it leads to is the root's answer). The stand-in routes as
// YApi's server does. A run with the technology fingerprints off (-no-tech) names no product
// from a page, so it is not one of these.
func TestHuntNamesYApiServedUnderAPath(t *testing.T) {
	t.Run("run starts under the path", func(t *testing.T) {
		checkNamed(t, standIn{serve: yapiServer("/yapi/"), start: "/yapi/"}, "YApi", "")
	})
	t.Run("root redirects to the path", func(t *testing.T) {
		under := yapiServer("/yapi/")
		serve := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/yapi/", http.StatusFound)
				return
			}
			under(w, r)
		}
		rows, page := huntRowsOf(t, standIn{serve: serve})
		r := named(rows, "YApi")
		if r == nil || r.Proof == nil {
			t.Fatalf("YApi behind a redirect is not named: %+v", rows)
		}
		if r.Proof.Target != page {
			t.Errorf("the row says %q, want the page the run asked, %q", r.Proof.Target, page)
		}
	})
	t.Run("at the root, with the server's own routing", func(t *testing.T) {
		checkNamed(t, standIn{serve: yapiServer("/")}, "YApi", "")
	})
}

// Apache Struts is named from its devMode problem report and from the 404 text
// of an unmapped action in the container's error page. Neither page states a
// version, so none is given.
func TestHuntNamesStrutsFromItsPlainAnswers(t *testing.T) {
	t.Run("problem report", func(t *testing.T) {
		checkNamed(t, standIn{status: 200, ctype: "text/html", body: strutsProblemReport}, "Apache Struts", "")
	})
	t.Run("unmapped action, every path", func(t *testing.T) {
		checkNamed(t, standIn{status: 404, ctype: "text/html;charset=utf-8", body: strutsNoAction, everyPath: true}, "Apache Struts", "")
	})
}

// An app that looks like one of the three is not named as it: another PHP
// framework's default page and a page that only mentions ThinkPHP, another API
// tool's front page, a plain Tomcat 404 and a plain Tomcat exception report.
func TestHuntDoesNotNameThinkPHPYApiOrStrutsFromOtherApps(t *testing.T) {
	for name, c := range map[string]struct {
		s        standIn
		products []string
	}{
		"codeigniter welcome":    {standIn{status: 200, ctype: "text/html; charset=UTF-8", powered: "PHP/7.2.31", body: codeigniterWelcome}, []string{"ThinkPHP"}},
		"a page naming thinkphp": {standIn{status: 200, ctype: "text/html; charset=UTF-8", powered: "PHP/7.2.31", body: thinkphpMention}, []string{"ThinkPHP"}},
		"swagger ui":             {standIn{status: 200, ctype: "text/html", body: swaggerIndex}, []string{"YApi"}},
		"tomcat 404":             {standIn{status: 404, ctype: "text/html;charset=utf-8", body: tomcatNotFound, everyPath: true}, []string{"Apache Struts", "Struts"}},
		"tomcat exception":       {standIn{status: 500, ctype: "text/html;charset=utf-8", body: tomcatException, everyPath: true}, []string{"Apache Struts", "Struts"}},
	} {
		t.Run(name, func(t *testing.T) { checkNotNamed(t, c.s, c.products...) })
	}
}
