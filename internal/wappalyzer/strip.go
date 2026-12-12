//go:build ignore

// strip writes the part of wappalyzergo's fingerprints_data.json that the
// passive matcher reads: the js and dom rules need a browser and are left
// out, as is cdnjs's implying Cloudflare and Flask's taking Werkzeug's header;
// it adds the page rules of ThinkPHP, YApi, Apache Struts, 1Panel and Tiki Wiki (see below).
// To update, from this directory:
//
//	go run strip.go $(go env GOMODCACHE)/github.com/projectdiscovery/wappalyzergo@vX.Y.Z/fingerprints_data.json
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var data struct {
		Apps map[string]map[string]json.RawMessage `json:"apps"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, app := range data.Apps {
		delete(app, "js")
		delete(app, "dom")
	}
	// A script from cdnjs says nothing of the page's host: it is not behind
	// Cloudflare for loading jQuery from there.
	delete(data.Apps["cdnjs"], "implies")
	// A Server header that says Werkzeug says Werkzeug, not Flask (the run names
	// Werkzeug from the header). It does say Python: Werkzeug is a Python
	// library, so the Python rule takes it, with the version only a
	// "Python/x" token states.
	delete(data.Apps["Flask"], "headers")
	data.Apps["Python"]["headers"] = json.RawMessage(
		`{"server":"(?:^werkzeug\\S*(?: python)?|(?:^|\\s)python)(?:/([\\d.]+))?\\;version:\\1"}`)
	addPageRules(data.Apps)
	out, err := json.Marshal(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile("fingerprints_data.json", out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// addPageRules gives five products rules for what their own pages print,
// each taken from the product's source (the URL is on each rule). A pattern
// is the product's own markup or message, and takes a version only where the
// page states one.
func addPageRules(apps map[string]map[string]json.RawMessage) {
	set := func(app, key string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		apps[app][key] = b
	}
	for _, name := range []string{"YApi", "Apache Struts", "1Panel"} {
		if _, ok := apps[name]; ok {
			panic(name + " is in the upstream data now: drop its rule here")
		}
		apps[name] = map[string]json.RawMessage{}
	}

	// ThinkPHP: upstream reads the X-Powered-By header and a cookie, which a
	// stock install sends neither. Its pages say its name:
	//   welcome page: top-think/think (app/controller/Index.php on 6.0,
	//     application/index/controller/Index.php on 5.0 and 5.1), the
	//     tagline <span> after the name. 5.0 and 5.1 print a fixed "V5" or
	//     "V5.1" there, which is the skeleton's text, not the installed
	//     version: that pattern names the product only. 6.0 prints
	//     App::version() ("6.0.14LTS", "6.1.4"): the version pattern.
	//   exception page: top-think/framework tpl/think_exception.tpl (5.0,
	//     5.1) and src/tpl/think_exception.tpl (6.0), the version of the
	//     installed framework after the link to thinkphp.cn.
	//   8.0 welcome: top-think/think app/controller/Index.php, an iframe to
	//     thinkphp.cn/welcome?version=<App::version()>.
	set("ThinkPHP", "html", []string{
		`thinkphp v[\d.]{1,12}(?: ?lts)?<br/><span style="font-size:30px;?">`,
		`thinkphp v(\d{1,3}\.\d{1,3}\.\d{1,3})(?: ?lts)?<br/><span style="font-size:30px;?">\;version:\1`,
		`<a title="官方网站" href="http://www\.thinkphp\.cn">thinkphp</a>\s{0,40}<span>v(\d{1,3}\.\d{1,3}\.\d{1,3})(?: ?lts)?</span>\;version:\1`,
		`thinkphp\.cn/welcome\?version=(\d{1,3}\.\d{1,3}\.\d{1,3})\;version:\1`,
	})

	// YApi: the page its server gives every front-end route, static/index.html
	// of github.com/YMFE/yapi: the node its client mounts on. The detection
	// template reads the title at "/" only.
	set("YApi", "cats", []int{4})
	set("YApi", "description", "YApi is an open-source API management platform for developers, product and test teams.")
	set("YApi", "website", "https://github.com/YMFE/yapi")
	set("YApi", "html", []string{`<div id="yapi" style="height: 100%;">`})

	// Apache Struts: what its own code prints in a plain answer, no version in
	// either. The problem report of devMode is core/src/main/resources/org/
	// apache/struts2/dispatcher/error.ftl of github.com/apache/struts; the
	// 404 text of an unmapped action is struts.exception.missing-package-
	// action.with-context of struts-messages.properties (StrutsActionProxy
	// fills it with the namespace, the action and the context path), which the
	// servlet container prints in its error page.
	set("Apache Struts", "cats", []int{18})
	set("Apache Struts", "cpe", "cpe:2.3:a:apache:struts:*:*:*:*:*:*:*:*")
	set("Apache Struts", "description", "Apache Struts is an open-source MVC framework for Java web applications.")
	set("Apache Struts", "implies", []string{"Java"})
	set("Apache Struts", "website", "https://struts.apache.org")
	set("Apache Struts", "html", []string{
		`<title>struts problem report</title>`,
		`there is no action mapped for namespace \[[^\]]{0,200}\] and action name \[[^\]]{0,200}\] associated with context path \[`,
	})

	// 1Panel: with a security entrance set, a plain GET of "/" is answered by
	// core/cmd/server/res/html/200.html of github.com/1Panel-dev/1Panel (the
	// code of NoAuthSetting picks the file; 200 is the default), and by
	// 200_err_domain.html or 200_err_ip_limit.html when a domain or address
	// list is bound. Each prints the panel's own command in an element of its
	// own. The login page's shell (frontend/index.html) holds only a
	// "loading..." title, so it is no marker. No page states a version.
	set("1Panel", "cats", []int{9})
	set("1Panel", "description", "1Panel is an open-source Linux server management panel.")
	set("1Panel", "website", "https://1panel.pro")
	set("1Panel", "html", []string{`<p class="command">1pctl (?:user-info|reset domain|reset ips)</p>`})

	// Tiki Wiki: upstream reads the generator meta and a script path. The README
	// at the root of a release (gitlab.com/tikiwiki/tiki, the file README of the
	// branches 3.0 to 28.x) opens with the product's line and then
	// "Version N.N": "Tiki! The wiki with a lot of features!" up to 25.x,
	// "Tiki Wiki CMS Groupware" from 26.x. The 30.x branch and master state no
	// version, so they are not matched.
	set("Tiki Wiki CMS Groupware", "html", []string{
		`^(?:tiki! the wiki with a lot of features!|tiki wiki cms groupware)\r?\nversion (\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)(?:\s|$)\;version:\1`,
	})
}
