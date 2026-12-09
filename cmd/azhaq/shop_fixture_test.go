package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// The shop-shaped app is Juice Shop's shape: a single-page front end that
// loads megabyte scripts naming a route table and API paths, a REST API that
// answers JSON, and a catch-all that answers the page for any other path.
// It runs in a process of its own (the test binary again) so that a profile
// or a CPU count of the run holds only the run's work.

var shopJS = struct {
	once sync.Once
	body map[string][]byte
}{}

var shopWords = strings.Fields(`account address basket benefit bonus bottle captcha card cart challenge checkout
coupon customer data deluxe delivery digital feedback file forgot hacking image invoice juice language
memory metrics order payment photo privacy product profile quantity recycle register review
score search voucher shipping upload user wallet web zip`)

// shopScript is a minified script of about size bytes, with the string
// literals, regexes, route tables and API paths a built front end has.
func shopScript(seed int64, size int, apiPaths, routes bool) []byte {
	r := rand.New(rand.NewSource(seed))
	word := func() string { return shopWords[r.Intn(len(shopWords))] }
	ident := func() string {
		const a = "abcdefghijklmnopqrstuvwxyz"
		n := 1 + r.Intn(3)
		b := make([]byte, n)
		for i := range b {
			b[i] = a[r.Intn(len(a))]
		}
		return string(b)
	}
	// A built app names about a hundred routes and as many API paths among
	// its megabytes of code.
	nRoutes, nAPI := 0, 0
	var b bytes.Buffer
	b.WriteString("(self.webpackChunk=self.webpackChunk||[]).push([[179],{")
	for i := 0; b.Len() < size; i++ {
		switch r.Intn(14) {
		case 0:
			fmt.Fprintf(&b, "%d:function(e,t,n){\"use strict\";n.d(t,{a:()=>%s});var %s=n(%d);function %s(e,t){return e&&t?e.%s(t):\"%s_%s\"}},",
				i, ident(), ident(), r.Intn(9000), ident(), word(), strings.ToUpper(word()), strings.ToUpper(word()))
		case 1:
			fmt.Fprintf(&b, "%s=class{constructor(e,t){this.%s=e,this.%s=t,this.%s=\"%s %s %s\"}%s(e){return this.%s.get(\"%s\").pipe((0,n.U)(t=>t.data))}},",
				ident(), word(), word(), word(), word(), word(), word(), word(), word(), word())
		case 2:
			fmt.Fprintf(&b, "const %s={%s:\"%s %s\",%s:\"%s\",%s:%d,%s:[%d,%d,%d]};", ident(), word(), word(), word(), word(), word(), word(), r.Intn(100000), word(), r.Intn(9), r.Intn(99), r.Intn(999))
		case 3:
			fmt.Fprintf(&b, "if(/^[a-z]+\\d*%s$/i.test(e)&&!/[%s]{%d,}/.test(t))return `${e.%s} %s ${t.%s}`;", word(), word()[:2], 2+r.Intn(5), word(), word(), word())
		case 4:
			fmt.Fprintf(&b, "this.%s.%s(\"LABEL_%s_%s\").subscribe(e=>{this.%s=e},e=>console.log(e));", word(), word(), strings.ToUpper(word()), strings.ToUpper(word()), word())
		case 5:
			fmt.Fprintf(&b, "e.%s=\"assets/public/images/%s/%s-%d.jpg\";", word(), word(), word(), r.Intn(99))
		case 6:
			fmt.Fprintf(&b, "var %s=[%s,%s,%s].map(function(e){return e.%s}).filter(Boolean).join(\"%s\");", ident(), ident(), ident(), ident(), word(), []string{",", ";", "-", " "}[r.Intn(4)])
		case 7:
			fmt.Fprintf(&b, "switch(e.%s){case\"%s\":return \"%s\";case\"%s\":return \"%s\";default:return null}", word(), word(), word(), word(), word())
		case 8:
			fmt.Fprintf(&b, "t.%s=\"https://example.com/%s/%s?%s=%d\";", word(), word(), word(), word(), r.Intn(1000))
		case 9:
			if apiPaths && nAPI < 120 {
				nAPI++
				fmt.Fprintf(&b, "this.http.get(this.host+\"/%s/%s/\"+e).pipe(map(e=>e.data));", []string{"api", "rest"}[r.Intn(2)], strings.Title(word())+"s")
			} else {
				fmt.Fprintf(&b, "t.%s=function(e){return e.%s+\"/%s\"};", word(), word(), word())
			}
		case 10:
			if routes && nRoutes < 90 {
				nRoutes++
				fmt.Fprintf(&b, "{path:\"%s/%s\",component:%s,canActivate:[%s]},", word(), word(), ident(), ident())
			} else {
				fmt.Fprintf(&b, "{%s:%d,%s:\"%s\"},", word(), r.Intn(99), word(), word())
			}
		case 11:
			fmt.Fprintf(&b, "var %s=\"%s\";", ident(), strings.Repeat(word()+" ", 3+r.Intn(8)))
		case 12:
			fmt.Fprintf(&b, "e.addEventListener(\"%s\",function(t){t.preventDefault(),%s(t.target.value,%d)},!1);", word(), ident(), r.Intn(99))
		default:
			fmt.Fprintf(&b, "for(var %s=0;%s<e.length;%s++){%s+=e[%s]*%d}", ident(), ident(), ident(), ident(), ident(), r.Intn(1000))
		}
	}
	b.WriteString("}]);")
	return b.Bytes()
}

func shopBodies() map[string][]byte {
	shopJS.once.Do(func() {
		mk := map[string][]byte{
			"/main.js":      shopScript(1, 1_600_000, true, true),
			"/vendor.js":    shopScript(2, 2_200_000, false, false),
			"/polyfills.js": shopScript(3, 120_000, false, false),
			"/runtime.js":   shopScript(4, 4_000, false, false),
			"/styles.css":   bytes.Repeat([]byte(".mat-card{padding:16px;margin:0 auto}.cdk-overlay{z-index:1000}\n"), 3000),
		}
		// Two lazy chunks the main script names by file.
		mk["/chunk-3a1f.js"] = shopScript(5, 300_000, true, false)
		mk["/chunk-9b2e.js"] = shopScript(6, 250_000, true, false)
		mk["/main.js"] = append(mk["/main.js"], []byte(`;n.e("chunk-3a1f").then(n.bind(n,1));n.e("chunk-9b2e").then(n.bind(n,2));`)...)
		// The webpack runtime: text that is not ASCII beside the assignments
		// the loader is read from (a chunk table, a public path), a socket.io
		// client call, and the chunks the table names.
		mk["/runtime.js"] = append(mk["/runtime.js"], []byte("\n"+`var t="café ☕ 🎉 ça va";n.p="/assets/";n.u=e=>"static/js/"+e+"."+{12:"a1b2c3d4",45:"c3d4e5f6"}[e]+".chunk.js";var k="Zoë 🚀";var live=io("/live",{path:"/rt/socket.io"});`)...)
		mk["/assets/static/js/12.a1b2c3d4.chunk.js"] = shopScript(7, 20_000, true, false)
		mk["/assets/static/js/45.c3d4e5f6.chunk.js"] = shopScript(8, 20_000, false, false)
		// Links in the main script: one a scanner's payload (never kept), one
		// that only looks like it, one an app's own.
		mk["/main.js"] = append(mk["/main.js"], []byte(`;a.href="/redirect?to=../../../etc/passwd";a.next="/redirect?next=../home";a.go="/rest/products/search?q=apple";`)...)
		shopJS.body = mk
	})
	return shopJS.body
}

// shopFiles are files a shop is left with: an exposure check of the pack
// finds each of them (the bodies are the recorded examples of its templates).
var shopFiles = map[string]string{
	"/credentials.json":         `{"installed":{"client_id":"1234567890-abcdefg.apps.googleusercontent.com","project_id":"acme","client_secret":"Zk3vQ9pLm2Xr7TnB5wYc8HdE"}}`,
	"/.my.cnf":                  "[client]\nuser=root\npassword=Sup3rS3cretPw\nhost=localhost\n",
	"/.git-credentials":         "https://octocat:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com\n",
	"/nginx_status":             "Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n",
	"/storage/logs/laravel.log": "[2026-11-02 10:14:09] local.ERROR: SQLSTATE[HY000] [1045] Access denied for user 'forge'@'localhost' (password: YES) {\"userId\":3}\nGET /api/user?api_token=9f8e7d6c5b4a39281706\n#0 /var/www/vendor/laravel/framework/src/Illuminate/Database/Connection.php(664)\n",
}

const shopIndex = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OWASP Juice Shop</title>
<meta name="description" content="Probably the most modern and sophisticated insecure web application">
<link id="favicon" rel="icon" type="image/x-icon" href="assets/public/favicon_js.ico">
<link rel="stylesheet" href="styles.css"></head><body><app-root></app-root>
<script src="runtime.js" type="module"></script><script src="polyfills.js" type="module"></script>
<script src="vendor.js" type="module"></script><script src="main.js" type="module"></script></body></html>`

func shopProducts() string {
	var b strings.Builder
	b.WriteString(`{"status":"success","data":[`)
	for i := 1; i <= 40; i++ {
		if i > 1 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"name":"%s %s","description":"%s","price":%d.99,"deluxePrice":%d.49,"image":"%s-%d.jpg","createdAt":"2026-01-01T00:00:00.000Z","updatedAt":"2026-01-01T00:00:00.000Z","deletedAt":null}`,
			i, strings.Title(shopWords[i%len(shopWords)]), strings.Title(shopWords[(i*7)%len(shopWords)]),
			strings.Repeat(shopWords[(i*3)%len(shopWords)]+" ", 40), i, i, shopWords[i%len(shopWords)], i)
	}
	b.WriteString(`]}`)
	return b.String()
}

// shopHandler answers as the app does: the page for a path it has no file
// for, JSON for its API, an error page for an unknown API path. hits counts
// the requests.
func shopHandler(hit func()) http.Handler {
	bodies := shopBodies()
	gz := map[string][]byte{}
	for p, body := range bodies {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(body)
		w.Close()
		gz[p] = z.Bytes()
	}
	products := shopProducts()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit()
		h := w.Header()
		h["Date"] = nil // a date that changes every second is no part of the answer
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Feature-Policy", "payment 'self'")
		h.Set("X-Recruiting", "/#/jobs")
		path := r.URL.Path
		if body, ok := bodies[path]; ok {
			ct := "application/javascript; charset=UTF-8"
			if strings.HasSuffix(path, ".css") {
				ct = "text/css; charset=UTF-8"
			}
			h.Set("Content-Type", ct)
			h.Set("ETag", fmt.Sprintf(`W/"%x"`, len(body)))
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				h.Set("Content-Encoding", "gzip")
				w.Write(gz[path])
				return
			}
			w.Write(body)
			return
		}
		json := func(code int, s string) {
			h.Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(code)
			fmt.Fprint(w, s)
		}
		switch {
		case path == "/rest/products/search", path == "/api/Products":
			json(200, products)
		case strings.HasPrefix(path, "/api/Products/"):
			json(200, `{"status":"success","data":{"id":1,"name":"Apple Juice (1000ml)","price":1.99}}`)
		case path == "/api/Challenges", path == "/api/Quantitys", path == "/api/Feedbacks", path == "/rest/languages", path == "/rest/memories":
			json(200, `{"status":"success","data":[{"id":1,"name":"x","description":"y"}]}`)
		case path == "/rest/user/whoami":
			json(200, `{"user":{}}`)
		case path == "/rest/admin/application-version":
			json(200, `{"version":"15.0.0"}`)
		case path == "/rest/admin/application-configuration":
			json(200, `{"config":{"server":{"port":3000,"basePath":""},"application":{"name":"OWASP Juice Shop","domain":"juice-sh.op"}}}`)
		case path == "/rest/captcha", path == "/rest/chatbot/status":
			json(200, `{"captchaId":1,"captcha":"2*3","answer":"6"}`)
		case strings.HasPrefix(path, "/rest/basket/"), strings.HasPrefix(path, "/api/Users"), strings.HasPrefix(path, "/api/Cards"):
			json(401, `{"error":"Unauthorized"}`)
		case path == "/assets/public/favicon_js.ico":
			h.Set("Content-Type", "image/x-icon")
			w.Write(bytes.Repeat([]byte{0, 0, 1, 0, 1, 0, 16, 16}, 100))
		case shopFiles[path] != "":
			h.Set("Content-Type", "text/plain")
			fmt.Fprint(w, shopFiles[path])
		case path == "/.git/HEAD":
			h.Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ref: refs/heads/master\n")
		case path == "/.env":
			h.Set("Content-Type", "text/plain")
			fmt.Fprint(w, "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_PASSWORD=hunter2\nSECRET_KEY=abcdef0123456789\n")
		case path == "/.gitlab-ci.yml":
			h.Set("Content-Type", "text/plain")
			fmt.Fprint(w, "stages:\n  - build\nbuild:\n  stage: build\n  script:\n    - npm ci\n")
		case path == "/swagger.json" || path == "/api-docs/swagger.json":
			json(200, `{"openapi":"3.0.0","info":{"title":"Shop","version":"1"},"paths":{"/api/Products":{"get":{"responses":{"200":{"description":"ok"}}}},"/rest/user/login":{"post":{"responses":{"200":{"description":"ok"}}}}}}`)
		case path == "/actuator/health":
			json(200, `{"status":"UP"}`)
		case path == "/robots.txt":
			h.Set("Content-Type", "text/plain")
			fmt.Fprint(w, "User-agent: *\nDisallow: /ftp\n")
		case path == "/ftp" || path == "/ftp/":
			h.Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><head><title>listing directory /ftp</title></head><body><h1>~/ftp</h1><ul><li><a href="/ftp/acquisitions.md">acquisitions.md</a></li></ul></body></html>`)
		case path == "/metrics":
			h.Set("Content-Type", "text/plain; version=0.0.4")
			fmt.Fprint(w, "# HELP process_cpu_user_seconds_total Total user CPU time spent in seconds.\nprocess_cpu_user_seconds_total 1.5\n")
		case strings.HasPrefix(path, "/api/"), strings.HasPrefix(path, "/rest/"):
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(500)
			fmt.Fprintf(w, "<html><head><title>Error: Unexpected path: %s</title></head><body><h1>OWASP Juice Shop (Express ^4.21.0)</h1><h2>500 Error: Unexpected path: %s</h2><pre>%s</pre></body></html>", path, path, strings.Repeat("   at layer.handle [as handle_request]\n", 20))
		default:
			h.Set("Content-Type", "text/html; charset=UTF-8")
			fmt.Fprint(w, shopIndex)
		}
	})
}

// TestShopShapedServe is the app's process: the benchmark runs the test
// binary with this test, which serves until it is killed.
func TestShopShapedServe(t *testing.T) {
	if os.Getenv("AZHAQ_SHOP_SERVE") != "1" {
		t.Skip("the process of the shop-shaped app")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SHOP http://%s\n", ln.Addr())
	_ = http.Serve(ln, shopHandler(func() {}))
}

// startShop runs the app in its own process and returns its address and a
// stop function; the requests it saw are counted by the run's ledger.
func startShopApp(tb testing.TB) (url string, stop func()) {
	tb.Helper()
	exe, err := os.Executable()
	if err != nil {
		tb.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run", "^TestShopShapedServe$", "-test.v")
	cmd.Env = append(os.Environ(), "AZHAQ_SHOP_SERVE=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		tb.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	stop = func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	got := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if u, ok := strings.CutPrefix(sc.Text(), "SHOP "); ok {
				got <- u
				break
			}
		}
		for sc.Scan() {
		}
	}()
	select {
	case url = <-got:
		return url, stop
	case <-time.After(60 * time.Second):
		stop()
		tb.Fatal("the shop-shaped app did not start")
	}
	return "", stop
}
