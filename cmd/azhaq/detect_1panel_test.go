package main

import (
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
)

// Stand-in pages for 1Panel and for pages that look like it. With a security
// entrance set, 1Panel answers a plain GET of "/" (no entrance given) with the
// first of these three, or the other two when a domain or an address list is
// bound (core/utils/security/security.go: CheckSecurity, HandleNotSecurity).
// The login page itself sits behind the entrance and its HTML shell
// (frontend/index.html) holds only a "loading..." title and a script, so it is
// not what names the product. The pages are the files read at the tag v2.6.0
// (commit 846d81c749f93df923dc41a16525ab7ceffcb503) of
// https://github.com/1Panel-dev/1Panel, byte for byte; v1.10.33-lts (commit
// abd3c24562f64d3c70b939c934931d443dae0241) prints the same 200.html. None
// states a version.

// https://raw.githubusercontent.com/1Panel-dev/1Panel/v2.6.0/core/cmd/server/res/html/200.html
// (served at the code NoAuthSetting names: 200 by default).
const onePanelEntrance = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Temporarily Unavailable</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            text-align: center;
            background-color: #f9f9f9;
            margin: 0;
            padding: 0;
            color: #333;
        }
        .container {
            max-width: 600px;
            margin: 50px auto;
            padding: 20px;
            background: #fff;
            box-shadow: 0 0 10px rgba(0, 0, 0, 0.1);
            border-radius: 8px;
        }
        .icon img {
            width: 100px;
            height: auto;
        }
        h1 {
            font-size: 24px;
            color: #555;
        }
        p {
            font-size: 16px;
            color: #666;
            line-height: 1.5;
        }
        .command {
            font-family: monospace;
            background: #f0f0f0;
            padding: 5px 10px;
            border-radius: 4px;
            display: inline-block;
            margin-top: 10px;
        }
    </style>
</head>
<body>
<div class="container">
    <h1>Access Temporarily Unavailable</h1>
    <p>The current environment has enabled secure login access.</p>
    <p>Run the following SSH command to view the panel login URL:</p>
    <p class="command">1pctl user-info</p>
</div>
</body>
</html>
`

// https://raw.githubusercontent.com/1Panel-dev/1Panel/v2.6.0/core/cmd/server/res/html/200_err_domain.html
const onePanelDomain = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Temporarily Unavailable</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            text-align: center;
            background-color: #f9f9f9;
            margin: 0;
            padding: 0;
            color: #333;
        }
        .container {
            max-width: 600px;
            margin: 50px auto;
            padding: 20px;
            background: #fff;
            box-shadow: 0 0 10px rgba(0, 0, 0, 0.1);
            border-radius: 8px;
        }
        .icon img {
            width: 100px;
            height: auto;
        }
        h1 {
            font-size: 24px;
            color: #555;
        }
        p {
            font-size: 16px;
            color: #666;
            line-height: 1.5;
        }
        .command {
            font-family: monospace;
            background: #f0f0f0;
            padding: 5px 10px;
            border-radius: 4px;
            display: inline-block;
            margin-top: 10px;
        }
    </style>
</head>
<body>
<div class="container">
    <h1>Access Temporarily Unavailable</h1>
    <p>The current environment has enabled domain name binding.</p>
    <p>Run the following SSH command to reset the binding information:</p>
    <p class="command">1pctl reset domain</p>
</div>
</body>
</html>`

// https://raw.githubusercontent.com/1Panel-dev/1Panel/v2.6.0/core/cmd/server/res/html/200_err_ip_limit.html
const onePanelIPLimit = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Temporarily Unavailable</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            text-align: center;
            background-color: #f9f9f9;
            margin: 0;
            padding: 0;
            color: #333;
        }
        .container {
            max-width: 600px;
            margin: 50px auto;
            padding: 20px;
            background: #fff;
            box-shadow: 0 0 10px rgba(0, 0, 0, 0.1);
            border-radius: 8px;
        }
        .icon img {
            width: 100px;
            height: auto;
        }
        h1 {
            font-size: 24px;
            color: #555;
        }
        p {
            font-size: 16px;
            color: #666;
            line-height: 1.5;
        }
        .command {
            font-family: monospace;
            background: #f0f0f0;
            padding: 5px 10px;
            border-radius: 4px;
            display: inline-block;
            margin-top: 10px;
        }
    </style>
</head>
<body>
<div class="container">
    <h1>Access Temporarily Unavailable</h1>
    <p>The current environment has enabled authorized IP access.</p>
    <p>Run the following SSH command to reset the binding information:</p>
    <p class="command">1pctl reset ips</p>
</div>
</body>
</html>`

// The answer 1Panel gives when the operator sets another code (403 here), the same
// directory: https://raw.githubusercontent.com/1Panel-dev/1Panel/v2.6.0/core/cmd/server/res/html/403.html
const onePanelForbidden = `<!DOCTYPE html>
<html lang="en">
<head><title>403 Forbidden</title></head>
<body>
<center><h1>403 Forbidden</h1></center>
<hr><center>nginx</center>
</body>`

// A login page of no product in particular, and prose that names 1Panel and its
// command without being its page.
const genericLogin = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Sign in</title></head>
<body>
<form method="post" action="/login">
<h1>Sign in</h1>
<input type="text" name="username" placeholder="Username">
<input type="password" name="password" placeholder="Password">
<button type="submit">Log in</button>
</form>
</body>
</html>`

const onePanelMention = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Notes on panels</title></head>
<body>
<h1>Notes on server panels</h1>
<p>We compared 1Panel with other panels. To read its login URL, run 1pctl user-info over SSH.</p>
</body>
</html>`

// 1Panel's answer to a plain GET of "/" names it; the pages state no version,
// so none is given.
func TestHuntNamesOnePanelFromItsEntrancePages(t *testing.T) {
	for name, body := range map[string]string{
		"security entrance": onePanelEntrance,
		"domain binding":    onePanelDomain,
		"authorized IPs":    onePanelIPLimit,
	} {
		t.Run(name, func(t *testing.T) {
			checkNamed(t, standIn{status: 200, ctype: "text/html; charset=utf-8", body: body}, "1Panel", "")
		})
	}
}

// A generic login page, a page that only mentions 1Panel and its command, and
// the nginx look-alike 1Panel gives when the operator picks another code, which
// carries nothing of its own, are not named 1Panel.
func TestHuntDoesNotNameOnePanelFromOtherPages(t *testing.T) {
	for name, s := range map[string]standIn{
		"generic login":      {status: 200, ctype: "text/html; charset=utf-8", body: genericLogin},
		"page naming 1panel": {status: 200, ctype: "text/html; charset=utf-8", body: onePanelMention},
		"disguised 403":      {status: 403, ctype: "text/html; charset=utf-8", body: onePanelForbidden, everyPath: true},
	} {
		t.Run(name, func(t *testing.T) { checkNotNamed(t, s, "1Panel", "1panel") })
	}
}

// The name reaches the advisory map line (1panel, fit2cloud:1panel) and the
// index holds records for that product, so a version a page does state is
// matched.
func TestOnePanelNameReachesAdvisoryIndex(t *testing.T) {
	useBuiltinIndex(t)
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ix.CPEs("1Panel"), ","); got != "fit2cloud:1panel" {
		t.Fatalf("the index maps 1Panel to %q, want fit2cloud:1panel", got)
	}
	leads, err := advisory.MatchIndex([]advisory.Service{{Host: "example.com", Port: 8888, Product: "1Panel", Version: "1.3.5"}}, ix)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) == 0 {
		t.Fatal("no advisory matches 1Panel 1.3.5")
	}
}
