package main

import (
	"flag"
	"time"
)

type runBrowserOptions struct {
	render          *bool
	browserWrites   *bool
	interact        *bool
	interactClicks  *int
	shots           *string
	tabs            *int
	shotSize        *string
	shotFull        *bool
	shotWait        *time.Duration
	shotTimeout     *time.Duration
	shotFormat      *string
	shotQuality     *int
	shotJS          *string
	shotCodes       *string
	shotHTML        *bool
	chromePath      *string
	chromeProxy     *string
	chromeProfile   *string
	chromeSandbox   *bool
	chromeNoSandbox *bool
	unsafePorts     *bool
	webScheme       *string
	urlsTimeout     *time.Duration
	login           *string
	loginUser       *string
	loginPass       *string
	sessionEvery    *int
}

func (o *runBrowserOptions) register(fs *flag.FlagSet) {
	o.render = fs.Bool("browser", false, "also load pages in Chrome: the requests their scripts send and the links of the rendered page (needs Chrome)")
	o.browserWrites = fs.Bool("browser-writes", false, "let pages in Chrome send their writes (POST, PUT, DELETE…, beacons, forms posted on load) as a user's browser would: they change data on the target; by default Chrome sends only GET, HEAD and OPTIONS, and the request that signs in, and maps the writes it does not send")
	o.interact = fs.Bool("interact", false, "with -browser: click the buttons, links and menus of each page (up to -interact-clicks) to find what only a click brings; a click is made whatever its label says, and the writes it would send are refused by their method and mapped, not sent")
	o.interactClicks = fs.Int("interact-clicks", 12, "clicks -interact makes on each page")
	o.shots = fs.String("screenshots", "", "save a screenshot of each web service's front page in this directory (needs Chrome)")
	o.tabs = fs.Int("tabs", 6, "Chrome tabs open at once for screenshots and run's -browser (gowitness -t)")
	o.shotSize = fs.String("shot-size", "1440x900", "screenshot size in pixels, WIDTHxHEIGHT")
	o.shotFull = fs.Bool("shot-fullpage", false, "screenshot the whole page, not only the first screen (up to 16384 pixels tall)")
	o.shotWait = fs.Duration("shot-wait", 1500*time.Millisecond, "wait after a page's load event for scripts that draw after it, before the screenshot: a value is waited out whatever the page does (0: none); by default a page with no script, frame or refresh is taken once painted, and one with a script after 1.5 s")
	o.shotTimeout = fs.Duration("shot-timeout", 30*time.Second, "time a page gets: with -rate, how long it may go without a request let go or an answer, not in all")
	o.shotFormat = fs.String("shot-format", "png", "screenshot format: png or jpeg")
	o.shotQuality = fs.Int("shot-quality", 80, "jpeg quality, 1 to 100")
	o.shotJS = fs.String("shot-js", "", "a file of JavaScript to run on each page before its screenshot (it runs on the target's page)")
	o.shotCodes = fs.String("shot-codes", "", "take only pages that answer with these statuses, comma-separated (default: any); the others are listed as skipped")
	o.shotHTML = fs.Bool("shot-html", false, "keep each page's rendered HTML beside its screenshot")
	o.chromePath = fs.String("chrome", "", "the Chrome or Chromium to run (default $AZHAQ_CHROME, else the first found)")
	o.chromeProxy = fs.String("chrome-proxy", "", "send Chrome's own connections through this http or socks5 proxy (default: -proxy, else the environment's); a plain http:// request reaches an http proxy as a proxy request, a page over TLS as a CONNECT tunnel")
	o.chromeProfile = fs.String("chrome-profile", "", "a Chrome user data directory to use and keep: sessions it holds go with the pages (default: a temporary one)")
	o.chromeSandbox = fs.Bool("chrome-require-sandbox", false, "never run Chrome without its sandbox (the default since v0.15.0, so this changes nothing: kept for scripts that pass it; it cannot go with -chrome-no-sandbox)")
	o.chromeNoSandbox = fs.Bool("chrome-no-sandbox", false, "let Chrome run without its sandbox where the system gives it none (no user namespaces, AppArmor, a container): it is started once more without, and the summary says so. The pages it loads are the targets' and untrusted: use a throwaway environment. By default Chrome does not start then")
	o.unsafePorts = fs.Bool("unsafe-ports", true, "let Chrome open the ports it refuses by default (6000, 6666, 10080 and others); -unsafe-ports=false keeps its refusal")
	o.webScheme = fs.String("web-scheme", "", "try a name or an address over this scheme only, http or https (default: https, then http)")
	o.urlsTimeout = fs.Duration("urls-timeout", 3*time.Minute, "time each archive source gets per domain; the Wayback Machine is read page by page and each page gets it, so a large domain is read whole (-timeout bounds the run)")
	o.login = fs.String("login", "", "sign in on this page with Chrome before the run; its cookies and token go with every request (needs -login-user and -login-pass)")
	o.loginUser = fs.String("login-user", "", "user name or email for -login")
	o.loginPass = fs.String("login-pass", "", "password for -login (default $AZHAQ_LOGIN_PASS)")
	o.sessionEvery = fs.Int("session-every", 50, "requests between checks that the session still holds (at least 1; 1 checks before every request). A check also runs before each stage that sends many requests, when 10 s passed since the last good check, at the end, and after an answer that looks like the end; a check that holds is one request")
}
