// Package takeover tells a name another party may take over: one whose
// CNAME points at a service account or a domain that no longer exists,
// or whose front page is that service's "nothing here" page. The
// services and their pages are the ones the public takeover lists
// (can-i-take-over-xyz) describe as claimable; each finding says what it
// rests on, for a person to confirm before reporting.
package takeover

import (
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"golang.org/x/net/publicsuffix"
)

// Finding is one name another party may take over.
type Finding struct {
	Service  string `json:"service"`          // the service, or "domain" for a CNAME target whose domain does not exist
	Target   string `json:"target,omitempty"` // the CNAME target
	Evidence string `json:"evidence"`         // what the finding rests on
	Strength string `json:"strength"`         // "strong": the service says nothing is there; "dangling": the target does not resolve
	// List names what a "dangling" finding rests on: the public list's entry
	// for the service and when azhaq read it. The name not resolving is the
	// whole evidence.
	List string `json:"list,omitempty"`
	// Status says how far the finding is shown: "verified" when the service
	// itself answered, from the name's own front page, with its documented
	// "nothing here" page; "candidate" when what was seen (a name that did
	// not resolve, a domain with no DNS) does not show the name is free.
	Status string `json:"status"`
}

// The two statuses of a Finding.
const (
	Candidate = "candidate"
	Verified  = "verified"
)

// Settled is f with its Status filled in when it is empty, as a finding
// stored by an earlier version has it: only a service's own page beside a
// CNAME to that service was ever a verified one.
func (f Finding) Settled() Finding {
	if f.Status == "" {
		f.Status = Candidate
		if f.Strength == "strong" && f.Service != "domain" {
			f.Status = Verified
		}
	}
	return f
}

// ListRead is when the public takeover list's entries (and the takeover
// templates of nuclei-templates for the providers the list lacks) were read;
// the list changes as providers change. Fly.io is left out: the list marks
// it "Not vulnerable" (read 2026-12-12), Fly's custom-domain docs say a
// hostname is proven by DNS records, not by who owns the .fly.dev name, and
// say nothing on whether a released name can be taken, so it is not claimable.
// A CNAME to .fly.dev that does not resolve is only a dangling-dns record.
const ListRead = "2026-12-12"

// service is a hosting service whose names can be claimed by anyone.
type service struct {
	name     string
	suffixes []string       // CNAME targets on the service
	dangling bool           // a target that does not resolve can be claimed
	page     *lazyre.Regexp // what its front page says when nothing is there
	// alone: the page's words are the service's own and nowhere else, so
	// they say something even with no CNAME known; a page that other sites
	// can show counts only beside a CNAME to the service.
	alone bool
	// entry is where the row comes from: the public list's entry, or for a
	// provider the list lacks, the nuclei takeover template it was read from.
	entry string
}

// need is what a page match must come with, beside the body text: the
// answer's status, a text in its response headers, and more body texts the
// provider's template asks for together. A service with no entry in needs
// takes the body alone.
type need struct {
	status int              // the status code, 0 for any
	header string           // text the response headers hold (any case), "" for none
	and    []*lazyre.Regexp // each must match the body too
}

// needs are by service name. Each comes from the template of
// nuclei-templates the row names (status and header words), read 2026-12-12.
var needs = map[string]need{
	"AnnounceKit": {status: 404},
	"Softr":       {status: 404},
	"Wix":         {status: 404},
	"Surge.sh":    {status: 404},
	"UptimeRobot": {status: 404, header: "Server: Caddy"},
	"Bitbucket":   {header: "text/plain"},
	// S3's own body, so only the header tells it from AWS S3.
	"Wasabi":              {header: "wasabis3", and: []*lazyre.Regexp{words("BucketName")}},
	"GoHire":              {status: 404},
	"Sprintful":           {status: 200, and: []*lazyre.Regexp{words("Sprintful")}},
	"Better Stack Uptime": {status: 302},
	"redirect.pizza":      {header: "text/html", and: []*lazyre.Regexp{words("redirect.pizza")}},
	"Clever Cloud":        {and: []*lazyre.Regexp{words("support@clever-cloud.com")}},
	"Frontify":            {and: []*lazyre.Regexp{words("Oops… looks like you got lost")}},
	"Intercom":            {and: []*lazyre.Regexp{words("This page is reserved for artistic dogs.")}},
	"PageWiz":             {and: []*lazyre.Regexp{words("404 - Page Not Found"), words("pagewiz")}},
}

// asks says the match needs more than the body text of the page.
func (n need) asks() bool { return n.status != 0 || n.header != "" }

// headerText is the response headers as lines, "Name: value", for a text to be
// looked for in them.
func headerText(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + ": " + strings.Join(h[k], ", ") + "\n")
	}
	return strings.ToLower(b.String())
}

// answer is the status and headers of the answer a body came with.
type answer struct {
	status int
	header string // headerText
}

// holds says the other texts of the body and, when the answer is known, its
// status and headers are the ones the service's template names.
func (n need) holds(body []byte, a *answer) bool {
	for _, re := range n.and {
		if !re.Match(body) {
			return false
		}
	}
	if a == nil {
		return true
	}
	return (n.status == 0 || a.status == n.status) && (n.header == "" || strings.Contains(a.header, strings.ToLower(n.header)))
}

// words is a page regexp for the documented texts (any one of them); an
// apostrophe matches its curly and HTML-entity forms.
func words(texts ...string) *lazyre.Regexp {
	apos := strings.NewReplacer("'", `(?:'|’|&rsquo;|&#39;|&#x27;|&#8217;)`, "’", `(?:'|’|&rsquo;|&#39;|&#x27;|&#8217;)`)
	parts := make([]string, len(texts))
	for i, t := range texts {
		parts[i] = apos.Replace(regexp.QuoteMeta(t))
	}
	return lazyre.New(strings.Join(parts, "|"))
}

// services are the ones the public takeover lists call claimable. Fly.io
// is not one (see ListRead). A name on Azure that does not resolve is only
// a candidate: a disabled Traffic Manager profile answers NXDOMAIN while its
// owner still holds it.
var services = []service{
	// Before AWS S3: Wasabi answers with S3's body, and its header is what tells them apart.
	{"Wasabi", []string{"wasabisys.com"}, false, words("The specified bucket does not exist"), true,
		"nuclei-templates: wasabi-bucket-takeover.yaml (not on the list; CNAME target: https://docs.wasabi.com/docs/how-do-i-use-cloudflare-with-wasabi)"},
	{"AWS S3", nil, false, lazyre.New(`<Code>NoSuchBucket</Code>`), true, "AWS/S3"},
	{"GitHub Pages", []string{".github.io"}, false, lazyre.New(`There isn't a GitHub Pages site here\.`), true, "Github"},
	{"Heroku", []string{".herokuapp.com", ".herokudns.com", ".herokussl.com"}, false, lazyre.New(`herokucdn\.com/error-pages/no-such-app\.html`), true, "Heroku"},
	{"Azure", []string{".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".blob.core.windows.net",
		".azure-api.net", ".azurehdinsight.net", ".azureedge.net", ".azurecontainer.io",
		// the rest of the list's entry
		".database.windows.net", ".azuredatalakestore.net", ".search.windows.net", ".azurecr.io",
		".redis.cache.windows.net", ".servicebus.windows.net", ".visualstudio.com",
		// not on the list: nuclei's template for Azure, and Microsoft's own page
		".azure-mobile.net", ".azurefd.net", ".azurewebsites.windows.net", ".web.core.windows.net", ".trafficmanager.net"}, true, nil, false, "Microsoft Azure"},
	{"AWS Elastic Beanstalk", []string{".elasticbeanstalk.com"}, true, nil, false, "AWS/Elastic Beanstalk"},
	{"Bitbucket", []string{".bitbucket.io"}, false, lazyre.New(`Repository not found`), false, "Bitbucket (header: nuclei-templates bitbucket-takeover.yaml)"},
	{"Ghost", []string{".ghost.io"}, false, lazyre.New(`Failed to resolve DNS path for this host`), true, "Ghost"},
	{"Pantheon", []string{".pantheonsite.io"}, false, lazyre.New(`The gods are wise, but do not know of the site which you seek\.`), true, "Pantheon"},
	{"Surge.sh", []string{".surge.sh"}, false, lazyre.New(`project not found`), false, "Surge.sh (status: nuclei-templates surge-takeover.yaml)"},
	{"WordPress.com", []string{".wordpress.com"}, false, lazyre.New(`Do you want to register <em>[^<]*\.wordpress\.com</em>`), true, "Wordpress"},
	{"Help Scout", []string{".helpscoutdocs.com"}, false, lazyre.New(`No settings were found for this company:`), true, "Help Scout"},
	{"ReadMe", []string{".readme.io"}, false, lazyre.New(`Project doesnt exist\.\.\. yet!`), true, "Readme.io"},
	{"Ngrok", []string{".ngrok.io", ".ngrok.app"}, false, lazyre.New(`ERR_NGROK_3200`), true, "Ngrok"},

	// More providers, from the list and the nuclei takeover templates. A
	// suffix is a CNAME target the list or nuclei's DNS templates name for
	// the provider (a bare domain covers itself and the names under it); a
	// provider with none has no CNAME to check, and so a page only a
	// provider shows (alone) is its one signal.
	{"Agile CRM", []string{"agilecrm.com"}, false, words("Sorry, this page is no longer available."), false, "Agile CRM"},
	{"Airee.ru", []string{"airee.ru"}, false, words("Ошибка 402. Сервис Айри.рф не оплачен"), true, "Airee.ru"},
	{"Anima", []string{"animaapp.io"}, false, words("The page you were looking for does not exist.",
		"If this is your website and you've just created it, try refreshing in a minute"), false, "Anima"},
	{"AnnounceKit", []string{"cname.announcekit.app"}, false, words("Error 404 - AnnounceKit"), true, "nuclei-templates: announcekit-takeover.yaml (not on the list; status too)"},
	{"Gemfury", []string{"furyns.com"}, false, words("404: This page could not be found."), false, "Gemfury"},
	{"GitBook", []string{"gitbook.io", "gitbook.com"}, false, words("If you need specifics, here's the error"), false, "nuclei-templates: gitbook-takeover.yaml (not on the list)"},
	{"HatenaBlog", []string{"hatenablog.com"}, false, words("404 Blog is not found"), false, "HatenaBlog"},
	{"Help Juice", []string{"helpjuice.com"}, false, words("We could not find what you're looking for."), false, "Help Juice"},
	{"Helprace", []string{"helprace.com"}, false, words("Alias not configured!", "Admin of this Helprace account needs to set up domain alias"), false,
		"Helprace (page text: nuclei-templates helprace-takeover.yaml; the list's is a status code)"},
	{"JetBrains YouTrack", []string{"youtrack.cloud"}, false, words("is not a registered InCloud YouTrack"), true, "JetBrains"},
	{"LaunchRock", []string{"launchrock.com"}, false, words("It looks like you may have taken a wrong turn somewhere"), false,
		"LaunchRock (page text: nuclei-templates launchrock-takeover.yaml; the list's is a status code)"},
	{"Strikingly", []string{"s.strikinglydns.com"}, false, words("But if you're looking to build your own website"), false,
		"Strikingly (page text: nuclei-templates strikingly-takeover.yaml)"},
	{"SurveySparrow", []string{"surveysparrow.com"}, false, words("Account not found."), false, "SurveySparrow"},
	{"Uberflip", []string{"read.uberflip.com"}, false, words("The URL you've accessed does not provide a hub."), true, "Uberflip"},
	{"UptimeRobot", []string{"stats.uptimerobot.com"}, false, lazyre.New(`^\s*page not found\s*$`), false, "Uptimerobot (status and header: nuclei-templates uptimerobot-takeover.yaml)"},
	{"Worksites", []string{"worksites.net"}, false, words("Hello! Sorry, but the website you're looking for doesn't exist."), false, "Worksites"},
	{"Wix", []string{"wixdns.net"}, false, words("ConnectYourDomain Error | Wix.com", "Looks Like This Domain Isn't Connected To A Website Yet!"), false, "Wix (edge case; page text and status: nuclei-templates wix-takeover.yaml)"},
	{"Aha!", nil, false, words("There is no portal here ... sending you back to Aha!"), true, "nuclei-templates: aha-takeover.yaml (not on the list)"},
	{"Canny", nil, false, words("There is no such company. Did you enter the right URL?"), true, "Canny"},
	{"Cargo", nil, false, words("If you're moving your domain away from Cargo"), true, "nuclei-templates: cargo-takeover.yaml (not on the list)"},
	{"Framer", nil, false, words("Site Not Found | Framer"), true, "nuclei-templates: framer-takeover.yaml (not on the list)"},
	{"GetResponse", nil, false, words("With GetResponse Landing Pages, lead generation has never been easier"), true, "Getresponse"},
	{"Read the Docs", nil, false, words("unknown to Read the Docs"), true, "Readthedocs (page text: nuclei-templates readthedocs-takeover.yaml)"},
	{"Short.io", nil, false, words("This domain is not configured on Short.io"), true, "Short.io (page text: nuclei-templates short-io.yaml)"},
	{"SmartJobBoard", nil, false, words("This job board website is either expired or its domain name is invalid."), true, "SmartJobBoard"},
	{"Softr", nil, false, words("The application you were looking for was built on Softr"), true, "nuclei-templates: softr-takeover.yaml (not on the list; status too)"},
	{"Wishpond", nil, false, words("Oops! There isn't a Wishpond Campaign published to this page."), true, "nuclei-templates: wishpond-takeover.yaml (not on the list)"},

	// The providers of the list and nuclei's templates whose page is generic
	// (other sites show it too, so none is alone): each counts only beside a
	// CNAME to the provider, a target its own documentation names (the URL
	// ends the entry). A provider whose documentation names none is not here.
	{"AfterShip", []string{"domains.aftership.com"}, false, words(`Oops.</h2><p class="text-muted text-tight">The page you're looking for doesn't exist.`), false,
		"nuclei-templates: aftership-takeover.yaml (not on the list); CNAME target: https://support.aftership.com/en/articles/15441555-set-up-a-custom-domain-for-the-branded-tracking-page"},
	{"Big Cartel", []string{"bigcartel.com"}, false, words("<h1>Oops! We couldn’t find that page.</h1>"), false,
		"nuclei-templates: bigcartel-takeover.yaml (not on the list); CNAME target: https://www.bigcartel.com/resources/help/article/other-domain-providers"},
	{"Clever Cloud", []string{"domain.par.clever-cloud.com", "domain.parhds.clever-cloud.com", "domain.scw.clever-cloud.com",
		"domain.grahds.clever-cloud.com", "domain.rbx.clever-cloud.com", "domain.rbxhds.clever-cloud.com", "domain.ldn.clever-cloud.com",
		"domain.wsw.clever-cloud.com", "domain.mtl.clever-cloud.com", "domain.sgp.clever-cloud.com", "domain.syd.clever-cloud.com",
		"domain.par.h2.services.clever-cloud.com"}, false, words("The application you're trying to access doesn't seem to exist"), false,
		"nuclei-templates: clever-takeover.yaml (not on the list); CNAME target: https://www.clever.cloud/developers/doc/manage/domain-names/"},
	{"Frontify", []string{"frontify.com"}, false, words("404 - Page Not Found"), false,
		"Frontify (edge case; page text: nuclei-templates frontify-takeover.yaml); CNAME target: https://help.frontify.com/en/articles/1080236-set-up-a-custom-domain"},
	{"GoHire", []string{"custom.gohire.io"}, false, words("You may have followed an invalid link or the job you are looking for has been archived"), false,
		"nuclei-templates: gohire-takeover.yaml (not on the list; status too); CNAME target: https://help.gohire.io/en/articles/7831530-how-to-setup-custom-domain"},
	{"HelpDocs", []string{"domains.helpdocs.io"}, false, words("You've tried to access an account/page that does not exist"), false,
		"nuclei-templates: helpdocs-takeover.yaml (not on the list); CNAME target: https://support.helpdocs.io/article/ABfqGbX2fi-setting-up-a-custom-domain"},
	{"Intercom", []string{"custom.intercom.help", "custom.eu.intercom.help", "custom.au.intercom.help", "intercomhelpcenter.com"}, false,
		words("Uh oh. That page doesn't exist."), false,
		"Intercom (edge case; page text: the list's, with the second sentence of nuclei-templates intercom-takeover.yaml); " +
			"CNAME target: https://developers.intercom.com/docs/guides/help-center/custom-domains and https://www.intercom.com/help/en/articles/1039696-set-up-a-custom-domain-for-your-help-center"},
	{"Meteor", []string{"ingress.galaxycloud.app"}, false, words("404 Not Found: No applications registered for host '"), false,
		"nuclei-templates: meteor-takeover.yaml (not on the list); CNAME target: https://help.galaxycloud.app/docs/apps/custom-domains"},
	{"PageWiz", []string{"s1.pagewiz.net"}, false, words("Start Your New Landing Page Now!"), false,
		"nuclei-templates: pagewiz-takeover.yaml (not on the list); CNAME target: https://www.pagewiz.com/help/working-with-pagewiz/managing-your-pages/page-url/"},
	{"redirect.pizza", []string{"edge.redirect.pizza"}, false, words("Unable to redirect"), false,
		"nuclei-templates: redirect-pizza-takeover.yaml (not on the list); CNAME target: https://redirect.pizza/support/dns-type"},
	{"Simplebooklet", []string{"simplebooklet.com"}, false, words(`We can't find this <a href="https://simplebooklet.com`), false,
		"nuclei-templates: simplebooklet-takeover.yaml (not on the list); CNAME target: https://docs.simplebooklet.com/en/article/custom-domains-and-cloudflare-1gne661/"},
	{"Sprintful", []string{"proxy.sprintful.com"}, false, words("The user account associated with this calendar has been deactivated.",
		"Please contact the owner of this calendar directly in order to book a meeting.", "This domain name does not have a default page configured."), false,
		"nuclei-templates: sprintful-takeover.yaml (not on the list; status too); CNAME target: https://support.sprintful.com/article/77-appointment-scheduling-custom-domain-name"},
	{"Teamwork", []string{"sslproxy.teamwork.com", "sslproxy.eu.teamwork.com"}, false, words("Oops - We didn't find your site."), false,
		"nuclei-templates: teamwork-takeover.yaml (not on the list); CNAME target: https://support.teamwork.com/desk/site-settings/adding-a-custom-domain-for-your-customer-portal"},
	{"Better Stack Uptime", []string{"statuspage.betteruptime.com"}, false,
		words(`<html><body>You are being <a href="https://uptime.betterstack.com">redirected</a>.</body></html>`), false,
		"nuclei-templates: uptime-takeover.yaml (not on the list; status too); CNAME target: https://betterstack.com/docs/uptime/custom-subdomain/"},
}

// listEntry is the public list's entry behind each suffix of a dangling
// service.
var listEntry = map[string]string{
	".azurewebsites.net": "Azure App Service", ".cloudapp.net": "Azure Cloud Services", ".cloudapp.azure.com": "Azure virtual machine public IP name",
	".blob.core.windows.net": "Azure Blob Storage", ".azure-api.net": "Azure API Management", ".azurehdinsight.net": "Azure HDInsight",
	".azureedge.net": "Azure CDN", ".azurecontainer.io": "Azure Container Instances",
	".database.windows.net": "Microsoft Azure", ".azuredatalakestore.net": "Microsoft Azure", ".search.windows.net": "Microsoft Azure",
	".azurecr.io": "Microsoft Azure", ".redis.cache.windows.net": "Microsoft Azure", ".servicebus.windows.net": "Microsoft Azure",
	".visualstudio.com":     "Microsoft Azure",
	".elasticbeanstalk.com": "AWS Elastic Beanstalk",
}

// otherSource is what a dangling suffix rests on when the public list does
// not have it, with the day it was read: nuclei's template for Azure, and the
// table of services of Microsoft's own page on dangling DNS entries.
var otherSource = map[string]string{
	".azure-mobile.net": azureTemplate, ".azurefd.net": azureTemplate,
	".azurewebsites.windows.net": azureTemplate, ".web.core.windows.net": azureTemplate,
	".trafficmanager.net": "Microsoft Learn, subdomain-takeover, the table of services (Azure Traffic Manager), read 2026-12-11",
}

const azureTemplate = "nuclei-templates, dns/azure-takeover-detection.yaml, read 2026-12-11"

// sourceOf is otherSource's entry for a dangling target, "" when the public
// list has its suffix.
func sourceOf(target string) string {
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	for suf, src := range otherSource {
		if strings.HasSuffix(t, suf) {
			return src
		}
	}
	return ""
}

// entryOf is the list entry a dangling target rests on.
func entryOf(target string) string {
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	for suf, e := range listEntry {
		if strings.HasSuffix(t, suf) {
			return e
		}
	}
	return ""
}

func (s service) on(target string) bool {
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	if s.name == "AWS S3" {
		// bucket.s3.amazonaws.com, bucket.s3.eu-west-1.amazonaws.com,
		// bucket.s3-website-us-east-1.amazonaws.com, …
		return strings.HasSuffix(t, ".amazonaws.com") && (strings.Contains(t, ".s3.") || strings.Contains(t, ".s3-"))
	}
	for _, suf := range s.suffixes {
		if strings.HasPrefix(suf, ".") {
			if strings.HasSuffix(t, suf) {
				return true
			}
		} else if t == suf || strings.HasSuffix(t, "."+suf) {
			return true
		}
	}
	return false
}

// hasTargets says the table knows CNAME targets of the service.
func (s service) hasTargets() bool { return s.name == "AWS S3" || len(s.suffixes) > 0 }

// Dangling is what a name's DNS answer measured of a CNAME that points at a
// name that does not exist: the chain, the code of its end, and the resolver
// that gave it. It says nothing of who may create the name; a takeover is
// the claim that does, and a Finding makes it.
type Dangling struct {
	Chain  []string `json:"chain"`            // the CNAME targets, first hop first
	Target string   `json:"target"`           // the last one: the name that answered NXDOMAIN
	Rcode  string   `json:"rcode"`            // NXDOMAIN
	Server string   `json:"server,omitempty"` // the resolver that gave the answer
}

// Measure is the Dangling of a name whose chain ends at a name that answered
// NXDOMAIN (gone), whoever holds the target's service or domain. A target that
// is the owner's own name is not one, as for ByCNAME.
func Measure(host string, chain []string, gone bool, server string) (Dangling, bool) {
	if len(chain) == 0 || !gone {
		return Dangling{}, false
	}
	target := chain[len(chain)-1]
	if normalize.SameSite(host, target) {
		return Dangling{}, false
	}
	return Dangling{Chain: append([]string(nil), chain...), Target: target, Rcode: "NXDOMAIN", Server: server}, true
}

// ByCNAME judges a name by its CNAME chain: targetGone says the last
// target does not resolve (NXDOMAIN), registered whether that target's
// registrable domain still exists. A target on a service where anyone may
// create that name, or under a domain nobody holds, can be taken.
func ByCNAME(host string, chain []string, targetGone, registered bool) (Finding, bool) {
	if len(chain) == 0 || !targetGone {
		return Finding{}, false
	}
	target := chain[len(chain)-1]
	if normalize.SameSite(host, target) {
		return Finding{}, false // the target is the owner's own name
	}
	for _, s := range services {
		if s.on(target) && s.dangling {
			list, rests := "can-i-take-over-xyz, entry "+entryOf(target)+", read "+ListRead, "the public list's entry"
			if src := sourceOf(target); src != "" {
				list, rests = src, "not on the public list: "+src
			}
			return Finding{Service: s.name, Target: target, Strength: "dangling", Status: Candidate, List: list,
				Evidence: "observed: CNAME to " + target + "; " + target + " answered NXDOMAIN; " + target + " is on " + s.name + " (" + rests + "). " +
					"Who can claim the name is unverified: NXDOMAIN does not show the name is free, and no check with " + s.name + " was made"}, true
		}
	}
	if !registered {
		return Finding{Service: "domain", Target: target, Strength: "strong", Status: Candidate,
			Evidence: "observed: CNAME to " + target + "; " + target + " answered NXDOMAIN; the SOA of " + Domain(target) + " answered NXDOMAIN. " +
				"Who can claim the name is unverified: " + Domain(target) + " may be free to register; no registry was asked"}, true
	}
	return Finding{}, false
}

// ByPage judges a name by its front page: a service's own page for a name
// nobody claimed. Beside a CNAME to that service it is strong; with no
// CNAME known, only a page no other site shows counts, as "page" (the
// DNS answer then says more); beside a CNAME elsewhere it says nothing,
// unless the table knows no CNAME of the service: then the page alone
// stands, as a candidate.
//
// It has the body only. A service whose template also names a status or a
// response header (see needs) is not shown by the body alone: beside a CNAME
// to it that is a candidate, and with no CNAME it says nothing, so a body
// that another service shows too (Wasabi's is S3's) is left to that one.
// ByPageAnswer is for a caller that has the answer's status and headers.
func ByPage(chain []string, body []byte) (Finding, bool) {
	return byPage(chain, body, nil)
}

// ByPageAnswer is ByPage for a caller that has the status and the response
// headers the body came with: a service that names a status or a header is
// verified only when the answer has them.
func ByPageAnswer(chain []string, body []byte, status int, header http.Header) (Finding, bool) {
	return byPage(chain, body, &answer{status: status, header: headerText(header)})
}

func byPage(chain []string, body []byte, a *answer) (Finding, bool) {
	if len(body) == 0 {
		return Finding{}, false
	}
	target := ""
	if len(chain) > 0 {
		target = chain[len(chain)-1]
	}
	for _, s := range services {
		if s.page == nil || !s.page.Match(body) {
			continue
		}
		n := needs[s.name]
		if !n.holds(body, a) {
			continue
		}
		evidence := pageEvidence(s.name, quote(s.page.Find(body)))
		seen := ""
		if a != nil && n.asks() {
			seen = answerSeen
		}
		switch {
		case target != "" && s.on(target) && a == nil && n.asks():
			return Finding{Service: s.name, Target: target, Strength: "page", Status: Candidate, Evidence: "CNAME to " + target + "; " + evidence +
				" (candidate: the service also answers with a status or a header the page alone does not show, and none was given)"}, true
		case target != "" && s.on(target):
			return verifiedBeside(s.name, target, evidence+seen), true
		case a == nil && n.asks():
			continue // the body alone does not name the service
		case target == "" && s.alone:
			return Finding{Service: s.name, Strength: "page", Status: Candidate, Evidence: evidence + seen + " (candidate: no CNAME known, so the name is not shown to be on the service; check where it points)"}, true
		case target != "" && s.alone && !s.hasTargets():
			return Finding{Service: s.name, Target: target, Strength: "page", Status: Candidate, Evidence: evidence + seen + " (candidate: CNAME to " + target + ", and no CNAME of this service is known, so the name is not shown to be on it; check where it points)"}, true
		}
	}
	return Finding{}, false
}

const answerSeen = " (status and headers as the service's template names them)"

func pageEvidence(service, quoted string) string {
	return service + "'s page for a name nobody claimed: " + quoted
}

func verifiedBeside(service, target, evidence string) Finding {
	return Finding{Service: service, Target: target, Strength: "strong", Status: Verified, Evidence: "CNAME to " + target + "; " + evidence + " (verified: the service's own documented answer)"}
}

// Page is a service's page a front page held, kept with the row that was read
// so that it can be judged beside the name's CNAME later, once DNS has
// answered: a page no other site shows is a finding by itself (Finding), a page
// others show too says something only beside a CNAME to the service.
type Page struct {
	Service string `json:"service"`
	Text    string `json:"text"`   // the provider's words the page held, quoted as Finding.Evidence quotes them
	Answer  bool   `json:"answer"` // the answer's status and headers were the ones the service's template names, or it names none
}

// PageSeen is the first service (in table order, so Wasabi before AWS S3)
// whose page text and whose status and header needs all hold for this answer,
// whether or not its page counts alone.
func PageSeen(body []byte, status int, header http.Header) (Page, bool) {
	if len(body) == 0 {
		return Page{}, false
	}
	a := &answer{status: status, header: headerText(header)}
	for _, s := range services {
		if s.page != nil && s.page.Match(body) && needs[s.name].holds(body, a) {
			return Page{Service: s.name, Text: quote(s.page.Find(body)), Answer: true}, true
		}
	}
	return Page{}, false
}

// Beside judges the page against a CNAME chain: verified when its last name is
// on the page's service, nothing otherwise. A generic page with no CNAME to its
// service says nothing.
func (p Page) Beside(chain []string) (Finding, bool) {
	if len(chain) == 0 || !p.Answer {
		return Finding{}, false
	}
	target := chain[len(chain)-1]
	for _, s := range services {
		if s.name != p.Service {
			continue
		}
		if !s.on(target) {
			return Finding{}, false
		}
		seen := ""
		if needs[s.name].asks() {
			seen = answerSeen
		}
		return verifiedBeside(s.name, target, pageEvidence(s.name, p.Text)+seen), true
	}
	return Finding{}, false
}

// Service names the takeover-prone service a CNAME target is on, or "".
func Service(target string) string {
	for _, s := range services {
		if s.on(target) {
			return s.name
		}
	}
	return ""
}

func quote(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return `"` + s + `"`
}

// Domain is the name one registers to hold host: the ICANN public suffix
// and one label. Unlike a registrable domain by the whole public suffix
// list, a cloud's shared suffix (us-west-2.elb.amazonaws.com) is no
// registry: its names cannot be registered, only created by the cloud.
func Domain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	for i := 1; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		if ps, icann := publicsuffix.PublicSuffix(suffix); icann && ps == suffix {
			return strings.Join(labels[i-1:], ".")
		}
	}
	return ""
}
