package hunt

import "strings"

// Every weight the ranking uses is here. A row's score is the sum of its
// signals, each counted once at its highest weight. The scale: 100 is a
// proved access-control hole, 60-90 a way in with no work (takeover,
// secret, readable credential file), 30-50 a place a tester starts,
// below 15 a hint that decides ties.
var weights = map[string]int{
	"takeover":           60, // strong findings: see takeoverStrong
	"takeover-candidate": 20, // a CNAME to a cloud name that does not resolve: NXDOMAIN alone
	"secret":             40, // by severity: see secretWeight
	"root-pattern":       15, // by the template's severity: see rootPatternWeight
	"sourcemap":          45,
	"exposed-file":       55, // by extension: see fileExt
	"exposed-panel":      50, // a panel's own page answered: a finding only with its own title
	"listing":            55,
	"api-description":    35,
	"graphql":            40, // 45 when the schema was read or an IDE answers
	"object-id":          35, // 15 when the route has no GET: a write alone
	"unauth-write":       25, // 10 when no GET showed that it answers
	"upload":             35,
	"password-in-url":    30, // a GET form with a password field: it lands in logs and history
	"param-command":      40,
	"param-url":          35,
	"param-file":         35,
	"param-debug":        35,
	"param-redirect":     30,
	"param-query":        40,
	"param-callback":     15,
	"input":              8,
	"gated":              15, // 401: authentication requested, a target for azhaq roles
	"server-error":       10, // a 5xx; more with corroboration: see serverError*
	"path-auth":          45, // sign-in, tokens, password reset: see pathWords
	"path-search":        35,
	"xml":                40, // the route takes an XML body
	"new":                5,  // a bonus; a row with only this never ranks
}

// A 5xx says little alone, and less when the plain request carried none of
// the input the route takes. What the answer shows, or a different answer
// for another session, makes it a lead.
const (
	serverErrorBare      = 3  // a 5xx to a request without the input the route takes
	serverErrorStackBare = 15 // and a stack trace in the body
	serverErrorStack     = 25 // a stack trace, the request had its input (or the route takes none)
	serverErrorReflected = 30 // a parameter's value comes back in the answer
	serverErrorDebug     = 35 // a framework's debug page
	serverErrorFlip      = 40 // a role gets the 5xx where another gets an answer
	serverErrorSQL       = 50 // SQL error text
)

// signInWeight is what a sign-in, sign-up or password reset page weighs,
// and the most a data word beside it (/user/login, /reset_password) adds.
// Every application has them: an asset to note and find again, not a
// weakness by itself. An API route of the same words (it takes credentials
// from a script) keeps the weight of path-auth.
const signInWeight = 10

// signInWords are the path words of those pages.
var signInWords = map[string]bool{"login": true, "signin": true, "signon": true, "logon": true, "reset": true, "forgot": true, "recover": true, "register": true, "signup": true}

const (
	forbiddenWeight = 5 // a 403 alone: it does not show a session would help
	takeoverStrong  = 90
	graphqlStrong   = 45
	unauthWriteDry  = 10
	objectWriteOnly = 15
	// refused or not requested files weigh this much of a served one
	fileUnseen = 85
)

// secretWeight is by the scanner's severity.
var secretWeight = map[string]int{"high": 70, "medium": 40, "info": 15}

// rootPatternWeight is by the severity of the template whose pattern holds in
// a site's root page (the pack's own: nuclei's, and "unknown" or none counts as
// info). A pattern in a page is a lead: nothing was asked to show that the
// matched text is what the template says, so the scale stops at 50, a place a
// tester starts, under a proved row of any kind. Most of the pack's token
// templates are info: they weigh what a scanner's info secret does.
var rootPatternWeight = map[string]int{"critical": 50, "high": 40, "medium": 30, "low": 20, "info": 15}

// verdictWeight is what the roles verdicts that say one session reached
// another's data are worth, scaled by confidence (confidenceScale). They
// sit above everything else: they are shown, not guessed. The strings are
// roles.go's and roles_writes.go's; a test in cmd/azhaq holds them equal.
var verdictWeight = map[string]int{
	"anyone writes another role's object": 110,
	"writes another role's object":        105,
	"anyone reads sensitive fields":       100,
	"reads another role's object":         95,
	// Accepted, but the owner's object cannot show the change: below a proof.
	"writes another role's object: accepted; the change cannot be read back to confirm": 90,
}

// confidenceScale is in percent; a verdict without a confidence is whole.
var confidenceScale = map[string]int{"proved": 100, "likely": 85, "guess": 60}

// pathWord is a word that says what a route is for. Each class is its
// own signal, so a path that is both admin and configuration scores both.
type pathWord struct {
	signal string
	w      int
}

// pathWords are matched as whole words of a path or of a host's labels
// (_debug and debug.php are "debug"; "administration" is its own word; a
// plural counts as its singular).
var pathWords = map[string]pathWord{}

func init() {
	for _, c := range []struct {
		signal string
		w      int
		words  string
	}{
		{"path-admin", 40, "admin administrator administration internal console actuator manager"},
		// who may do what: sign in, tokens, resetting a password; a sign-in
		// page weighs less than its API (see signInWords)
		{"path-auth", 45, "login signin signon logon auth authenticate authentication authorize oauth oauth2 sso saml token reset forgot recover register signup mfa 2fa otp"},
		// what a query or a filter feeds into a database
		{"path-search", 35, "search find filter query lookup autocomplete suggest"},
		{"path-debug", 50, "debug phpinfo metrics"},
		{"path-config", 40, "config configuration setup backup"},
		{"path-env", 30, "staging dev test"},
		// also seen by the api-description and graphql signals, so little here
		{"path-doc", 15, "swagger graphiql api-docs"},
		// what a request makes the server do with its input
		{"path-function", 35, "redirect upload exec ping eval download proxy shell cmd sql import xml soap wsdl"},
		// people, credentials and the things a user owns
		{"path-data", 35, "user account password credential secret session"},
		{"path-data", 25, "profile customer member basket cart order payment card invoice wallet address"},
	} {
		for _, word := range strings.Fields(c.words) {
			pathWords[word] = pathWord{c.signal, c.w}
		}
	}
}

// guardedWords are the classes whose 401 or 403 says a surface is there
// and guarded, which is worth a look; for the others a refusal says nothing.
var guardedWords = map[string]bool{"path-admin": true, "path-config": true, "path-data": true}

// fileExt are the endings of files that hold backups or secrets.
var fileExt = []struct {
	ext string
	w   int
}{
	{".kdbx", 70}, {".pem", 70}, {".key", 70}, {".env", 70}, {".sql", 65}, {".db", 65},
	{".bak", 55}, {".old", 55}, {".orig", 55}, {".swp", 55}, {".zip", 50}, {".tar.gz", 50},
}

// gitWeight is a repository's directory served over HTTP.
const gitWeight = 70

// leadChecks is, for the signal that weighs most in a lead, the check that would
// prove it. A lead is inferred from a name, a path or a guess; this is what an
// answer must show for it to be a finding.
var leadChecks = map[string]string{
	"takeover":           "GET the name's front page: the service's own page for an unclaimed name",
	"takeover-candidate": "claim the name at the service (azhaq does not): a CNAME to a name that does not resolve shows only that the name does not exist, not who can create it",
	"secret":             "check the value with the service that issued it (azhaq does not try a credential)",
	"root-pattern":       "GET the page and read the quoted text: it is what the template names, not a placeholder, an example or a copy (a token is checked with the service that issued it; azhaq does not try one)",
	"sourcemap":          "azhaq show lists the sources the map names; with -sr kept, show -body also prints the app's own code (the reason says whether the map carries it)",
	"exposed-file":       "GET it: the body holds the file's own content (its signature), not a page",
	"exposed-panel":      "GET it: the page's own title names the panel, and it is not the host's login",
	"listing":            "GET it: the page is a directory listing",
	"api-description":    DescriptionCheck,
	"graphql":            "POST {__typename} to it: the answer holds data.__typename; a root field's data with no credential makes a read schema a finding",
	"object-id":          "azhaq roles: read the same object with another role's session",
	"unauth-write":       "send the write with no credentials to a copy you own (azhaq does not send it)",
	"upload":             "send a harmless file to it and read how the server answers",
	"password-in-url":    "GET the form's page and read where the password goes",
	"param-command":      "send a harmless value in it and read whether the answer takes it as a command",
	"param-url":          "send a URL you control in it and read whether the server asks for it",
	"param-file":         "send a harmless path in it and read whether the answer is a file",
	"param-debug":        "send it set on and read whether the answer changes",
	"param-redirect":     "send a URL you control in it and read the Location",
	"param-query":        "send a harmless value in it and read whether the answer takes it as a query",
	"param-callback":     "send a name in it and read whether it comes back as the callback",
	"input":              "send a harmless value in it and read whether the answer takes it",
	"gated":              "GET it with a session of the role that may open it (azhaq roles)",
	"server-error":       "send the input the route takes and read the body: a stack trace (three frames), SQL error text or a framework's debug page makes it a finding, a bare status does not",
	"path-admin":         "GET it: its own title names an admin panel, and it is not the host's login page",
	"path-auth":          "GET it: a form that takes credentials (test it only with credentials you hold)",
	"path-search":        "send a harmless value in its query and compare the answers",
	"path-debug":         "GET it: the page is the debug output its name says",
	"path-config":        "GET it: the body is a configuration, not a page",
	"path-env":           "GET it: the machine names itself the staging or test one its name says",
	"path-doc":           "GET it: the page is the documentation its name says",
	"path-function":      "request it with a harmless input and read what it does with it",
	"path-data":          "GET it with the sessions of two roles (azhaq roles): one's data must not come back to the other",
	"xml":                "send it a harmless XML body and read how it parses it",
	"cross-role":         "azhaq roles show: the same request with the other role's session",
}
