package main

import (
	"flag"
	"time"
)

type runChecksOptions struct {
	dirsFile        *string
	dirsExt         *string
	dirsIC          *bool
	dirsDepth       *int
	dirsThreads     *int
	dirsRate        *float64
	dirsOd          *string
	paramsFile      *string
	paramsPerHost   *int
	paramsAll       *bool
	paramsRate      *float64
	paramsThreads   *int
	paramsOd        *string
	paramsChunk     *int
	paramsMethod    *string
	paramsWrites    *bool
	paramsInclude   *string
	paramsDelay     *time.Duration
	paramsStable    *bool
	paramsTimeout   *time.Duration
	paramsTargets   *string
	dirsCal         *bool
	dirsMatch       map[string]*string
	advFlags        advisoryFlags
	verifyFl        verifyFlags
	verifyLoginsFl  verifyLoginsFlags
	graphql         *bool
	graphqlWordlist *string
	skip            *string
	noPaths         *bool
	knownFiles      *string
}

func (o *runChecksOptions) register(fs *flag.FlagSet) {
	o.dirsFile = fs.String("dirs", "", "guess paths on each web service from this wordlist, or @common for the built-in one (active; the targets given are the scope unless -allow)")
	o.dirsExt = fs.String("dirs-ext", "", "also try each word with these extensions, comma-separated (php,bak)")
	o.dirsIC = fs.Bool("dirs-ic", false, "ignore the lines of the wordlist that start with # (and a trailing ' # note'), as ffuf's -ic does; without it they are asked like any word")
	o.dirsDepth = fs.Int("dirs-depth", 1, "directory levels to sweep; 2 also sweeps directories found")
	o.dirsThreads = fs.Int("dirs-threads", 40, "path guesses in flight per service (as ffuf)")
	o.dirsRate = fs.Float64("dirs-rate", 0, "path guesses per second per host (0: no limit but -dirs-threads, as ffuf)")
	o.dirsOd = fs.String("dirs-od", "", "keep the request and answer of each path that matched as a file in this directory, as fuzz -od does (up to 5 MiB of a body; its name is shown with the path)")
	o.paramsFile = fs.String("params", "", "find query parameters pages read, from this wordlist or small, medium or large for a built-in one (active; the targets given are the scope unless -allow)")
	o.paramsPerHost = fs.Int("params-per-host", 20, "pages searched for parameters per host")
	o.paramsAll = fs.Bool("params-all", false, "with -params, also search the pages a request of the run showed to read no name: one that answered as a path that cannot exist does, or refused (401, 403, 405); by default a note lists them")
	o.paramsRate = fs.Float64("params-rate", 0, "parameter requests per second per host (0: no limit, as arjun)")
	o.paramsThreads = fs.Int("params-threads", 5, "parameter requests in flight per page (as arjun -t); 1 with -params-delay and -params-stable")
	o.paramsOd = fs.String("params-od", "", "keep the request and answer that showed each parameter found as a file in this directory, as fuzz -od does (up to 5 MiB of a body; its name is shown with the parameter)")
	o.paramsChunk = fs.Int("params-chunk", 0, "names per parameter request at most (0: 500, and about 7.6 KB in a query; fewer where the server refuses a long query)")
	o.paramsMethod = fs.String("params-method", "GET", "how names are sent: GET (query), POST (form body), JSON or XML. A body sends requests that may change data on the target: -params-writes must say it is wanted")
	o.paramsWrites = fs.Bool("params-writes", false, "let -params-method POST, JSON or XML send bodies (they may change data on the target); needs -allow or -scope, or a single target")
	o.paramsInclude = fs.String("params-include", "", "sent with every parameter request: a query for GET; for a body a form, a JSON object or XML, or a template with $arjun$ where the names go")
	o.paramsDelay = fs.Duration("params-delay", 0, "wait before each parameter request, one at a time (arjun -d)")
	o.paramsStable = fs.Bool("params-stable", false, "one parameter request at a time, 3 to 9 s apart, and 30 s after a refused connection (arjun --stable)")
	o.paramsTimeout = fs.Duration("params-timeout", 15*time.Second, "wait for each parameter request; one that times out is asked again with 5 s more, up to 20 s (arjun -T)")
	o.paramsTargets = fs.String("params-targets", "", "file of JSON: pages that are asked otherwise ({\"URL\":{\"method\":\"POST\",\"include\":\"a=1\",\"header\":[\"Name: value\"]}}), as params -i writes it")
	o.dirsCal = fs.Bool("dirs-ac", true, "calibrate on paths that cannot exist, as ffuf's -ac does, so a catch-all answer is not listed even with a filter of your own; -dirs-ac=false sends no guesses and lists what the filters leave")
	o.dirsMatch = map[string]*string{}
	for _, m := range dirsMatchers {
		o.dirsMatch[m.flag] = fs.String("dirs-"+m.flag, "", m.help)
	}
	o.advFlags.register(fs)
	o.verifyFl.register(fs)
	o.verifyLoginsFl.register(fs)
	o.graphql = fs.Bool("graphql", false, "read the schema of GraphQL endpoints with an introspection query (active; the targets given are the scope unless -allow)")
	o.graphqlWordlist = fs.String("graphql-wordlist", "", "extra probe words (one per line), tried and recombined with the built-in ones when a GraphQL endpoint's introspection is off and its schema has to be recovered from validation errors")
	o.skip = fs.String("skip", "", "collectors not to run, comma-separated: azhaq-ports or ports, subs for the subdomain collector (azhaq plan lists them); a name that is none is an error; azhaq resume leaves out the tasks the run kept for them")
	o.noPaths = fs.Bool("no-paths", false, "skip the 51 built-in paths, 1272 product checks and 662 exposure checks on each web service")
	o.knownFiles = new(string)
	fs.Var((*knownFilesFlag)(o.knownFiles), "known-files", "ask each web service only for its robots.txt and sitemaps and read every entry (all, robotstxt or sitemapxml); replaces the 51 built-in paths")
}
