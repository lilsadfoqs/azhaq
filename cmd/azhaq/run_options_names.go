package main

import (
	"flag"
	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"time"
)

type runNamesOptions struct {
	sourcesList    *string
	excludeSources *string
	allSources     *bool
	noHistory      *bool
	historyDir     *string
	sourceTimeout  *time.Duration
	sourceRate     *float64
	sourceRates    *string
	maxResults     *int
	extraWait      *time.Duration
	maxTime        *time.Duration
	maxBody        *int64
	sourceProxy    *string
	providersFile  *string
	resolversFile  *string
	dnsRate        *float64
	bruteFile      *string
	noVhost        *bool
	permute        *bool
}

func (o *runNamesOptions) register(fs *flag.FlagSet) {
	o.sourcesList = fs.String("sources", "", "subdomain sources to run, comma-separated (default: the default set; none: no source, and no archive, RDAP, search engine or RIPEstat lookup either: only the resolvers and the targets are asked)")
	o.excludeSources = fs.String("exclude-sources", "", "subdomain sources never to run, comma-separated")
	o.allSources = fs.Bool("all-sources", false, "also run slower subdomain sources outside the default set")
	o.noHistory = fs.Bool("no-history", false, "do not read or write the name history (the names earlier runs found, kept in "+historyDirHelp+"; the run checks each by DNS, as subs -live does)")
	o.historyDir = fs.String("history-dir", "", "keep the name history under DIR/names, shared by every run that names it (default $AZHAQ_DATA_DIR, else azhaq-data/ in the workspace's folder: beside -db, or the current directory)")
	o.sourceTimeout = fs.Duration("source-timeout", subcol.DefaultSourceTimeout, "give each subdomain source this long, 30s as subfinder does (any duration: 800ms holds to the millisecond for every source); a slower one (crt.sh) is abandoned, listed as failed, and the names the others gave are kept; -source-timeout 60s or more waits for crt.sh on a large domain (not -timeout, the run's bound)")
	o.sourceRate = fs.Float64("source-rate", 0, "requests per second to each subdomain source, as subfinder -rl (0: each source's own pace); a source's lower own pace stays")
	o.sourceRates = fs.String("source-rates", "", "pace single subdomain sources, as subfinder -rls: name=N/unit, comma-separated, unit s, m or h (hackertarget=10/m,crtsh=1/s)")
	o.maxResults = fs.Int("max-results", 0, "most names one paging subdomain source gives (0: no cap), as subfinder -mr")
	o.extraWait = fs.Duration("extra-wait", subcol.DefaultExtraWait, "how long the sources azhaq adds to subfinder's default set (commoncrawl, hudsonrock, rapiddns, sitedossier, thc, waybackarchive) may go on after every source of that set has answered; one still running then is cut, listed as failed, and its names so far are kept; 0 waits for them as long as -source-timeout; a source named with -sources is not cut")
	o.maxTime = fs.Duration("max-time", 0, "how long the run may take: it stops after this long, in any phase (the sources, subdomain.center's guesses, the DNS checks, the brute force and the permutations, probing), exits 4 and keeps what was answered for azhaq resume; it also bounds the wait for the sources of a domain (0: -source-timeout and a short grace bound the wait; -timeout bounds a run), as subfinder -max-time")
	o.maxBody = fs.Int64("max-body", 0, "largest response body read from a subdomain source, in bytes (default 33554432), as subfinder -rsr")
	o.sourceProxy = fs.String("source-proxy", "", "send every subdomain source request through this proxy URL, as subfinder -proxy (else HTTP_PROXY and HTTPS_PROXY)")
	o.providersFile = fs.String("providers", "", "API keys per source, YAML (default ~/.config/azhaq/providers.yaml, else subfinder's provider-config.yaml)")
	o.resolversFile = fs.String("resolvers", "", "DNS resolvers: a file with one per line, or a comma list; each is ADDR, ADDR:PORT or udp:, tcp:, dot:, doh:URL[:get] and then the address (default: public resolvers). Named resolvers answer every name, special-use ones (.test, .local, localhost) included; the system resolver is never asked")
	o.dnsRate = fs.Float64("dns-rate", 0, "DNS queries per second per resolver (0: no pace but the queries in flight, as dnsx)")
	o.bruteFile = fs.String("dns-brute", "", "resolve WORD.domain for each word in this file instead of the built-in list (active; the targets given are the scope unless -allow). With none, no name is guessed. Without the flag, a domain target that -allow or -scope names is guessed from the built-in list of 110000 common subdomain words (SecLists, MIT; most common first, as a brute-force step is usually given), asked at the run's resolvers; -passive and -probe guess nothing unless the flag is given. default asks for the built-in list wherever the flag is needed to turn guessing on")
	o.noVhost = fs.Bool("no-vhost", false, "do not try each name found, in scope, as a virtual host on the web services of the addresses in scope (one request for each name, address and port, compared with the address's default answer)")
	o.permute = fs.Bool("permute", false, "resolve variations of found names (active; the targets given are the scope unless -allow)")
}
