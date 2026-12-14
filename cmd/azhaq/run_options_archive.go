package main

import (
	"flag"
	"time"
)

type runArchiveOptions struct {
	urlsOut       *string
	urlsFrom      *bool
	urlsKeepJunk  *bool
	urlsSubs      *bool
	urlsSources   *string
	urlsMC        *string
	urlsFC        *string
	urlsMT        *string
	urlsFT        *string
	urlsFrom2     *string
	urlsTo        *string
	urlsBlacklist *string
	urlsFP        *bool
	urlsRetries   *int
	urlsPages     *int
	urlsPause     *time.Duration
	urlsProxy     *string
	urlsMax       *int
	urlsArchive   stringsFlag
	urlsRaw       *bool
	urlsRawURLs   *bool
}

func (o *runArchiveOptions) register(fs *flag.FlagSet) {
	o.urlsOut = fs.String("urls", "", "write every archived URL of the run's domains to this file, one per line")
	o.urlsFrom = fs.Bool("urls-source", false, "with -urls: each line is the URL, then after tabs the archive that gave it, when it captured it, and the junk class and reason of a URL that looks like noise")
	o.urlsKeepJunk = fs.Bool("urls-keep-junk", false, "list the archived URLs left out as junk too, each labelled with its class and reason (-json), instead of only counting them")
	o.urlsSubs = fs.Bool("urls-subs", true, "ask the archives for the subdomains of each domain too (false: only the name itself, as gau does by default)")
	o.urlsSources = fs.String("urls-sources", "", "ask only these archives, comma-separated: wayback, commoncrawl, otx, urlscan, arquivo (default: all)")
	o.urlsMC = fs.String("urls-mc", "", "keep only URLs the archive recorded with these HTTP status codes, comma-separated (200,301); OTX and urlscan.io record a status for most URLs; a URL with none is not judged and stays, as in gau")
	o.urlsFC = fs.String("urls-fc", "", "leave out URLs the archive recorded with these HTTP status codes, comma-separated; a URL whose status the archive did not record is kept")
	o.urlsMT = fs.String("urls-mt", "", "keep only URLs the archive recorded with these MIME types, comma-separated (text/html); OTX, which keeps no type, is asked all the same and its URLs kept, with a note")
	o.urlsFT = fs.String("urls-ft", "", "leave out URLs the archive recorded with these MIME types, comma-separated; OTX, which keeps no type, is asked all the same and its URLs kept, with a note")
	o.urlsFrom2 = fs.String("urls-from", "", "only captures from this time on: YYYY, YYYYMM, YYYYMMDD or YYYYMMDDhhmmss; OTX, which dates no capture, is asked all the same and its URLs kept, with a note")
	o.urlsTo = fs.String("urls-to", "", "only captures up to this time, in the same form")
	o.urlsBlacklist = fs.String("urls-blacklist", "", "leave out URLs whose path ends in these extensions, comma-separated (png,jpg,svg)")
	o.urlsFP = fs.Bool("urls-fp", false, "keep one URL for each host and path, dropping the variants that differ by parameters")
	o.urlsRetries = fs.Int("urls-retries", 0, "times an archive request is asked again after a 429, 503 or network error, after its Retry-After (seconds or a date, however long) or 2, 5, 10, 20, then 30 s; 0 makes the first refusal final (default: a 429 or 503 is asked again until the archive's time, -urls-timeout, or the run's is spent, a network error 3 times; a wait longer than the time left ends the request at once, with the reason)")
	o.urlsPages = fs.Int("urls-pages", 0, "stop reading an archive after this many pages for a domain (default 0: no cap, as gau reads every page); an archive that stops at the cap says so in the summary")
	o.urlsPause = fs.Duration("urls-pause", 0, "pause between the requests of one archive (default: none, as gau asks; an archive that answers 429 or 503 is waited out)")
	o.urlsProxy = fs.String("urls-proxy", "", "send the archive requests through this proxy: http://HOST:PORT, https:// or socks5://")
	o.urlsMax = fs.Int("urls-max", 500000, "URLs kept for each domain (0: no cap); the summary counts the ones past it")
	fs.Var(&o.urlsArchive, "urls-archive", "ask NAME's archive at this address instead of its own, as NAME=URL (a mirror or a test server; repeatable)")
	o.urlsRaw = fs.Bool("urls-raw", false, "print the archived URLs exactly as the archives gave them: no normalising, junk filter or deduplication")
	o.urlsRawURLs = fs.Bool("urls-raw-urls", false, "print each archived URL as the archive gave it, one line for each distinct string, as gau does (the default drops the default port, so http://example.com:80/x and http://example.com/x are one line); the junk filter still applies, and the workspace keeps the normalised URL with the archive's string beside it")
}
