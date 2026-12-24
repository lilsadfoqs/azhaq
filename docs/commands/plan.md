# azhaq plan

Show what a run would do and the kinds of request it would send, without sending anything.

## Synopsis

```
azhaq plan (TARGET | -url URL | -domain D | -list FILE | -scope … -program P) [run flags]
```

`plan` takes a target as written, as `azhaq TARGET` does (`azhaq plan http://127.0.0.1:3001/`, a domain or an address; a word that is none is a usage error), the flags of [`run`](run.md#flags), and `-axfr`, which also lists the zone transfers [`dns -axfr`](dns.md#zone-transfer) would try for the domain and host targets.

## Examples

```
# What a run of one app would do and send
azhaq plan -url https://app.example.com/

# The same for a program's scope, with a path wordlist
azhaq plan -scope bugcrowd -program tesla -dirs words.txt
```

## What it does

`plan` reads the seeds and flags as `run` does, and stops before anything is sent. It prints:

0. The scope: what `-allow`, `-deny` and `-deny-path` let the run touch (see [The scope](#the-scope)).
1. The collectors that would run on each seed.
2. The seeds left out of scope.
3. The active techniques you asked for.
4. The kinds of request sent to the targets: the GET requests for pages, and besides them each port scan, UDP probe, POST body, sign-in and Chrome load (`-screenshots`, `-browser`) that is planned. Every flag of `run` that asks for a collector is named here or under the active techniques. It does not list the URLs a crawl will find: the ledger lists those, as they are sent.
5. The requests among the targets that may change state: a GET whose own path carries a word that declares one ([State-changing requests](../CONCEPTS.md#state-changing-requests)), each with the `-deny-path` rule that would keep it out. The list informs and withholds nothing, for a target is a URL you gave. The run holds back the others it finds on the way (VAmPI's `GET /createdb` is the kind: its path says it), and its summary names them with what became of each.
6. The third-party source queries, counted.
7. A bound on the requests to the targets: what each web service costs, and the cap.
8. The estimate: the requests, connects, DNS queries and source queries the run would send, for each stage and each collector. See [The estimate](#the-estimate).

`azhaq plan roles …` is `azhaq roles -plan …`: the same estimate for a roles command, by its own stages (see [roles](roles.md#cost-by-stage)).

## Output

Plain text prints the same parts, one block each. `-json` prints one object.

| Field | Meaning |
| --- | --- |
| `targets` | Each seed, with the collectors that would run on it. |
| `scope` | What the run may touch: `allow` and `deny`, each rule as given with its `kind`, the `ports` it covers, the `addresses` of a range and `opens` in words; `deny_path`, the `-deny-path` expressions; `targets_are_scope`, `true` when there is no `-allow`. See [The scope](#the-scope). |
| `skipped` | The seeds left out: out of scope, or a URL a `-deny-path` rule matches (`reason` is `-deny-path RULE`), which a run never requests. A skipped seed is not in `targets` or in the requests estimate. |
| `collectors` | What each collector does, and to whom. |
| `active` | The active techniques asked for. |
| `builtin_paths` | The built-in path checks on each web service. |
| `exposure_checks`, `exposure_first` | How many paths of the [exposure pack](run.md#exposure-checks) each web service is asked, and the first five of their order. |
| `limits` | The options that bound the run, and its paces: `requests-pace`, `connects-pace`, `datagrams-pace`, `dns-pace` (the queries to the targets' own name servers) and `resolver-pace`. |
| `state_changing` | The requests among the targets that may change state, each with its URL, the word, and the `-deny-path` rule that would keep it out (`deny_path`). They are targets you gave, so they are sent. Requests already kept out by a rule are not listed. |
| `ports_left_out` | With `-ports top-100` or `top-1000`: `{count, ports}`, the service ports `-ports default` asks that the set leaves out (the first 8 by port number, each with its service); the text has a `ports left out:` line. Nothing is added to the scan. |
| `sends` | What goes to the targets, one line for each kind. |
| `advisories` | The advisory index the run matches the services it confirms with, as `advisory index DATE (N records)`, and any records of your `-advisory-source` added to it; or `off` with `-advisories=false`. The match sends nothing. |
| `lookups` | Each kind of lookup the run would send, and which of them the scope holds: `kind` (`resolver questions`, `wildcard probes`, `PTR of ranges`, `CNAME-target checks`, `redirects followed`), `asks` (what is sent) and `held` (`yes: …` with the summary field that counts them, or `none` when there is no scope). A kind the flags turn off (`-no-takeover`, `-no-follow`, `-passive`) is not listed, nor `redirects followed` when no collector that requests a web service runs (`azhaq-http`, the crawl, scripts, paths, virtual hosts, `-dirs`, `-params` and the API ones). The text has a `lookups:` line for each. See [Lookups the scope holds](#lookups-the-scope-holds). |
| `requests` | What is known of the requests before any is sent. See below. |
| `estimate` | What the run would send, by stage and collector: `total`, `stages` and `basis`. See [The estimate](#the-estimate). |
| `axfr` | With `-axfr`: for each domain and host target, the lookups that find its name servers and the connections the transfer makes. The name servers' addresses are not known before they are looked up, so the plan says how they are chosen: under a scope, only an address it allows is asked. |

`requests` has these fields:

| Field | Meaning |
| --- | --- |
| `source_queries` | Per collector, the queries to third-party sources about the targets listed. See [Details](#source-queries). |
| `source_queries_total` | The sum of `source_queries`. |
| `source_queries_not_counted` | The collectors that do not say which sources they ask before they run. |
| `found_domains_asked` | `true` when domains found on the way would be asked about too. |
| `max_names` | The most names that are looked up. |
| `per_web_service` | What each web service costs before its links, scripts and archived URLs are followed. |
| `cap` | The most requests to the targets. 0 is no cap. |
| `cap_by` | The option that set `cap`: `-max-requests` or `-daily-requests`. |
| `budget_stages` | With a cap and the built-in path checks, how the cap is shared by stage: the `cap`, the `web_services` counted, the `sweep`'s share, and each stage with its `share`, what it asks `at_most` and what it is. |
| `passive` | `true` when nothing goes to the targets. `-passive` with a flag that asks them is a usage error, as for `run`. |

## Summary and exit codes

The summary and the exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes).

## Details

### Lookups the scope holds

With a scope (`-allow`, `-scope`, or the targets given when a run has an active technique), the run checks every DNS question and every redirect hop against it before sending it. A name, an address or a redirect target outside the scope is not sent, and the summary counts each kind held in `lookups_held` (see [OUTPUT.md](../OUTPUT.md)). The resolver asked is not judged: only the name, or for a reverse name the address. A name a collector found on the way, a record's target included, is asked only inside the scope; the name servers of a name in scope are asked. `lookups` says, for each kind the run would send, what is asked and that the scope holds it.

### The scope

`scope` lists every `-allow` and `-deny` rule (a program's `-scope` rules included) as given, and says what it covers. Printing it sends nothing.

- `kind` is `domain` (`example.com`, `*.example.com`: the domain and every name under it), `host` (`=api.example.com`: that host only, none of the names under it), `address` (`192.0.2.7`, `127.0.0.1:3001`), `range` (`10.0.0.0/24`) or `invalid` (a range that does not parse: it matches nothing).
- A bare `-allow HOST` covers every name under it, on every port. `-allow HOST:PORT` covers that host and every name under it on that port only, and `-allow =HOST:PORT` that one host on that port only. `ports` says `every port` or `port N only`.
- A range has `addresses`, how many it holds: 256 for a /24. A range is on every port.
- A `-deny` rule keeps its host out on every port, whatever port it names; `ports` says `every port` and `opens` says so when a port was written.
- `deny_path` holds the `-deny-path` expressions, which keep a URL out by its path and query.
- With no `-allow`, `targets_are_scope` is `true`, `allow` is empty and the text says `no -allow: the targets given are the scope`.
- The text lists at most 30 rules of each kind and says how many more there are; `-json` lists them all.

`run` prints the same lines on stderr before it sends anything, each as `scope: …` (not with `-quiet` or `-json`).

### Source queries

- `source_queries` counts one query for each source asked. A source may page through its answer, so a query can take more than one request.
- None of the built-in collectors is in `source_queries_not_counted`. A connector may be.
- With `-sources none` no collector that asks a third party is in the plan (`azhaq-subdomains`, `azhaq-urls`, `azhaq-rdap`, `azhaq-search`), `source_queries` is none, and `sends` begins with a line that says no third party is asked.
- `sends` has a line `DNS queries to …` that names the resolvers the run asks (the default public ones, or the ones `-resolvers` gives) and what it asks them: the names found, and, for a range or an AS, the reverse names (PTR) of the addresses that answer. Without `-resolvers` it says that the reverse name of a loopback, private or link-local address is kept off the default resolvers and asked of the system's resolver instead. It says too that a name in a zone the root zone does not delegate (`.internal`, `.lan`, `.corp`) or under `home.arpa` is kept off them and asked of the system's resolver instead.
- The text has a `pace:` line with the pace of each stage. The connects of a run with no `-rate` or `-port-rate` read `adaptive from 1500/s up to 20000/s`: they start at the first and rise to the second while answers come back in time. Datagrams stay at 1500/s. The line ends with the pace of the queries to the resolvers (`resolver-pace` in `limits`), which `-rate` does not set: with no `-dns-rate` it reads `resolver queries: unpaced, 128 in flight; -rate does not pace resolver queries`, the queries in flight being the only bound (the number is how many names a run keeps asked at once, over the default or the named `-resolvers`), and with `-dns-rate 7` it reads `resolver queries: -dns-rate 7 a second to each resolver`. A `time:` line says how long a long port scan takes at the start rate and the least at the ceiling, when the scan is of an address beyond this machine and the start rate takes a minute or more: 16,776,960 connects (a /24 at every port) take about 3.1 h at 1500/s and at least 14 min at 20000/s. With a fixed pace, the line says the least time it takes.
- For a domain in a zone the root zone does not delegate (`corp.internal`, `nas.lan`) or under `home.arpa`, `source_queries` counts nothing: no subdomain source, archive, RDAP service or search engine is asked about it.
- `found_domains_asked` is about domains found on the way. They are asked about inside the scope. Without a scope, they are asked about within `-depth`.

### The requests to the targets are a bound

- The plan gives a bound, not a count. How many names resolve and answer is known only by asking.
- At most `max_names` names are looked up.
- `per_web_service` covers a web service's page, the favicon, the built-in paths, the product checks and the exposure checks. It does not cover what its links, scripts and archived URLs lead to.
- `guesses_per_host` says what each technique that guesses names (the built-in paths, `-dirs`, `-params`, `-graphql`) sends to one host, before any answer shortens it, and `host_guesses` is the cap `-host-guesses` sets (0: none).
- `cap` is set by `cap_by`. With `-daily-requests`, a plan does not take off what the day's runs already spent.

### The budget by stage

With `-max-requests` (or `-daily-requests`) and the built-in path checks, the plan's estimate says how the cap is shared by stage in its `shared budget` line: `shared budget: 100 across stages (-max-requests), shared by stage as below.`, then one line for each stage. A cap that holds the pages and the whole sweep is not shared, and the plan says so in one line. Otherwise a quarter of the cap, and at least the page and the favicon of each web service, is held for the pages and links the answers lead to. The built-in sweep shares the rest, in the order it asks: the guesses of an API description (at most the guesses of the built-in list), the other path checks, then the exposure and product checks, each up to what the stages before it leave. The shares add up to the cap. A cap that leaves a stage 0 is named in the last line, and a run in which that stage sends nothing ends with exit 4 and names it. The `shared budget` line is the one place the plan says how the cap is shared.

### The estimate

`estimate` is the number a run would send, counted before it starts, by the same code that sends it: the wordlists, port lists and built-in checks the flags name. `run` prints it before it sends when it is more than 1000 requests, connects and DNS queries together (never with `-quiet` or `-json`; there is no confirmation and no cap: `-max-requests` and `-rate` are yours to set), and the summary of every `run` sets each stage's estimate beside what it sent.

- `total` and each stage's `estimate` have `requests` (HTTP and Chrome), `connects` (TCP connections), `datagrams` (UDP), `dns_queries` and `source_queries` (third parties). The first three add up to the summary's `requests`.
- The stages are `sign-in` (`-login`), `sources` (subdomain, archive, RDAP and search sources), `names` (DNS: one query for each name, one for each zone a wildcard is looked for in, the MX, TXT and NS of a registered domain, and `-dns-brute`'s one query for each word; every query to a resolver is counted here, whichever collector sent it), `web` (the page of each web service, each built-in path check of its origin, the TLS handshake), `ports` (one connect for each port of each address, and the two connects of `-port-discover` first), `fuzz` (`-dirs`: each word and each `-dirs-ext` extension of the wordlist, and the probes that calibrate a directory; `-params`), `shots` (`-screenshots` and the `shots` command: one page load for each web service, a floor; `not_counted` names the page's scripts, styles and images, which Chrome asks for as the page names them, and a summary counts them in this stage), and in a summary `verify` (`-advisories-confirm` and `-verify` reads) and `other` (requests sent with no collector named). Each lists its `collectors`.
- With `-permute` the estimate has a `permute` object and a `permute` line in the text. `names` is the names given that are varied, `variations` the distinct names asked for them (a name two of them make is asked once; the `names` stage counts that number for `azhaq-permute`), and `per_name` what one more name found adds, at most. The size is an upper bound (`upper_bound` is `true`, and the text says `up to`): a name that does not resolve is not varied, and `plan` resolves nothing; the end note of the run says how many names were left out. With `-dns-rate` it has `seconds` and `per_name_seconds`: the time at that rate on each of `resolvers` resolvers, `dns_rate` being queries a second to each. The names the sources and `-dns-brute` find later are not known before the run, and each adds up to `per_name`.
- The estimate has `ledger_bytes` beside it, and a `ledger:` line in the text, when the run connects to ports: the connects it counts times 350 bytes, which is what a connect adds to the ledger file (measured on the line of a `tcp` entry). A /24 scanned on every port is 16.8 million connects and about 5.9 GB. It is a floor like the connect count: the requests, probes and queries write lines of their own, and a scan that finds more open ports writes more probe lines. The ledger keeps one line for each connect; `-ledger off` writes none.
- The estimate counts what the flags and the targets fix, as if every target answers: a name that does not resolve costs less. It does not count what an answer leads to: the links, scripts and API calls of a page, the names and archived URLs found, the banner and protocol probes of an open port, the directories a sweep finds. A stage that leaves something out says `estimate_at_least` and names it in `not_counted`, and `total` is a floor for the run (`at_least`). The text then reads `at least N`, in the plan and in the run's summary. `not_counted` names every kind of request the floor leaves out: a UDP port that does not answer gets up to 3 more datagrams, one for each protocol's own request, and a crawl asks control requests that tell a catch-all answer from a page. The path sweep names its own: up to 2 control requests to each web service, sent once an answer could be a hit. A stage with nothing in `not_counted` is the number the run sends (a port scan with `-port-detect none`, a wordlist sweep).
- Where the flags bound a stage, the estimate has a ceiling beside the floor: `at_most` in `estimate` (the total) and in each stage, and `at most N` in the text. It counts the most the stage sends for the targets given, whatever the answers are: a port scan asks every port on every pass (the first, and one more over the ports that did not answer by default, `-port-retries` of them otherwise), the four connects of `-port-discover`, every open port at its allowance of 26 connects after the first (25 probes, with the request of the honeypot guard among them, and the second wait of a greeter, with `-port-detect all`; none with `banner` or `none`), and each UDP port its four asks; a name given is up to 4 addresses (2 with `-port-ip`); `-dirs` sends each word once and each directory a control for the words with a slash two of which share it. `-max-requests` is the ceiling of what the stage sends to targets when nothing else bounds it, and caps one that is higher (`at_most_by` is `-max-requests`): the text then names both, `at most 600,000 by -max-requests (2,097,120 by the run itself)`, and `at_most_without_cap` holds the stage's own. Where nothing bounds a stage (a crawl, the sources, the names a domain finds, a sign-in's page loads, `-dirs-depth` above 1, `-port-all-ips` on a name), the stage has `no_ceiling` and the text says `no ceiling (-max-requests sets one)`. A domain, an organisation or an AS number among the targets, or an `-allow` or `-scope` that names hosts that are not targets, adds targets on the way: the port scan and the sweep then say `no ceiling` with that reason. DNS queries have no ceiling: a query that gets no answer is asked again on another resolver.
- `-params` has an estimate: for each page you gave (one for each path, up to `-params-per-host` of a host) 3 questions that tell how it answers and one for each group of 500 names. A group that changes the answer is narrowed down, and pages the run finds are searched too, so `-params` has no ceiling.
- A floor is never above what the run sends. It leaves out the work an answer can skip: the favicon (one of the built-in paths, or an icon the page names, or none), and the guesses of an API description (`openapi.json`, `swagger.json` and the like), which stop at the first that is one, and which the stage names with how many they are. A URL asked twice is one request, whether it is the page, a built-in path or a favicon, and a name given with a URL of its host adds none. A request the scope or a `-deny-path` rule holds back is not counted.
- A range (`-cidr`, a range `-sweep` takes from `-allow` or `-scope`, a range given to `ports`) counts every address of it that `-allow`, `-scope` and `-deny` leave, each asked every port of the list: a /24 with the top 1000 ports is 256,000 connects. An address given with a port of its own (`host:port`, `-ports-on`, an `-allow` entry that names a port) is asked those ports. With the default port scan (`-ports default`, what a range or an address among the targets gets with no `-ports`) the floor counts pass 1 of every address of a range, 1093 ports each, and names pass 2 under `not counted` with the connects it adds on each address that answers; an address given alone is taken to answer, so its floor holds both passes (65535 connects), and the ceiling counts every port of every address. With `-port-discover first` the estimate counts the two discovery connects of each address of a range, and not the ports of the addresses that answer, which are not known before the run. A CDN or WAF address is sent no UDP datagram, and a name's addresses are not known before the run, so a name's UDP datagrams are not counted.
- On the Juice Shop, VAmPI and DVWA-shaped fixtures of the tests, the counted stages are exact (`ports`, `fuzz`), the `names` estimate is not above the queries the resolver saw, the `sign-in` estimate is within 3 times of what Chrome sent, the `web` floor is 1,960 requests for the 2,017 sent on the Juice Shop-shaped fixture (1,960 for 2,059 on VAmPI's and 1,998 on DVWA's), and the `role maps` estimate within 6 times. The `expected_range` below holds what each of them sent.
- A stage with no ceiling of its own (`web`, `shots`, `verify`, and `other` when the run has a session) also has `expected_range`: what the run is likely to send, as `low`, `high` and the text `expected 1,961 to 2,103`, next to the floor and the ceiling in the plan and in the summary's `cost` (`sent 2017 requests (estimated at least 1960 requests and what the answers lead to; no ceiling; expected 1,961 to 2,103)`). It is an estimate shown to you and **caps nothing**: `-max-requests` stays the only ceiling, and a stage it bounds keeps its range. It starts at the floor and adds, for each answer, what the run does for it besides what the floor counts:
  - `answers` is how many answers the parts are counted for (each web service, a name taken to answer with one, or the run for `other`), and `per` says which.
  - `parts` lists each thing a run does for an answer, with `what`, a `low` and a `high` for all the answers, and a `source`: `code:` when the number is counted from the code that sends it, `measured:` when only a page can say and the fixtures of the tests give it. The range is the floor plus the parts' lows, and plus their highs.
  - `not_in_range` names what the range leaves out.
- `web`: the guesses of an API description at the root (at least the likeliest is asked: they stop at the first found; at most `pathscol.Sweep`'s 26), the guesses under the API bases the pages name (10 for each base, up to 8 bases an origin), the control requests (up to 24 for the crawl's directories and 2 for the sweep's guard), the favicon (up to 2), and the pages, routes and scripts the crawl reads beyond the front page. The first four are counted from the code. The last is measured: 9 on the Juice Shop-shaped fixture (7 routes and 2 scripts), 3 on the DVWA-shaped one and 0 on VAmPI's, so a larger site sends more than the range. For a name, which the floor counts as its page only, the range adds the path sweep of the web service it answers with. With `-browser` it adds Chrome's requests for the pages: 10 on the Juice Shop-shaped fixture, 9 on the DVWA-shaped one, 1 on VAmPI's.
- `shots`: the floor is one page load for each web service; Chrome's requests for the page's scripts, styles, images and API calls are measured: 9 on the Juice Shop-shaped fixture (its script and 8 API calls), 4 on the DVWA-shaped one (a redirect chain's pages, a stylesheet and an image) and 0 on VAmPI's, so up to 9 more for each page.
- `verify`: for each web service, the most requests any one product of the catalog is asked (`-verify`'s plain reads and, with `-verify-logins`, 3 requests for each default pair: two controls and the attempt), counted from the catalog. It does not count the read of each distinct path the advisories of a confirmed product name (`-advisories-confirm`), or the connect to each data-store or console service the port scan finds open.
- `other`: with a session (`-cookie`, `-header` with a token, `-login`), the start's search for a page that answers differently with the session and without it (at most 4 pages, each asked twice), the later search in the JSON answers (at most 6, each asked twice) and one request for each `-session-every` requests the run sends; they are the requests sent with no collector named. It is 4 or 5 on the Juice Shop-shaped fixture.
- The range does not count requests sent again. By default a request that got no answer (a timeout, a reset) from a host that had answered is asked once more (`-retry 1`), so a run may send one more request for each such request; `-retry 0` turns that off and `-retry N` allows N. With `-backoff` a request answered 429 or 503 is asked up to 3 more times. The ledger marks each with its attempt, and a run that retries may pass the range by that many. The fixtures send none. `-proxy` is asked once for its own answer, a stage of its own that is exact (`proxy`: 1 request), so it has no range.

## Flags

<!-- flags:begin plan -->
**Targets and input**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-url` | string, repeatable |  | seed URL (repeatable, or comma-separated) |
| `-domain` | string, repeatable |  | seed Domain, for subdomain discovery |
| `-list` | string |  | targets, one per line: URL, host, host:port or IP (- for stdin) |
| `-in` | string |  | JSONL seeds |
| `-asn` | string, repeatable |  | seed an autonomous system: its announced prefixes |
| `-cidr` | string, repeatable |  | seed an address range such as 192.0.2.0/24 |
| `-org` | string |  | seed Organization name |
| `-scope` | string |  | a program's scope: a file (HackerOne CSV, bounty-targets JSON, Burp options, lines) or hackerone, bugcrowd, intigriti, yeswehack |
| `-program` | string |  | the program to take from a -scope list (handle, name or URL) |
| `-exec` | string |  | connector command (seeds on stdin, facts on stdout) |
| `-demo` | bool |  | run against the built-in fixture server (no internet) |

**What to ask**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-probe` | bool |  | resolve and fetch each target once, print one line per web service and per path -dirs found: no crawl, scripts, path checks, TLS, subdomain or archive sources, and depth 1; a flag that asks for a collector (-dirs, -params, -ports, -ports-udp, -screenshots, -browser, -dns-brute, -permute, -graphql) still runs it, and a flag for what -probe turns off (-fill-forms, -submit-forms, -path-climb, -known-files) is a usage error |
| `-passive` | bool |  | skip HTTP/crawl/JS/paths/TLS (no handshake to the target) |
| `-skip` | string |  | collectors not to run, comma-separated: azhaq-ports or ports, subs for the subdomain collector (azhaq plan lists them); a name that is none is an error; azhaq resume leaves out the tasks the run kept for them |
| `-dirs` | string |  | guess paths on each web service from this wordlist, or @common for the built-in one (active; the targets given are the scope unless -allow) |
| `-params` | string |  | find query parameters pages read, from this wordlist or small, medium or large for a built-in one (active; the targets given are the scope unless -allow) |
| `-ports` | string |  | scan TCP ports: default (the top 1000 and the usual ports of the services azhaq names and checks, then every TCP port of each address that answered; what a range or an address among the targets gets when no -ports is given), top-100, top-1000, full or a list of ports, ranges and these names, such as 22,80,8000-8100 or top-100,8888; top-100 and top-1000 leave out the service ports that default adds, and the summary names them (active; the targets given are the scope unless -allow) |
| `-ports-on` | string, repeatable |  | scan only these ports on a host: HOST=22,80 |
| `-ports-udp` | string |  | ask UDP ports (active): top (about 25 common ones), full or a list of ports, ranges and these names, such as 53,123,161,1-1024 or top,5354; a reply is open, an ICMP unreachable closed, neither open\|filtered (-ports none: UDP only) |
| `-dns-brute` | string |  | resolve WORD.domain for each word in this file instead of the built-in list (active; the targets given are the scope unless -allow). With none, no name is guessed. Without the flag, a domain target that -allow or -scope names is guessed from the built-in list of 110000 common subdomain words (SecLists, MIT; most common first, as a brute-force step is usually given), asked at the run's resolvers; -passive and -probe guess nothing unless the flag is given. default asks for the built-in list wherever the flag is needed to turn guessing on |
| `-permute` | bool |  | resolve variations of found names (active; the targets given are the scope unless -allow) |
| `-no-vhost` | bool |  | do not try each name found, in scope, as a virtual host on the web services of the addresses in scope (one request for each name, address and port, compared with the address's default answer) |
| `-no-takeover` | bool |  | do not check CNAMEs for a takeover: no question is asked about the domain of a CNAME target (without it, a domain outside the scope is not asked either, and the summary says so); a CNAME to a name that does not exist is still reported as dangling-dns |
| `-graphql` | bool |  | read the schema of GraphQL endpoints with an introspection query (active; the targets given are the scope unless -allow) |
| `-graphql-wordlist` | string |  | extra probe words (one per line), tried and recombined with the built-in ones when a GraphQL endpoint's introspection is off and its schema has to be recovered from validation errors |
| `-known-files` | string |  | ask each web service only for its robots.txt and sitemaps and read every entry (all, robotstxt or sitemapxml); replaces the 51 built-in paths |
| `-paths` | string |  | extra path wordlist (one path per line) |
| `-no-paths` | bool |  | skip the 51 built-in paths, 1272 product checks and 662 exposure checks on each web service |
| `-path-climb` | bool |  | also list and ask the parent directories of each link a page names (/a/b/c: /a/b/ and /a/) |
| `-fill-forms` | bool |  | ask the action of each GET form with neutral values in its fields (a search box gets a word): one GET request per form, except one held back as a state change (-send-state-changing sends it); -deny-path keeps its action out; a form that posts is not sent unless -submit-forms; crawl does this by default (crawl's -no-form-fill turns it off) |
| `-per-template` | int |  | URLs of one template (/product?id={n}) to request; the rest are listed (default: all) |
| `-catchall-after` | int | `3` | stop asking the paths scripts name in a directory once this many of them have answered with the page every unknown path gets, before as many have answered anything else; they stay in the map as skipped (0: ask them all) |
| `-web-ports` | string |  | ports to probe on each hostname or address of the list, comma-separated (default: 443, falling back to 80; a target given with no port and nothing there is a note, not a failure) |
| `-web-scheme` | string |  | try a name or an address over this scheme only, http or https (default: https, then http) |
| `-no-favicon` | bool |  | do not hash the favicon of front pages (one or two requests less per web service) |
| `-no-tech` | bool |  | skip technology fingerprints (saves about 30 MB of memory) |
| `-no-map-guess` | bool |  | do not ask for main.js.map next to a script that names no source map (a map a script or a header names is still read) |
| `-no-follow` | bool |  | do not follow redirects: each URL is asked once and its redirect recorded with the Location (httpx's default) |
| `-advisories` | bool | `true` | match the products and versions this run already confirmed against the advisory index azhaq carries (built from the CISA KEV catalogue and the NVD records of the products it fingerprints; azhaq version names its date) and the records of -advisory-source, as labelled leads (version-only, conditional or not affected, each with its advisory id, URL and the version range): a pure lookup over what the run already holds, nothing more is sent to a target; -advisories=false turns it off |
| `-advisories-confirm` | bool |  | with -advisories: for each version-only or conditional lead, also make the one benign read the advisory names (a GET of its documented version or info path, or of / to read the version it states): no payload, no login, no state change, never a request that could trigger the issue; each read is in the ledger and counts against -max-requests, and each lead is labelled observed, inferred or claimed (with -advisories; reads only within the run's scope: the targets given, -allow or -scope) |
| `-advisory-source` | string |  | your own advisory records to match as well as the built-in index, OSV JSON (a record, a list, {"vulns": [...]}, or JSON lines): a file (works offline), or an http(s) URL asked once as a third-party source; azhaq fetches none it was not given |
| `-verify` | bool |  | with the services this run confirmed: make each enumerated safe read-only verification (one fixed request a client with no credentials sends, listed by plan: Redis INFO server, MongoDB isMaster, memcached version, ZooKeeper srvr and so on, and for a web product the catalog names, one GET of the page or API call its docs say anyone may read: OpenTSDB /api/config, Elasticsearch /_cluster/health, etcd /health and so on; with -advisories, each advisory lead is labelled from its confirmation read) and label the results observed, handshake, version-read, version-only or conditional, each with the exact request sent and an excerpt of the answer; every read goes through the scope, run's -deny-path (for the advisory GET), -max-requests, the pace, the kill file and the ledger; no payload, no credential, no write and no request that tries to trigger an issue |
| `-verify-logins` | bool |  | with the services this run confirmed: for a product internal/verify's logins catalog names, one sign-in attempt per published default credential pair (each sourced to a vendor doc or an advisory), sent after two controls on the same request, one with no credential and one with a random wrong one, and accepted only when the controls are refused or answered measurably differently (a page that answers the same without a credential proves nothing); stopping at the first success and, for that host, at a lockout sign, a 429 or a captcha on the sign-in page; for a confirmed MySQL or MariaDB, one handshake response with an empty user name and no password, sent after the greeting and closed at once when accepted, with no query (a refusal is counted as "tried, refused"); for a confirmed plain FTP service (named ftp from its 220 greeting), one USER anonymous and a PASS with a fixed string that is not an address, then on acceptance one PWD and a QUIT, with no listing, no data connection and no directory change; azhaq plan lists every check the catalog has before anything is sent. Off by default. The sign-in attempts are the writes this flag asks for and no others; a password is never printed, only "the published default"; no session is kept after a check, and a logout is sent where the product has one. Every request goes through the scope, run's -deny-path, -max-requests, the pace and the kill file, and is a ledger line of the collector azhaq-verify-logins |

**Crawl scope**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-crawl-scope` | string |  | the hosts a crawl follows links to: rdn (the start host's registrable domain and its subdomains), fqdn (the host only), dn (hosts that name its domain keyword) or a regex on the host (default: rdn for a name, the origin itself for an address) |
| `-crawl-any-host` | bool |  | follow links to any host, within -allow and -deny (katana's -ns) |
| `-crawl-in` | string, repeatable |  | follow only URLs that match this regex |
| `-crawl-out` | string, repeatable |  | never follow URLs that match this regex |

**Names and sources**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-sources` | string |  | subdomain sources to run, comma-separated (default: the default set; none: no source, and no archive, RDAP, search engine or RIPEstat lookup either: only the resolvers and the targets are asked) |
| `-all-sources` | bool |  | also run slower subdomain sources outside the default set |
| `-exclude-sources` | string |  | subdomain sources never to run, comma-separated |
| `-providers` | string |  | API keys per source, YAML (default ~/.config/azhaq/providers.yaml, else subfinder's provider-config.yaml) |
| `-resolvers` | string |  | DNS resolvers: a file with one per line, or a comma list; each is ADDR, ADDR:PORT or udp:, tcp:, dot:, doh:URL[:get] and then the address (default: public resolvers). Named resolvers answer every name, special-use ones (.test, .local, localhost) included; the system resolver is never asked |
| `-dns-rate` | float |  | DNS queries per second per resolver (0: no pace but the queries in flight, as dnsx) |
| `-source-proxy` | string |  | send every subdomain source request through this proxy URL, as subfinder -proxy (else HTTP_PROXY and HTTPS_PROXY) |
| `-source-rate` | float |  | requests per second to each subdomain source, as subfinder -rl (0: each source's own pace); a source's lower own pace stays |
| `-source-rates` | string |  | pace single subdomain sources, as subfinder -rls: name=N/unit, comma-separated, unit s, m or h (hackertarget=10/m,crtsh=1/s) |
| `-source-timeout` | duration | `30s` | give each subdomain source this long, 30s as subfinder does (any duration: 800ms holds to the millisecond for every source); a slower one (crt.sh) is abandoned, listed as failed, and the names the others gave are kept; -source-timeout 60s or more waits for crt.sh on a large domain (not -timeout, the run's bound) |
| `-extra-wait` | duration | `5s` | how long the sources azhaq adds to subfinder's default set (commoncrawl, hudsonrock, rapiddns, sitedossier, thc, waybackarchive) may go on after every source of that set has answered; one still running then is cut, listed as failed, and its names so far are kept; 0 waits for them as long as -source-timeout; a source named with -sources is not cut |
| `-max-time` | duration |  | how long the run may take: it stops after this long, in any phase (the sources, subdomain.center's guesses, the DNS checks, the brute force and the permutations, probing), exits 4 and keeps what was answered for azhaq resume; it also bounds the wait for the sources of a domain (0: -source-timeout and a short grace bound the wait; -timeout bounds a run), as subfinder -max-time |
| `-max-body` | int |  | largest response body read from a subdomain source, in bytes (default 33554432), as subfinder -rsr |
| `-max-results` | int |  | most names one paging subdomain source gives (0: no cap), as subfinder -mr |
| `-urls-timeout` | duration | `3m0s` | time each archive source gets per domain; the Wayback Machine is read page by page and each page gets it, so a large domain is read whole (-timeout bounds the run) |
| `-no-history` | bool |  | do not read or write the name history (the names earlier runs found, kept in $AZHAQ_DATA_DIR if set, else azhaq-data/ beside -db (the current directory for a run with a temporary database); the run checks each by DNS, as subs -live does) |
| `-history-dir` | string |  | keep the name history under DIR/names, shared by every run that names it (default $AZHAQ_DATA_DIR, else azhaq-data/ in the workspace's folder: beside -db, or the current directory) |

**Browser**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-browser` | bool |  | also load pages in Chrome: the requests their scripts send and the links of the rendered page (needs Chrome) |
| `-interact` | bool |  | with -browser: click the buttons, links and menus of each page (up to -interact-clicks) to find what only a click brings; a click is made whatever its label says, and the writes it would send are refused by their method and mapped, not sent |
| `-interact-clicks` | int | `12` | clicks -interact makes on each page |
| `-screenshots` | string |  | save a screenshot of each web service's front page in this directory (needs Chrome) |
| `-chrome` | string |  | the Chrome or Chromium to run (default $AZHAQ_CHROME, else the first found) |
| `-chrome-profile` | string |  | a Chrome user data directory to use and keep: sessions it holds go with the pages (default: a temporary one) |
| `-chrome-proxy` | string |  | send Chrome's own connections through this http or socks5 proxy (default: -proxy, else the environment's); a plain http:// request reaches an http proxy as a proxy request, a page over TLS as a CONNECT tunnel |
| `-chrome-no-sandbox` | bool |  | let Chrome run without its sandbox where the system gives it none (no user namespaces, AppArmor, a container): it is started once more without, and the summary says so. The pages it loads are the targets' and untrusted: use a throwaway environment. By default Chrome does not start then |
| `-chrome-require-sandbox` | bool |  | never run Chrome without its sandbox (the default since v0.15.0, so this changes nothing: kept for scripts that pass it; it cannot go with -chrome-no-sandbox) |
| `-tabs` | int | `6` | Chrome tabs open at once for screenshots and run's -browser (gowitness -t) |
| `-unsafe-ports` | bool | `true` | let Chrome open the ports it refuses by default (6000, 6666, 10080 and others); -unsafe-ports=false keeps its refusal |

**Scope and safety**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-allow` | string, repeatable |  | a domain, host or address range the run may touch; HOST:PORT allows that host on that port only; with any -allow, nothing else is requested |
| `-sweep` | bool |  | cover the whole scope: the IPv4 ranges and addresses -allow and -scope hold are targets too, not only the ones named (without it a note says how much of a range the targets leave); -deny, -deny-path, -rate, -max-requests and the kill file hold as for any target, and a range is expanded up to run's -max-ips unless run's -ports scans it |
| `-deny` | string, repeatable |  | a domain, host or address range the run must not touch, even when given as a target |
| `-deny-path` | string, repeatable |  | a regular expression on a URL's path and query: a URL it matches is never requested, by any collector or Chrome, and is listed as not requested (repeatable; azhaq decides nothing by itself) |
| `-send-state-changing` | bool |  | send the GETs that are held back because their own name declares a state change; azhaq docs concepts says which (State-changing requests) |
| `-kill-file` | string |  | stop all sending when this file exists, so that no request starts after it, and exit 4; azhaq resume works once it is removed (default DB.stop) |
| `-ledger` | string |  | write every request, connection and DNS query the run sends (to targets, third-party sources and resolvers) to this file, a chain of hashes that azhaq ledger -verify checks (default DB.ledger.jsonl next to the workspace; off: none; with a temporary database, only when given) |
| `-seal-to` | string |  | when the run ends, append the ledger's seal as one JSON line ({"time","ledger","seal","entries"}) to this file, or POST it to this URL: kept where the run's own files are not, so azhaq ledger -verify -seal can tell the ledger from one with lines removed and the rest re-chained to look intact |
| `-submit-forms` | bool |  | also submit POST forms with neutral values (crawl): CHANGES DATA on the target, each submission counts as a request and is in the ledger, the summary says how many; held to -allow, -deny and the crawl's scope |
| `-browser-writes` | bool |  | let pages in Chrome send their writes (POST, PUT, DELETE…, beacons, forms posted on load) as a user's browser would: they change data on the target; by default Chrome sends only GET, HEAD and OPTIONS, and the request that signs in, and maps the writes it does not send |
| `-params-writes` | bool |  | let -params-method POST, JSON or XML send bodies (they may change data on the target); needs -allow or -scope, or a single target |

**Pace and limits**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-rate` | float |  | requests, port connects, UDP datagrams and DNS queries to the targets' name servers per second, over all hosts (0: no pace) |
| `-connect-timeout` | string |  | wait this long for one port to accept or refuse a connect, as ports -connect-timeout does: 1500, 1500ms or 2s (default: up to 1.5s, less once an address's answers show its round trip; one given is waited in full; same as -port-timeout; -timeout is the run's limit) |
| `-host-rate` | float |  | requests per second to each host, besides -rate over all (0: none) |
| `-host-parallel` | int |  | requests in flight per host (default 10, as katana, and 25 more for a sweep's checks, as nuclei) |
| `-parallel` | int |  | work items in flight (default 16) |
| `-delay` | duration |  | pause before each uncached fetch |
| `-backoff` | bool |  | when a host answers 429 or 503, wait (1 s doubling to 30 s, or its Retry-After) and ask again, up to 3 times; the summary says which hosts did |
| `-retry` | int | `1` | ask again this many times (default 1; 0 turns it off) when a host that answered before gives no answer (a timeout, a reset); a request that may change data (a method other than GET, HEAD, OPTIONS) is asked again only when you give -retry |
| `-request-timeout` | duration |  | time one request gets, headers and body (default: 10 s for headers, 30 s in all; not -timeout, the run's bound) |
| `-timeout` | duration |  | stop after this long and keep what was found; azhaq resume continues (0: no limit) |
| `-max-requests` | int |  | requests to targets this run may send (0: no cap); the work left over is for azhaq resume |
| `-max-host-requests` | int |  | requests one host may be sent (0: no cap); the rest of its work is left for azhaq resume |
| `-host-guesses` | int |  | most guesses one host is sent (0: no cap): requests for the built-in paths, a directory or parameter wordlist or GraphQL field names; the rest are not asked and the summary lists them, the run exits 4 and azhaq resume asks them with a larger value |
| `-daily-requests` | int |  | requests a day to the program's targets (-program, else this run's targets), counted over the runs in -db |
| `-max-items` | int |  | most collector tasks (a name, a URL, an address each, per collector) this run starts (default: no cap, katana's and httpx's); the work left is for azhaq resume, which starts as many more |
| `-max-names` | int |  | most hostnames this run resolves (default 200000, as many as subs keeps for a domain); the names left are for azhaq resume. A value you give also caps the names -dns-brute and -permute ask, together: the guesses past it are not asked, the run exits 4 and says how many, and azhaq resume asks them |
| `-max-ips` | int | `4096` | addresses expanded from ASN and CIDR prefixes, for the whole run |
| `-max-response-size` | int |  | bytes read of a page or document (default 2097152; scripts and JSON get 16 MiB) |
| `-max-scripts` | int |  | most scripts read from one page, chunks included (default 256); the routes (4096), source maps (8) and build manifests (8) of a page scale with it; what a page holds beyond it is left unread and a note says how much (-fail-on-capped exits 4) |
| `-depth` | int | `4` | max fan-out waves (0 = seed wave only, not unlimited) |
| `-retry-failed` | bool |  | with azhaq resume: ask again the failed targets the summary marks retryable (a timeout, a closed connection, a 429 or 5xx); only those run again |
| `-retry-run` | string |  | with -retry-failed: the run to ask again, by the run_id of its summary (default: the newest run of the workspace) |

**Session**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-cookie` | string, repeatable |  | Cookie name=value (repeatable; sent as one Cookie header) |
| `-cookie-jar` | bool |  | carry the cookies targets set (Set-Cookie) on the requests that follow, as a browser does; -cookie and -header values go first |
| `-header` | string, repeatable |  | extra request header K: V |
| `-login` | string |  | sign in on this page with Chrome before the run; its cookies and token go with every request (needs -login-user and -login-pass) |
| `-login-user` | string |  | user name or email for -login |
| `-login-pass` | string |  | password for -login (default $AZHAQ_LOGIN_PASS) |
| `-session-every` | int | `50` | requests between checks that the session still holds (at least 1; 1 checks before every request). A check also runs before each stage that sends many requests, when 10 s passed since the last good check, at the end, and after an answer that looks like the end; a check that holds is one request |
| `-proxy` | string |  | send requests to targets through this proxy (http://, https:// or socks5://); Chrome too (default: $HTTP_PROXY, $HTTPS_PROXY, except for loopback targets, which stay direct) |

**Output**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-db` | string |  | the workspace, a SQLite file (default: workspace.db in the run's folder under $AZHAQ_HOME/runs, ./.azhaq/runs in the current directory unless set; with AZHAQ_HOME=none a new azhaq-TIME-PID.db in the current directory; or $AZHAQ_DB; query, show and export read it afterwards) |
| `-json` | bool |  | print the map as JSON lines, and the summary as one JSON object on stderr |
| `-o` | string |  | also write the rows to this file, as printed (JSON lines with -json), replacing it; with -quiet the file still gets them |
| `-quiet` | bool |  | print no map and no progress lines (a line every 10 s while the run works), only the summary (on stderr) |
| `-v` | bool |  | print a line for every finished task, not only failures |
| `-stream` | bool |  | also print each name, address, URL and open port as it is found, once per map row, and each listener as it is named and each proof as it answers (found lines, before the ranked map); azhaq hunt -db FILE in a second shell lists the rows stored so far |
| `-sr` | bool |  | also write each answer a target gave, headers and body as read, to the -srd directory as DIR/HOST/SHA1.txt with an index.txt (katana's -sr); query -fields response_file says where a row's is |
| `-srd` | string | `azhaq_response` | directory for -sr |
| `-no-catchall` | bool |  | leave out URLs that answer with the page every unknown path gets (client-side routes of a single-page app) from the rows printed |
| `-all-rows` | bool |  | list every row, as run printed before: by default the rows that answer as the control request for a path that cannot exist does, the 404s, the assets no request asked for, the hints only scripts name and the UDP ports that answered nothing are counted in one line of their class each (-json lists every row with its fold class) |
| `-fail-on-errors` | bool |  | the same as -strict-exit |
| `-fail-on-capped` | bool |  | exit 4 also when the run hit -depth with hints left, or a page held more scripts than -max-scripts reads (the summary says how much was left) |
| `-strict-exit` | bool |  | exit 3 for any failure, a target among many included (azhaq docs output: Exit codes says what exits 3 without it) |

**Plan only**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-axfr` | bool |  | also plan the zone transfers azhaq dns -axfr would try for the domain and host targets: the name servers' lookups, and which name servers the scope would let it ask |

<details>
<summary>Other names, flags accepted with no effect and rarely used flags (85)</summary>

| Flag | Type | Default | Meaning | Kind |
| --- | --- | --- | --- | --- |
| `-H` | string, repeatable |  | same as -header | other name |
| `-port-cdn-full` | bool |  | accepted: CDN and WAF addresses are scanned in full by default | accepted, no effect |
| `-dirs-ac` | bool | `true` | calibrate on paths that cannot exist, as ffuf's -ac does, so a catch-all answer is not listed even with a filter of your own; -dirs-ac=false sends no guesses and lists what the filters leave | rarely needed |
| `-dirs-depth` | int | `1` | directory levels to sweep; 2 also sweeps directories found | rarely needed |
| `-dirs-ext` | string |  | also try each word with these extensions, comma-separated (php,bak) | rarely needed |
| `-dirs-fc` | string |  | hide these statuses | rarely needed |
| `-dirs-fl` | string |  | hide these line counts | rarely needed |
| `-dirs-fr` | string |  | hide answers whose headers or body match this regular expression | rarely needed |
| `-dirs-fs` | string |  | hide these response sizes | rarely needed |
| `-dirs-fw` | string |  | hide these word counts | rarely needed |
| `-dirs-ic` | bool |  | ignore the lines of the wordlist that start with # (and a trailing ' # note'), as ffuf's -ic does; without it they are asked like any word | rarely needed |
| `-dirs-mc` | string |  | report only these statuses (comma-separated, ranges, or all; default 200-299,301,302,307,308,401,403,405,500, ffuf's and 308) | rarely needed |
| `-dirs-ml` | string |  | report only these line counts | rarely needed |
| `-dirs-mr` | string |  | report only answers whose headers or body match this regular expression | rarely needed |
| `-dirs-ms` | string |  | report only these response sizes (values and ranges, 100-200) | rarely needed |
| `-dirs-mw` | string |  | report only these word counts | rarely needed |
| `-dirs-od` | string |  | keep the request and answer of each path that matched as a file in this directory, as fuzz -od does (up to 5 MiB of a body; its name is shown with the path) | rarely needed |
| `-dirs-rate` | float |  | path guesses per second per host (0: no limit but -dirs-threads, as ffuf) | rarely needed |
| `-dirs-threads` | int | `40` | path guesses in flight per service (as ffuf) | rarely needed |
| `-facts` | string |  | JSONL connector facts to ingest before native collectors | rarely needed |
| `-ob` | bool |  | with -sr: write the status line and headers only | rarely needed |
| `-obs` | bool |  | also print the observation log | rarely needed |
| `-params-all` | bool |  | with -params, also search the pages a request of the run showed to read no name: one that answered as a path that cannot exist does, or refused (401, 403, 405); by default a note lists them | rarely needed |
| `-params-chunk` | int |  | names per parameter request at most (0: 500, and about 7.6 KB in a query; fewer where the server refuses a long query) | rarely needed |
| `-params-delay` | duration |  | wait before each parameter request, one at a time (arjun -d) | rarely needed |
| `-params-include` | string |  | sent with every parameter request: a query for GET; for a body a form, a JSON object or XML, or a template with $arjun$ where the names go | rarely needed |
| `-params-method` | string | `GET` | how names are sent: GET (query), POST (form body), JSON or XML. A body sends requests that may change data on the target: -params-writes must say it is wanted | rarely needed |
| `-params-od` | string |  | keep the request and answer that showed each parameter found as a file in this directory, as fuzz -od does (up to 5 MiB of a body; its name is shown with the parameter) | rarely needed |
| `-params-per-host` | int | `20` | pages searched for parameters per host | rarely needed |
| `-params-rate` | float |  | parameter requests per second per host (0: no limit, as arjun) | rarely needed |
| `-params-stable` | bool |  | one parameter request at a time, 3 to 9 s apart, and 30 s after a refused connection (arjun --stable) | rarely needed |
| `-params-targets` | string |  | file of JSON: pages that are asked otherwise ({"URL":{"method":"POST","include":"a=1","header":["Name: value"]}}), as params -i writes it | rarely needed |
| `-params-threads` | int | `5` | parameter requests in flight per page (as arjun -t); 1 with -params-delay and -params-stable | rarely needed |
| `-params-timeout` | duration | `15s` | wait for each parameter request; one that times out is asked again with 5 s more, up to 20 s (arjun -T) | rarely needed |
| `-port-all-ips` | bool |  | scan every address of a name, not the first two of each family | rarely needed |
| `-port-detect` | string | `all` | what is asked of an open port: all (its banner, then HTTP and TLS, then one request of each protocol that waits to be asked, each on its own connection, several at once while the scan has workers free: at most 25 connects after the first), banner (what it says on the one connection; nothing is sent, so a bare 220 stays ftp-or-smtp) or none (connect and close). UDP ports: all and banner ask every request a port's protocol has (4 datagrams to a silent port); none asks one | rarely needed |
| `-port-discover` | string |  | ask first whether an address is up, by a connect to 80 and 443: first (scan the ones that answer) or only (list them, scan nothing) | rarely needed |
| `-port-exclude-cdn` | bool |  | ask a CDN or WAF address only ports 80, 443, 8080 and 8443 (naabu -ec asks 80 and 443; this adds 8080 and 8443) | rarely needed |
| `-port-ip` | string |  | the address families of a name to scan: 4 or 6 (default both) | rarely needed |
| `-port-min-rate` | float |  | port connection attempts per second at least, as nmap's --min-rate: raises the pace to this when the pace (-port-rate, or the default's start of 1500) is lower, and never lowers it; at or under 1500 it is the least the default's adaptive pace backs off to | rarely needed |
| `-port-order` | string | `random` | the order a host's ports are asked in: random (the likeliest ports first, each tier shuffled) or asc | rarely needed |
| `-port-payload` | string |  | send this to each open TCP port before reading what it says (\r and \n are CR and LF) | rarely needed |
| `-port-proxy` | string |  | connect to TCP ports through this SOCKS5 proxy (host:port); a port is then asked its banner only, and UDP is not sent | rarely needed |
| `-port-proxy-auth` | string |  | user:password for -port-proxy | rarely needed |
| `-port-rate` | float |  | port connection attempts per second, a fixed ceiling (0: adaptive from 1500 up to 20000 as the answers allow, and 127.0.0.1 unpaced) | rarely needed |
| `-port-retries` | int | `-1` | more passes over the ports that neither accepted nor refused: n passes over all of them, 0 none (default: one, when few did not answer) | rarely needed |
| `-port-seed` | int |  | make the random port order repeat (0: a new one each run) | rarely needed |
| `-port-skip` | string |  | TCP ports never asked, in any pass: a list as -ports reads it, such as 25,9000-9010 (what ports -ep passes) | rarely needed |
| `-port-source-ip` | string |  | connect from this local address, one of this machine's (any other is refused) | rarely needed |
| `-port-threshold` | int |  | stop asking a host after this many open ports: it answers every port (0: no limit) | rarely needed |
| `-port-timeout` | duration |  | wait this long for one port to accept or refuse a connect (0: 1.5s) | rarely needed |
| `-port-unnamed` | int |  | after this many open ports of an address that no protocol probe could name, ask its other silent ports their banner only (0: 6; -1: no limit; each probe is a connect) | rarely needed |
| `-port-workers` | int |  | port connects in flight at once, over all hosts (0: as many as the rate allows, up to 20000) | rarely needed |
| `-serve` | string |  | let azhaq worker processes take this run's work, at this address (127.0.0.1:7777) | rarely needed |
| `-shot-codes` | string |  | take only pages that answer with these statuses, comma-separated (default: any); the others are listed as skipped | rarely needed |
| `-shot-format` | string | `png` | screenshot format: png or jpeg | rarely needed |
| `-shot-fullpage` | bool |  | screenshot the whole page, not only the first screen (up to 16384 pixels tall) | rarely needed |
| `-shot-html` | bool |  | keep each page's rendered HTML beside its screenshot | rarely needed |
| `-shot-js` | string |  | a file of JavaScript to run on each page before its screenshot (it runs on the target's page) | rarely needed |
| `-shot-quality` | int | `80` | jpeg quality, 1 to 100 | rarely needed |
| `-shot-size` | string | `1440x900` | screenshot size in pixels, WIDTHxHEIGHT | rarely needed |
| `-shot-timeout` | duration | `30s` | time a page gets: with -rate, how long it may go without a request let go or an answer, not in all | rarely needed |
| `-shot-wait` | duration | `1.5s` | wait after a page's load event for scripts that draw after it, before the screenshot: a value is waited out whatever the page does (0: none); by default a page with no script, frame or refresh is taken once painted, and one with a script after 1.5 s | rarely needed |
| `-urls` | string |  | write every archived URL of the run's domains to this file, one per line | rarely needed |
| `-urls-archive` | string, repeatable |  | ask NAME's archive at this address instead of its own, as NAME=URL (a mirror or a test server; repeatable) | rarely needed |
| `-urls-blacklist` | string |  | leave out URLs whose path ends in these extensions, comma-separated (png,jpg,svg) | rarely needed |
| `-urls-fc` | string |  | leave out URLs the archive recorded with these HTTP status codes, comma-separated; a URL whose status the archive did not record is kept | rarely needed |
| `-urls-fp` | bool |  | keep one URL for each host and path, dropping the variants that differ by parameters | rarely needed |
| `-urls-from` | string |  | only captures from this time on: YYYY, YYYYMM, YYYYMMDD or YYYYMMDDhhmmss; OTX, which dates no capture, is asked all the same and its URLs kept, with a note | rarely needed |
| `-urls-ft` | string |  | leave out URLs the archive recorded with these MIME types, comma-separated; OTX, which keeps no type, is asked all the same and its URLs kept, with a note | rarely needed |
| `-urls-keep-junk` | bool |  | list the archived URLs left out as junk too, each labelled with its class and reason (-json), instead of only counting them | rarely needed |
| `-urls-max` | int | `500000` | URLs kept for each domain (0: no cap); the summary counts the ones past it | rarely needed |
| `-urls-mc` | string |  | keep only URLs the archive recorded with these HTTP status codes, comma-separated (200,301); OTX and urlscan.io record a status for most URLs; a URL with none is not judged and stays, as in gau | rarely needed |
| `-urls-mt` | string |  | keep only URLs the archive recorded with these MIME types, comma-separated (text/html); OTX, which keeps no type, is asked all the same and its URLs kept, with a note | rarely needed |
| `-urls-pages` | int |  | stop reading an archive after this many pages for a domain (default 0: no cap, as gau reads every page); an archive that stops at the cap says so in the summary | rarely needed |
| `-urls-pause` | duration |  | pause between the requests of one archive (default: none, as gau asks; an archive that answers 429 or 503 is waited out) | rarely needed |
| `-urls-proxy` | string |  | send the archive requests through this proxy: http://HOST:PORT, https:// or socks5:// | rarely needed |
| `-urls-raw` | bool |  | print the archived URLs exactly as the archives gave them: no normalising, junk filter or deduplication | rarely needed |
| `-urls-raw-urls` | bool |  | print each archived URL as the archive gave it, one line for each distinct string, as gau does (the default drops the default port, so http://example.com:80/x and http://example.com/x are one line); the junk filter still applies, and the workspace keeps the normalised URL with the archive's string beside it | rarely needed |
| `-urls-retries` | int |  | times an archive request is asked again after a 429, 503 or network error, after its Retry-After (seconds or a date, however long) or 2, 5, 10, 20, then 30 s; 0 makes the first refusal final (default: a 429 or 503 is asked again until the archive's time, -urls-timeout, or the run's is spent, a network error 3 times; a wait longer than the time left ends the request at once, with the reason) | rarely needed |
| `-urls-source` | bool |  | with -urls: each line is the URL, then after tabs the archive that gave it, when it captured it, and the junk class and reason of a URL that looks like noise | rarely needed |
| `-urls-sources` | string |  | ask only these archives, comma-separated: wayback, commoncrawl, otx, urlscan, arquivo (default: all) | rarely needed |
| `-urls-subs` | bool | `true` | ask the archives for the subdomains of each domain too (false: only the name itself, as gau does by default) | rarely needed |
| `-urls-to` | string |  | only captures up to this time, in the same form | rarely needed |
| `-worker-token` | string |  | the token workers give (default $AZHAQ_WORKER_TOKEN, else a new one) | rarely needed |

</details>
<!-- flags:end -->
