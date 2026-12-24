# azhaq run

Map a target: names, services, pages, scripts, APIs, forms, parameters, in one graph.

## Synopsis

```
azhaq run (-url URL | -domain D | -list FILE | -scope FILE|PLATFORM -program P | -asn AS | -cidr NET | -in seeds.jsonl | -allow NET -sweep) [flags]
```

## Examples

```
# Map one app into a workspace
azhaq run -url https://app.example.com/ -db app.db

# Map a program's scope, capped and paced
azhaq run -scope hackerone -program security -db h1.db -max-requests 5000 -rate 5

# Names only: nothing is sent to the targets
azhaq run -domain example.com -passive -json > map.jsonl

# Sign in with Chrome first, then map as that user
azhaq run -url https://app.example.com/ -browser -login https://app.example.com/login -login-user me@x.test -login-pass '…'
```

## What it does

1. Takes your seeds: a URL, a domain, a list, a program's scope, an AS number, an address range, or a seeds file.
2. Resolves names, probes web services, crawls pages and scripts, and reads API descriptions.
3. Follows what it finds in waves, as far as `-depth` allows. A script a page loads is part of that page, not a wave: the scripts of a page at the last wave are requested and read too, and only links to further pages count against `-depth`. `-permute` still varies the names `-dns-brute` found, whatever `-depth` is: DNS answered them, and a variation asks DNS only. A name found past `-depth` and not resolved is not varied, and a note says how many. `-graphql` likewise reads the schema of a GraphQL endpoint (`/graphql`, `/graphiql`, `/api/graphql` and the other usual paths) found at the last wave, as by a script that names it: `-depth` limits the pages followed, not the technique asked of an endpoint found. Without `-graphql` it stays a `hint`.
4. Guesses names under a domain target and tries every name found as a virtual host ([Names and virtual hosts](#names-and-virtual-hosts)).
5. Asks each web service for the built-in paths unless `-no-paths` says not to ([Path checks](#path-checks-stop-at-their-answer)).
6. Requests every GET URL it finds in scope, except the GETs whose own name declares a state change, which are held back ([State-changing requests](../CONCEPTS.md#state-changing-requests)). A GET can change data or end a session under any other name, and azhaq asks it: every other URL in a link, a script, an API description or a GET form is requested (a GET form is filled with neutral values with `-fill-forms`). A write, a request with a method other than GET, HEAD or OPTIONS, goes only with its flag. `-deny-path REGEX` keeps any path out (it gets the coverage `skipped`). See [what azhaq sends](../CONCEPTS.md#what-azhaq-sends-and-what-it-cannot-know).
7. Sends nothing to a host outside the scope, Chrome's requests included. `-passive` sends nothing to the targets at all. A flag that asks the targets something is a usage error with `-passive`, naming both flags, as under `-probe`: nothing is sent and no Chrome starts. They are `-screenshots`, `-browser`, `-probe`, `-fill-forms`, `-submit-forms`, `-path-climb`, `-known-files`, `-paths`, `-dirs`, `-params`, `-ports` (but `-ports none`), `-ports-on`, `-ports-udp` (but `-ports-udp none`), `-login`, `-graphql`, `-verify`, `-verify-logins` and `-advisories-confirm`. `-sources none` asks no third party at all: no subdomain source, archive, RDAP, RIPEstat or search engine. Only the resolvers and the targets get requests, and `azhaq plan` says so. `-urls-sources`, `-urls-archive` and `-asn` ask a third party, so with `-sources none` they are a usage error.
   A range (`-cidr`) or an AS asks the reverse name (PTR) of each address that answers. Without `-resolvers`, that of a loopback, private (RFC 1918), shared (`100.64.0.0/10`), link-local or unique-local address is not sent to the default public resolvers: the system's resolver is asked instead, and the summary says `N reverse lookups (…) of loopback, private or link-local addresses were kept off the default public resolvers … and asked of the system's resolver instead: it answered M`. With `-resolvers`, the resolver you name is asked. `azhaq plan` names the resolvers the run asks and says that reverse names are among the queries.
   Without `-resolvers`, a name in a zone the root zone does not delegate (`.internal`, `.lan`, `.corp`) or under `home.arpa`, a guessed one included, is not sent to the default public resolvers: the system's resolver is asked for its addresses instead, and the summary says `N names (…) are a single label or in a zone no public resolver can answer … asked of the system's resolver instead: it answered M`. With `-resolvers`, the resolver you name is asked.
   Chrome's sign-in (`-login`) resolves names through the `-resolvers`, which are in force before it starts. A sign-in that fails names the connection the guard could not open, and with no password field on the page it says what Chrome showed: the final URL, its status, title and size, and its inputs.
   The page the sign-in ended on is the first check: when Chrome got a 2xx for it and the run's own request for it, with the session, is a 401 or a redirect to the sign-in page, the session ended at once, and the run signs in again; with no room in `-max-requests` for that, or a sign-in that fails, it stops with the session failure (exit 3) and sends no more requests, never going on as an anonymous run ([Sessions](../CONCEPTS.md#sessions)).
   A session given with `-cookie` or `-header` that no page shows live, where a target answers it as it answers a visitor with a 401 or a redirect to a page whose form takes a password, does not hold: the run stops with the session failure (exit 3) before any other request.
   A session given with `-cookie` or `-header` on a site whose start page answers alike with and without it is watched by the pages that answered 200 with the session: one that later answers a 401, a 403 or a redirect to a page whose form takes a password is the end of the session, and the run stops with the session failure (exit 3) within a few requests of it. A page that always answered so, never 200 with the session, is not ([Sessions](../CONCEPTS.md#sessions)).
   A signed-in run checks its session as it goes: every 50 requests (`-session-every N` sets the number; 1 checks before every request), when 10 s have passed since the last good check and a request is about to go out, at the start of each stage that sends many requests (the path sweep, `-dirs`, `-params`, the page loads of `-screenshots` and `-browser`), at the end, and after an answer that looks like the end of the session. A check that holds is one request, the check page asked with the session, counted as a request of the run. A check that holds is not the last word when an answer redirected to the sign-in page or was a 401: the pages that answered 200 with the session are asked again, and one that now turns the session away becomes the check (here only a 401 or a redirect to the sign-in page counts, not a 403; a page that declares a state change is never kept ([State-changing requests](../CONCEPTS.md#state-changing-requests)); an answer is asked about once, and a kind of answer the first 3 times and then each time its count doubles), so the run signs in again or stops with the session failure. A row's `proof` ends in `auth=cookie` only when the session was accepted for that answer: a 401 or a redirect to the sign-in page, at any hop, says `auth=refused` instead, whatever Cookie header was sent. A session that ends with no such answer is noticed at the next check: within `-session-every` requests or 10 s, whichever comes first, or at the start of the next stage; the failure counts the GETs asked since the last good check, the GET whose answer first looked like the end included ([Sessions](../CONCEPTS.md#sessions)).
8. Prints the ranked map when it ends and the summary on stderr.

`-probe` turns off every collector but DNS and HTTP: the crawl, scripts, path checks, TLS and the third-party sources, at depth 1. A flag that asks for a collector by name still runs it: `-dirs`, `-params`, `-ports`, `-ports-udp`, `-screenshots`, `-browser`, `-dns-brute`, `-permute` and `-graphql`. A flag that only a collector `-probe` turns off reads (`-fill-forms`, `-submit-forms`, `-path-climb`, `-known-files`) is a usage error that names both, never a flag that is dropped.

`-url`, `-domain`, `-cidr` and `-asn` repeat, and each value is a seed. `-url` also takes a comma list, as `-u` does in `crawl`, `probe`, `dirs`, `params` and `shots`: a comma ends a URL only where `http://` or `https://` follows, so `-url "http://a/x,http://b/y"` is two URLs and a comma in a path or query (`/?a=1,2`) stays in its URL. A piece that is no URL (a bare host, `host:port` or address) splits at every comma. `-list`, `-in` and `-org` take one value: a second, different one is a usage error (exit 2), never the last one kept silently. The same holds for `-l` and `-dL` of the commands that read targets from a file.

[What azhaq sends](../CONCEPTS.md#what-azhaq-sends) lists every request by kind. `azhaq plan` prints what a run would do and send before anything goes out.

## Output

The map has one row per entity, best first: the target's own pages and APIs, then what they led to. The summary goes to stderr.

- Plain: one row per line, with forms and parameters indented below ([The text map](#the-text-map)).
- Before the first request, stderr names the fence: one `scope: …` line for each `-allow`, `-deny` and `-deny-path` rule, or `no -allow: the targets given are the scope`; not with `-quiet` or `-json`. The lines are `plan`'s ([The scope](plan.md#the-scope)).
- `-json`: one JSON object per row, and the summary as one JSON object on stderr.
- `-quiet`: no map and no progress lines, only the summary.
- `-o FILE`: also writes the rows to FILE, as they are printed (JSON lines with `-json`, the text map without), replacing it, as `crawl`, `probe` and `ports` do. The file is made before anything is sent, so a path that cannot be written fails at once with exit 1, and a directory is a usage error. With `-quiet` nothing is printed and the file still gets the rows. The summary lists the file under `wrote`.
- `-stream`: also prints each name, address, URL and open port as it is found, and each listener as it is named and each proof as it answers, before the map ([Streaming found lines](#streaming-found-lines)). To read a run that is still going, see [Reading a run that is still going](#reading-a-run-that-is-still-going).

```json
{"type":"URL","key":"http://127.0.0.1:3001/api/Users","scope":"target","coverage":"visited","role":"auth",
 "status":401,"title":"UnauthorizedError: No Authorization header was found","methods":["GET","POST"],
 "params":["email","password"],"proof":"status=401 …","first_seen":"2026-10-26T14:23:40Z"}
{"type":"URL","key":"http://127.0.0.1:3001/rest/2fa/verify","scope":"target","coverage":"hint","role":"api",
 "methods":["POST"],"body":["tmpToken","totpToken"],"ops":[{"method":"POST","body":["tmpToken","totpToken"],"source":"js-call"}],
 "found_in":[{"script":"http://127.0.0.1:3001/main.js","line":6472,"col":88,
              "snippet":"this.http.post(`${F$.hostServer}/rest/2fa/verify`,{tmpToken:localStorage.getItem(`totp_tmp_token`),totpToken:t})"}]}
{"type":"URL","key":"http://127.0.0.1:3001/#/administration","scope":"target","coverage":"hint","role":"client-route",
 "guard":"canActivate","proof":"guard=canActivate","found_in":[{"script":"http://127.0.0.1:3001/main.js","line":6622,"col":727,
 "snippet":"…AboutComponent});var pN=[{path:`administration`,component:Su,canActivate:[cs]},{path:`accounting`,"}]}
{"type":"URL","key":"ws://127.0.0.1:3001/socket.io","scope":"target","coverage":"hint","role":"websocket","protocol":"socket.io"}
```

| Field | Meaning |
| --- | --- |
| `type` | `URL`, `Hostname`, `Domain`, `IPAddress`, `Port`, `Organization`, … |
| `key` | The URL, name or address. For a port, `address:port/tcp` (`/udp`): one row for each endpoint, however many names point to the address. For a folded page, its `{n}` template. |
| `scope` | `target`: what you asked about. `fanout`: found on the way (other hosts, CNAME targets). |
| `coverage` (URLs) | What azhaq did with the URL: `visited`, `catchall`, `error`, `gone`, `hint`, `skipped` or `capped`. See [Coverage](#coverage). |
| `evidence` (URLs) | How azhaq knows the row: the strongest level of its sources, from `answered` to `given`. See [Evidence](#evidence). |
| `evidence_from` | The collectors behind the evidence, sorted. |
| `answer` (URLs) | Set when the status says less than it looks, such as `500 without input`, or `the answer of /api/<random> too: this prefix's catch-all` (with `prefix_catchall`, the control's URL). See [Evidence](#evidence). |
| `role` (URLs) | What the URL is: `app` (a front page), `auth` (401), `forbidden` (403), `api`, `page`, `script`, `asset`, `sourcemap`, `manifest`, `client-route`, `websocket`. |
| `role` (names) | The status of a name: `live`, `sibling`, `unresolved`, `dead` or `wildcard`. [CONCEPTS](../CONCEPTS.md#names) defines them. |
| `names` (ports) | The names that point to the port's address, sorted; the row's key is the address. |
| `proof` | Why the row is as it is, in one line: `status=401 …`, `guard=canActivate`. A name's or address's `status` and `title` are one answer of a port the row lists in `open`, and `on :8008` names that port (`on https:8443` when the scheme is not the port's usual one): of a port its newest answer, of the ports the one with the lowest status class (a page before a redirect before an error), then the lowest port. A port that is not listed, or that nothing answered, gives no `status` or `title`. |
| `first_seen` | When the workspace first saw the entity. |
| `guard` | What a client route's router checks before it draws the view. See [Client routes](#client-routes). |
| `protocol`, `namespace` | `protocol` is `socket.io` for a socket.io endpoint; `namespace` is its namespace, when the app names one. See [WebSockets](#websockets). |
| `service`, `product`, `version` | A port's row (`-ports`, `-ports-udp`): what answered on it, as `azhaq ports` prints it. `role` is `service`; `state` is `open` or `open\|filtered` (a UDP port that neither answered nor was refused); `proof` repeats it with `extrainfo`, `tls` and the title or banner when no product was named, and ends with `likely honeypot: NAME` on a port a [honeypot signature](ports.md#honeypots) matched. |
| `status`, `title` | The URL's own answer: the first hop of a redirect. See [Redirects](#redirects). |
| `methods`, `params` | From API descriptions and call sites in scripts. See [Methods and parameters](#methods-and-parameters). |
| `ops` | Each operation on the route: `method`, `query`, `path`, `header`, `body`, `body_type`, `auth`, `summary`, `operation_id`, `source`. See [Operations](#operations). |
| `body` | The body field names of all the route's operations, whatever described them. See [Operations](#operations). |
| `forms` | One object per form on the page: `method`, `action`, `enctype`, `fields`, `files`. See [Forms](#forms). |
| `found_in` | Up to three places where scripts name the route, calls first. See [found_in](#found_in). |
| `headers`, `body_excerpt`, `body_length`, `body_cut`, `body_url`, `asked_at` | Not in the printed row. The answer a web row kept, for `query -fields`, `show` and `export`. See [What a row keeps](#what-a-row-keeps-of-its-answer). |
| `watch` | Names worth trying first, by what each says it takes: `returnUrl (redirect)`, `url (url)`, `file (file)`, `cmd (command)`, `isAdmin (debug)`, `userId (id)`, `callback (callback)`. |
| `folded` | On a summary row of names in the text map: how many dead, wildcard or unresolved names it holds. `-all-rows` and `-json` print each name as a row of its own. A name that is a takeover candidate is always a row of its own. |
| `template`, `count`, `not_asked`, `capped` | A page that differs only by an ID is folded: its `{n}` template, how many URLs it holds, how many were not requested, and how many of those a limit kept from being asked (`coverage: capped`). See [Templates](#templates). |

## Summary and exit codes

The summary and the exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes). Four things are specific to `run`:

- The summary has `sources_complete`, as `subs` and `urls` do, for the subdomain sources and the archives together: see [the table](../OUTPUT.md#exit-codes) and [Exit 3](../OUTPUT.md#exit-3). A text line says which: `sources incomplete: wayback failed`.
- `-max-time` ends the whole run, the DNS brute force and the permutations included: it exits 4, `stopped` names the flag, what was answered is kept and `azhaq resume` asks the rest.
- The summary's `counts` are disjoint and add up to `stored`, the map rows in the database: `pages`, `api`, `auth`, `forbidden`, `catchall` (URLs that answered with the page every unknown path gets), `skipped` (URLs named and not asked: a `-deny-path` rule, a GET held back as a state change ([State-changing requests](../CONCEPTS.md#state-changing-requests)), or a catch-all origin, see [Catch-all origins](#catch-all-origins)), `client routes`, `websockets`, `scripts`, `assets`, `source maps` and `manifests` for URLs, `hostnames`, `dead hostnames` and `wildcard hostnames` for names, `ports`, and `open|filtered ports` for the UDP ports that neither answered nor were refused, never counted as open. `results` is smaller than `stored` by the rows folded into templated rows, dead or wildcard name rows and, in the text view, the lines of the [folded classes](#folded-rows), and the text summary says how many. Each key is a `query` filter: see [run counts](../OUTPUT.md#run-counts). A port is one row for each host, port and protocol, however many scans listed it.
- Under `-max-requests`, a port sweep leaves the requests that mapping each web service it found open needs (about N per service, as `plan` says), so a budget smaller than the sweep still maps the services found; the summary's notes say how the budget went by stage (`request budget N, spent by stage: ports …`).
- `-max-requests` is shared by stage when it is smaller than what the pages and the whole sweep send. A quarter of the budget, and at least the page and the favicon of each web service, is held for the pages and links the answers lead to. The built-in sweep spends the rest in this order: the guesses of an API description, the other path checks, then the exposure and product checks. `plan` prints each stage's share. A budget that holds the whole sweep is not shared: each stage gets what it asks.
- An API description the sweep finds is handed on at once, so a capped run reads it with the requests held for the links, even when the sweep stops at its share.
- A cap that leaves 0 for a stage ends the run with exit 4, and `stopped` names the stage: `-max-requests 2 leaves 0 for the stages API description guesses, path checks and exposure and product checks`.
- When the sweep spends its share, `stopped` says so and names the stage it was in: `the sweep's share of the request budget (45 of 60) is spent, reached in the exposure and product checks stage`; `resume` asks the checks not sent.
- The summary's budget note says how each stage spent its share, after the spend by stage: `request budget 100, spent by stage: paths 75 requests; http 3 requests; shared by stage: sweep 75 of 75 (API description guesses 7, path checks 18, exposure and product checks 49, controls 1); pages and links 3 of the 25 held for them`.
- A target given with no port (a name or an address) is asked on 443, then 80, or on `-web-ports`. So is the name of a URL given with its own port, and a name found on the way. A name that answers is a web service like a URL given: it gets its crawl, its scripts and its path checks, each name on its own, even when several names share one address (virtual hosts). So does an address of a `-cidr` or `-asn` range that answers: the bare address is its own default site. A guess nothing listens on, refused, is a note (`no web service on 443 or 80`), not a failure, and so is a refused connection on 443 to read a name's certificate; a `-web-ports` port that refuses is one, and so is a URL given that refuses. A refused URL is one failed target: the other targets of the run are mapped as usual, and the exit code is 0 while another target answered, 3 when none did.
- A TLS service a port scan finds gets its certificate's facts in the `Port` row's stored scan (`certificate`, as [ports](ports.md#output) lists it), and `report -findings` lists a finding for a certificate that is expired, self-signed or not for the name asked. No request is sent for it: the facts are read from the handshake the scan made to name the service.
- An `https` URL's web row keeps the same facts of the certificate that its own answer's handshake showed (`certificate` in the stored `azhaq-http` row, not in the printed map), and the finding is the same: no request is sent for it. A row of a path check, of an answer served from a resumed workspace's earlier run, or of an `http://` URL has none.
- A port the scan found open that answers the HTTP stage with something other than HTTP (an FTP or SSH banner) is a service, not a failed target: it keeps its `Port` row and the run names it in a note (`open, but not a web service`). Its plain-HTTP request is its only one when the reply is not TLS either. A port the scan found open and did not name as HTTP that closes or resets at once on the request is an answer too, as `tcpwrapped` is in `ports`: no failure, the same note, exit 0. A timeout, a refused connect after the port was seen open, a TLS error, and a port named `http` or `https` that resets or closes without answering are still failures.
- It counts the path checks it skipped, as a note ([Path checks](#path-checks-stop-at-their-answer)).
- `cost` is what the run was estimated to send, stage by stage, beside what each stage sent (`sign-in`, `sources`, `names`, `web`, `ports`, `fuzz`, `shots`, `verify`, …, each with its collectors): the text summary has a `cost:` line for each stage. The estimate is `plan`'s ([The estimate](plan.md#the-estimate)) and `run` prints it on stderr before it sends when it is more than 1000 requests, connects and DNS queries together. The stages' `actual` add up to `requests` and `dns_queries`, and an `actual` says in `http_connections` how many of its requests opened an HTTP connection ([what it counts](../OUTPUT.md#the-summary)). A resumed run has no estimate, only what it sent.
- A run that finished, with no limit stopping it, ends its `next` with the wider passes it did not make that its flags and findings point to, each a command to copy with what it would send beyond this run, marked `next pass, not run`: after `-ports` with fewer than all 65535 ports, the rest of the range (`azhaq ports -host … -p full`: the ports not asked, the addresses scanned, the connects it would send, and the open ports found in the range asked; after a [default port scan](#default-port-scan), the addresses that answered have had every port, and the line counts the others). It is a line, never a request; see [Next in the summary](#next-in-the-summary).
- A run stopped by `-max-requests` says in `stopped` which stage the last request of the budget was sent by, which collector was refused first when that is another, and what each stage had sent; `resume` is the command that continues it.
- A request the HTTP client writes again on its own, because the pooled connection it used had been closed by the server, is a second request: it is a line of the ledger with its own `attempt`, and it counts in `-max-requests` and in the summary's `requests`. It is already sent when it is counted, so it is not refused, and a budget it spends refuses the next request. After the second such request to one origin (scheme, host and port) the run stops reusing connections to it and sends each later request on a connection of its own: [Connections and requests sent again](ledger.md#connections-and-requests-sent-again).
- A port scan that a limit stopped says what it left on the first line of the text summary (`stopped: 236432 ports of 256 addresses not asked; azhaq resume -db c.db asks them`) and in the top-level `not_asked` of the JSON summary: `{"addresses":256,"ports":236432,"resume":"azhaq resume -db c.db"}`. The ports are those the stopped rows say are left, and every port of an address of a block the scan never reached (an address the block lists as finished, one `-deny` kept out for example, is not one); `stopped` and `not_asked` read the same rows, so the ports `stopped` names are `not_asked.ports`; the connects sent and the ports not asked make up the scan, as the ledger shows. A stop by the request budget, the kill file, `-timeout` or an interrupt in the port stage ends with exit 4 and `complete: false`, and a resume asks only what is left: at most the connects that were in flight at the stop are sent again. An address the stop cut in the middle is counted in `addresses_scanned` and in `not_asked.addresses` too, and in `addresses_open` when a port of it is open, as the rows stored so far show, an address that answered pass 1 and was cut before its pass 2 included.
- A run with a [default port scan](#default-port-scan) that a limit stopped in a port pass says which in `stopped`, after the usual text: `pass 1 of 2` or `pass 2 of 2`, the addresses that had ports left and how many ports.

## Details

### Names and virtual hosts

A private or internal domain is known to no passive source, and the applications on a shared address are told apart by name only. `run` asks for both.

- **Guessed names.** With a domain target that `-allow` or `-scope` names, `run` asks `WORD.domain` for each of the 110000 words of its built-in list that can be a label (two cannot), most common first, at the run's resolvers (`-resolvers`). The list is SecLists' `subdomains-top1million-110000` (MIT), kept unchanged: the list a brute-force step is usually given. Its first 5000 words are the list earlier versions asked. Its source, commit and licence are in `internal/collectors/brutecol/words/NOTICE`. The wildcard handling is `subs -w`'s: a name that answers as the zone's wildcard does is not a name, and is counted apart.
- **`-dns-brute`.** `-dns-brute FILE` asks the words of FILE instead. `-dns-brute none` guesses nothing. `-dns-brute default` asks for the built-in list where no scope names the domain (the targets given are then the scope, as for the other active techniques). With `-passive` or `-probe`, or with no `-allow` or `-scope`, nothing is guessed unless the flag asks.
- **Virtual hosts.** Each name found in scope, by any means, is asked as the `Host` of each web service of the addresses in scope: one request for each name, address and port. The answer is compared with what the service answers a name that cannot exist (two random labels under the name's domain, asked once for each service and domain), as `ffuf -H "Host: FUZZ"` does with its calibration: the status, the redirect, and the size, words and lines of the body (the Host and the address taken out of it), or, when the pages of the made-up names differ in numbers only, the shape the pages share. A name whose answer differs is a web service of its own: it is mapped by name and crawled as the other web services are. A name that resolves to no address is connected to the address that answered. A name that resolves only to other addresses is recorded (a `vhost` observation) and not crawled.
- **Not doubled.** A name that resolves to the address and is asked there by name (on 443 and 80, on `-web-ports`, or on a port the run scans) is not asked again as a virtual host. The `Host` is the name, with the port when it is not the scheme's own, as a browser sends it.
- **Scope.** A `Host` outside the scope is never sent: the names tried come from the run's own findings and are held to it as a `Host` header is ([Hosts named in headers](../CONCEPTS.md#hosts-named-in-headers)). `-no-vhost` turns the virtual host requests off.
- **Limits.** The guesses and the requests are bounded by `-max-names`, `-max-requests`, `-max-time` and `-rate`. `azhaq plan` shows the DNS queries of the guesses (the words of the list or file), and says what the virtual host requests are: the names and services are known only as the run finds them, so they are not counted before it.

### The text map

- Rows are the JSON rows, one per line, best first. Forms and parameters are indented below the row.
- A GraphQL endpoint's operations are listed by their signatures: the first 50. The rest are in `-json` and the exports.
- A row that is not `answered` ends with its evidence: `[browser]`, `[described]`, `[called]`, `[linked]`, `[archived]`, `[guessed]` or `[given]`.
- A row that has an `answer` shows `500 without input` after its proof.

### Folded rows

The text map lists the rows that answer for themselves and counts the others in one line of their class each. A row folds only for what the run's own requests measured; no name decides it:

| Class | The rows | The line says |
| --- | --- | --- |
| `catchall` | URLs whose answer is the very page the origin gives a path that cannot exist (`catchall` rows, with the page equal byte for byte once the requested path is taken out of both; a page that only has its shape, title, size and lines, may be a route of its own and stays listed), and the URLs not asked because the origin had answered other paths so; and a path `-dirs` found in a directory that answers every unknown name alike: its answer is the control `-dirs` asked in that directory byte for byte ([dirs](dirs.md#a-catch-all-inside-a-directory)), 403 and 404 answers too. A path whose answer, an error page or a redirect, names itself and is the answer of a control asked under it (`/api/<random>` for `/api`) is not folded: its row is listed with the label `the answer of /api/<random> too: this prefix's catch-all` as its `answer`, and the summary counts such rows ([dirs](dirs.md#an-error-page-that-names-its-path)). | The origin, how many URLs, and the control: the request for a path that cannot exist and its answer (`GET /xq3 → 200 text/html, 3748 bytes, "OWASP Juice Shop"`). One line for each origin. |
| `not-found` | URLs the server answered with 404 or 410, and routes only scripts name whose GET got one. | How many, and the templates they fall into (`/api/Feedbacks/{n} ×12`), the five largest. |
| `beyond-depth` | Images, fonts, media, source maps and manifests a page holds that no request asked for (past `-depth`, a limit, or fetched by no step). What a page loads as a picture, font, sound or video (`img`, `source`, `video`, `audio`, `track`, a `srcset`, a `poster`, a stylesheet's `url()`) is one of these whatever the file is called, and is not asked, so `/m/clip.mov` and `/_next/image?url=…&w=640` fold with the `.png` files. A URL a link, a script or an archive also names stays listed. | How many. |
| `answered-asset` | Scripts, stylesheets, images, fonts, media, source maps and manifests that a request asked and that answered with a 2xx or a 3xx. An asset a finding is about stays a row. The text map only: `-json` lists these rows with their `role` and no `fold`, and its summary has no entry for them. | How many, and how many of each kind (`200 assets that answered: 120 scripts, 80 styles`). |
| `unrequested` | Hints only scripts name, with no call, method, form, description or page link, that nothing requested. | How many. |
| `silent-udp` | The UDP ports of an address (`-ports-udp`) that answered none of the datagrams asked: `open\|filtered` port rows. Only a port that answered is a row, as in [ports](ports.md#udp-rows-and-lines). | The address and how many ports. One line for each address. |

A route a script calls with a method, a description lists, a page links or a request answered with anything else stays listed, as does every row under `-deny-path`: those are leads or the effect of a setting you chose. In the text map every URL row of role `app`, `api`, `auth` or `forbidden`, and every row a finding is about, comes before the first script, asset or templated row. Each line counts as one result, and `results + folded + left_out = stored` as before.

- `-all-rows` prints one line for each row, as `run` did. Every dead, wildcard and unresolved name is a line of its own. A takeover candidate is a line of its own in the default view too.
- `-json` prints every row, each folded one with its class as `fold`. The summary's `folds` has one entry for each line of the text view but the `answered-asset` one: `class`, `count`, and for a catch-all origin or a `silent-udp` address its `origin` and, for the catch-all, the `controls` it was compared with.
- Folded rows stay in the workspace: `query` lists them, `-all-rows` and `-json` print them.
- Parameter and body names worth trying first are on a `watch:` line under the row.
- A folded template shows its count: `(30 urls, 27 not asked)`.
- Client routes and websockets come after the server's routes of the same rank. Their proof is `guard=…`, `protocol=…` and `namespace=…`.
- `azhaq show URL` prints where scripts name a route, under `found in`, one place per line as `script:line:col  snippet`:

```
found in
  http://127.0.0.1:3001/main.js:6472:88  this.http.post(`${F$.hostServer}/rest/2fa/verify`,{tmpToken:localStorage.getItem(`totp_tmp_token`),totpToken:t})
```

### Reading a run that is still going

- `-stream` prints a `found` line as each listener is named and each proof answers, while the run goes.
- From a second shell, `azhaq hunt -db WORKSPACE` (or `azhaq query -db WORKSPACE`) reads the workspace a run is still writing, without holding the run up. [hunt](hunt.md#a-workspace-whose-run-is-still-going) says what the rows are.
- The progress line of the run, printed every 10 s on stderr, names the `hunt` command once its first listener is stored. With `-json` the progress object has it as `hunt`.
- With `-permute` the progress line also counts the variation names asked against all those the names varied so far make (`75 of 2164 permutation names asked`); with `-json` the progress object has `permutation_names_asked` and `permutation_names`.

### Keeping the answers of `-params` names

`-params-od DIR` keeps, for each parameter `-params` reports, the request that showed it and the answer it got as a file in `DIR`, as `params -od` does: [params](params.md#keeping-the-answer-of-a-name) says what a file holds. The workspace row of the page names the files as `resultfile`.

### Keeping the answers of `-dirs` matches

`-dirs-od DIR` keeps the request and the answer of each path `-dirs` finds as a file in `DIR`, as `dirs -od` and `fuzz -od` do: [dirs](dirs.md#keeping-the-answer-of-a-match) says what a file holds and how it is cut. The row of the path in the workspace names its file as `resultfile`.

### Streaming found lines

- With `-stream`, `run` prints each URL, name that resolves, address and open port as it is found. They come before the map.
- One line for each key the map has a row for: a URL found by the crawl and answered later, or the front page found twice, prints once, as the first way it was found (its status is in the map). The address of an IP host is a row and a line too (`found  address 127.0.0.1`).
- An open port is a line of its own, under its row's key: `address:port/protocol`, printed once, when a scan reports the port (`found  port    127.0.0.1:3001/tcp  open http`). A later scan that lists the same port does not print it again.
- Not streamed as they are found: names that do not resolve. They are lines at the end, before the map, for each name the map has a row for: with `-all-rows` or `-json` every such name, in the text map the summary row's name and each takeover candidate. So is the domain's own row. Every row the map prints has its line.
- A page the map folds into a templated row (`/redirect?to={v}`, from 2 URLs on) is streamed as that row: one line, under the template key, none for its members. These lines are held until the run ends, because which URLs fold is known only then, and they print just before the map (`found  answer http://app/redirect?to={v}  [200]`), with the status and title of the map row. A templated page found once is no fold and prints under its own URL, at the end too. The keys of the lines are the keys of the map's rows.
- An answer line looks like `found  answer http://app/openapi.json  [200]`. An answer that is the page every unknown path gets ends with `(catch-all: the page any unknown path gets)`.
- A listener is named as soon as its row is stored: `found  identified 127.0.0.1:2222  OpenSSH 8.2p1 (named)` is the product, the version (`, no version seen` when a stage named the product and nothing named its version) and the label `report -findings` gives the row. A read that showed something on a listener (`-verify`) is a `finding` line as soon as its answer is stored: `found  finding 127.0.0.1:6379  Redis 7.2.0 unauthenticated-read (observed)`. These lines are the rows `azhaq hunt` lists for the listeners (one for each listener and product, and one for each finding), made by the same rule from the rows the workspace holds, so a line is only printed for what `hunt -db PATH` lists at that moment. They are read from the workspace, not on every row, and the last read is made when the run ends, so every line is before the map.
- Once each: a listener is printed again only when what is stored of it differs from every line printed: a later read that states a more specific version (`Redis 7` and then `Redis 7.2.0`), or a label that says more after a read of the advisory (`version-read` after `version-only`), prints a new line. The same row stored again prints nothing. A listener a later read shows something on keeps its `identified` line (a line is not taken back), and `hunt` lists only the `finding` row for it. The advisory match is stored after the tasks end, so an `identified` line printed while the run goes carries no `advisory_id`, and the row `hunt` lists at the end may: the line is the row as it stood, and says nothing that was not stored.
- A `finding` line is only for a listener a read showed something on. What the path checks show on a route, a secret or a takeover is a row of `hunt` and `report -findings` and is not streamed.
- With `-json`, each is an object with `"type":"found"` and these fields:

| Field | Meaning |
| --- | --- |
| `kind` | `name`, `url`, `answer`, `address`, `port`, `identified` or `finding`. |
| `key` | The name, the URL, the address, or `address:port/protocol` of a port: the key of the map row. |
| `collector` | The collector that found it. |
| `status`, `title` | For an answer. |
| `catchall` | For an answer: `true` when it is the page every unknown path gets. |
| `ip`, `host`, `port`, `protocol`, `state`, `service` | For a port: the address, the name it was scanned under (empty for an address given as such), the port number, `tcp` or `udp`, `open` (UDP also `open\|filtered`) and the service when one was named. |
| `key` (`host:port`), `score`, `reasons`, `next`, `tier`, `proof`, `host`, `port`, `what`, `product`, `version`, `source`, `advisory_id`, `advisory_url`, `advisories`, `label`, `severity`, `kev`, `cvss`, `evidence`, `command`, `also_named`, `detected_by` | For `identified` and `finding`: the fields of the row in `azhaq hunt -json`, with the values the row has when it is printed. `rank` is not there (it exists only once every row of the workspace is ordered), and `type` and `kind` are the line's own (`identified` is `tier` `identification`). `collector` is the collector of the record the row is read from (`azhaq-ports`, `azhaq-http`, `azhaq-advisories`, `azhaq-verify`). |

### Coverage

[CONCEPTS](../CONCEPTS.md#coverage-what-azhaq-did-with-a-url) defines `visited`, `catchall`, `error`, `gone`, `hint`, `skipped` and `capped`. What follows is what is specific to `run`.

- `gone` is a URL found in an archive or a link that answered 404 or 410: it is not there now.
- A path a `-dirs` or `-paths` sweep asked is `visited` (or `gone`, or what its answer makes it) with the status the sweep read, even when `-depth` leaves no step for fetching it again. It is never `capped` for that.
- `hint` means found, in a script, an API description or an archive, but not requested. It also covers these cases:
  - An archive's static assets, such as images and fonts, are never requested, whatever hides their extension.
  - A route that scripts call only with POST or PUT.
  - A route that only a page in Chrome writes to. A GET that answers 404 or the catch-all page says nothing about such a route, and it stays `hint`; a GET that answers 405 makes it `visited`, with the 405.
  - A route named only in scripts, with no GET call among them, while a GET answers 404. Its `proof` says `GET answers 404; found only in scripts, method unknown`.
- `skipped` means found by a link, a script's call, an API description or an archive, and not requested because a `-deny-path` rule of yours keeps its path out, because it is a GET held back as a state change ([State-changing requests](../CONCEPTS.md#state-changing-requests)), or because its origin answers every path alike: see [Catch-all origins](#catch-all-origins).
  - The row's `skipped` field and the summary say which rule: `-deny-path ^/admin/`.
  - Nothing else makes a row `skipped`. A URL on a host `-allow` lists with another port only has no row: the summary's `skipped` names it, with the reason `outside the scope: -allow lists this host with another port only`. With no `-allow` and no `-scope`, a URL on another port of a host a `-url` names with its port is left out the same way, with the reason `outside the scope: the targets name this host with another port only`. A held word of a wordlist is a `skipped` row of its own URL with the word and the flag that sends it. The summary's `skipped` lists the same rows, and with `-dirs-depth 2` each directory found asks the list again and has its own.
- `error` is also an answer that began and was cut: the server sent its status and headers and closed before the body was whole. The failure says `closed after 234 of 4096 bytes (HTTP 200, text/html)`, is `retryable` and exits 3 as any failure does, and the row keeps the status (`status=200`); `azhaq show` has the headers and the bytes that came, marked `cut`. Cut at the same length a second time (a `-retry`, or `resume -retry-failed`), it says `cut at 234 of 4096 bytes, twice (HTTP 200, text/html)` and is `repeatable`, not `retryable`: `-retry-failed` does not ask it again, and the summary's `repeatable` counts it apart. A cut at a different length each time stays `retryable`.
- `capped` means left when a limit was hit, or when its origin stopped answering.
  - An origin has stopped answering after 5 connects or timeouts in a row with no answer between them.
  - The rest of that origin's work is left for `azhaq resume`. It is listed under `skipped` as `ORIGIN stopped answering after 5 timeouts`, and `stopped` names the origin.
  - A request that timed out or was reset by a host that had answered before is asked once more by default (`-retry 1`; `-retry 0` turns it off, `-retry N` asks N more times). One late answer no longer drops its URL; a second failure is the failure, as with `-retry 0`. A host that never answered is not asked again, so a dead host costs one attempt a request, not two. A request that may change data (a method other than GET, HEAD, OPTIONS) is asked again only when you give `-retry` yourself, so the default never repeats a write. `run`, `crawl`, `plan` and `quickstart` have this default; `probe`, `dirs`, `shots`, `params`, `ports`, `subs` and `urls` keep their own (`probe -retries` is 0) and ask once.
  - The 5 in a row count requests that failed after their retries: a request that timed out and was answered on the second try counts as an answer and starts the count over, and a request whose two attempts both timed out counts once. The ledger lists the second attempt with `attempt` 2, and the summary's cost line and `requests_by_purpose` count it as a request.
- A version prefix alone that only a script's strings name (`/v3`) is left out of the map when it answers 404 or the catch-all page.

### Catch-all origins

An origin that answers every path with the same page (a single-page app's shell) says nothing about a route by a 200. `run` tells the page from a real one by a control request for a path that cannot exist, in the same directory.

- Once 3 of a directory's script-named paths have answered with that page, before 3 of them answered anything else, `run` stops asking the directory's other script-named paths, when the control of the directory (the answer for a path that cannot exist there) is that page too. 3 is the number the summary's note has always used. The directory's own paths decide: one nothing was asked in is no exception azhaq knows of, so its first path is asked alone, and that asks the control; its paths then go one at a time until it is decided, so a loaded machine sends the same requests as an idle one. A directory whose control is another answer (an API that answers JSON, an error page, a folder of real pages), or whose own paths answer for themselves, is asked whole: an API whose unknown paths answer the app's shell is asked, route by route, for the routes answer something else. Beyond the 24 directories an origin gets a control for, the nearest directory above stands for the control, as in the catch-all check; the directory's own paths still decide. Nothing is decided by a path's name.
- The links of a page, the root, the scripts the run loaded to read and everything you give are always asked. Paths lent to workers (`-serve`) are asked too: the rule needs the answers in one process.
- A resumed run goes on from what the stopped run had learned, kept with its answers: it holds what the first held, and does not ask again the paths the first had settled.
- Their rows stay in the map with coverage `skipped`. The summary names how many and the origin (`http://app: 600 URLs that scripts name were not asked, because it had answered paths with the one page every unknown path gets`), the `skipped` list has one line for the origin, and `counts` has `skipped` for them (and `catchall` for the answers), each row counted once.
- `-catchall-after N` sets the number (0 asks every path). `crawl` asks every path, as katana does, and keeps the catch-all answers as rows of coverage `catchall`, which its default list folds into a line.
- A held path that is a real page of its own in a directory the catch-all covers would have answered a different page: this is an inference from the controls, not a request. Ask it with `-catchall-after 0`, or by hand.
- The text view counts the catch-all rows in one line, with the control ([Folded rows](#folded-rows)); `-all-rows` lists them. `-no-catchall` leaves the rows that answered with the catch-all page, and those not asked for that reason, out of the rows printed and out of `results`. `stored` and `counts` still hold them, and `left_out` says how many, so what `run` prints is what `results` counts: `results + folded + left_out = stored`.

### Evidence

- [CONCEPTS](../CONCEPTS.md#evidence-how-azhaq-knows-a-url) defines the levels, `evidence_from` and `answer`. It also lists where evidence shows: `query`, the text map and the exports.
- `azhaq query -fields key,evidence,evidence_from` shows the level. `azhaq query -evidence answered,described` keeps the rows with those levels.
- `answer` is `500 without input` for a 5xx that azhaq's plain request got from a route that takes names, in the query or the body. The request sent none of them.

### What a row keeps of its answer

- Every web row that a request answered keeps three things of that answer in the workspace: its response headers, the first 1024 bytes of its body and the time it was asked. No flag turns this on.
- Only the response's headers are kept. What the run sent, such as `-cookie`, `-header` and `Authorization`, is never stored.
- A `Set-Cookie` header keeps its name and flags and shows `[kept out]` for the value.
- `body_excerpt` is the bytes as they came. `body_length` is the size of the whole body, and `body_cut` is `true` when the body is longer than the excerpt.
- A row holds the answer of its own URL. After a followed redirect the headers, `body_excerpt`, `body_length` and `body_cut` are those of the first answer, the one `status` is of (an empty body for a bare 302), not of the page the chain ended on: that page is a row of its own, with its own answer. The rules that read a body (a stack trace, SQL error text, a debug page, an exposed file's head) read the row's own body, so a redirect is not given what its target sent. `-sr` writes the same answers: the redirect's file holds the redirect, the target's file the target. A workspace made before 0.28 kept the end's body under the first URL and named it in `body_url`; a row made now has no `body_url`.
- The printed map, in text and with `-json`, does not carry them. They are the fields `headers`, `body_excerpt`, `body_length`, `body_cut`, `body_url` and `asked_at`: `azhaq query -fields key,headers,body_excerpt` prints them, `azhaq show` prints them for one row, and `azhaq export -format jsonl` carries them, and the HTML report shows the headers.
- A row costs about 1.5 KB of the workspace: 1 KB of body, written as base64, and its headers. A page of 23 KB costs the same as one of 1 KB.
- `-sr` still writes every answer whole, to files: see [the flags](#flags).
- A workspace made before this was kept, a row that stands for several URLs and a route no request answered have none of these fields.
- `azhaq diff` leaves them out: two runs of an unchanged site do not differ by a date or a nonce in a header.

### Roles of a URL

- `manifest` is a bundler's build manifest: Vite's `.vite/manifest.json`, Create React App's `asset-manifest.json`, Angular's `ngsw.json`, Nuxt's build meta.
- `client-route` and `websocket` are below.

### Client routes

A client route is a view that a single-page app's router draws.

- It is read from the app's route table: Angular's `RouterModule`, React Router's `<Route>` and `createBrowserRouter`, or Vue Router.
- Its key is `http://host/#/administration` for an app that routes by the hash, else its path, `http://host/admin`.
- Parameters are written `{name}`. Nested routes are joined to their parents'.
- A view after the hash is never requested: the server answers every one with the app's shell.
- A view in the path is asked for once with a GET, as the server may answer it itself.
  - A sign-in's 401 makes the row `auth`. A page the server renders makes it `page`. The guard stays on the row and in its `proof`.
  - A view the shell answers stays `client-route`, with coverage `catchall`.
  - A template such as `/reports/{id}` is not requested.
- A string in a script that names a view is that view's, listed in its `found_in`, not a page of its own. A router link and `router.navigate(['/order-completion', id])` are examples.
- With `-browser`, Chrome opens a view in the path like any page the run found, once; it does not open a view after the hash.

`guard` is what the router checks before it draws the view. A parent's guard holds for its children.

- Angular: `canActivate`, `canMatch`, `canLoad` or `canActivateChild`, with the guard's name when the build keeps it, such as `canLoad AdminGuard`.
- Vue: `meta.requiresAuth`, or another meta key about sessions or roles, or `beforeEnter`.
- React: a wrapper such as `RequireAuth` or `PrivateRoute`.

### WebSockets

- A `websocket` row is an endpoint a script opens: `new WebSocket(…)`, `SockJS`, a `ws://` or `wss://` URL, or a socket.io client's `io(url, {path})`.
- Its key is `ws://` or `wss://`: the page's scheme when the script builds the URL from `location.host`.
- It is never requested.
- `protocol` is `socket.io` for a socket.io endpoint. `namespace` (`/chat`) is given when the app's call names one.
- When the app's call cannot be read, the library's default path, `/socket.io`, stands.
- Third parties' sockets, such as chat widgets and analytics, are left out.

### Operations

- `ops` has an entry for each operation on the route. `auth` means the description asks for credentials. `body` lists field names.
- `source` is `js-call`, `openapi`, `graphql` or `browser`. `browser` is a write that a page in Chrome sent or was refused. It carries the names its query and body held, never their values.
- The route's `body` is the body field names of all its operations, whatever described them:
  - a script's call;
  - an API description, served or found;
  - a GraphQL schema, as argument names;
  - a request taken in from katana.
- A GraphQL endpoint whose schema was read with `-graphql` has one op per query, mutation and subscription:
  - `method` is `POST`.
  - `summary` is its signature: `mutation login(username: String, password: String): Login`.
  - `operation_id` is the field name, `body` the argument names, and `source` is `graphql`.

### Redirects

- `status` and `title` are the URL's own answer: the first hop of a redirect.
- Without a scope, a redirect is followed only within the site: the same registrable domain or address. With a scope, it is followed only inside it.
- Chrome is held to the same rule for everything a page asks for.

### Methods and parameters

- `methods` and `params` come from API descriptions and call sites in scripts.
- `params` also holds the names in the URL's own query string.
- The query names of the links on a page are on the links' rows, not the page's.

### Forms

- Each form is `{"method","action","enctype","fields","files"}`.
- A form whose action is empty or `#` submits to the page itself. Its `action` is the page's URL with its query.
- `enctype` is a POST form's encoding: `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain`.
- `files` are the fields that are file inputs.
- A GET form is a request like a link: with `-fill-forms` its action is asked once with neutral values, unless its own path declares a state change ([State-changing requests](../CONCEPTS.md#state-changing-requests)). `-deny-path` keeps its action out. A POST form is not sent without `-submit-forms`.

### found_in

- It lists where scripts name the route: up to three places, calls first.
- For a route on another host than the page whose script named it, it lists the script on that host. `show` links the route to that script too.
- Each place has:
  - `script`: its URL. For a script inside the page, the page's URL, with `inline` true and the page's line numbers.
  - `line` and `col`: in bytes, from 1.
  - `snippet`: up to 120 bytes, the call as written or the string with the code around it.
  - `source`: the original file, when the route was read from a source map's sources. `line` and `col` are then that file's.
- Credentials in a snippet read `[redacted]`: JSON Web Tokens, bearer tokens, secrets set to a literal or in a query string, and long keys.

### Templates

- Pages that differ only by an ID are folded: `/product?id={n}`.
- `count` is the number of URLs folded. `not_asked` is how many of them were found and not requested. `capped` is how many of those a limit (`-depth`, a budget) kept from being asked. The row's own `coverage` is that of its first URL, so `azhaq query -coverage capped` also returns a templated row that holds a capped URL.
- Pages of one route that differ in which ID-like names they carry are one row: `/product?id={n}` and `/product?id={n}&store={n}`. Its `params` lists every name.
- A query value that names a page, such as `index.jsp?content=about.htm` or `view=grid`, is not an ID. Each is a page of its own.
- Every URL of a template is requested, as `crawl` and katana do. `-per-template N` limits it to N; the others are listed with `coverage: hint`.
- The others are listed with `coverage: hint`, as rows of their own in `crawl`, in text and `-json`.

### Strings that are not routes

- A string in a script that is only the start of a path, `"/rest/user/" + id`, is not a route.
- Nor is a base that calls are built on, such as `this.hostServer + "/rest/web3"`, whose calls are `/rest/web3/submitKey`.
- It has no row and is never requested. It is kept as a rejected string with the reason `the start of a path a script joins more to`. `crawl -rejected` lists it.
- A string with a query, `"/search?q=" + q`, names its route and stays.
- A `./name` that is a key of an object or a `case` label, as in a webpack module map (`{"./components/locale/zh_CN": 1}`), is a module id in the bundler's source tree, not a path of the app. It is never requested and is kept as a rejected string with the reason `a key of a module map or a case label`. A `./name` written as a value, `"./redirect?to="`, is still a route. A string that is only the key of an object whose value is a function (`{"/21U":function(t,e,n){…}}`, the module table of a bundle) is the same: never requested, rejected with that reason. A string that is also a call argument, a link or a part of a URL somewhere else in the script is kept.

### Where the requests go

- The summary splits `requests` by purpose, in `requests_by_purpose` and in a text line: `requests by purpose: description checks 42, path checks 19, pages 11, scripts 9, controls 6, assets 1`. The numbers add up to `requests` and to the ledger's lines to targets, and each line of the ledger names its `purpose`.
- A request a helper sends outside azhaq is in neither: a `roles` `-role-cmd` command's requests that skip its proxy variables. [`roles`](roles.md#roles-and-sessions) says which are held and listed.
- `controls` are the requests for a path that cannot exist, whose answers the others are compared with. `description checks` are the places an API description or a GraphQL endpoint is guessed at, and a description that is read. `path checks` are the built-in paths. `product checks` are the paths published detection templates ask, to name a product, and `exposure checks` are the paths of the [exposure pack](#exposure-checks). `crawl` has the same line.
- A page is asked once whichever way its URL is written when the standard says the spellings name one resource: the case of the scheme and host, the case of the hex digits of an escape, an escaped letter or digit (`/%61bout` for `/about`), the default port, an empty path and a fragment, which is never sent. A trailing slash, an empty query (`/about?`), the order of the parameters and a dot segment are other requests, and are sent. [`diff`](diff.md#which-urls-are-the-same) and `watch` count the spellings that differ by the order of the query names as one URL.

### Routes under a client's base

- A script that gives its HTTP client a base, `axios.create({baseURL: "/api/v2"})`, `axios.defaults.baseURL = ...` or a `baseURL`/`prefixUrl` set to a constant, sends its routes through that base. A route `/orders/list` it calls is `/api/v2/orders/list`, and that is the route's row and the URL asked.
- A base that is a query-string dispatcher, `baseURL: "server/index.php?s="`, keeps the route as its query: `/server/index.php?s=/item/list`. A base without a leading slash is the page's, as a browser resolves it.
- A base the page's inline script builds from its location, `window.Cfg = {server: location.protocol + '//' + location.host + location.pathname + '../server/index.php?s='}`, is worked out for the page's URL and used as a literal base is, as a client's `baseURL` or the start of a URL, `Cfg.server + "/api/x"`: on the page `/web/` the route is `/server/index.php?s=/api/x`, not `/api/x` at the root. Only `location` parts (`protocol`, `host`, `hostname`, `port`, `pathname`, `origin`) and string literals are worked out, a comment is not code, and anything else is no base.
- A helper that joins its parameter onto such a base and sends it, `o = Cfg.server + t` then `axios({url: o, method: m, data: e})`, is followed under the name the bundle stores it by (`Vue.prototype.request = f`): `this.request("/api/item/info", {item_id: 1})` is `/server/index.php?s=/api/item/info`, with the method the call or the helper's own default gives and the fields of the object the call sends. A URL a script only holds, `uploadUrl: Cfg.server + "/api/page/upload"`, is listed joined, as the other URLs the scripts name, and is requested like them.
- The row names the base it came from in `base`. A call joins the base given to the object it is made on: the name the base was bound to (`const client = axios.create({baseURL: "/api"})`, then `client.get("/users")` is `/api/users`), or a name given that one's value (`const c = client`, `axios.create(cfg)` of a config object `cfg = {baseURL: ...}`). A call on any other object, `api.get`, `getBackendSrv().get`, `this.http.get`, keeps its path as written, as does one whose receiver the script does not tell: Azhaq does not know which base such a client has. A path that already begins with the base's own path, `client.get("/api/admin/settings")` under `/api`, is taken as based and is not joined into `/api/api/admin/settings`. `fetch`, `XMLHttpRequest`, `$.ajax` and a call to an absolute URL take no base.
- The route as the script writes it is not a route of the site's root, and the base itself is not a route. Neither has a row or is requested; each is kept as a rejected string, `the start of a path a script joins more to` for the base and `a route a script's client asks under the base the script declares` for the route. A route the script also asks without any base, `fetch("/orders/list")`, stays a route at the root.

### What one page's scripts are read up to

Scripts are read up to `-max-scripts` a page, 256 by default: the `<script src>` of the page and the chunks, modules and manifests those name, each counted once. The routes the scripts of one page give (4096), the source maps read (8), the build manifests read (8) and the chunks one script's loader names (256) scale with it, never under those numbers: `-max-scripts 512` reads up to 512 scripts, 8192 routes, 16 maps, 16 manifests and 512 chunks. A library build in a page's `<script src>` (`react-dom.development.js`, `jquery-3.7.1.min.js`) counts toward the limit too: it is requested, as every script a page loads is, and not read for routes. A source map a script names is a file the page holds; a map asked for by name next to a script that names none (`main.js.map`) is a guess, has its own limit per origin (10, scaled the same) and is not counted as left.

A page that holds more than a limit reads up to it, and the rest is left unread. It is not a failure and not a stop, as a `-depth` that leaves URLs is not: the run is `complete: true` with exit 0, and a note names the page, each limit that was hit and what it left: `the scripts of URL hold more than Azhaq reads from one page, so some were left unread: 44 scripts (limit 256), 12 routes (limit 4096) (-max-scripts raises the limit on scripts, and the routes, source maps and manifests with it)`. `-fail-on-capped` makes it a stop: exit 4, `complete: false`, and `stopped` says `-max-scripts 256 reached on 1 page, left unread: 44 scripts (limit 256) (a larger -max-scripts reads them)`, after the `-depth` stop when that was reached too. The scripts left are not tasks to resume: run again with a larger `-max-scripts`. Limits inside the reader of one script are not set by `-max-scripts` and are not counted when they cut: 4000 calls, 500 client routes and 64 sockets of a script, 200 source file names listed for a map, 3 places listed for a route.

### Path checks stop at their answer

- The checks that guess where an API description sits are asked one at a time, likeliest first.
- The names include `openapi.json`, `swagger.json`, `api-docs` and `v3/api-docs`. The same names are asked again under each API base the run found, such as `/rest/` or `/v3/`.
- They stop at the first answer that is an OpenAPI or Swagger document with paths. A Swagger UI or ReDoc page that loads one counts too.
- Once an origin has served a description, here or through `azhaq-openapi`, its other locations are not asked. The summary counts them: `note: path checks: 28 skipped (an API description was already found)`.
- Whenever the plan lists the built-in path checks (`azhaq plan`: `built-in path checks on each web service (51 …)`), the summary's `path_checks` has a row for each web service: the checks `listed`, how many were `sent`, how many a request sent before had already `answered` (the favicon), and the `skipped` with the reason for each count. A limit that refused a check is the reason (`the request budget is spent`, `-host-guesses reached for this host`), and a service whose sweep left no record says so in a note. A host that answers every path the same way gets no hit from the sweep: the answers the wildcard guard drops are counted by reason in `dropped`, its requests in `controls` (at most 2 for a web service, sent only once an answer could be a hit), and a note names them. The product checks use the same guard: a template that matches the host's answer for a path that cannot exist (or the page of its root, or the path echoed back) names no product, and the detection is counted in `dropped` as `no product named: ` and the reason, with no request beyond the guard's own. A sweep the run listed that left no record, with no stop to explain it (`stopped` empty), is a failure: it names the service in `failed`, and the run is incomplete (`complete: false`, exit 3). A service with a URL among the work the run left (past `-depth`, over a cap) is not: its row says `azhaq resume` sweeps it. A URL some step asked on its own (a `-dirs` hit) is not among that work, so an origin whose only such URL it was gets no such row. The failure is `retryable`, and `azhaq resume -db FILE -retry-failed` asks that sweep again. See [OUTPUT](../OUTPUT.md#the-summary).
- Every other check is still asked: `robots.txt`, `login`, `admin`, `graphql`, `.git/HEAD` and more.
- A Swagger UI whose script holds the document (Juice Shop's `/api-docs/`) is read from the script. The names next to it are not guessed.
- A page that is byte for byte what the site root answers for a made-up path is a single-page app's shell. That makes it the catch-all answer of a directory whose own baseline was not asked, so that baseline is not requested. A directory with answers of its own is still asked.

### Product checks

- Each answer is also matched against published detection templates (nuclei-templates' technology and panel templates, MIT, compiled into azhaq; `internal/detect/SOURCE.md` names the release). A template for the page's path that matches names the product, with the version where the template extracts one, in the row's `detected` field.
- The favicon is matched against the templates for `/favicon.ico`, wherever the page's icon was found.
- A template's extractors give every value they find, as nuclei's do. The version is the first value shaped like one (`6.1.1`, not a copyright range such as `2005-2024`); when none is, the template names the product without a version.
- A template whose paths come from one list written in it (phpMyAdmin's `/phpmyadmin/`, `/phpma/` and more) is asked at every path of the list. A template whose list is a wordlist file, or that uses the list outside its paths, is not used.
- The sweep of each web service also asks the paths the templates ask, only to name the product. These product checks are not rows of the map: an answer that matches is a `detected` row of `azhaq-paths` about the service. The ledger's purpose for them is `product checks`, and `azhaq plan` counts them.
- A path whose name or query declares a state change (`install`, `start`, `logout`; [the words](../CONCEPTS.md#state-changing-requests)) is not a product check, and neither is the root with a query.
- A path check's answer the guard kept is read for a product by the rules a page of `azhaq-http` gets (its title, generator, realm, `X-Powered-By` header and technologies), with no request of its own, and a match is another `detected` row of that page. A path check's answer the guard dropped, or asked with a query, names none, and a page that only mentions a product in its text matches no rule. `hunt` and `report -findings` name the product from the page it was read from, unless the root page already names it.
- A site that answers every path with the same page is asked every product check all the same (each is a request and a ledger line); the process keeps one copy of the page.
- On such a site a product whose page is really there, at its path among the catch-all answers, is named all the same: no product check is left unasked because the site answers the application page to the others.
- A sweep keeps 25 of its checks in flight on a host, as nuclei keeps 25 templates asking (`-c`), beside the 10 of the run's other requests to it. A `-host-parallel` you give is one cap for the sweep and the other requests together. A sweep keeps 6 in flight, within the host's cap, when `-delay` asks for a pause before each request or a signed-in run's session is checked, so that few requests go out after a session ends.
- A product a template names is an identification in `hunt` and `report -findings`, named by `detection template`, and matched against the advisories when it has a version. A product named only by the hash of an icon is not an identification.
- A product that only the hash of an icon names (the favicon templates, or any template whose only evidence is a hash of the body) is a lead, not an identification: `favicon matches X`, or `favicon matches X or Y` when several products share the hash. It has no version and no advisory is matched to it. An icon is shared by every site built from the same template or framework, so its hash names no product by itself.
- The run asks once for each product an icon names, within `-max-requests`, `-rate` and the ledger (purpose `product checks`), the first read of a template written for that product, or for a part of it (Spring Boot's actuators), that is not a state change. The sweep does not send it again. An answer a template of the product matches makes the name an identification, named by `detection template`, with that read as its proof and the version the template read. Any other answer leaves it a lead, and the lead says what was asked and what status came back (`GET /users/sign_in answered 404 and no template of the product matched`). With `-no-paths`, or when no template names a read for the product, nothing is asked and the lead says so.
- A product an icon names that the page's title, generator, a header, its technologies or a template's match on a read also name stays an identification, as any other name.
- A front page whose `<title>` is the name of a product the shipped detection templates or advisory index know is named as that product, written as the page writes it, with the source `page title` and no version. The whole title may be the name (`Dockge`), or the one part of it that a separator (` - `, ` | `, ` :: `, ` — `, ` · ` or `: `) leaves (`Login - Dockge`).
- A title two different products answer to names none, a title of generic words (`Home`, `Login`, `Dashboard`) names none, a title that only starts with a name (`Dockge Dashboard`) names none, and a name of fewer than four characters is never read.
- A product a header, a technology, a generator tag or a detection template of the same page also names keeps that source: a name read from the title by the shipped data is the weakest source and only names a product nothing else named.
- The ten titles the port scan reads by a rule of their own (`Portainer`, `Apache Tomcat/9.0.1`) are read first, so a version such a rule reads stays; the title is read from the page the run already holds, no request is added, and `-no-tech` does not turn it off.
- A `Server` or `X-Powered-By` value names its own product, with all the words of its name: `Apache Traffic Server/9.1.0` is Apache Traffic Server, not `Server`. A template that reads a version out of one of these headers keeps it only when the value's product is the template's (the vendor prefix may be there or not: `Apache/2.4.49` and `Apache httpd 2.4.49` are the HTTP server). `Apache-Coyote/1.1`, `ApacheBench/2.3`, `Apache-HttpClient/4.5.13`, `Apache Tomcat/9.0.50` and `Apache Traffic Server/9.1.0` are not, so the `apache-detect` template names nothing for them, and no advisory of the HTTP server is matched to their version. Where the headers were the template's only evidence, it gives no hit; where its page evidence stands, the hit stays without that version.
- Under `-max-requests` the sweep may be larger than the budget. The path checks are asked first, so the map is complete before the product checks; each resume reads back the answers the stopped processes kept (not sent, not counted) and asks the rest, so the processes together send what one run sends. `resume` says `no task finished` only when it kept no new answer. Under a budget smaller than the sweep, the guesses of an API description are asked before the other path checks, and the sweep sends no more than its share of the budget.
- A root (`/`) that answers 200 with a body of at most 4096 bytes naming its own product and version, as an Elasticsearch or OpenSearch node's JSON (`version.number`) or an etcd `etcdserver` document does, names it as a technology of the row (`Elasticsearch:1.1.1`), read as the port scan reads the same answer. It is matched against the advisories like any technology that has a version. A page is not read for it, and `-no-tech` turns it off.
- `-no-tech` turns the matching, the product checks and the reading of a root page for the root-page patterns (see [hunt](hunt.md#signals)) off; `-no-paths` turns the product checks and the exposure checks off with the path checks.

### Exposure checks

- The sweep of each web service also asks the paths of the exposure pack: 662 paths of 363 published templates (nuclei-templates, MIT, compiled into azhaq; `internal/detect/exposures/SOURCE.md` names the release) for configuration files, files that hold credentials or secrets, backups and database dumps, version-control metadata, development and CI files, debug and status pages (`/debug/vars`, `/nginx_status`, the Spring Boot actuator endpoints), logs and stack traces (`/storage/logs/laravel.log`), API descriptions and unauthenticated API reads (`/api/v1/targets`) and directory listings (`/App_Data/`). `azhaq plan` counts them (`exposure checks on each web service (662 …)`) and names the first paths of their order.
- Each is one GET, once for each web service, and no template that sends a payload, a body, a header of its own or any method but GET is in the pack. The 10 of the 373 templates the pack was written from that are not a plain GET read are listed in `SOURCE.md` with their reasons, 4 more of the same groups whose paths are spelled to get past a filter or name a rebuild are left out and named there, and 15 paths whose name declares a state change (`setup.php`, `install/froxlor.sql`; [the words](../CONCEPTS.md#state-changing-requests)) are not asked, as no product check asks one.
- A path is a hit only when the template's own words, patterns or expressions on the body or the headers hold for the answer, and the status is the template's extra condition: a status, or the lack of a word, is never a hit alone. A hit is the path's own answer, not a redirect's target. An answer of another status than 2xx counts only for a template that names that status (a 403 on `/.git/`).
- A hit is a finding of `report -findings` (kind `exposed-file`, label `proved` when the run also held what a path that cannot exist got, `observed` when it did not) named by the template's id (`template`) and its name, with the template's severity, the request, the status and the excerpt. The excerpt is the start of the body with the values of names that say secret, the password of a URL, the body of a private key, password hashes and the values of an INSERT taken out (`[kept out]`), and so are the value of a secret-named field inside a line (a token in a log's query string), a bearer token, the value of a secret-named cell of a debug page's table and the name part of an email address, and any key of a known format shortened, as a secret a script carried is; the raw body is not stored.
- The wildcard guard of the path checks applies: an answer the host gives every path, or the page of its root, or a not-found page that names the path, is no hit, and the controls are the same at most 2 requests for the web service.
- The order is the severity of the template (critical, high, medium, low, info), then its kind (credentials and secrets, version control, configuration, backups, development, debug and status pages, logs, API descriptions, directory listings), then its id. The pack is asked after the path checks and before the product checks, so a run capped by `-max-requests` asks the credentials, `.git` and configuration files before it names a product. The sweep's record counts them apart from the path checks (`exposure_checks`: `listed`, `sent`, and the `refused` by reason), and they are in the ledger with the purpose `exposure checks`.
- The pace (`-rate`), `-max-requests`, `-host-guesses`, the kill file and `-deny-path` hold for them as for every request of the sweep.
- Through `-proxy`, a `Server`, `X-Powered-By`, `Via`, `X-Cache` or cookie the proxy adds to every answer is not the target's. The run asks an http or https proxy once for its own answer (a request addressed to the proxy, listed in the ledger with class `proxy`). The ask counts like a target request, since a proxy may forward it: it spends from `-max-requests`, waits for `-rate`, is in `requests`, and the summary names it (`1 request to the -proxy itself`). With the budget spent before it, it is not sent, and the proxy counts as one that could not be asked. A header of a target's answer equal to one it showed names no product, no version and no advisory. A note counts the answers and names the header. If the proxy cannot be asked, a note says so and each identification only a header gave is marked `via_proxy` in its row, with no advisory matched to its version: [Proxies](../CONCEPTS.md#proxies).

### Archives of one host
The archives are asked for domains. When `-allow` names a host and not its domain (`-allow www.example.org`), the domain is outside the scope and is not asked: the archives are asked for the host itself (`www.example.org/*`) and its archived URLs are listed. A scope that holds the domain asks for the domain and its subdomains as before.

### Sweeping the scope
`-allow` and `-scope` fence a run; they do not add targets. `-url http://10.0.0.5/ -allow 10.0.0.0/24` maps 10.0.0.5 only, and a note says how much of the range that leaves. `-sweep` adds the IPv4 ranges and addresses `-allow` and `-scope` hold to the targets, as `-cidr` does for each: with `-ports` (and with none given, as the [default port scan](#default-port-scan) does) they are scanned in blocks with no size limit, and with `-ports none` a range is expanded up to `-max-ips` (the summary says when it is cut). `-sweep` needs no target named alongside it. For example `azhaq run -allow 10.0.0.0/24 -sweep -ports top-100`. The sweep asks what the named targets are asked and holds to `-deny`, `-deny-path`, `-rate` (which paces its connects as it does requests, see [the pace of the port scan](#default-port-scan)), `-max-requests` and the kill file. A tighter `-allow` bounds it. An address that a target names and a range holds is asked each port once, whichever comes first. The ledger holds a connect to every address the scan asked, and the summary says how many that is (`addresses_scanned`) and how many had a port open (`addresses_open`); `counts.addresses` is another number, the address rows of the map. IPv6 ranges are left alone, with a note. See [scope](../CONCEPTS.md#scope).

### Default port scan
- With no `-ports`, a range or an address among the targets is scanned as `-ports default`: a `-cidr`, a range or an address given in `-list` or `-url` with no scheme and no port, or one `-sweep` adds. A name, a URL or an AS number alone starts no port scan, and neither does `-ports-udp` or `-passive`. `-ports none` asks no TCP port. The summary says in a note that it is the default.
- Pass 1 asks 1093 TCP ports of every address: nmap's top 1000 and the 93 usual ports of the services azhaq names and checks that the top 1000 lacks (Redis 6379, MongoDB 27017, memcached 11211 and the like). Pass 2 asks the other 64442 of the 65535 ports of each address that answered pass 1, and of no other address. An address answered when a port was open in pass 1, or when a URL target with that address and a port gets an answer there: the port of such a URL, and the ports of `-web-ports`, are added to pass 1.
- `-ports default` means the same, and `-ports default,8888` adds a port to pass 1 and has pass 2. A list that does not name `default` (`-ports top-100`, `top-1000`, `full`, `22,80`) asks what it names and has no pass 2. `-port-skip LIST` leaves ports out of both passes. An address held to ports of its own (`-ports-on`, a `host:port` in `ports`), a CDN or WAF address under `-port-exclude-cdn` and a host that `-port-threshold` stopped have no pass 2.
- `-ports top-100` and `-ports top-1000` leave out the service ports that `default` adds, and the summary names them: a note, `ports_left_out` in the JSON summary (`{"count":40,"ports":[{"port":853,"service":"dns"},…]}`, the first 8 by port number) and a line in `plan`. A host or a range with no open port among the ports asked gets the note `no port answered among the N asked; -ports default adds M service ports (…)` on its row and in the notes. A list of ports has the host note only; no port is added.
- Pass 2 of a range follows pass 1 of the block of 256 addresses it is in. Under a request cap, no address is asked pass 2 until every address of the run known by then has had pass 1, the addresses of one name included: a task that would begin pass 2 waits, without holding a worker, for the tasks still waiting for one and for the scans in pass 1; pass 2 then spends what the cap has left, the addresses of a block begun in address order. Both passes hold to `-rate`, `-port-rate`, `-port-min-rate`, `-max-requests`, `-max-time`, `-deny`, the kill file and `-allow`.
- The pace: `-rate N` is one pace for everything a run sends to targets: requests, port connects, UDP datagrams and the DNS queries to a target's own name servers (`-dns-rate` paces the queries to the resolvers). The port stage is held to the lower of `-rate` and `-port-rate`; `-rate` alone is its pace too, above 1500 as below it (`-rate 10000` is 10,000 connects a second), and `-port-rate` alone is a fixed ceiling that keeps its meaning. No second of web requests or port connects holds more than the larger of 5% and one request over `-rate`, nor a host's requests more than that over `-host-rate`. Through `-port-proxy` the connects keep the start rate of 1500 a second, and `plan` and the summary say `1500/s`, not `adaptive`. When none of `-rate`, `-port-rate` and `-port-min-rate` above 1500 is given, the connects are paced adaptively: they start at 1500 a second, rise by a quarter every 100 ms while answers come back in time up to 20,000, and drop to 70% when connects time out on an address that was answering or the round trip triples; a `-host-rate` given is the ceiling (never under 1500), and `-port-min-rate` at or under 1500 is the least it backs off to. `plan` says `adaptive from 1500/s up to 20000/s` and how long a long scan takes at the start rate and at the ceiling. `-port-min-rate` never takes it over `-rate`. Loopback is unpaced only when neither is given: with `-rate 1` or `-port-rate 1`, ten connects to 127.0.0.1 take nine seconds. `plan` prints the pace of each stage in its `pace:` line.
- `-connect-timeout` is the wait for one port to accept or refuse a connect, as in `ports -connect-timeout`: a bare number is milliseconds, and 1.5 s when not given. `run`, `plan` and `resume` take it, and it is `-port-timeout` under its other name; `-timeout` stays the limit of the whole run. The other flags of `ports` the port stage honours are `run`'s `-port-*` flags, and `-ports`, `-ports-udp` and `-port-skip`.
- An address is asked each port once, whether it is in a range, named by a target or both: pass 2 of an address that answered is not asked again for the name that points to it, and a port only the target adds (its URL's) is asked on top.
- `plan` and the estimate before a run show both passes: `sends` has a line for each. The estimate's floor counts pass 1 of every address, and pass 2 too for an address given alone, which is taken to answer as every target is; for a range it names pass 2 under `not counted`, with the connects each address that answers adds. The ceiling counts every port of every address.
- A limit that stops a pass ends the run with exit 4. `stopped` names the pass and what was left: `pass 1 of 2`, with the addresses that had ports left, the addresses of the range not reached and the ports not asked of both; or `pass 2 of 2`, with the addresses that answered pass 1 and still had ports left, and how many ports; a stop that cut both ends with their total, `N ports not asked in all`. The ports it names are the `not_asked.ports` of the summary. `azhaq resume` asks the rest: the ports of pass 1 not asked, then pass 2 for the addresses that answered, those that finished not being asked again. An address that answered keeps a row after pass 1 (`"checkpoint":true`, `"pass":2`), so a stop or a kill in pass 2 loses none of what pass 1 found.
- The rows are as `-ports full` leaves them: one for each address that answered, with `scanned` the ports asked of it, 65535 for an address that went through both passes. An address that answered nothing has no row.

### Notes in the summary
Examples of what `notes` holds for a run:

- `the scope (-allow, -scope) holds 256 addresses and the targets name 1 of them: -sweep covers the other 255, …; it would send at least 255 requests`: see [Sweeping the scope](#sweeping-the-scope).

- `path checks: 28 skipped (an API description was already found)`: see [Path checks](#path-checks-stop-at-their-answer).
- `-proxy 127.0.0.1:8080: 12 of 12 answers carried a Server header equal to the proxy's own ("BaseHTTP/0.6 Python/3.14.4"); it is not read as the target's, so no product, version or advisory comes from it`, or `-proxy 127.0.0.1:8080 could not be asked for its own answer (…): a product or version that only a header of an answer gave is marked as read through the proxy, and no advisory is matched to such a version`: see [Product checks](#product-checks).
- `screenshot of URL not taken: the page needs about 26 requests and 8 were left (raise -max-requests)`, or `the budget was spent before the page loaded`, each ending with the requests the collectors had sent: see [shots](shots.md#screenshots-and-the-budget).
- `GraphQL URL: introspection disabled: schema recovered (partial: query Query: 2 fields (1 client, 1 probe), 140 words tried; not proof there is nothing more)`, or `introspection: full schema`. `GraphQL URL: an IDE page, not asked for its schema: URL on the same origin gave it whole` says why a GraphiQL page got no POST: see [show](show.md#recovering-a-schema-when-introspection-is-off).

- `-interact: 12 clicks on 12 pages found 0 routes only a click named; …; 3 more addresses the clicks reached are not counted: a route already listed (a trailing slash makes no other route) or the catch-all page`: the count is of routes only a click named, by the map's route identity, so a trailing-slash variant of a route something else names is that route, and an address that answered with the page every unknown path gets is not counted.
- `-permute: 3 names varied, 2164 variation names to ask (a name two of them make is asked once), about 4 min at -dns-rate 10 on 1 resolver; 75 asked, 2089 not asked when the run stopped (azhaq resume asks them)`: the size of the job, the time at the DNS rate, and what a stop left. The names asked, the names not asked and the names the scope held out (`, 675 held out by the scope`: a variation outside it is never asked, and a resume does not ask it) add up to the variation names to ask. After `azhaq resume`, `asked` counts the stopped run's names and the resume's together: a name asked before is not asked again. [plan](plan.md#the-estimate) gives the same numbers before the run.

### Next in the summary
`next` suggests a command in these cases. The first line comes first whether or not stderr is a terminal and is in the JSON summary too; the next three are measured from the run; the next-pass lines follow from the flags it was given:

- A run that stored rows starts its `next` with `azhaq hunt -db DB   (F findings, I identifications, L leads)`: the rows `hunt` would show, counted by tier before `-limit`, with `hunt`'s own counts: its findings are those of the summary's `tiers` (see [hunt](hunt.md#output) for the few kinds only `hunt` counts), and its identifications and leads are of `hunt`'s rows, not of the summary's. When `hunt`'s default list leaves rows out, the line ends `; it lists N to read first)`: fewer than 50 rows, with every finding, every name an outsider can register and every identification with an advisory among them. `hunt` is where to look first: the routes and hosts it ranks, and what the run named on each listener.

- A run without `-browser` whose target pages leave their links to their scripts gets `azhaq run -url ORIGIN/ -browser …`, with the page that showed it. The signs are three or more `{{templates}}` in the text, or Markdown in the text whose links are read as text, or an empty shell of a front page. The last two count only when fewer than 10 routes were found on the page's origin. Example: `(/learn/vulnerability/a1_injection and 11 more pages: Markdown its scripts turn into links; read as text here, Chrome sees the page as rendered)`.
- A run that found a GraphQL endpoint and did not read its schema gets `azhaq run -url ORIGIN/ -graphql -allow HOST …   (/graphql and /graphiql answer like GraphQL; -graphql reads the schema by introspection)`. That is a run with no `-graphql`, or with the endpoint's host outside the scope.
- A run without a session (`-login`, `-cookie`, `-header`) whose target site shows a sign-in form gets `azhaq run -url ORIGIN/ -login PAGE -login-user USER -login-pass PASS -allow HOST …`. A sign-in form is a form that takes a password.
- A run that named a service with a read-only check (see [Read-only verification](#read-only-verification)) and was not given `-verify` gets `azhaq run … -verify -db DB   (next pass, not run: N services found with a read-only check; -verify sends INFO server to redis; …; K GETs of a page or API call its docs say anyone may read, to PRODUCTS, no credential, one connect or GET a service: N connects and K requests more)`. Each check is named once, with what it sends, and `K` counts the plain reads of the web products the run named. No line when no service found has a check.
- A run that identified a product the default-login catalog lists (a banner, a `Server` header, a technology, or the title, generator or realm of a name's root page), on a service with a web origin, and was not given `-verify-logins`, gets `azhaq run … -verify-logins -db DB   (next pass, not run: N services found with a product in the default-login catalog (PRODUCTS); -verify-logins sends A sign-in attempts, one for each product on each service, with its published default credential pair after two control requests (no credential, a wrong one: up to 3A requests in all), stopping at the first success, a lockout sign or a captcha; each sign-in attempt is a write the flag asks for, and every request is a line of the ledger)`. `N` and `A` count what `-verify-logins` would ask of the same services, from the catalog it reads. No line when no product the run named is in the catalog, and none when `-verify-logins` was given.
- A run that scanned a list of TCP ports (`-ports top-100`, a list) that leaves out ports of the usual set (the top 100 and the usual ports of the services azhaq names and checks) gets, before the line below, `azhaq ports -host HOSTS -p PORTS -db DB   (next pass, not run: N ports of the usual set … were not asked on A addresses: C connects)`, with `-ports PORTS` for the run's own line as below, `PORTS` being the ports left out and nothing else, so the command sends what `C` says. `N` counts the ports of the usual set the scan did not ask, and `C` is `N` times the addresses the scan asked. A scan of the whole usual set suggests nothing, and neither does the default scan, whose first pass holds it.
- A run that scanned some TCP ports (`-ports top-100`, `-ports top-1000`, a list) and not all 65535 gets `azhaq ports -host HOSTS -p full -ep ASKED -db DB   (next pass, not run: the other N of the 65535 TCP ports were not asked on A addresses: C connects; O open ports found in the K asked)`. `C` is `N` times the addresses the scan asked, counted as [plan](plan.md#the-estimate) counts connects, and the banner and protocol probes of any new open port come on top. With more than 8 target names, or a scan of names found on the way, the command is the run's own line with `-ports full -port-skip ASKED`. The ports asked are held out, so the command sends what `C` says. With the [default port scan](#default-port-scan) `A` is the addresses that answered nothing in pass 1, since the others were asked every port. Nothing is run for it, and a finished scan of every port suggests nothing.

### Known-issue matching

Matching is on by default. Every product and version the run confirmed (a port scan's services, a web answer's `Server` header, a technology a page names with its version) is matched against the advisory index azhaq carries, and against the records of `-advisory-source FILE` if you give one (its OSV records are added to the index, not instead of it). The advisories of one listener (address and port) and product are one lead, printed as one line after the map: `advisory: Apache httpd 2.4.49 on app.example.com:80: 90 version-only, 2 conditional (12 on KEV; highest CVSS 9.8); top CVE-2021-41773 is version-only (range …) — https://…; range match only, no precondition checked; then CVE-2021-42013 (version-only, KEV, CVSS 9.8), CVE-2021-41524 (version-only, CVSS 7.5) and 89 more: 87 version-only, 2 conditional`. The line names the top three advisories (the order below) and counts the others by label; the stored row and the JSON hold all of them. A name and its address are one listener: the lead names the others (`on app.example.com:80 (also 192.0.2.10)`) and lists them in `names`, with the address in `address`. The Server header and the technologies a page names make one version of a product, the most specific one seen (`9.4.z-SNAPSHOT` over `9.4`); another version that does not refine it is named on the lead (`also seen as 2.4.52`, `also_seen`), and an advisory id counts once in a lead. A listener that a stage named by product alone (an Elasticsearch node's transport port answers the ping and states no version) has no advisory matched, and a note of the run says so: `advisories: no version was read for 1 listeners named by product alone (Elasticsearch on 127.0.0.1:9300): no advisory could be matched to them, which does not say they have none`; `hunt` shows it as `(no version seen)`. A version azhaq cannot order against a range (`9.4.z-SNAPSHOT` against `<9.4.53`) is `conditional`, with that reason as its precondition, never `not affected`. A lead whose matches were not read prints `range match only, no precondition checked`: nothing beyond the version was checked. A service with one advisory prints it whole. A record whose own CNA (the party that assigned the CVE) names as affected something other than the product the record was matched under says so (`the record's own CNA names libcurl, not MySQL`, `component` in the lead and in each advisory of its list): NVD's configuration put the record under the product, the CNA named another. It is ranked after the advisories that name the product, whatever its score, and its label is unchanged. It says what the CNA wrote and not that a library is bundled; a record whose CNA names no product (`n/a`, as most records before 2018) has no such note and ranks as before. The lead's own fields are those of its top advisory (the ones that apply first, then those whose record names the product before those whose record names another, then those CISA lists as exploited, the higher score first), and it holds the `counts` by label, `kev_count` and `max_cvss`; the whole list in `advisories`, sorted the same way, is in the stored row, not in the summary. With `-json` the leads are not rows of the stream (the summary's `results` are the rows printed): the summary holds them in `advisories`, one line for each service (its top advisory, the `counts` by label and the version seen) without the list of every advisory, which stays in the stored row, in the map and in `azhaq report -findings` (`azhaq export -format findings` too), and a note says where; an advisory that is `not affected` is counted in `counts` and never listed in the summary; the summary's note counts the leads, the listeners and the distinct advisories by label from those rows (an advisory that two products of one listener match is one), and the map's own counts are unchanged. Part 1 sends nothing to any target. The index is built from the CISA KEV catalogue and the NVD records of the products azhaq fingerprints, and the [plan](plan.md) and `azhaq version` name its date and size; a lead that stands on a record not yet analysed by NVD, or on a distribution's backport, is not visible to a version match. An advisory off the KEV catalogue whose range the version is outside of is counted in the note, not listed; one on KEV is listed as `not affected`. `-advisories=false` turns the matching off. `-advisories-confirm` adds the one benign read of each distinct path the advisories of a service name (the index's name none, so that is one `GET /`; a record of yours may name its own), within the run's scope, made once for each origin and path whatever the number of advisories, and labels each advisory `observed`, `inferred` or `claimed` from the answer; every read is a ledger line and counts against `-max-requests`. The boundary, the labels and the data-source decision are in [Known-issue matching](../CONCEPTS.md#known-issue-matching--advisories).

```
azhaq run -url https://app.example.com/ -ports top-100 -db app.db
azhaq run -url https://app.example.com/ -ports top-100 -advisories-confirm -advisory-source osv.json -allow app.example.com
azhaq run -url https://app.example.com/ -ports top-100 -advisories=false
```

### Read-only verification

With `-verify`, each service the run named that has a check gets one more read, on one connection, from a fixed list of checks — there is no way to name another request. A read on a TCP connection that gets no answer (a timeout, a reset, a connection closed with nothing said) is asked once more after one second, on a new connection and through the same scope, budget, pace, kill file and ledger, so a listener is read twice at most; a refused connection, a scope refusal, a spent budget and a stop are not asked again. The summary says it (`N verification reads got no answer and were sent again; M of them then answered`), and a listener that still gave none is a failure that names its address, port and check (`a verification read still got no answer when asked again`), so `azhaq verify` can be run again for it. A read is one request, or two where the table says so: the second goes on the same connection and only after the first was answered with no credential, so a service that asks for one gets no second request. A listener (an address and a port) reached by its address and by names that resolve to it is one service: a read that does not depend on the name (the same bytes, outside TLS) is sent once, to the first of the names, and the result lists the others in `names`; a name whose own scan row named another product or version is read apart, and so is each name of a service read inside TLS, where the name is the handshake's. A workspace stored with one result for each name lists them as one. Each check sends only what a client with no credentials sends to read what the service already gives anyone:

| Check | Sends exactly | Settles | Kind of result |
| --- | --- | --- | --- |
| Redis | `INFO server`, then `INFO keyspace` | whether the data store answers a read with no credential, the version it states, and (when `INFO server` was answered) how many databases hold entries and how many entries each holds; never the name or the value of an entry | `unauthenticated-read` |
| MongoDB | an `isMaster` OP_MSG (`{$db: "admin"}`) | whether the server answers a hello with no credential, and the version it states | `unauthenticated-read` |
| memcached | `version` | whether the service answers with no credential, and the version it states | `unauthenticated-read` |
| ZooKeeper | `srvr` | whether it answers its state command with no credential, and its version | `unauthenticated-read` |
| PostgreSQL | a StartupMessage of protocol version 1.0, no user | the protocol versions it speaks, which bound its major version | `unauthenticated-handshake` |
| Kafka | `ApiVersions` v0, then `Metadata` v0 with no topic names | whether the broker answers its first request with no credential, and, when it answers `Metadata` too, the number of brokers and the names of the topics it lists; a broker that closes on `Metadata` stays an `unauthenticated-handshake`, and one that answers it is an `unauthenticated-read` | `unauthenticated-handshake` |
| SQL Server | a TDS PRELOGIN | the version token of the answer | `unauthenticated-handshake` |
| Cassandra | an `OPTIONS` frame | what the server supports | `unauthenticated-handshake` |
| Oracle TNS | a Connect with `(COMMAND=ping)` | the listener's version | `unauthenticated-handshake` |
| LDAP | an anonymous search of the root DSE, no bind | the vendor, version and naming contexts it states | `unauthenticated-read` |
| DNS | `version.bind` CHAOS TXT, length-prefixed over TCP | the version a BIND, dnsmasq or Unbound server states | `unauthenticated-read` |
| RTSP | `OPTIONS * RTSP/1.0` | the methods it supports and its `Server` header | `unauthenticated-handshake` |
| SIP | an `OPTIONS` request over TCP | what it supports and its `Server` header | `unauthenticated-handshake` |
| SOCKS5 | the method selection (version 5, one method, no authentication) | the method the proxy accepts | `unauthenticated-handshake` |
| SMB | an SMB2 `NEGOTIATE`, no session | the dialect and the signing it requires | `unauthenticated-handshake` |
| NetBIOS session | a session request to `*SMBSERVER` | whether the service takes a session | `unauthenticated-handshake` |
| RDP | an X.224 connection request with a negotiation request | the protocol it selects | `unauthenticated-handshake` |
| X11 | a connection setup with no authorization | an open server's vendor and release, or its refusal | `unauthenticated-handshake` |
| JDWP | `JDWP-Handshake`, then `VirtualMachine.Version` (command set 1, command 1) in the same write | whether a debug port answers the handshake, and the VM description, JDWP version, VM version and VM name it states; an answer to the handshake alone stays an `unauthenticated-handshake` | `unauthenticated-read` |
| Java RMI | the stream header `JRMI`, version 2, StreamProtocol, then the registry's `list()` call (Call, ObjID 0, operation 1, no argument) in the same write | whether a registry acknowledges it, the host it sees the asker as, and the names bound in it; an answer that is not a list of names stays an `unauthenticated-handshake` | `unauthenticated-read` |
| Elasticsearch transport | the keep-alive ping (`ES` and a length of -1) | whether a node of 7.x or later answers it | `unauthenticated-handshake` |
| AFP | a DSI `GetStatus`, no login | the server's status block | `unauthenticated-read` |
| Minecraft | a handshake and a status request | the version and players the status states | `unauthenticated-read` |
| MQTT | a `CONNECT` without user name or password | whether the broker accepts an anonymous connection | `unauthenticated-handshake` |
| AMQP | the protocol header `AMQP 0-9-1` | the product and version in Connection.Start | `unauthenticated-handshake` |
| STOMP | a `CONNECT` frame without credentials | whether the broker accepts it, and the server it states | `unauthenticated-handshake` |
| XMPP | the opening of a stream | whether the server answers with its own stream | `unauthenticated-handshake` |
| SMTP | `EHLO azhaq.invalid` after the greeting, no `MAIL`, no `AUTH`, no `QUIT` | the extensions the server lists (`STARTTLS`, `AUTH` mechanisms, `SIZE` and the like); an answer of `530` or `535` is the service asking for a credential | `unauthenticated-read` |
| MySQL, MariaDB, TiDB | nothing: the greeting the server sends on connect | the server version string and the name of the authentication plugin it offers (`mysql_native_password`, `caching_sha2_password`); the challenge bytes are not kept; a refusal of the host is declined | `unauthenticated-handshake` |
| Beanstalkd | `stats` | the version and the counters of jobs, tubes and connections; no job and no tube name | `unauthenticated-read` |
| Android Debug Bridge | the `CNXN` message with the adb client's host banner, nothing after it | the device banner (product name, model, device) and how many features it lists; a device that answers `AUTH` or `STLS` is asking for a key or TLS and is declined; no shell is opened and no command is sent | `unauthenticated-read` |
| Checkmk agent | a line feed | the agent's version and operating system, and how many sections follow; no section's data | `unauthenticated-read` |
| Cisco Smart Install | the 24-byte message nuclei's `cisco-smi-exposure` template sends, nothing after it | whether the device answers it with the fixed 24 bytes of a Smart Install device | `unauthenticated-handshake` |
| ClamAV | `VERSION` | the version of the daemon and the date of its signatures | `unauthenticated-read` |
| Ganglia | a line feed | the Ganglia version and the source and cluster name its XML states; no host name and no metric | `unauthenticated-read` |

Every other service the scan names has no check, and the reason is stated once, in [the services with no check](../CONCEPTS.md#services-with-no-check). A check reads the service on the port it was found on, inside TLS when the scan found it there; a service seen over UDP has none, since the scan's own datagram is its read. The scan sends no request to Beanstalkd, ADB, the Checkmk agent, Smart Install, ClamAV and Ganglia: it names them, with a question mark, from the usual port of each (11300, 5555, 6556, 4786, 3310, and 8649 or 8651), so a port the scan found open there and named by nothing else is read by that check, and a service another reader named is not. SMTP and MySQL are named from their greeting, which the scan reads on connect; the MySQL check reads that greeting again and sends nothing, and the SMTP check reads it and then sends one `EHLO`. A listener the scan flagged as a honeypot is given to no check.

Three reads that nuclei's templates make are not made, because what they send can do more than read: Lantronix XPort's template presses Enter in the device's setup mode, which opens its configuration menu; a printer's `@PJL INFO ID` goes to a port that takes whatever it is sent as a print job, and the scan does not send to such a port either; and ClamAV's `clamav-unauth` template sends `SCAN`, which makes the daemon look at a path. Docker's `/version` is one of the [plain reads of web products](#plain-reads-of-web-products).

With `-advisories`, each advisory lead is labelled from its one confirmation read as well (the read itself is `-advisories-confirm`'s; `-verify` sends nothing more for a lead). A service gets one such result, for its top advisory, whatever the number of advisories it has; the result says how many more match, and the findings list them all. Every result is labelled exactly one of:

- `proved` — the answer shows the thing named and was compared with a control: a sign-in with a published default credential pair worked and its two controls did not. Proved names what was compared only, never exploitability, which is never tested.
- `observed` — one answer shows the thing named: a read answered with no credential sent (a data store's state), or a sign-in was accepted with nothing to compare it with. It is a finding with the same severity.
- `handshake` — the service opened its protocol with no credential and no data was read (a check of kind `unauthenticated-handshake`). It is never `observed`, which is a read; the row reads `verify: handshake on HOST:PORT`.
- `version-read` — a service stated a version inside an advisory's range, and the advisory names no other precondition. The confirmation read only re-stated the version: whether the flaw is there, or reachable, is not shown. It is an identification, at severity `info`.
- `version-only` — only the product and version identification stands: the service asked for authentication, or no confirmation read settled more. No unauthenticated read is claimed. A refusal that leaves no version on the row identifies nothing, so it is not a result and has no label: it is counted apart as `declined`.
- `conditional` — the result depends on a precondition the read did not show, which the result names.

A result of a check has one of two kinds, named by the check (the last column of the table). `unauthenticated-read` is a read of what the service exposes to anyone: a data store's state (Redis, MongoDB, memcached, ZooKeeper), a root DSE, a version `version.bind` states, an AFP status block, a Minecraft status. `unauthenticated-handshake` is the service answering its protocol's opening with no credential (a stream header, a negotiate, a hello, an `OPTIONS`, a ping): it shows the service talks to a client that has proved nothing and reads no data. A row of kind `unauthenticated-read` reads `observed` when its answer was read; a row of kind `unauthenticated-handshake` is labelled `handshake`, never `observed`. A DNS server that answers `version.bind` with a refusing rcode (`REFUSED`, `NOTIMP`, `SERVFAIL`, or `NOERROR` with no TXT answer) stated no version: that read is `declined`, not a row, and the summary's note says how many (`ports` also counts `declined`). Evidence that is not text is printed with each such byte as `\xNN`, never as a raw byte.

Each result carries the exact request sent and an excerpt of the answer, is printed after the map (one `{"type":"verify", …}` object with `-json`), held in the summary's `verify`, and stored as one `verify` observation (azhaq `show` lists them), so every count derives from the stored rows. The severity printed is a stated ranking of how directly the read shows the fact (an observed read is `info`, since it shows what the answer holds, a version, a banner or a server section, whether the read is Redis `INFO`, MongoDB `isMaster`, memcached `version`, ZooKeeper `srvr` or a handshake; what more access might allow is not ranked; a version read is `info` too, a conditional `low`, the rest `info`); it is not a CVSS score. Every read goes through the scope, `-deny-path`, the kill file, `-max-requests` and the pace, and is a ledger line of the collector `azhaq-verify`. A read the scope refuses, a rule keeps out or a limit stops is a note, not a failure; a read that gets no answer is a failure (exit 3). Never a payload, never a write or state change, never a credential or a guessed password, never a request that tries to trigger a flaw. The boundary is stated once, in [Read-only verification](../CONCEPTS.md#read-only-verification--verify).

```
azhaq run -url https://app.example.com/ -ports top-1000 -verify -db app.db
```

### Plain reads of web products

**When the reads are sent.** A read is sent as soon as the run names what it is for, while the sweep and the other stages go on, not after them. A listener whose service has a check is read the moment its scan row is stored, and a web product's GET the moment a page (or a scan row) names the product. One worker sends them, one at a time, through the same scope, `-deny-path`, `-max-requests`, pace, kill file and ledger as a read sent after the stages; there is no second budget and no read outside the pace. When several reads wait, a fixed rank decides which goes first: data stores and brokers that answer with no credential (Redis, MongoDB, memcached, ZooKeeper, Kafka, Cassandra, the Elasticsearch transport, MQTT, AMQP, STOMP, Beanstalkd, and for the web reads Elasticsearch, etcd, InfluxDB, NATS and the like), then consoles (JDWP, Java RMI, X11, RDP, ADB, Cisco Smart Install, the Checkmk agent, and Spark, YARN, Flink, Zeppelin, Kubernetes, the Kubelet and Docker Engine for the web reads), then the rest; the oldest first within a rank. A listener is read once: the stage after the sweep sends only the reads the early worker did not, so the results and the ledger lines are the same as a run that sent them all after the stages, and only their order differs. A listener named again by another name after its read stays one result, folded as the findings fold names. The progress line names the first finding a read showed and the time it took: `first finding: Redis on 127.0.0.1:6379 (unauthenticated-read), 3s after the run began` (`first_proved` and `first_proved_seconds` with `-json`). The advisory results and `-verify-logins` stay after the stages.

Besides the checks above, `-verify` makes one GET of a page or API call its docs say anyone may read, for each web product the run confirmed that the catalog ([`internal/verify`](../../internal/verify)) names: Apache Spark, Hadoop YARN, Hadoop HDFS, Apache Flink, Apache Druid, Apache ZooKeeper (its admin server), Elasticsearch, InfluxDB, Apache Zeppelin, Kubernetes, the Kubelet, NATS, etcd, Docker Engine (`/version`, on its unencrypted port 2375), Nexus Repository (`/service/rest/v1/repositories`, on port 8081; asked for each name the scan gives it: `Nexus`, `Nexus Repository Manager`, `Sonatype Nexus Repository` and the others, once for an origin) and OpenTSDB (`/api/config` and `/api/stats`). `azhaq plan` lists each one, with its path and its source, under `-verify`. A read is sent once for each origin and product, with no credential: no sign-in, no wrong credential and no other request. It is an `observed` `unauthenticated-read`, ranked `info`, only when the answer is a `200` that holds the product's own marker; a refusal, a sign-in page or another body is no result. The evidence is the status and the start of the answer, or, for OpenTSDB's `/api/config` and `/api/stats`, the one key or metric it matched and its value; the value of any JSON member whose key contains `pass`, `secret`, `token`, `key` or `credential` is replaced with `[redacted]` before the excerpt is cut. Each read goes through the scope, `-deny-path`, `-max-requests`, the pace and the kill file, is counted in the run's requests and is a ledger line of the collector `azhaq-verify`. Nexus's repository list is a finding only when the answer is a `200` whose JSON is a non-empty array of members that each have a `name`, a `format` and a `type`; the evidence is the count, how many of each format and then the repository names (`7 repositories: maven2 4, npm 2, docker 1; names: ...`), never a repository's `url`, and nothing else of the Nexus is read: no component list, no search and no download. A `401`, a `403`, a sign-in page or an empty list is no result row, as for every plain read: nothing is stored for it, and the run's `verify` note counts it: `plain reads: 3 answered, 1 observed, 2 not open (401 or 403)` says how many plain reads were answered, how many showed the product's content and how many were refused with a `401` or a `403` (a sign-in page or another body is answered but neither observed nor not open); only counts, no addresses.

### Published default logins

`-verify-logins` (off by default) is a separate flag from `-verify`: for a product its catalog ([`internal/verify`](../../internal/verify)) names, among the services the run confirmed, it sends one sign-in attempt per published default credential pair, and a success is a finding.

- **Published default logins.** One sign-in attempt per published default credential pair, in the catalog's order, never a wordlist and never guessed: each pair carries the one vendor page or advisory that states it. The attempt stops at the first pair that succeeds, and, for that host, at a lockout sign in the answer, a `429` status, or a captcha on the sign-in page, read first with a plain GET, before any credential is sent to a page that carries one.
- **A pair is proved against two controls.** Before a pair is sent, the same request goes out with no credential and with a random wrong one, and the pair is accepted only when its answer passes the entry's success rule and each control fails it or answers measurably differently: another status class, the marker absent, or, for a sign-in that redirects whether or not it is accepted, another redirect target or a session cookie only the pair got. A path that answers the same without a credential is not gated: no pair is sent to it, nothing is proved, and the summary note says "the page answers the same without a credential; the published pair was not proved". The same goes for a path that takes any credential at all. A lockout sign or a `429` in a control ends the attempt before the pair is sent.
- **The sign-in attempts are the writes this flag asks for, and no others.** Every request, the controls included, goes through the scope, `-deny-path`, `-max-requests`, the pace and the kill file, is counted in the run's requests, and is a ledger line of the collector `azhaq-verify-logins`. `azhaq plan` counts them: a pair is up to three requests.
- A product is asked for when the run names it: by a port scan's banner, a `Server` header, a technology, or the root page of a name (its `<title>`, a generator meta tag, an `X-Powered-By` header or the `realm` of its `WWW-Authenticate` challenge, which names a console by the string its vendor's sign-in sends: `ActiveMQRealm` is ActiveMQ), read as `azhaq ports` reads them; a realm names no version. A name matches the catalog's with or without its vendor prefix (`Apache ActiveMQ` is the `ActiveMQ` entry, `RouterOS` is `MikroTik RouterOS`), and the bare vendor (`Apache`) matches no entry. The summary note says how many products were asked, and when none was: either that no product the run named is in the catalog (with the products it named), or which catalog product was named and not asked, and why (a service that is not a web one has no sign-in request to make). A host that confirmed exactly one catalog product on a service that is not a web one, and has web services nothing named, gets a `leads, not matches` entry in the note: the product's console may be among them, nothing on them says so, and no request is made for it.
- **MySQL and MariaDB: the empty user name.** For each confirmed MySQL or MariaDB listener (a plain connection, not one the scan only guessed from the port), one connect and one handshake response with an empty user name, no password and no database, sent after the server's greeting, with no TLS upgrade: the login the `mysql` client cannot send, since it fills the name in with the local user. An OK packet is an `observed` `default-login` result, ranked `critical`; the connection is closed at once with a quit and no query is sent. An error 1045 is counted in the summary note as `tried, refused`, and another error (1130, host not allowed, for one) is counted the same way with its code named; neither is a result row. When the server asks to switch the authentication method, the one answer is an empty response; when it asks for more than that (a full authentication that needs a password), it is counted as refused and nothing more is sent. A connection closed with no answer is counted as `got no answer`, a failure like a web pair's. The attempt is one request of the budget, goes through the scope, the pace and the kill file, and is a ledger line of the collector `azhaq-verify-logins`; `azhaq plan` lists it.
- **FTP: the anonymous account.** For each confirmed FTP service (named `ftp` from its `220` greeting, a plain connection: not one the scan only guessed from the port, not one inside TLS), one connect and, after the greeting, `USER anonymous`. A `331` is answered with `PASS azhaq`; a `230` straight after `USER` needs no password, and `PASS` is not sent. The password is a fixed string that is not an address, the tool's name, so the server's log holds no made-up address, and it is no secret. On a `230` one `PWD` is sent, then `QUIT`: no listing, no `PASV` or `PORT`, no data connection, no directory change. An accepted login is an `observed` `default-login` result with the three answers (the replies to `USER`, `PASS` and `PWD`) as its evidence, whatever `PWD` answers. It ranks `medium`, not the `critical` of a published default pair: anonymous FTP is often a public archive by design. A `530`, a `421` or another `4xx` or `5xx` reply is counted in the summary note as `tried, refused` with its code named, and is no result row; a `421` for the greeting is counted as refused before a login was sent. A connection closed with no answer is counted as `got no answer`, a failure like a web pair's. The attempt is one request of the budget, goes through the scope, the pace and the kill file, and is a ledger line of the collector `azhaq-verify-logins`; `azhaq plan` lists it.
- **Nothing is changed on the target.** No session is kept after a check, and a logout is sent where the product has one. A password is never printed or stored — only as "the published default". Where an answer echoes it as a credential (the `Authorization` header or its base64, a password field, the user:pass of a URL) it is masked; a path, a title or a name that holds the same word stays as the server wrote it, so `/admin/queues.jsp` is not rewritten for the password `admin`.
- A success is stored and printed exactly as `-verify`'s own results are: one `verify` row, labelled `proved` (a web sign-in; a MySQL or FTP one is `observed`), with the exact request sent, an excerpt of the answer that shows the control outcome next to the pair's (`no credential: 401; wrong pair: 401; the published pair (admin): 200 + marker`) and the command that reproduces it, which sends both controls and the pair. The boundary and the catalog are in [Published default logins](../CONCEPTS.md#published-default-logins--verify-logins).

```
azhaq run -url https://app.example.com/ -ports top-1000 -verify-logins -db app.db
```

## Flags

<!-- flags:begin run -->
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
