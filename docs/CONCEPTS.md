# Concepts and terms

What the words in azhaq's output mean, each defined once. Other pages link here instead of explaining them again. `azhaq docs concepts` prints this page.

In this page:

- Results: [map row](#reading-a-map-row), [coverage](#coverage-what-azhaq-did-with-a-url), [evidence](#evidence-how-azhaq-knows-a-url), [kinds of URL](#kinds-of-url), [names](#names)
- Safety: [scope](#scope), [budget, pace and the kill switch](#budget-pace-and-the-kill-switch), [the ledger and its seal](#the-ledger-and-its-seal), [what azhaq sends](#what-azhaq-sends), [state-changing requests](#state-changing-requests)
- Runs: [workspaces, runs and resuming](#workspaces-runs-and-resuming), [failures](#failures-fan-out-partial-and-degraded), [takeover candidates](#takeover-candidates)
- Testing access: [roles](#access-control-azhaq-roles)

## Reading a map row

The map is what `azhaq run` and `azhaq crawl` print: one row for each thing found.

```
URL http://localhost:3000/rest/2fa/verify  target  hint  api  POST
    POST  body tmpToken totpToken
```

| Part | Here | Meaning |
| --- | --- | --- |
| type | `URL` | What the row is: `URL`, `Hostname`, `Domain`, `IPAddress`, `Port`, … |
| key | `http://localhost:3000/rest/2fa/verify` | The URL, name or address. A template such as `/api/Users/{id}` stands for URLs that differ by an identifier. |
| scope | `target` | `target` is what you asked about. `fanout` was found on the way. |
| coverage | `hint` | What azhaq did with the URL: see [Coverage](#coverage-what-azhaq-did-with-a-url). |
| kind | `api` | What the URL is: see [Kinds of URL](#kinds-of-url). |
| methods | `POST` | The methods its callers and descriptions use. |
| indented | `POST  body …` | One line for each operation or form, with the names it sends. |

`azhaq show -db W URL` prints everything known about one row, and where a script named it (`found in main.js:6472:88`).

A row's `scope` (`target` or `fanout`) is not the request [scope](#scope) that `-allow` and `-scope` set.

## Coverage: what azhaq did with a URL

| State | Meaning | What to do next |
| --- | --- | --- |
| `visited` | Requested; it answered as a page of its own (any status but 404 and 410). | Read it. |
| `catchall` | Requested; it answered with the page every unknown path gets (an app shell, a soft 404). Not proof the route exists. A summary note names an origin that answered three or more URLs this way, `run` then stops asking the paths scripts name in a directory that answered three of them this way (`-catchall-after`), `counts` has `catchall` for them, apart from the kinds of URL, and for a bare address says that the site's name may be served differently (`-H 'Host: NAME'`). | Look at it in a browser, or use `-browser`. |
| `error` | Requested; no answer: timeout, refused, reset or TLS failure. | `azhaq query -db W -failed`, then try again. |
| `gone` | Requested; it answered 404 or 410, usually a URL found in an archive or a link. Nothing read says it takes another method. | Try older API versions near it. |
| `hint` | Known from a script, a description, an archive or a link, not proven by a GET. See below for the cases. | Send the method in its operations yourself. |
| `skipped` | Found, and not requested for a stated reason: a `-deny-path` rule of yours keeps its path out, or `run` held a script-named path because its origin answers every path with one page. Listed under `skipped` with the rule or the reason. | Change the rule, or `-catchall-after 0`, if you want it requested. |
| `capped` | Not requested: a limit (budget, depth, items) ran out first. | `azhaq resume -db W`. |

A `skipped` row says why in its `skipped` field, for example `-deny-path ^/admin/`. azhaq decides nothing by a URL's name: what a GET does on the server cannot be known from it.

A `hint` row is one of these:

- It was not requested, because it takes a path parameter.
- Scripts call it only with another method, such as POST or PUT, and a GET would prove nothing.
- A GET answers 404 while scripts call it. Its `proof` says `GET answers 404; found only in scripts, method unknown`.

A `capped` row also covers the work left for an origin that stopped answering, after 5 connects or timeouts in a row. [`run`](commands/run.md#coverage) has the cases of each state.

## Evidence: how azhaq knows a URL

Coverage says what azhaq did with a URL. Evidence says how azhaq knows the URL at all, and so what its status and size are worth. An `answered` row's status and size are what the server returned to azhaq's own request. Every other level is something a script, a description or a page said, never asked. Every URL row has an `evidence` field, and `evidence_from` lists the collectors behind it, sorted.

A row takes the strongest level any of its sources reaches, in this order:

| Level | Meaning |
| --- | --- |
| `answered` | This run requested it and the server answered: a status, not the origin's any-path answer, not a 404 or 410. |
| `browser` | Chrome, loading the page (`-browser`), sent the request itself, or the write it would have sent. Seen on the wire, not only written in a script. |
| `described` | An API description the run read lists it: OpenAPI or Swagger. |
| `called` | A script calls it, with a `fetch` or XHR call and its method. Not asked, and not seen to happen. |
| `linked` | A page links to it, a form submits to it, or a script names it in a string or as a route. |
| `archived` | Only archive sources hold it: Wayback, Common Crawl, OTX, urlscan, Arquivo. |
| `guessed` | Only a wordlist guess found it, and the answer was a 404 or the origin's any-path answer. |
| `given` | You named the URL and nothing else holds it. It did not answer, so the row is `error`. |

### Rules

- A 404 does not make a row `answered`. The server said it is not there, so the row keeps the level of whatever named it.
- A row folded into a template (`/product?id={n}`) takes the strongest level of its instances and lists the collectors of all of them.
- Only URL rows have a level. Coverage still says what was done: `skipped` is a URL kept out by a rule of yours, with the level it was named at.

### A 5xx without input

A 5xx that azhaq's plain request got from a route that takes names (query or body) carries `answer`: `500 without input`. The request carried none of the names, so the failure says little about the route. It is a lead only with something more, such as an error text in the body or a different answer for another session.

### Where evidence shows

- `azhaq query -fields key,evidence,evidence_from` shows it. `azhaq query -evidence answered,described` keeps the rows with those levels.
- At the end of a map row that is not `answered`: `[browser]`, `[described]`, `[called]`, `[linked]`, `[archived]`, `[guessed]` or `[given]`.
- In `export -format jsonl`: `evidence`, `evidence_from` and `answer`.
- In `export -format openapi`: `x-azhaq-evidence` on each operation.
- In the Evidence column of `export -format html`.

## Kinds of URL

- `app`: a front page.
- `auth`: it answered 401.
- `forbidden`: it answered 403.
- `api`, `page`, `script`, `asset`, `sourcemap`.
- `manifest`: a bundler's build manifest.
- `client-route`: a view a single-page app's router draws, such as `http://host/#/administration`, with the `guard` that keeps it.
- `websocket`: an endpoint scripts open a WebSocket to.

Views after the hash and sockets are never requested, so they stay `hint`. A view in the path (`http://host/admin`) is asked for once. If the server answers it (`auth`, `page`), that answer stands, with the guard noted beside it. If the app's shell answers instead, it stays a `client-route`.

## Names

| Status | Meaning |
| --- | --- |
| `live` | Resolves. A host you gave, or a name under a domain you gave. |
| `sibling` | Resolves. Found on the way, under another domain. |
| `unresolved` | From a source or a list, not looked up (a name that was asked and did not exist is `dead`), and named by no DNS answer of the run that held its address. A name a stopped `subs -live` listed and did not ask says `not checked:` and why in its `proof`; `azhaq resume` asks it. A name that is the target of a CNAME in an answer holding its address is `live` or `sibling` at any `-depth`, with that address in `proof`. |
| `dead` | Does not resolve: NXDOMAIN, no address, or SERVFAIL from every resolver. |
| `wildcard` | Resolves only because its zone answers for any name. |

Rows of the kinds `domain` (a domain you gave) and `addr` (an address) carry no status. [Which DNS answers are failures](#which-dns-answers-are-failures) says when a name counts as dead.

## Scope

The scope is the set of hosts, and ports where an entry names one, a run may send to. No request to a target goes outside it, and Chrome's requests are included.

- `-allow` names the domains, hosts or address ranges a run may touch. With any `-allow`, nothing else is requested.
- `-deny` names what the run must not touch, even when given as a target.
- `-scope` reads a program's scope: a file, or `hackerone`, `bugcrowd`, `intigriti` or `yeswehack` with `-program`. `azhaq scope` prints what a run would take, exclude and skip.
- With no rule, the scope is the targets you named, and Chrome stays on the site.
- With no `-allow` and no `-scope`, a URL target holds its host to its port, as `-allow HOST:PORT` does: with `-url http://127.0.0.1:3001/`, a link, a script's URL, a redirect or a request of Chrome to port 3000 of 127.0.0.1 is refused before it is made, and listed under `skipped` as `outside the scope: the targets name this host with another port only`. A URL on its scheme's default port (`http://HOST/`, `https://HOST/`) holds the host to ports 80 and 443, so a move from http to https stays in. Several URLs on one host allow each of their ports. A name or an address given with no URL keeps every port, and so does `-ports`, which scans the ports you ask of a host whatever port its URL names. `ports` itself asks the ports you give it.
- A scope is a fence, not a list of targets: a run (and `ports`) given targets scans those, and `-allow 10.0.0.0/24` with one address named does not scan the other 253. The summary says so in a note (`the scope (-allow, -scope) holds 256 addresses and the targets name 1 of them: -sweep covers the other 255`). `-sweep` makes the IPv4 ranges and addresses `-allow` and `-scope` hold targets as well. It adds no request type: they are asked what the named ones are asked, within `-deny`, `-deny-path`, `-rate`, `-max-requests` and the kill file, and the ledger holds every address the scan asked, which the summary's `addresses_scanned` counts. The note counts what the scope allows less what it denies, and names an address as a target only when it is an address, a URL on one or a range: a name is not resolved for it. IPv6 ranges are left alone, with a note.
- `-deny-path REGEX` keeps paths out (repeatable): a URL whose path, or path and query, matches is never requested, by any collector or by Chrome, and is listed under `skipped` as `-deny-path REGEX`. It is the only rule azhaq has about a path, and it has no default: see [what azhaq sends](#what-azhaq-sends).
- Options that send more than the map does are held to the targets given, or to `-allow` and `-scope`: see [what azhaq sends](#what-azhaq-sends).

A scope entry, in `-allow`, `-deny` and a scope file, is one of:

- a domain with its subdomains: `example.com` or `*.example.com`;
- one host and no subdomains: `=api.example.com`;
- an address range: `10.0.0.0/8`;
- a host with a port, `127.0.0.1:3001`, `app.example.com:8443` or `[::1]:80`: that host, subdomains of a domain included, on that port only.

An `-allow` entry without a port allows every port of its host. With a port, a connection to any other port of the host is refused before it is made: a request, a redirect, a link, a script's URL, Chrome, an MCP tool, a port scan's connect. Each URL left out for its port is listed under `skipped` as `outside the scope: -allow lists this host with another port only`, and a port scan says how many ports it left out. A URL without a port has its scheme's: `http://127.0.0.1/` is port 80. A name you give as a target with no port (`-l hosts.txt`) is asked on ports 80 and 443, so under `-allow HOST:3001` give the target as `-url http://HOST:3001/`.

A port in `-deny` is dropped: the host is kept out on every port. Looking a name up, or asking about a subdomain, is judged by the host alone.

With a scope, a DNS question is held to it where it is sent, as a request is, and so is a redirect hop. A name outside it is not asked (a record's target included), nor the reverse name of an address outside it, nor the registration of a CNAME target's domain, nor a wildcard probe of a parent zone, nor the host a redirect points to. The resolver a question goes to is not a target and is not judged: only the name asked, or for a reverse name its address. The name servers of a name in scope are asked, under the rule of that name. A transfer's server is held by its address. A trace asks the servers each delegation names, by name and address, about the traced name only; those servers are not held by address. With no `-allow` and no `-scope`, `run` installs no scope unless an active technique asks for the targets as one, and `dns` asks CNAME targets and name servers freely. The summary counts each kind in `lookups_held`, and every `dns` line and redirect hop sent carries the rule that allowed it (see [the ledger](OUTPUT.md#the-ledger)); `plan` lists the kinds a run would send and says the scope holds them. [`scope`](commands/scope.md) shows how a scope file is read.

Requests the scope refuses are listed in the summary under `skipped`: see [OUTPUT](OUTPUT.md#the-summary). Targets that are all outside the scope exit 2: see [exit codes](OUTPUT.md#exit-codes).

### Hosts named in headers

A header that names a host is held to the scope too, because a front end routes by it. The headers are `Host`, `X-Forwarded-Host`, `X-Host` and `X-Original-Host`.

- With no `-allow`, `-deny` or `-scope`, a host you name in a header joins the targets you named.
- With a rule, a header that names a host outside it is refused before anything is sent. The command exits 2.
- A header that names a port is held to the rule's port like a URL: with `-allow 127.0.0.1:3001`, `Host: 127.0.0.1:5002` is refused and `Host: 127.0.0.1:3001` is sent. A header with no port is judged by its host.
- The names `run` tries as a virtual host (`Host: NAME`, see [run](commands/run.md#names-and-virtual-hosts)) come from the run's own findings, and a name outside the scope is not sent.
- A request file, an import (`params -i`), a `-vi` line and a `-role-cmd` bring headers you did not type. They are held to the targets.

## Sessions

A run with a session (`-login`, `-cookie`, `-header` carrying a token) sends it with every request. Any URL it requests may end that session: a `/logout` link, an expiry. azhaq does not guess which; it measures.

- **The check.** At the start the run asks a page with its session and without it (the page `-login` ended on, else a target) and keeps one whose answers differ: a 200 against a redirect to the sign-in page, say. The page `-login` ended on has already answered with the session, in Chrome, and that answer is the "with" side: when Chrome got a 2xx for it and the run's own first request for it, with the session, is a 401 or a redirect to the sign-in page, the session ended right after the sign-in. The check fails at once, with no request without the session, and the run goes on as below. If none differs, the summary says no page showed the session live, and the run looks on: a JSON answer of 200 that a visitor without the session is refused (such as `/api/me`) becomes the check as soon as the run gets one (up to 6 are measured). With none, a 401 or a redirect to the sign-in page is tested by signing in again (`-login`) and asking that URL once more: if it now answers differently, the session had ended, and it becomes the check; if alike, it was the page's own answer. At most 3 such sign-ins; with `-cookie` or `-header` there is no such test. While no page is the check, the run keeps the pages that answered 200 with the session (the two newest of each first path segment, HTML and JSON only). When an answer looks like the end of the session (a 401, a 403 or a redirect to another page, a redirect to the page it already is, with a slash or another scheme, excluded) and when a check is owed, it asks some of them again with the session: the ones under the answer's first segment first, up to 3 for an answer, one (the one asked again longest ago) for a check owed by count, time or stage. A page that answered 200 with the session and now answers a 401, a 403 or a redirect to a page whose form takes a password is a measured end: it becomes the check page, and the run goes on as for any failed check (below). A page that never answered 200 with the session, a redirect to a page without a password form and a page that still answers 200 are no end, whatever the other pages answer. The same answer (status and target) is worth such a check its first 3 times and then each time its count doubles, and a 403 or a redirect costs at most 16 checks in a run, so a site that redirects its folders is not asked about for each of them. A response that clears the session cookie is a signal too. A worker's answers (`-serve`) are not judged this way. A session given with `-cookie` or `-header` that no page shows live, where a target page answers it as it answers a visitor with a 401 or a redirect to a page whose form takes a password (asked once with the session), does not hold: the run stops with `the session does not hold: …` (exit 3) before any other request, never going on as an anonymous visitor.
- **When it is asked.** Every 50 requests (`-session-every N` sets the number; 1 checks before every request), when 10 s have passed since the last good check and a request is about to go out (with no check page, only once a page answered 200 with the session; the check runs at that request, never on an idle timer), at the start of each stage that sends many requests (the built-in path sweep, `-dirs`, `-params`, the page loads of `-screenshots` and `-browser`, and the names guessed next to a Swagger UI page, unless 2 requests or fewer passed since the last good check), once more at the end, and right after an answer that looks like the end of the session: a 401, a redirect to the sign-in page (with no check page also a 403 or a redirect to another page, as above), or a response that expires a cookie the run sends (that response names the URL that ended it), or one that sets a cookie the user gave to another value (the run goes on with the user's value, and the check says whether it still holds). A route tried as the check page is measured without the session only when no other request of the run is in the air and none starts meanwhile, so a logout that is on its way cannot meet it. Once such an answer was read, the run measures nothing without the session: a route it would have tried as the check page is not asked, since its answer with a session that already ended would be taken for the live one. The sign-in page is the one `-login` used; a run given `-cookie` or `-header` takes the page a visitor without the session is sent to from the check page (the `/login` that `/` redirects to), so a `/logout` that only redirects there is noticed too. The check is made before the next request is sent. The answer holds new requests as its headers arrive, before its body is read or its redirect followed (for a 403 or a redirect to another page, when no page is the check, as above), and each waits for the check to decide: with the session held they go on, with it gone they are refused. So after such an answer nothing more is sent without the session except the requests already in flight (at most `-host-parallel` per host and `-parallel` in all, the request that got the answer included) and the check itself: the check page asked once, or with no check page up to 3 kept pages asked again and the sign-in page of the one that turned away. A run sends at most `-host-parallel` + 4 requests to a host after its session ended, whatever the machine's speed (the count does not wait on how slowly an answer is read). A check that finds a false alarm costs those requests once, as a check owed does. The failure counts the requests in flight: the GETs answered after the first such answer, named in the summary's `session_lost` (`in_flight`, `in_flight_urls`). The same holds while the run signs in again: a request that starts meanwhile waits for the new session. A redirect is read against the URL that was asked, so `Location: login.php` from `/vulnerabilities/` is a redirect to `/vulnerabilities/login.php`, and `../login.php` one to `/login.php`. The answers of the pages Chrome loads (`-browser`) count too: a 401 or a redirect to the sign-in page sets the check, which asks with the run's own session. What is not promised: a session that ends with no such answer (an expiry that answers like the page itself, a logout that redirects somewhere else) is noticed at the next check: after `-session-every` requests (50) or 10 s, whichever comes first, or at the start of the next stage, and the requests sent in between may be answered without it; the failure says how many GETs were asked since the last good check, the one whose answer first looked like the end included. For a session found by a page that answered 200 and later turned the visitor away, that count is the GETs sent after that page's request; the pages asked again after a new sign-in are still all those since the last good check. A check that holds is one request, the check page asked with the session; one that fails also signs in again (`-login`) and asks the check page once more. Every check is counted as a request of the run.
- **A session that failed its check, with `-login` (or a `-role-login`).** The run signs in again, asks again the pages requested since the last good check (counted and entered in the ledger as any request) and says so in a note: `the session ended after /logout was requested; signed in again; 37 requests asked again`. The URL that ended the session is not asked again: when it is not named (a response cleared no cookie), a session that ends again right after signing in sends the requests since the sign-in once more, one at a time with a check after each, finds the one that ends it, and the note names it (`/logout ended the new session when asked again and is not asked again`). A session that ends 5 times stops the run as below. A run that cannot sign in again (`-max-requests` leaves no room for a sign-in, or the sign-in fails) stops sending at that check, whatever else a limit says: the summary's `session_lost` and a failure naming why it could not exit 3, never a run that goes on as an anonymous visitor. The failure counts the requests sent since the sign-in, or since the last good check, that may have been answered without the session. The same holds when a 401 or a redirect to the sign-in page is tested by signing in again (no check page) and that sign-in cannot be made: the failure is `the session may have ended: …`.
- **A session that failed its check, given with `-cookie` or `-header`.** The run cannot sign in again. From the check that finds it ended, it refuses every later request with `the session ended: …`, lists the failure (naming the first answer that looked like the end, `/logout answered 302 to /login`), and exits 3, a failure that names no target. The failure says what is true of the requests sent meanwhile: with an answer that looked like the end, `N GETs answered after that answer, already in flight, may have been answered without it` (or `no other GET was in flight when that answer was read`); with none, `the N GETs asked since the last good check may have been answered without it`. Treat those answers as an anonymous visitor's. Give a fresh session and `azhaq resume`.
- **With workers (`-serve`).** The same holds. A worker that sees a 401, a redirect to the sign-in page or a cleared session cookie tells the run, and the run makes the check; the requests of every worker count toward the 50. After a new sign-in the workers take the new headers with their next task, and the pages they asked since the last good check are asked again. With a session that cannot be renewed the run lends no more work and ends with the failure above.
- **Sweeps and page tasks.** The `-dirs` and `-params` tasks, and the `-browser` page loads and `-screenshots`, that ran since the last good check run again after the new sign-in: what they reported is dropped and they ask again with the new session. The note counts the requests they sent in the same stretch. A task that ran again and met a session that ended once more is not run a third time; `azhaq resume` runs it.
- **`roles`.** Each signed-in role's session has its own check (a page only a live session reads), every `-canary-every` requests, in the role's own run as in the replay: the `-canary` URL is the run's check page, a lost session stops that role's run (exit 3, `session_lost` naming the role) and its `-role-cmd` renews it; see [roles](commands/roles.md). A role's logout is requested like any other URL, and the check says when it mattered.

## Budget, pace and the kill switch

Three controls bound what a run sends. They hold for every request to a target, Chrome's included.

- **Budget.** `-max-requests` is how many requests to targets a run may send. Port connects and UDP datagrams count too, and so does each redirect a command follows (`fuzz -r`, `probe -fr`): the budget can stop a run before a hop it does not cover. `0` means no cap.
- **Pace.** `-rate` is requests per second to targets, over all hosts. Chrome's requests count too, and so do port connects, UDP datagrams and DNS queries to a target's own name servers: one pace for everything a run sends to targets.
- **Kill switch.** `-kill-file PATH` names a file that stops all sending when it exists. The default is `DB.stop`.

The budget holds for each run: `azhaq roles` is one run whose budget (the run options' `-max-requests`) covers every role's run, the history reads and the replay together; `azhaq resume` sends up to as many more as its own `-max-requests` says. Other limits end a run the same way: [exit code 4](OUTPUT.md#exit-codes) lists them. `azhaq plan` prints what a run would send before anything goes out.

### The kill file

- Create the file. Every request, connection and query looks for it at the moment it is sent, so none starts after the file exists. That includes a request already waiting for `-rate`: its wait ends within 100 ms and it is not sent.
- Chrome is held the same way for each request it makes: a request Chrome was already let send before the file existed is not recalled, and neither are the frames of a WebSocket it had open or the rest of a response it was reading. Those end when the run closes Chrome.
- The run exits 4. Its `stopped` says `the kill switch: kill file PATH exists, N tasks known and not done (remove it, then azhaq resume)`.
- Remove the file, then run `azhaq resume -db DB` to continue.
- A drop-in command without `-db` has no default kill file.
- `azhaq roles` uses `roles.stop` in its `-dir`. It stops the runs of the roles and the history reads and replay after them, and `roles` exits 4.

### Signals

Ctrl-C, `kill` and a hangup (SIGINT, SIGTERM and SIGHUP) all stop a command the same way. It exits 4, prints its summary and seals its ledger.

## Proxies

One rule holds for every command that sends HTTP to a target: `run`, `crawl`, `probe`, `dirs`, `fuzz`, `params`, `shots`, `roles` and the commands `watch` and `resume` repeat.

- `-proxy URL` (an `http://`, `https://` or `socks5://` URL; `fuzz` also takes `-x`) sends every request of the command through it. The proxy sees each one, and the ledger counts the same. That holds for the requests `roles` makes between its runs too (its sign-ins, the read that asks a refused role for the reason, a renewal). A request that could not reach the proxy (a dead `-proxy`) sent nothing: the error names it (`proxy 127.0.0.1:1: connection refused`), the ledger lists the request as `not_sent`, and no count of requests sent holds it.
- `-proxy` sends everything through the proxy, loopback targets (`127.0.0.1`, `localhost`, `::1`) included: that is how to put a local lab in Burp.
- Through an HTTP proxy a plain-HTTP request names its URL in the request line (`GET http://127.0.0.1:3001/path`) and sends a `Host` header you set as you set it, as curl does. The proxy connects to the URL's host, never to the one the `Host` header names.
- Without `-proxy`, the environment's `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` apply by Go's rule, as in ffuf, httpx and katana: a loopback target always stays direct, so a company proxy in the environment never gets your local labs.
- `azhaq mcp -proxy URL` is fixed at start and sends every tool's requests through it, loopback targets included; `-chrome-proxy` is the proxy of Chrome's own connections. [MCP](MCP.md) says what `azhaq_ports` and `azhaq_dns` do with an http proxy.
- Through an http or https `-proxy` the run asks the proxy once for its own answer, with a request addressed to the proxy itself (`GET /` at its address), not sent through it. The ask is made once for the run: `roles` and every run it makes share it. A proxy that adds its own `Server`, `X-Powered-By`, `Via`, `X-Cache` or cookie to every answer would otherwise make the target look like the proxy's software. A header of a target's answer that has the name and the value of one the proxy's own answer showed is not read as the target's: no product, version or advisory comes from it, and a note says how many answers carried it and which header (`-proxy 127.0.0.1:8080: 12 of 12 answers carried a Server header equal to the proxy's own ("BaseHTTP/0.6 Python/3.14.4"); …`). Only a value the proxy's own answer showed is dropped: a header it did not show stays the target's, and so does a `Server` the proxy passes through from the target. The headers read are `Server`, `X-Powered-By`, `Via`, `Set-Cookie` and every `X-` header that names software (not `X-Frame-Options` and the like). A proxy that adds a header only to the answers it forwards shows none of its own, so that header is still read as the target's. A proxy in reverse mode answers a request addressed to it with the target's own page, so the target's headers are then the proxy's own and are dropped, and the note says so.
- A proxy that cannot be asked (it refuses a request addressed to it, or fails) is said in a note. Every product or version that only a header named is then marked `via_proxy` in its row, as read through the proxy, and no advisory is matched to such a version. Nothing is dropped and nothing is trusted silently. A `socks5://` proxy relays the connection and has no HTTP answer to ask for: a note says it was not asked.
- The request to the proxy is counted like a request to a target, because a proxy that forwards every request to one upstream sends it on to the target. It spends from `-max-requests`, waits for `-rate`, is in the summary's `requests`, and the summary names it (`1 request to the -proxy itself (127.0.0.1:8080), for its own answer`). The ledger lists it once, with class `proxy`, and the ledger's count, the summary's and the proxy's own agree. The scope does not hold it: the proxy is the user's. If `-max-requests` is spent before the ask, it is not sent: the proxy counts as one that could not be asked, with the note and the `via_proxy` mark below. `plan` names the ask in what it would send and in its estimate (a `proxy` stage of 1 request). A process that cannot share the ask asks for itself and counts it in the requests it reports: each `azhaq mcp` call, whose requests the server's budget adds up, and each `worker`, whose requests the run counts.
- Not target requests, so not covered: `subs -proxy` and `-source-proxy` (the name sources), `urls -proxy` (the archives), `notify -proxy`, `dns -proxy` and `ports -proxy` (SOCKS5 for DNS and for connects).

## Workspaces, runs and resuming

The summary's `next` lists commands worth running after a run: see [OUTPUT](OUTPUT.md#next).

- A **workspace** is one SQLite file, set with `-db`. Every run into it adds to it, and keeps every run: a later run does not replace the graph of an earlier one. `query`, `show`, `export`, `diff` and `watch` read it, the newest run by default; `hunt` and `report -findings` read every run of it by default, so a follow-up run adds to their list, and each row names the run that found it. A finding that two runs both made is one row, under the first run that found it. `azhaq query -db FILE -runs` lists the runs by their `run_id` (the one a run's summary has); `query`, `show` and `diff` take `-run ID` to read another, and `hunt` and `report -findings` take it to read one run alone.
- A **run** is one pass into a workspace. `azhaq resume` continues a run that a limit stopped.
- A run keeps the answers it got in its workspace until nothing is left to resume. A run stopped by a limit, Ctrl-C or a signal that it handles (SIGTERM, SIGHUP) is resumed without asking again what it already asked.
- A run that was **killed** (SIGKILL, a crash, a power cut) is different: the [ledger](#the-ledger-and-its-seal) has a request as it leaves, so the last ones may have gone out with no answer stored. `azhaq resume` reads the ledger lines after its last seal. A read (GET, HEAD, OPTIONS) whose answer was lost is asked again, and the summary counts them: `N requests sent before the run was killed had no stored answer and were asked again`. A port scan keeps the ports it has finished (and, for a range, its finished addresses) about every second, so the resume asks the ports after them; the connects made after the last of these and before the kill are asked again, and the summary counts them (`N connects made before the run was killed had no stored answer ... and were asked again`). A write (any other method, a GraphQL POST included) is never sent again: it is held back by its method, URL and body, listed under `skipped` (`sent before the run was killed, its answer was not stored: not sent again (POST URL)`) and counted in a note, and what it belonged to continues without it. Chrome's writes (`-browser-writes`) are held by method and URL. The hold stays for every later resume of that run. It needs the ledger: with `-ledger off`, nothing says what was in flight. `fuzz` with `-db` keeps the inputs it asked every second, so what is asked again is what the last second held ([fuzz](commands/fuzz.md#stopping-and-resuming))
- The requests of a run that was stopped and resumed add up to a few more than those of one uninterrupted run, not twice as many.

File names and the runs that have no `-db` are in [OUTPUT](OUTPUT.md#the-workspace).

### Partial port scans

A port scan that the budget or the kill file cut short keeps the open ports it found. It also keeps the ports it asked, in a row marked `"partial":true` with `asked_ports`.

- `azhaq resume` asks only the other ports.
- A [default port scan](commands/run.md#default-port-scan) has two passes, and a row it keeps says which one it was in: `"pass":1` or `"pass":2`, with `ports_left`, the ports that pass had not asked of the address. An address that answered pass 1 keeps a row with `"pass":2` before pass 2 begins. The summary's `stopped` names the pass.
- It prints the open ports it finds as `ports` does: `-json` for objects, `-quiet` for the summary only.
- Ports an earlier run printed are not printed again, so the rows of the runs add up to the scan's.
- Its row, and `query` and `show` after it, hold every open port.

## The ledger and its seal

The ledger is the record of what a run sent: a line for each request, connection or query that left, and none for one a stop (`-timeout`, the kill file, Ctrl-C) cancelled before it did. [What a line means](OUTPUT.md#what-a-line-means) says it for each kind. It has one JSON line for each, with its class:

- `target`: a host the run was pointed at.
  - HTTP requests.
  - Chrome's requests, each once it has left, and its WebSocket handshakes with their path.
  - TCP connects and TLS handshakes.
  - UDP datagrams.
- `source`: a third party asked about the targets: the subdomain sources, the archives of `urls`, RDAP and RIPEstat, search engines, a scope platform, the services `notify` posts to, crt.sh's database and a mail server.
- `dns`: each query sent to a resolver.

Each line has its time, its class, the URL or `ip:port`, the host, the scope rule that allowed it (a target's) and the collector. A `probe` line, the bytes a port identification wrote to a connection, also has them in hex (`sent`), so the probe can be sent again by hand. [OUTPUT](OUTPUT.md#the-ledger) lists the fields. The ledger lists everything a run sends: the code that sends is `internal/egress`, and no other code can open a connection.

- **Chain.** Each line carries the hash of the one before, so an edited, removed or reordered line is caught.
- **Seal.** A run that ends writes a `seal` line, so lines cut from the end are caught too. The summary names the seal (`sealed 3f9c…`), and `ledger -verify` prints the last one.
- **Limit.** The chain alone cannot tell a ledger from one with lines removed and the rest re-chained. A seal kept apart from the file can: see [What `-verify` proves](commands/ledger.md#what--verify-proves), [Checking against a kept seal](commands/ledger.md#checking-against-a-kept-seal) and [Keeping the seal elsewhere](commands/ledger.md#keeping-the-seal-elsewhere).
- **Not listed.** The user's own endpoints: a `-replay-proxy`, the link of a worker to its run, and where `-seal-to` posts the seal. They are not requests about a target. Chrome's own background services are refused, not sent.
- **The proxy's own answer.** The one request a run through an http or https `-proxy` addresses to the proxy itself is listed, with class `proxy`. It is counted in the summary's `requests` like a request to a target, because the proxy may forward it ([Proxies](#proxies)).
- **File.** `DB.ledger.jsonl` sits next to the workspace. Later runs into the workspace, and `azhaq resume`, append to it.
- **Options.** `-ledger FILE` writes it elsewhere, and `-ledger off` writes none. A drop-in command without `-db` writes one only with `-ledger FILE`.
- **Roles.** `azhaq roles` keeps one ledger, `roles.ledger.jsonl`, in its `-dir`.
- **Helpers.** A `-role-cmd` command runs with the proxy variables pointing at a loopback proxy of azhaq's, so its requests are held to the scope, the budget and the pace and are in the ledger, a plain request with its method and URL and an HTTPS one as `CONNECT host:port`, under the collector `role-cmd:NAME`. A request it makes without honouring the proxy variables is not azhaq's and is not in the ledger or held to the scope, so a ledger of a signed-in run is complete only for what went through azhaq; `-role-cmd-direct` runs the command with no proxy, and then none of its requests are. Give tokens directly or use `-role-login` to keep every request in the ledger.

`azhaq ledger -verify FILE` checks the chain and the seal. `-summary FILE` counts the lines. `-csv FILE` exports them for a client report or a blue team's deconfliction. The [`ledger` page](commands/ledger.md) has the details, including exit 3.

## Failures: fan-out, partial and degraded

A failure is work that did not get its answer. The summary lists each one and counts them in `failures`. Exit code 3 says the run did not do its job; exit 0 says it did, with the failures it names: see [Exit 3](OUTPUT.md#exit-3) for the rule. Fan-out and partial failures are counted like any other and do not alone make a run fail. `-strict-exit` (and `-fail-on-errors`) makes any failure exit 3.

### Fan-out

Fan-out is what you did not ask about. It is a name found on the way, and the third-party lookups (subdomain sources, archives, RDAP) of a domain that is only the domain of a URL you mapped.

- A failure there is listed with `"fanout": true`, so you can see it is not your target. It is counted in `failures`, and does not make the run fail by itself: the lookup is not what you asked for. `-strict-exit` makes it exit 3.
- Ask for the domain itself (`-domain`, `subs -d`, `urls -d`) and its failures count.

### Partial

A failure is partial when one source failed while other sources answered for the same domain.

- It is listed with `"partial": true`, which says the names other sources gave stand. It is counted in `failures` and the run exits 0 when its job is done: a pipeline that wants to stop on any source that did not answer reads `failures` or passes `-strict-exit`.
- crt.sh holds the most names of any certificate log, but it is also the flakiest: gateway 5xx are common. A run that got its names from other sources should not fail a CI gate over a transient crt.sh failure. The failure is still listed.
- The summary's `sources` block and its last line say how many sources answered and which failed.
- An archive of `urls` that failed after giving URLs is a different case: the results are short, so `urls` exits 3 with `complete: false` ([urls](commands/urls.md#summary-and-exit-codes)). One that failed at once, with another answering, stays exit 0.
- crt.sh is among them: its transient 5xx is listed and counted, the run exits 0 while other sources answered (3 with `-strict-exit`), and a retry (`azhaq resume`) asks it again.

### Degraded

A run is degraded when every source or archive failed, so an empty answer is not an honest zero. `subs` also sets `degraded` when a source in the default set failed while others answered. Its names are listed, and the exit code is 3 only when no source answered (or with `-strict-exit`): the sources that failed are named in `failed` and counted in `failures`. The field is described in [OUTPUT](OUTPUT.md#the-summary).

### Which DNS answers are failures

- A name answered SERVFAIL on every attempt, by two resolvers or more, on two passes, is not a failure. The resolvers answered alike, so the name's own DNS is broken for everyone: a lame delegation. The name is dead, with `result` `servfail`.
- Resolvers that time out, answer REFUSED (refusing this machine), or give SERVFAIL from one resolver alone, are a failure.
- One resolver's NXDOMAIN does not make a name dead. Nor does an answer without an address: `nodata`, or a CNAME chain that ends without one.
- In those cases a second resolver is asked once, and the name is dead only when both agree. A public resolver answers NODATA now and then for a name every other one resolves.
- The second resolver is another operator's. With the default pool, 1.1.1.1 is checked with 8.8.4.4, not 1.0.0.1.
- Names under a wildcard zone and special-use names are not asked twice.

## Takeover candidates

A takeover finding is a name whose CNAME points at something gone, or whose front page is a hosting service's page for an unclaimed name. Each has a `status`:

| Status | Meaning |
| --- | --- |
| `candidate` | What was observed (the CNAME, its target, the answer for the target, the service it matched) does not show the name is free. The row says so. |
| `verified` | The service itself answered, from the name's own front page, with its documented "nothing here" page, and the name's CNAME is on that service. |

Only the services whose pages are listed below under `strong` have such an answer to read. The `dangling` services (Azure, Elastic Beanstalk) have none that needs no account, so a `dangling` row stays a `candidate`, and so does a domain no DNS answer shows (the check asks no registry). The summary counts the two apart (`takeover_candidates`, `takeover_verified`). Confirm each by hand before reporting it.

| Strength | Meaning |
| --- | --- |
| `strong` | The CNAME points at a hosting service whose own page says nobody claimed the name (`verified`), or at a name whose ICANN domain has no DNS answer (`candidate`: no registry was asked). |
| `dangling` | The CNAME points at a web name on Azure or Elastic Beanstalk that does not resolve. It rests on that one DNS answer: see [What a dangling row rests on](#what-a-dangling-row-rests-on). |
| `page` | One of those services' own pages, with no CNAME known (`candidate`: the name is not shown to be on that service). Where DNS shows the name points elsewhere, nothing is said, unless the table knows no CNAME of the service: then the page stays a `candidate`. |

- The hosting pages that make a name `strong`: GitHub Pages' "There isn't a GitHub Pages site here.", S3's `NoSuchBucket`, Heroku's no-such-app page, Pantheon, Ghost, WordPress.com, Help Scout, ReadMe, ngrok, Bitbucket and Surge.
- Forty-two more providers have a page of their own that makes a name `strong` beside a CNAME to them, from the list's entries, the takeover templates of nuclei-templates for the providers the list lacks and, for fifteen of them, the provider's own documentation of the CNAME target. With CNAME targets named by the list or the templates: Agile CRM, Airee.ru, Anima, AnnounceKit, Gemfury, GitBook, HatenaBlog, Help Juice, Helprace, JetBrains YouTrack, LaunchRock, Strikingly, SurveySparrow, Uberflip, UptimeRobot, Worksites and Wix. With a CNAME target from the provider's own documentation: AfterShip, Better Stack Uptime, Big Cartel, Clever Cloud, Frontify, GoHire, HelpDocs, Intercom, Meteor, PageWiz, redirect.pizza, Simplebooklet, Sprintful, Teamwork and Wasabi. Without one (the sources name no CNAME target): Aha!, Canny, Cargo, Framer, GetResponse, Read the Docs, Short.io, SmartJobBoard, Softr and Wishpond. Their page names the provider or is the list's own, so it is a `candidate` with no CNAME known, and with a CNAME that is not known to be theirs (the row says so); `verified` needs a CNAME target the table knows.
- A page other sites can show (for example "Account not found." or "404 Blog is not found") counts only beside a CNAME to its provider: with no CNAME, or a CNAME elsewhere, nothing is said. The web sweep keeps the provider's page it saw (the `takeover_page` field of its row) and the summary judges it against the name's CNAME chain: a name whose CNAME ends on the provider and whose front page is the provider's page is `verified`.
- Where the provider's template names a status code or a response header, the answer must have it too: status 404 for AnnounceKit, GoHire, Softr, Surge, UptimeRobot (with the header `Server: Caddy`) and Wix, 200 for Sprintful, 302 for Better Stack Uptime, and a header for Bitbucket (`text/plain`), redirect.pizza (`text/html`) and Wasabi (`wasabis3`: Wasabi answers with S3's body, and only the header tells the two apart). A row stored by an earlier version has no status or headers: beside a CNAME to such a provider it is a `candidate`, never `verified`.
- Left out: a provider the list marks "Not vulnerable" (Fly.io, HubSpot, Kinsta, UserVoice, Zendesk), and a provider whose sources name no CNAME target and whose page alone does not tell it from other sites. Sixteen more that the list or the templates name are left out because the provider's current documentation names no CNAME target for the page, could not be read, or (SurveyGizmo) the template's text is not a "nothing here" page: Campaign Monitor, Cargo Collective, Flexbe, GreatPages, JazzHR, Leadpages, Mashery, Pingdom, Proposify, SmugMug, Squadcast, SurveyGizmo, Tave, Tilda, Vend and Wufoo.
- A cloud's shared suffix such as `elb.amazonaws.com` is no registry and never counts as an unregistered domain.
- The Azure services for `dangling` are the 20 suffixes of the table under [What a dangling row rests on](#what-a-dangling-row-rests-on), App Service, Blob Storage, Front Door and Traffic Manager among them.
- azhaq reads DNS answers (`subs -live`, `dns`, `run`) and front pages (`probe`, `run`). Even a plain `subs -live` flags a candidate.
- To tell a free domain from a taken one, the check asks your resolvers for the SOA of a CNAME target's registrable domain (a known hosting service is not asked). A domain outside the scope (`-allow`, `-scope`) is never asked: the row says `takeover-not-asked` and why, no free-domain finding is made for it, and the summary counts these targets in a note: `not asked: N CNAME targets on a domain outside the scope`. Add the domain to `-allow` to have it asked. `-no-takeover` (`run`, `dns`) turns the check off, and with it every question about the target or its domain; the `dangling-dns` record stays, as it is made from the name's own answer.
- How a candidate is printed: see the `takeover` field in [OUTPUT](OUTPUT.md#the-summary).
- **A dangling CNAME is also a record of what was measured.** A CNAME chain that ends at a name that answered `NXDOMAIN` is a `dangling-dns` record, whether or not the target is on a provider's list: the chain, the answer and the resolver that gave it are observed, and a `dig` command shows them again. It is a lead, labelled `candidate`, of severity info: NXDOMAIN does not show the name is free, and the record says nothing of who may create the name. It is a finding, labelled `observed-dangling`, of severity low, only when the service's own answer shows the name unclaimed (a verified `takeover`). The takeover, where there is one, stays a candidate: a lead whose check is to claim the name at the service, which azhaq does not do. A target that is the owner's own name, and a name only a wildcard answers, are not dangling. See [dangling](OUTPUT.md#dangling).

### What a dangling row rests on

A `dangling` row is a `candidate`. Its `evidence` states what was observed: the CNAME, its target, the NXDOMAIN answer and the service it matched. Its only evidence is that the CNAME target answered NXDOMAIN, and NXDOMAIN does not show the name is free: a disabled Traffic Manager profile or a deleted database answers it while its owner still holds the name. The row, the `-json` row and `hunt` say so (`unverified who can claim TARGET: NXDOMAIN does not show the name is free`): the unverified part is who can claim the name, while that the CNAME dangles is the separate `dangling-dns` record, itself a lead labelled `candidate`. `hunt` ranks that record straight after the findings when the target is under a zone where an outsider can register a name, and last among the leads otherwise. The check sends nothing to the provider.

Each service rests on its entry in the public takeover list (can-i-take-over-xyz), which azhaq's table copies. The entries were read on 2026-12-12, the `list` field of the row names the entry and that date, and the list changes as providers change: open the entry and read its status before relying on the row. Five Azure suffixes are not on the list: for them the `list` field names what the row rests on instead, nuclei's Azure takeover template or Microsoft's own page on dangling DNS entries, each read on 2026-12-11.

| Suffix | List entry, or the other source |
| --- | --- |
| `.azurewebsites.net` | Azure App Service |
| `.cloudapp.net` | Azure Cloud Services |
| `.cloudapp.azure.com` | Azure virtual machine public IP name |
| `.blob.core.windows.net` | Azure Blob Storage |
| `.azure-api.net` | Azure API Management |
| `.azurehdinsight.net` | Azure HDInsight |
| `.azureedge.net` | Azure CDN |
| `.azurecontainer.io` | Azure Container Instances |
| `.database.windows.net` | Microsoft Azure |
| `.azuredatalakestore.net` | Microsoft Azure |
| `.search.windows.net` | Microsoft Azure |
| `.azurecr.io` | Microsoft Azure |
| `.redis.cache.windows.net` | Microsoft Azure |
| `.servicebus.windows.net` | Microsoft Azure |
| `.visualstudio.com` | Microsoft Azure |
| `.azure-mobile.net` | not on the list: nuclei-templates, `dns/azure-takeover-detection.yaml` |
| `.azurefd.net` | not on the list: nuclei-templates, `dns/azure-takeover-detection.yaml` |
| `.azurewebsites.windows.net` | not on the list: nuclei-templates, `dns/azure-takeover-detection.yaml` |
| `.web.core.windows.net` | not on the list: nuclei-templates, `dns/azure-takeover-detection.yaml` |
| `.trafficmanager.net` | not on the list: Microsoft Learn, subdomain-takeover, the table of services (Azure Traffic Manager) |
| `.elasticbeanstalk.com` | AWS Elastic Beanstalk |

To confirm one, ask the provider whether the name is available, from an account you hold and with the owner's permission: the provider's create form or its name-availability check (for Elastic Beanstalk, `aws elasticbeanstalk check-dns-availability --cname-prefix NAME`; for Blob Storage, `az storage account check-name --name NAME`). Registering the name is the takeover itself: do it only when the engagement allows, and release it afterwards.

## Known-issue matching (`-advisories`)

azhaq names a service's product and version from the wire (an SSH greeting, an HTTP `Server` header, a protocol's own answer, a technology a page names with its version). Matching takes the step after that and no further: it matches each product and version the run *already confirmed* against public advisory records, and reports each match as a labelled lead. It is on by default in `run` and `ports`, and `-advisories=false` turns it off. It is identification, and optionally read-only confirmation — never exploitation. Through `-proxy`, a header the proxy's own answer shows is not the target's, and a version only a header gave through a proxy that could not be asked is matched to no advisory ([Proxies](#proxies)).

- **The index is built in.** azhaq carries an advisory index, built from public records by a script in the repository (`go run ./scripts/advindex`) and embedded in the binary. It holds every record of the CISA Known Exploited Vulnerabilities catalogue, and the NVD records, with their CPE version ranges, of the products azhaq fingerprints: the services its port scan names, the technologies its page fingerprints name, and the products of its `-cpe` catalogue. Each record keeps its CVE id, the version ranges or listed versions NVD gives, its CVSS score, whether it is on KEV, its CVSS attack vector when the record states a local (`AV:L`) or physical (`AV:P`) one, the protocols and features its own description states as preconditions (a short name and the quoted clause), and, when its own CNA names as affected a product that is not the one it is filed under, that name (up to two). `azhaq version` and the [plan](commands/plan.md) name the index with its date and size (`advisory index DATE (N records)`), and the summary's note repeats it, so a stale index reads as stale. The index is a lookup: nothing is sent to find it or use it, and azhaq does not update it on its own. To refresh it, run `go run ./scripts/advindex` with network access (it downloads the public KEV catalogue, from CISA's site or, when that refuses a script, CISA's mirror on GitHub, and the NVD feeds, into a cache folder, and sends nothing else) and build azhaq again. The table that says which NVD product each name azhaq reports is (`internal/advisory/cpemap.tsv`) is in the repository. Its header gives the reason for each port scan name it leaves out (`# left-out:`), each that has no NVD record (`# no-record:`) and each whose reader states no version (`# no-version:`). The generator writes, when asked, what the table does not cover: the catalogue products it has no line for, and the port scan's names that reach no record and have no reason in the header.
- **A name two products answer to.** When a product name is the name of more than one NVD product and only a catalogue's guess gives it, the index keeps the product another name reaches at a strictly better tier. When none is better, a lead for it lists every candidate (`candidates` in the JSON) and its precondition starts with `product ambiguous`, so it is `conditional` and is never dropped. A lead for a name more than one product answers to says which vendor and product its record is of (`cpe` in the JSON, `NVD product vendor:product` on the line).
- **Your records add to it.** `-advisory-source FILE` reads OSV JSON from a file (a record, a list, `{"vulns": [...]}`, or JSON lines; the OSV bulk downloads are Apache-2.0 data) and works offline. `-advisory-source https://…` asks that URL once, as a third-party source like any other: recorded in the ledger as a source, held to the kill file, and a failed fetch is a failed source in the summary (exit 3), never silence that reads as no matches. The records are matched as well as the index, never instead of it.
- **What a lead means, and what it does not.** A lead says the version a service stated lies inside (or outside) the range the record lists for that product. It does not say the service is exploitable. A distribution's package keeps the old version number after a security fix is backported, so a `version-only` lead on a packaged service may be fixed; a record NVD has not analysed yet has no ranges, so it is not in the index; a product azhaq cannot name, or whose version is not a release of it (the version of Microsoft IIS is the Windows level, of Apache-Coyote the connector's), is not matched; and no lead is not proof that nothing applies. The default is to list the leads that apply (`version-only` and `conditional`) and the `not affected` ones of KEV advisories (so that a patched version of a well-known flaw says so); the other `not affected` records of the index are counted in the note and not listed. Your own records keep every label.
- **Part 1 sends nothing.** The match is a pure lookup over the products and versions held in the run's observations (the port scan's services, the `Server` header of a web answer, and the technologies a page names with a version). No request is made to a target to decide it.
- **Labels are exact, or say they are not.** A version is compared with the advisory's own range syntax — semver, and epoch-version-release (`1:9.6p1`, `2.4.25-3ubuntu1`) where the banner gives it. A lead is `version-only` (the version seen is inside the affected range and nothing else was checked; the stored row and the JSON name it `affected`), `not affected` (outside it), or `conditional` (inside it only under a precondition the match alone cannot see, which the lead names, or the comparison itself is uncertain, which the lead says rather than guessing: a version such as `9.4.z-SNAPSHOT`, with a word where a number belongs, cannot be ordered against a range, so it is `conditional` and never `not affected`). A record whose NVD configuration also names a platform the product runs on, or whose ranges are for a named edition (a long-term release line and the weekly one), is `conditional` for a version inside its ranges, and says which. So is a record whose own CVSS attack vector is local or physical: the lead says `needs local access` or `needs physical access`, because by the record's own score the network alone does not reach such a flaw (some are reachable in practice, so the label is conditional, not not-affected). That condition is taken from the vector the record states (the primary metric of the newest CVSS version it has: v4.0, v3.1, v3.0 or v2); a record with a network or adjacent vector, or none, is labelled as before. A record whose own description states a protocol or a feature as a precondition is `conditional` too, and the lead says it with the words it came from: `needs HTTP/2: "The HTTP/2 protocol allows a denial of service…"`, `needs mod_rewrite: "Improper escaping of output in mod_rewrite…"`. The index builder reads the description with a small vocabulary of how an advisory says "only when": HTTP/2, HTTP/3 and QUIC; an Apache or nginx module (`mod_X`, `ngx_X_module`) the sentence names before the product; "when configured with/to …"; "if … is enabled", installed or active, with a plugin, module or feature named; "with … enabled"; a non-default setting. A condition is never added from a list of what a flaw is thought to need, a sentence about the fix or a workaround is not read, and a clause that says the opposite (not enabled, enabled by default) is not a condition. A conditional match ranks below the matches with nothing open whatever either scores, and every match stays listed: the label and the rank change, nothing is hidden. Where the run saw the condition settled, the lead says so and is `version-only` again: a probe's `http2` field (h2 over TLS ALPN, or an upgrade to h2c answered) settles an HTTP/2 condition (`settled: HTTP/2 offered (ALPN h2)`). No probe records that a listener refused HTTP/2, so a listener nothing asked leaves the condition open. A record whose CNA names no product (`n/a`, as most records before 2018) is not judged by its text. Every lead carries its advisory id and URL as its source, the version seen and the range that says why, and, from the index, whether CISA lists it as exploited and the CVSS score the record states.
- **A pre-release build keeps its suffix.** A version a header or a page states with a `dev`, `rc1`, `beta2`, `alpha` or `snapshot` suffix (`8.1.0-dev`, or PHP's `8.1.0RC1`) is kept whole, in the row and in the match. It ranks before its release: a record that lists `8.1.0` does not list `8.1.0-dev` unless its range says so. A distribution's build tag (`2.4.41-ubuntu4`, `2.4.41-1ubuntu1`) is not a pre-release, and the technology fingerprints do not take it into the version. The row keeps the raw header, and `azhaq show` prints it.
- **Part 2 reads, and only reads.** `-advisories-confirm` (off by default; with the matching on, and a scope: `-allow`, `-scope` or the targets given) may make, for each distinct path the version-only or conditional advisories of a service name, the one benign read they name: a `GET` of its documented version, build, status or info path (`azhaq_confirm_path` in the record), or of `/` to read the version the service states in its headers when it names none. That is the kind of request nmap's default scripts make: it observes, it never actuates. Never a payload, an injection string, a login attempt, a request that changes state, or anything that tries to trigger the issue. If settling an issue would need any of those, azhaq does not confirm it: the lead stays at its Part-1 label and says why. A confirm path that is not one plain path on the service itself is refused when the records are read.
- **Confidence is not the match label.** A confirmed lead is `observed` (the read itself settles where the version stands — and, where the advisory names a precondition, that the precondition holds), `inferred` (the read narrows the match but leaves something open, which the lead names), or `claimed` (a range match only: nothing was read that settles it, or nothing could be read). A range match is never printed as a proven, exploitable finding.
- **One lead for each listener and product.** The advisories of one product on one listener (address and port) are one lead, not one line for each: its fields are those of its top advisory (the ones that apply first, then those whose record names the product before those whose record names another component, then `version-only` before `conditional`, then those CISA lists as exploited, then the higher score), and it holds the count by label, how many of those that apply are on KEV, the highest score and the whole sorted list. A service with ninety advisories is one line and one stored row. A name and its address are one listener (the run's scan row, the address a web answer came from, or a DNS answer with one address says so): the lead lists every name it was reached by in `names`. The Server header and the technologies a page names with a version are one version of a product, the most specific seen, and an advisory id counts once in a lead, as its strongest label. The list is kept whole in the JSON summary, the stored row, `azhaq export -format findings` (one record for each advisory, each naming its lead in `lead`) and `-verify`'s findings; a text summary (the run's and `ports`' line, the `hunt` row, the Markdown of `azhaq report -findings`) names the top three advisories of a listener and product in that order and counts the rest by label (`and 41 more: 30 affected, 8 conditional, 3 not affected`), and never prints a line for each. The JSON rows and the JSON Lines keep every advisory.
- **Counts add up.** Each lead is one stored `advisory` observation (azhaq `show` lists them), one line of text output (not a row of the JSON stream), and one entry of the summary's `advisories`. The summary's note counts the leads, the listeners and the distinct advisories they hold by label, in the words `report -findings` uses (`3 version-only, 1 conditional, 0 not affected`; `version-read` when a confirmation read restated the version), and by confidence, when confirmation ran, from those rows: an advisory that two products of one listener match is one, and the run's other counts are unchanged: advisory leads are not map rows. Confirmation reads go through the same egress chokepoint as every request — scope, `-deny-path`, pace, `-max-requests`, kill file — and are ledger lines of the collector `azhaq-advisories`. A service is confirmed once for each distinct path its advisories name, and a read is made once for each origin and path in the run: the advisories of the index name no path, so ninety of them are one `GET /`, and each is judged against the answer. A read the scope refuses is a note, not a failure; a read that gets no answer is a failure (exit 3).

## Read-only verification (`-verify`)

`-verify` (on `run` and `ports`) takes one step past naming a service, and no further: for each service the run named, it makes at most one read from a fixed, enumerated list of checks, and labels what the answer settles. A read is one request, or two where the check says so: the second goes on the same connection and only after the first was answered with no credential. A listener is one service whatever names reached it: a name and its address are read once, and the result lists the names. There is no way to name another request, and the list is printed, with the exact request and the precondition of each check, by `azhaq plan` and in the `run` docs before anything is sent.

- **The fence is exact.** A check sends only what a client with no credentials would send to read information the service already gives anyone: a protocol info or hello command (`INFO server` to Redis, an `isMaster` OP_MSG to MongoDB, `version` to memcached, and the others in [the table of checks](commands/run.md#read-only-verification)), , the one benign read an advisory names, or, for a web product the catalog names, one `GET` of the page or API call its docs say anyone may read (below). A service that asks for a credential is `version-only` and gets no second request. Never a payload, never a write or state-changing command, never a credential or a guessed password, never a request that tries to trigger a flaw. If settling a question would need any of those, azhaq does not ask it: the result stays at the label the read supports and names the precondition left open.
- **Seven labels, never merged, each naming only what was observed.** `proved`: the answer shows the thing named and was compared with a control, and proved names what was compared only, never exploitability, which is never tested. `observed`: one answer shows the thing named — a read answered with no credential sent, or a sign-in with a published default was accepted — and nothing was compared with it. `handshake`: the service opened its protocol with no credential and no data was read; it is never `observed`, which is a read. `version-read`: a service stated a version inside an advisory's range and the advisory names no other precondition; the read re-stated the version and showed nothing of the flaw. `version-only`: only the product and version identification stands (the service asked for authentication, or no read settled more); no unauthenticated read is claimed. `conditional`: the result depends on a precondition the read did not show, which the result names. `named`: a product (and its version, when one was read) no advisory was matched with; it says what is there and nothing more. Each result carries the exact request sent and an excerpt of the answer as its evidence, so every claim in it can be checked against the row it came from.
- **`proved` means compared.** `proved` appears only on a result compared with a control that its row holds in `proof.control` (the request, its answer and how the checked answer differs); a result that rests on one answer is `observed`, `version-read` or `handshake`. A web sign-in is compared with a request with no credential and one with a random wrong pair; a path check or an exposed file with a path that cannot exist; a role's read with a made-up identifier on the same route, or else with the owner's or another role's answer to the same request; a role's write with the object read before it. A row an older run stored as `proved` with no control is read as `observed`.
- **Two kinds of unauthenticated result.** A check names its kind. `unauthenticated-read`: the answer holds state or information the service exposes to anyone (Redis `INFO`, MongoDB `isMaster`, memcached `version`, ZooKeeper `srvr`, an LDAP root DSE, a DNS `version.bind`, an AFP status block, a Minecraft status, a JDWP port's `VirtualMachine.Version` reply, the names bound in a Java RMI registry, the databases and entry counts of Redis `INFO keyspace`, the topic names of a Kafka `Metadata` answer, the extensions of an SMTP `EHLO`, Beanstalkd's `stats`, an ADB device's banner, a Checkmk agent's version, a ClamAV version, a Ganglia cluster). `unauthenticated-handshake`: the service answers its protocol's opening with no credential (the JRMI stream header or `JDWP-Handshake` when nothing more than that came back, Kafka `ApiVersions`, a TDS prelogin, an SMB negotiate, a NetBIOS session request, an X.224 request, a PostgreSQL startup, an Oracle TNS ping, an `OPTIONS`, an AMQP header, an XMPP stream, the greeting a MySQL or TiDB server sends everyone, which names its authentication plugin, and the like), which shows the service talks to a client that has proved nothing and reads no data. A read is `observed` when its answer was read; a handshake is labelled `handshake`, never `observed`, and a row an older run stored as `proved` of kind `unauthenticated-handshake` is read as `handshake`. A DNS server that refuses `version.bind` (`REFUSED`, `NOTIMP`, `SERVFAIL`, or `NOERROR` with no TXT answer) stated no version, so the read is counted as `declined` and is not a result row. Evidence that is not text is printed with each such byte as `\xNN`. Rows stored by an older run keep the kind they were stored with.
- **Severity is a stated ranking, not a score.** An observed read ranks `info`: it shows a version, a banner or a server section, whatever the service (Redis `INFO`, MongoDB `isMaster`, memcached `version`, ZooKeeper `srvr`), and what more access might allow is a lead, not a rank. A version read ranks `info` too, a conditional `low`, the rest `info`: the ranking says how directly the read itself shows the fact. azhaq holds no data to rate a CVSS score and does not print one. A row never ranks above the ceiling its label and kind give in one table (`internal/hunt/severity.go`): `version-only` and `conditional` at most `medium`, a read with no credential at most `medium`, a default login at most `critical`; `observed` has the ceiling `proved` has for the same kind, and at most `low` for a kind `proved` has none for. `report -findings`, `hunt`, `export` (the findings formats and the `secrets` list), the severity a `report` of a roles row guesses, and the run's verify lines and summary all take their severity through it. A row of one read says in `not_tested` what that read left untested.
- **Plain reads of web products.** For a web product the run confirmed and the catalog names (`internal/verify`), `-verify` makes one `GET` of the resource its docs say anyone may read, sent with no credential: Spark's master page, YARN's `/ws/v1/cluster/info`, WebHDFS `LISTSTATUS` of `/`, Flink's `/overview`, Druid's `/status`, ZooKeeper's admin `stat`, Elasticsearch's `/_cluster/health`, InfluxDB's `SHOW DATABASES`, Zeppelin's `/api/version`, the Kubernetes API's `/version`, the kubelet's `/pods`, NATS's `/varz`, etcd's `/health`, the Docker daemon's `/version` on port 2375, Nexus Repository's `/service/rest/v1/repositories` (the count of repositories and their formats and names, never their URLs), and OpenTSDB's `/api/config` and `/api/stats`. Each is asked once for each origin and product, and `azhaq plan` lists them under `-verify`. It is a result only when the answer shows the product's own content (a marker in a `200`); a refusal, a sign-in page or another body is none. No sign-in, no wrong credential and no other request is sent, and OpenTSDB's docs say its HTTP API has no sign-in unless an authentication plugin (2.4 and later) is enabled, so the result says the API answered a request with no credential, which is all the read shows. The kind is `unauthenticated-read`, ranked `info`; the evidence is the status and the start of the answer, or for OpenTSDB's `/api/config` the matched key and its value, and the value of any JSON member whose key contains `pass`, `secret`, `token`, `key` or `credential` is replaced with `[redacted]` before the excerpt is cut, in the result, its proof, the findings and `hunt`.
- **`-verify-logins` is a separate flag, and is not part of this fence.** Its check, a sign-in attempt with a published default credential pair, is not read-only: a sign-in attempt is a write. It is off unless `-verify-logins` is given, never folded into `-verify`. [Published default logins](#published-default-logins--verify-logins), below, is its own fence.
- **Every service the scan names has a check or a stated reason.** A check is one fixed request a client with no credentials sends: the protocol's own version, info or hello command. For most services it is the request the scan already sends to a port that waits, read by the same reader, so a check asks nothing the scan does not. The checks of SMTP, MySQL, Beanstalkd, ADB, the Checkmk agent, Cisco Smart Install, ClamAV and Ganglia are the exception: the scan sends no request to these (it reads the greeting of SMTP and MySQL, and names the others, with a question mark, from the usual port of the protocol), so the request is the check's own, listed by `azhaq plan` like any other. The services with none are listed [below](#services-with-no-check).
- **Like every request, and counted.** A verification read is not a side channel: it goes through egress — scope, `-deny-path` (for the advisory GET), the kill file, `-max-requests`, the pace — and is a ledger line of the collector `azhaq-verify`. A read is sent as soon as the run names what it is for, while the sweep and the other stages go on, in a fixed rank (data stores and brokers with no credential, then consoles, then the rest), through the same egress, and a listener is read once ([when the reads are sent](commands/run.md#read-only-verification)). Each result is one stored `verify` observation, one line of output and one entry of the summary's `verify`; the counts derive from the stored rows, as the advisory counts do. A read the scope refuses, a `-deny-path` rule keeps out or a limit stops is a note (those are the user's own settings), never a failure; a read that gets no answer is a failure (exit 3). `-verify` is off unless given: a plain run sends no verification read beyond naming the service.
- **The findings record.** `azhaq report -findings -db WORKSPACE.db` (or `azhaq export -format findings` / `findings-md`) writes one record per qualifying stored row, in three tiers counted and listed apart. A **finding** is what its own answer shows, as measured: the answer azhaq received shows the thing named (a verify read of a data store's state, a stack trace, SQL error text or a debug page in a 5xx body, a directory listing, an API description a route of which answered the run's GET with data and no credential, a `-roles` verdict of `proved` confidence, an exposed file or panel judged by its own bytes or title, a secret of a known format, a takeover the service's own page shows, and with it the CNAME chain that ends at a name that answered NXDOMAIN, labelled `observed-dangling`, never `proved`; an expired, self-signed or mismatched certificate a handshake presented, `tls-certificate`, labelled `observed-certificate`, severity low, with an `openssl s_client` line in `reproduce`), and the record carries its proof in fixed fields: `observed_at`, the request (`method`, `target`, `request_bytes`), the `excerpt` of the answer with its `status`, `content_type`, `excerpt_part` and `excerpt_offset`, `how` (the stage that found it) and `reproduce` (one `curl`, `printf | nc` or `openssl s_client` command that shows the same without azhaq). The proof is what was received, cut to 240 characters and never fetched again. An **identification** is a product and version a service stated, with the advisory match where there is one; `proved`, `handshake`, `version-read`, `version-only`, `conditional` and `named` stay distinct on it. A product named only by the hash of an icon (`favicon-match`) is not one: it is a lead, with no version and no advisory, until a read of the product itself or another source names it too. One service reached by its address and by a name that resolves to it, with the same answer (same address, port, path, status and body hash), is one finding or lead, with the other URLs in `also_at`, as `hunt` folds it. The tiers count issues, not records: the advisory records of one service lead that no read settled (`version-only` and `conditional` alike: a version-range match, with a precondition named but never checked) are one identification, and an advisory a read answered for or a verify result settled is one for each listener whatever the products or records that name it (CISA KEV is not a check); every advisory record is still listed in the export, and names its lead in `lead`. A **lead** is inferred from a name, a path or a guess, with the check that would prove it. A CNAME chain that ends at a name that answered NXDOMAIN is one (`dangling-dns`, label `candidate`) until the service's own answer shows the name unclaimed: the answer shows the name does not resolve, not that anyone can take it. A GraphQL schema read, a GraphQL IDE and a Swagger UI page are leads too: names and a viewer, no data. A row with no proof is never a finding. A path check is a finding only when its answer differs from the host's soft-404, index and login baselines and holds what the path names; otherwise it is a lead, or dropped when it equals a baseline ([Path checks](commands/report.md#path-checks)). A workspace with no qualifying rows writes an explicit empty record set and exits 0.

### Services with no check

Every TCP service the scan names has a check (the table in [run](commands/run.md#read-only-verification)) or is in this list with its reason. A test fails when a service is in neither. A service seen over UDP has none: the scan's own datagram is its read.

| Service | Why it has none |
| --- | --- |
| `ssh` | states its software and version in its first line, which the scan reads: there is no further no-credential read |
| `ftp` | states its software in its greeting, which the scan reads; SYST and FEAT are asked only by -detect all, where the greeting names no product |
| `ftp-or-smtp` | only a 220 greeting that names neither: there is nothing to read that the greeting did not say |
| `pop3` | states its software in its greeting, which the scan reads |
| `imap` | states its software in its greeting, which the scan reads |
| `telnet` | opens with its option negotiation, which the scan reads; the next thing it wants is a login |
| `openwire`, `zeromq`, `ceph-msgr2` | open with a binary greeting whose first bytes the protocol fixes, which the scan reads; only OpenWire (ActiveMQ) can state a version, in its `ProviderVersion` property |
| `vnc` | states its protocol version in its first line, which the scan reads; the next message is a security handshake |
| `irc` | opens with its notice, which the scan reads; its version is read after a registration with a nick |
| `nntp` | states its software in its greeting, which the scan reads |
| `sieve` | sends its capability list, with its implementation, on connect, which the scan reads |
| `icy` | states its server in its first line, which the scan reads |
| `nping-echo` | opens with its binary handshake, which the scan reads; the next message is a client handshake that starts an echo session |
| `kerberos` | the only request without a credential is an AS-REQ that names an account, which asks the KDC about a principal; it states no version |
| `finger` | its only request lists a user or the logged-in users, data of the host rather than a version or info of the service |
| `gopher` | its only request lists the menu it serves, its content rather than a version or info of the service |
| `weblogic-t3` | states its version in the answer to the T3 hello, which the scan reads; every other T3 message is a request to a server's services |
| `iiop` | the scan's LocateRequest says only that a GIOP server is there; every other message is a call on an object |
| `rocketmq` | the scan's runtime-info request states the version where a broker answers it; the other requests list topics, register clients or publish |
| `dubbo` | its heartbeat names the protocol and nothing more; every other message invokes a service, as the telnet commands on the same port do |
| `clickhouse` | the first message of its native protocol carries a user name and a password, which is a sign-in; the scan names it from the text its native port answers to an HTTP request |
| `riak` | the scan's ping and server-info request state the node and the version; every other request reads or writes data |
| `hadoop-ipc` | the text its port answers to an HTTP request, or its version mismatch, is all it says without a call; every call is an RPC to a service of the cluster |
| `rsync` | states its protocol version in its greeting, which the scan reads; the next message is the client's module request, which names a module |
| `bgp` | states its message (an OPEN, or a NOTIFICATION to a peer it is not configured for) on its own, which the scan reads; the only request is an OPEN, which is a peering attempt |
| `ajp13` | answers the scan's CPing with a CPong, which says the connector is there and nothing more; every other packet is a request to a servlet container |
| `epmd` | the scan's NAMES_REQ already lists the nodes registered; every other request registers, kills or asks about a node |
| `ipp` | the scan's own GET / already reads its Server header; an IPP operation is a POST that asks the printer or CUPS for its attributes or a job |
| `printer` | the scan's short queue state of the default queue is its read; the other commands print, remove or list jobs |
| `ident` | the scan's own query for its connection's port pair is its read; any other query asks for the owner of another connection |
| `pptp` | the scan's Start-Control-Connection-Request is its read, and states the vendor and firmware; the next message sets up a call |
| `login` | says nothing until a client sends user names, which is a sign-in attempt; the scan names it only from an error line it sends unasked |
| `shell` | says nothing until a client sends user names and a command, which is a sign-in attempt; the scan names it only from an error line it sends unasked |
| `rpcbind` | the scan's DUMP already lists every program registered with its versions and ports; the other procedures look up a port or call a program through the portmapper |
| `nfs` | the scan's NULL call, which does nothing, is its read and states no version; every other procedure reads or writes files |
| `mountd` | named from the portmapper's dump of the same address, which lists its port; the scan sends it nothing, and MNT mounts a share and EXPORT lists its paths, which the scan does not ask |
| `msrpc` | the scan's bind to the endpoint mapper is its read; ept_lookup lists the RPC endpoints of the host, which are data of the host rather than a version of the service |
| `iscsi` | answers only a login, which the scan has sent once with no authentication and without leaving the security phase; the next PDU would open a session or ask for targets |
| `ndmp` | sends its connection status, with the protocol version, on connect, which the scan reads; the next message is a connect to open a backup session |
| `http` | the scan's own HEAD and GET already read its Server header and page; a version or info path belongs to a product, not to the protocol |
| `https` | the scan's own HEAD and GET already read its Server header and page; a version or info path belongs to a product, not to the protocol |
| `tls` | a handshake is the whole of what a client with no credentials says, and the scan reads its version, suite and certificate |
| `tcpwrapped` | closes the connection without a word: it answers nothing to read |

## Published default logins (`-verify-logins`)

`-verify-logins` (off by default, on `run` and `ports`) is a separate flag from `-verify`, and is not read-only: for a product its catalog (`internal/verify`) names, among the services the run confirmed, it sends one sign-in attempt per published default credential pair, and a success is a finding.

- **Published default logins.** For a product whose vendor documents a fixed default credential pair, one sign-in attempt per published pair, in the catalog's order. The pairs are a list in the repository, never a wordlist and never guessed: each entry carries the one vendor page or advisory that states it, and the password is read from that entry only — nothing here invents or varies one. A product is matched to the catalog by its name with or without the vendor prefix (`Apache ActiveMQ` is `ActiveMQ`), never by part of a name: `Apache` alone matches nothing. The attempt stops as soon as one pair succeeds. For that host, it also stops on any lockout sign in the answer, a `429` status, or a captcha on the sign-in page (read first with a plain `GET`, before any credential is sent: a page that carries one is never posted to).
- **A pair is proved against two controls.** The same request is first sent with no credential and with a random wrong one. A pair is accepted only when its answer passes the entry's success rule and each control fails that rule or answers measurably differently (another status class, the marker absent, or, for a sign-in that redirects when it is refused too, another redirect target or a session cookie only the pair got). A page that answers the same without a credential is not gated, so it says nothing about a password: no pair is sent to it, and it is never `proved`. Each catalog entry asks a resource the product gates, not a public page of it (a console's welcome page, a database's discovery document).
- **The sign-in attempts are the writes this flag asks for, and no others.** `-verify-logins` is, for these requests alone, what a POST or another write needs saying is wanted; it authorizes nothing else. Every request — the two controls and the sign-in attempt, the sign-in page's captcha check — goes through the same egress chokepoint as any other: the scope, `-deny-path`, `-max-requests`, the pace and the kill file, and is a ledger line of the collector `azhaq-verify-logins`. `azhaq plan` lists every catalog entry, with its exact request and its source, before anything is sent.
- **Nothing is changed on the target.** No session is kept after a check: a success's own session (a cookie, a token) ends there, with a logout request where the product has one. A password is never printed or stored, in a result, a log line or a stored row — only as "the published default". Where an answer echoes it as a credential it is masked; a path, a title or a name that holds the same word is not.
- **A success is a finding with its proof.** It is stored and printed as one `verify` row, exactly as `-verify`'s own results are (`azhaq show`, the findings export, the summary's `verify`): the kind `default-login`, labelled `proved`, with the exact request sent (naming the published default, never the password) and an excerpt of the answer that shows the signed-in or protected state as its evidence, and the command that reproduces it (`curl`s that send the two controls and the pair, and ask for the password rather than writing it), and the control outcome next to the pair's in its evidence (`no credential: 401; wrong pair: 401; the published pair (admin): 200 + marker`). A `default-login` finding ranks `critical`. Rows an older run stored with the kind `unauthenticated-bypass` (the reads that moved to `-verify`) keep it and rank `high`.
- **MySQL and MariaDB: the empty user name.** A confirmed MySQL or MariaDB listener is sent one handshake response with an empty user name, no password and no database, after its greeting. An OK packet is an `observed` `default-login` finding and the connection is closed at once, with no query; an error 1045 or any other error is counted in the summary as `tried, refused` and is no finding. An authentication switch is answered with an empty response and nothing else, and a request for more than that is a refusal. It is one request of the budget, through the scope, the pace and the ledger as `azhaq-verify-logins`.
- **FTP: the anonymous account.** A confirmed FTP service (named `ftp` from its `220` greeting, in plain text) is sent `USER anonymous`, a `PASS` with a fixed string that is not an address when the server asks for one, and, on a `230`, one `PWD` and a `QUIT`: no listing, no `PASV` or `PORT`, no data connection and no directory change. A `230` is an `observed` `default-login` finding with the three answers as its evidence; a `530` or another refusal is counted in the summary as `tried, refused` and is no finding. It is one request of the budget, through the scope, the pace and the ledger as `azhaq-verify-logins`.
- **ShowDoc.** ShowDoc's entry is its published default account, from its install page, asked against the same two controls as every pair; its sign-in is ended by the product's own logout request, a POST of `confirm=1` with the session the success left.
- **Product coverage is a starting list, not a guarantee.** The catalog's entries are picked from the products azhaq already fingerprints and identifies (`internal/wappalyzer`, `internal/cpedetect`, `internal/verify`, `internal/portscan`), never from a lab's own image list: each check only runs for a product the catalog names, matched against the product the run already confirmed (a page's `Server` header, or the technologies it names, with or without a version).

## Access control (`azhaq roles`)

| Term | Meaning |
| --- | --- |
| role | A session: anonymous, headers (`-role`), headers from a command (`-role-cmd`), or a Chrome sign-in (`-role-login`). |
| replay | Every URL any role reached, asked with every other role as a GET, unless `-replay-writes` adds writes. |
| reads | Answered 2xx, and not with an error shaped as data. |
| refused | One of the cases under "What counts as refused" below. |
| owner, `owner_by` | Whose object it is, and the evidence: a token's claim, a list only that role sees, or the object's own owner field. |
| `confidence`, `evidence` | How surely the object is the owner's, and why in one line. `confidence` is `proved`, `likely` or `guess`. |
| `compared_with` | What the verdict was compared with: the owner's or another role's answer to the same request, or for a write the object read before it (`request`, `answer`, `difference`). Without it, and with no made-up identifier in the evidence, the record is `observed`. |
| control | A made-up identifier of the same shape on the same route. A route that answers it like a real object answers any identifier. |
| canary | An endpoint only a role's live session reads, checked during the replay. A session that dies is renewed, or its answers are `session_suspect`. |
| evidence | The answers behind the listed rows, secrets taken out, in `roles.db`: `azhaq roles show -dir DIR URL`. |
| dead session | A role refused wherever a session matters: its token expired or is wrong. Said in a note; the exit code is 3. |
| report | `azhaq report -dir DIR` writes each listed finding up from the evidence as a Markdown report to submit. It sends nothing. |

### What counts as refused

[Reads and refusals](commands/roles.md#reads-and-refusals) has the detail.

- Any 4xx.
- An error served with a 2xx status.
- The site's own `200 Access denied` page, or what `-refusal` matches.
- A redirect to a sign-in page.
- A redirect to the front page, while another role reads the endpoint.

### Confidence

The rules are in [Confidence](commands/roles.md#confidence) on the `roles` page.

- `proved`: both the session (or the owner's own list) and the object's answer say whose it is.
- `likely`: one of those two does.
- `guess`.

### Verdicts

Worst first. What each means is in the [verdict table](commands/roles.md#verdicts) of the `roles` page.

1. anyone reads sensitive fields
2. reads another role's object
3. answers any identifier
4. every signed-in role reads the same object
5. roles read the same sensitive fields
6. same answer for a session that did not find it
7. signed-in only
8. only one role reads it
9. some roles refused
10. different fields per role
11. anyone reads the same object
12. status differs

With `-replay-writes`, three more come before them all:

- anyone writes another role's object
- writes another role's object
- writes another role's object: accepted; the change cannot be read back to confirm

A write that left the owner's object as it was but changed the sender's own (an API that writes the caller's record whatever the path names) is a row too, `the replayed write changed the sender's own object, not the owner's`, ranked after those three. A replayed write changes data on the target: the row's `effects` say which object, and the field before and after.

A write is `proved` only when the owner's object was read before and after it and shows the change; a verification step the user gave adds evidence only where that object cannot show the change, and never overrules a readback that shows none. A write the object cannot show, with no step that measured a change, is `accepted; the change cannot be read back to confirm`: answered 2xx, effect not measured.

## What azhaq sends

| What | Method | When |
| --- | --- | --- |
| Pages, scripts, API descriptions (at the root and under each API base), archived URL templates, the GET operations a description names that need no path or required query parameter, GET forms | GET | Every run, inside the scope. A GET can change data on the target: only `-deny-path` keeps a URL out. |
| 51 built-in path checks per web service: `robots.txt`, sitemaps, API descriptions, `.git/HEAD`, `backup`, `admin`, … | GET | Every run. `-no-paths` turns them off. |
| Product checks per web service: the paths published detection templates ask (`/status.php`, `/signin`, `/solr/`, …), only to name the product. `azhaq plan` counts them. | GET | Every run. `-no-paths` or `-no-tech` turns them off. |
| Path and parameter guesses | GET. `params -X` sends the names in a POST, JSON or XML body. | `-dirs`, `-params`, held to the targets given or to `-allow` and `-scope`. |
| GraphQL introspection | POST | `-graphql`, held to the targets given or to `-allow` and `-scope`. |
| A port's service | A TCP connect, then for a port that says nothing: protocol probes, one `HEAD /`, a TLS handshake. | `-ports`, `ports`, and a range or an address among the targets of `run` with no `-ports` (`-ports default`: the top 1000 ports of every address, then every port of each address that answered) |
| UDP ports | One datagram of the protocol's harmless request for each port; more when none came back. | `-ports-udp`, `ports -udp`, `-pu` |
| A wordlist in a request | The method and body you give it, with the wordlist's words in them. | `azhaq fuzz`, held to the host of `-u` or to `-allow` and `-scope`. |
| Chrome | What the page loads, inside the scope. | `-browser`, `-login`, `shots`, `-role-login` |
| Writes of other roles | POST, PUT, PATCH, DELETE | `roles -replay-writes`, held to the `-url` hosts or to `-allow` and `-scope`. |
| `-verify-logins`'s sign-in attempt (one published default pair, after two controls: no credential, a random wrong one) | POST, or a GET carrying it as Basic auth, by the product | `-verify-logins`, for a product the catalog names among the services confirmed, held to the targets given or to `-allow` and `-scope`. |
| `-verify`'s plain read of a web product (one fixed page or API call its docs say anyone may read, no credential) | GET, once | `-verify`, for a product the catalog names among the services confirmed, held to the targets given or to `-allow` and `-scope`. |

### Ports

- For a port that says nothing, azhaq sends its own protocol's request on its usual number, one `HEAD /`, a TLS handshake, and one request of each of the other protocols until one answers, then, if nothing named it, one `GET /`. That is at most 25 more connects for each port.
- A TLS handshake of that scan also gives the certificate's facts (subject, names, issuer, dates, expired, self-signed, not for the name asked), with no request beyond the handshake. An expired, self-signed or mismatched certificate is a finding of severity low in the findings, stating what the handshake showed. The HTTP rows of an `https` URL carry the same facts from their own handshake.
- A plain `http://` request that a port answers with a TLS alert or record, or resets, says so in its failure: `this port speaks TLS; try https://HOST:PORT` for the alert or record, `this port may speak TLS` for a bare reset or a close with no answer.
- On a web port whose head names no product, azhaq sends a `GET /`.
- On 5432, 6379 and 27017–27019, it sends that database's own first request.
- A UDP port with no known protocol is asked four ways: a DNS query, an SNMP get, memcached's version, then an empty datagram.
- A UDP datagram is a protocol's harmless request, such as a DNS `. NS` or an SNMP GET of `sysDescr.0` with community `public`. When none came back, azhaq sends the next way its protocol has.

### Chrome

- Chrome sends GET, HEAD and CORS preflights (OPTIONS).
- While signing in, it sends the request that signs in: the one that carries the user name or the password the run was given, in its body, its headers or its URL, or the sign-in form posted as a navigation after the run submitted it. The sign-in page's own scripts get no exemption: a socket's polling POST or a beacon is held like a write of any page, mapped and listed as not sent unless `-browser-writes`.
- Every request Chrome sends while signing in is in the ledger.
- A page's own writes are refused and mapped, unless `-browser-writes`.
- Every download is refused and listed. Chrome saves nothing to disk.
- A page read for its requests is loaded without its images, fonts and media.

### What azhaq sends, and what it cannot know

azhaq sends a GET to every URL it finds in scope. The one exception is decided and stated: [State-changing requests](#state-changing-requests). It cannot know what a GET does on the server: a name says nothing reliable (`/rest/saveLoginIp` is a GET that changes state on some apps and a read-only page on others), so no other name keeps a URL out. What azhaq promises is about the method, and nothing more:

- **Without a flag, every request azhaq sends to a target on purpose is a GET**, besides what the table above lists: HEAD and TCP or UDP probes of ports, Chrome's HEAD and OPTIONS, and a sign-in.
- **"A write" in these pages means a request with a method other than GET, HEAD or OPTIONS.** Writes (POST, PUT, PATCH, DELETE, a form submitted, a page's own writes in Chrome, a role's write replay, a parameter search with a body) are sent only when you ask for them by name: with their flag (`-submit-forms`, `-browser-writes`, `roles -replay-writes`, `run -params-writes` with `-params-method`, `-graphql` for the introspection POST, `-verify-logins` for its sign-in attempt) or on a command whose own option is the method (`params -X POST|JSON|XML`, `fuzz -X`, `probe -x`), which needs no second flag. Without it they are mapped, not sent. That says what the method is, not that nothing changes.
- **A GET can change data or end a session, and azhaq requests it.** It does so for the URLs in links, in forms (a GET form is filled with neutral values and asked: `crawl` does it by default, `run` with `-fill-forms`), in scripts and in API descriptions, except the requests that [State-changing requests](#state-changing-requests) holds back.

What keeps a URL out is known:

- **Your rule.** `-deny-path REGEX` keeps a path out of every request, Chrome's included. If a URL must not be requested whatever its name says, say so with it.
- **The decided exception.** A GET whose own name declares a state change: see [State-changing requests](#state-changing-requests).
- **A measurement.** A signed-in run checks that its session lives: see [Sessions](#sessions).

`azhaq plan` lists the kinds of request, the counts and the seeds, not the URLs a crawl will find: `/createdb` is known only after the description is read. The [ledger](#the-ledger-and-its-seal) lists every request that was sent. What is named in advance is narrower: [State-changing requests](#state-changing-requests) says which, and when.

### State-changing requests

A GET azhaq sends can itself change state: follow its link and a database is created, or a session ends. azhaq cannot know from the method, so it reads the request's own name. The words are read whole, never as substrings: create, createdb, delete, remove, reset, populate, logout, signout, clear, wipe, drop, truncate, purge, destroy, erase, seed (and their forms: `creates`, `created`, `creating`, and a verb run into `all`, as `deleteall`), and run, execute, exec, start, stop, restart, kill, shutdown, reboot, install, setup, upload, import, init, initialize, reinit, restore, revert, rollback, sync, trigger, start_over and change_password (also `start-over`, `startOver` and `startover`, `change-password`, `changePassword` and `changepassword`), in the URL's path, or in the query parameters that name an action, or, for an operation of an API description, in its path, its `operationId` or its summary. The words of the second list match as written, with no other form (in the value of an action parameter, `stop`, `start`, `restart`, `kill`, `shutdown` and `reboot` also match the forms they matched there before: `?action=restarts`): `/api/ScriptCron/run`, `/admin/restart`, `/start_over`, `/rest/user/change-password`, `/install/ajax.php`, `/api/jobs/execute` and `/doRun` are named, and so is a name that holds one as a whole word (`/run-report`, `/restart_server`), but `/startup-guide`, `/running-jobs`, `/runtime`, `/runners`, `/uploads`, `/installed-plugins`, `/installation`, `/imports`, `/stopwatch`, `/executions` and `/initialization` are not, nor is the bare `change` (`/changelog`, `/change-language`) or a name that does not say it (`/rest/saveLoginIp`), and neither is `/.well-known/change-password`, the standard URL that only redirects to the change page (any case; the page its redirect names is checked as any other). A query parameter names an action when its name has one of these as a word (`action`, `act`, `cmd`, `command`, `op`, `operation`, `do`, `task`; `ajax_action` too), and then its value is read for the words above and for `halt`, `terminate`, `flush`, `disable` and `enable`: `index.html?processname=x&action=stop`, Supervisor's `?action=restartall` and `?cmd=delete_user` are named, `?q=delete`, `?sort=created`, `?action=running` and `?action=view` are not. A query value that is itself a path (it starts with `/`, whatever the parameter is called) is read as a path: `index.php?s=/user/logout` and `?r=/api/x/run` are named, `?next=/home` is not. A description's prose is never read: an API whose `info.description` says the app "was created" names nothing, and neither does a root operation's long description. An operation whose `operationId` or summary opens with a read verb (get, list, read, fetch, find, search, show, return, retrieve, view, query, count, describe, export, download, lookup, check) reads, whatever its summary says next: `listRules`, "Lists all rules: active or deleted", names nothing. A path whose last segment is a static file (`clear.gif`, `delete-icon.svg`, a script or a stylesheet) names nothing. A GET whose name is outside the list is sent: the list above is the rule, and `-send-state-changing` is the way round it.

A GET or HEAD whose own name declares one is **held back**: it is not sent, whichever way azhaq came to it. These are the ways, and each is held by the same rule:

- A link, a script's route and a GET form's action (`crawl` asks forms by default, `run` with `-fill-forms`).
- An operation of an API description. A GET operation a description names is requested like any other URL, unless its own path, `operationId` or summary names a state change: VAmPI's `GET /createdb` drops and recreates its database, so a default crawl of its `/openapi.json` lists it as skipped and does not send it, and `-send-state-changing` sends it. A description's prose is never read: VAmPI's `GET /`, whose description says the app "was created", is requested and not named.
- A word of a wordlist (`dirs -w`, `-dirs FILE`, `-paths FILE`, `fuzz -w`), the built-in lists and a list you give alike. The words that do not name a state change are asked, with a session or without one. A sweep's plan and estimate leave the held words out. A word a `-deny-path` rule matches is not sent.
- A URL an archive gave, when `urls -live` would ask it live.
- The page a redirect names: the redirect is recorded and the page is not requested.
- A request Chrome makes for a page it loads.
- A target a call to `azhaq mcp` names. On an `azhaq mcp` server the targets come from a client, so a target a call names is held back too (see [MCP](MCP.md)).

A held GET is listed under `skipped` with the word and the flag that sends it, and the summary counts it in `state_changing_held`. Each one is a row of its own URL in the workspace, `skipped` with its reason, so `azhaq query -db DB -match install` (or `-coverage skipped`) finds it; the directory a held word of `dirs` was asked under is not marked skipped. Before the first request a run names how many words of a `-dirs` or `-paths` list are held (a note, and a line on stderr), and `fuzz` how many words of each list. Each held word is a row of `state_changing` with the status `held back`.

Not held back:

- A URL you gave as a target is sent whatever its name is: the targets among them that declare one are printed before the run starts. In `fuzz`, a URL you typed that names one by itself is yours too: no word is held then.
- A write you asked for with its flag: only GET and HEAD are held.
- Anything a `-deny-path` rule covers, which stays a deny and is listed under that rule.
- The history reads and the replay of `azhaq roles`: only a role's own run holds a GET found on the way ([roles](commands/roles.md)).
- The logout that `-verify-logins` sends to end a sign-in it made.

A page whose URL declares a state change is never asked again by the session check: the check keeps the pages that answered with the session to ask them again, and it leaves these out, whether the page was sent because you gave it as a target or because `-send-state-changing` was given ([Sessions](#sessions)).

Two flags change the rule:

- `-send-state-changing` sends the GETs held back (on `run`, `crawl`, `dirs`, `fuzz`, `params`, `urls -live` and `azhaq mcp`); with it every word is sent, as ffuf sends every word. On `azhaq mcp` it is fixed at start: no tool argument sets it.
- `-deny-path REGEX` is the other way: it keeps a path out of every request, Chrome's included, whatever its name says.

The summary's `state_changing` lists each GET that declares a state change, found or given, with its `status`: `sent` only when a request for it is in the run's ledger, `held back` for one listed as skipped, `not requested` for one found and not asked for another reason, and, in a plan, `given as a target`. Before a run starts, the targets among them are printed (first lines on stderr, all of them in the summary's `state_changing` and `notes`); `azhaq plan` prints the same list for the targets, and cannot know the ones found on the way, since it sends nothing. Each entry names the `-deny-path` rule that would keep it out of every later run.

### What is held back

- A path a `-deny-path` rule matches is never requested. It is listed under `skipped` with the rule, and its coverage is `skipped`.
- A GET whose own name declares a state change, found on the way or a word of a wordlist: see [State-changing requests](#state-changing-requests).
- A URL that carries a scanner's payload in its path or query never enters the map. Examples are `<script>`, `../../etc/passwd` and `union select`, as archives often keep them. A scanner's own test file never enters either.
- No request to a target goes to a host outside the [scope](#scope), Chrome's included. Without a scope, requests stay on the site.
- Third-party sources (subdomain lists, archives, RDAP) are asked about your domains. `-passive` sends nothing to the targets.
- Every request, connection and query goes in the [ledger](#the-ledger-and-its-seal), by class: `target`, `source` or `dns`. Only the scope and `-deny-path` hold a target's; the kill file stops all three. A resolver you name gets every lookup even when `-deny` names its address, and the run says so before it sends; a zone transfer (`-axfr`) is held from it like any other connection.
- Every command that sends takes the same egress flags, registered once: `-resolvers`, `-ledger`, `-seal-to`, `-proxy`, `-allow`, `-deny`, and where it sends web requests `-deny-path`, `-rate` and `-max-requests`. A DNS-only command (`dns`, `subs`) takes the first six: it has no paths and no web pace.
- `-rate` paces what is sent and `-max-requests` caps it: see [budget, pace and the kill switch](#budget-pace-and-the-kill-switch).
