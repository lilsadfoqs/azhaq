# Changelog

## Unreleased

### Added

- **Each `crawl` row says where its URL came from,** one word from a fixed list: `given` (the URL given), `answered` (a request of the crawl got an answer that is not a 404, a 410 or the catch-all page), `linked` (a page, a form or a stylesheet holds it), `named-by-script` (a script or an API description names it) and `archived` (an archive holds it). When several hold, the first in that order is the word.
  - `-json` has the word as `provenance` on every row. For `named-by-script`, `provenance_from` lists the scripts and the API descriptions that name the route; for `archived`, the archives.
  - On a terminal the text list prints the word after each URL, tab-separated. Piped, or with `-silent`, `-f`, `-ot` or `-o`, stdout stays one bare URL per line.
  - The summary counts the rows by word in `from_given`, `from_answered`, `from_linked`, `from_script` and `from_archive` (and `from_none` when above 0). They add up to `stored`.
- **15 more takeover providers, each checked beside the CNAME:** AfterShip, Big Cartel, Clever Cloud, Frontify, GoHire, HelpDocs, Intercom, Meteor, PageWiz, redirect.pizza, Simplebooklet, Sprintful, Teamwork, Better Stack Uptime and Wasabi. The table checks 55 providers (40 before), 45 of them with the CNAME target their own documentation names.
  - A page match can require a status code (8 providers) and a response header (4 providers) beside the page text, so Wasabi's page is told apart from the S3 page it copies.
  - The web sweep stores the provider's page it saw (`takeover_page`), and the summary checks it beside the name's CNAME: the provider's own page beside a CNAME to it is verified. Before, a page that counts only beside a CNAME was reported by no run, so 15 of the 38 rows with a page could never report. All 53 can now.
- **More products reach an advisory.**
  - Every product the port scan names has a line in the product map or a stated reason in its header: 52 lines for 23 names, then Apache Hadoop, Erlang epmd, Minecraft, Oracle TNS Listener and Pure-FTPd, each a vendor and product that NVD's own records hold. A Pure-FTPd service got no advisory at any version before.
  - 240 more lines for the products a run names from web answers: 419 of 433 names reach records where 295 did.
  - A name two products answer to keeps the better-sourced product (2 names) or is listed with its candidates as a conditional lead that says so (25 names). A lead for such a name says which vendor and product its record is of.
  - The index holds 55,529 records of 3,873 products (52,995 and 3,716 in v0.30.0).
- **The root page a run already holds is read for 368 root-only exposure templates,** with no request added. A match is a `root-pattern` lead in `hunt`, and its quote names no host but the page's own.
- **More products are named from their own pages,** none with a request added to a default run.
  - 1Panel, from the page its panel answers a plain GET of `/` with. No page states a version, so none is given.
  - Tiki Wiki, with its version, from the `/README` a run with `-dirs` finds.
  - ThinkPHP, from its welcome page and its error page footer. A version is given only where the page prints the installed one. Before, a host that sent `PHP/7.2.31` alone was named PHP.
  - YApi, from the markup its client mounts on, so a copy with another title is named too.
  - Apache Struts, from the devMode problem report and the 404 text of an unmapped action. Neither states a version.
- **A product is named from its front page's title.** A front page whose title is the name of a product the detection pack or the advisory index knows (2,935 names) is named as that product, as the page writes it, with no version: the whole title, or the one part a separator leaves. A title two products answer to, a name under four characters and a title that only starts with a name name none.
  - It is the weakest source: a header, a technology, a generator tag or a detection template that names the same product keeps the row.
  - Another page of the site is read by the written title rules only, since its title may be about a product.
- **Six task pages, one for each workflow:** passive subdomains, archive URLs, one app's map, ports of a range, a roles comparison and a watch. Each gives the job, the safest command, the requests it sends, what to look at and its exit codes. `azhaq docs` lists them and prints each by name (`task-map` and the others).

### Changed

- **`proved` appears only on a result compared with a control.** The row holds it in `proof.control`: the request, its answer and how the checked answer differs. **A script that filters on `proved` sees fewer rows.**
  - `proved` stays on a web default login, on a `-roles` verdict with something to compare it with, and on a path check or an exposed file whose run held what a path that cannot exist got.
  - `observed` is the new label of a result that rests on one answer: the `-verify` reads of data stores, consoles and web products, a MySQL empty-user or FTP anonymous login, SQL error text, a debug page, a listing, an API description, a stack trace, a secret of a known format, a takeover, an `anyone reads sensitive fields` verdict, and a path or a file with no control. They stay findings, in the same place in `hunt`, with the same severity. A workspace of an older run is read the same way.
  - The greeting of a MySQL or TiDB server is now a `handshake` (kind `unauthenticated-handshake`): every server sends it to anyone, so it moved from the findings to the identifications.
  - The run made no request for this: a control is the made-up path the sweep already asks, the two controls of a sign-in, or the answers a `roles` run already holds. `roles -json` adds `compared_with`, and a page or sweep row of a file or panel path adds `answer_control`.
  - The progress line says `first finding:` where it said `first proved:`; `first_proved` with `-json` keeps its name. The `-verify` note counts `proved` and `observed` apart.
- **`hunt`, `report -findings` and the findings exports read every run of a workspace.** Before, they read the newest run only, so a second run hid what the first had found. `-run` limits them to one, and stderr says how many runs were read.
  - A finding, a script or an advisory two runs hold is listed once, under the run with the stronger label. A row names the run that mapped it.
  - A table caps the severity each proof label can carry, secret rows included, and a row says what was not tested.
  - The `next` line of a run counts what `hunt` counts.
- **Names are guessed from the 110,000-word list by default.** The built-in list was the first 5,000 words of the same public list, so a name past word 5,000 was never asked. `plan` counts 109,998 queries for a domain (two of the words cannot be a label). `-dns-brute FILE` gives another list and `-dns-brute none` guesses no name; `-max-names` and `-max-time` bound the guesses as before.
- **A sweep keeps 25 checks in flight on a host,** where it kept 10, the cap of every other request. `-host-parallel N` sets one cap for both, and a pace, a session guard or a request limit keeps the sweep at the host's cap. On a local app that takes 100 ms to answer, the whole map takes 10.1 s where it took 24.4 s, for the same 2,063 requests. An app that answers one request at a time does not change.
- **`-max-requests` is shared by stage** when it is smaller than what the pages and the whole sweep send. A quarter is held for the pages and links, and the sweep spends the rest, the guesses of an API description first. Before, a capped run spent its budget on the long exposure and product checks before the description its path checks found was read. The estimate lists each stage's share, the summary says how each spent it, and a stage left with 0 is named in `stopped`, with exit 4.
- **A dangling CNAME is a lead labelled `candidate` until the takeover is verified.** A chain that ends at NXDOMAIN does not show the name is free: the row keeps the chain, the resolver and the `dig` command, and is a finding only when the service's own answer shows the name unclaimed.
  - A candidate whose target is under a zone of the takeover table ranks straight after the findings, under a header of its own. Any other dangling CNAME is last among the leads.
  - 12 more Azure suffixes are named as dangling candidates (20 in all), each with the list entry or the other source it rests on.
- **An API description page stays a lead until data shows.** A Swagger UI or GraphQL IDE title, a GraphQL schema read and a served API description are leads, each with the check that would prove it. A description is a finding (`api-description`, low) only when a route it lists, asked with no credential, answered 2xx with JSON that holds a field or an item.
- **`hunt` prints the rows to read first,** 49 at most, of which 19 matched to an advisory by version alone at most. First every finding, every name an outsider can register and every identification with an advisory; then one row for each service not named yet, a listener only an icon names included; then the other products the run named, and the best other rows up to 25. One line counts what is left out by label and gives the `-limit` that prints it all.
  - An identification no advisory was matched with is labelled `named`. It was `version-only`, which says a match rests on the version.
  - A row says the title of the listener's root page (`page_title`).
  - A route written with two placeholder names, or listed under each name of one listener, is one row; the other spellings are in `also_written` and `also_at`.
- **An advisory match is called by its row's label:** `version-only`, `conditional`, `not affected`, where the run note and the lead lines said "affected". The stored label, the JSON field names and the count names stay `affected`, so scripts keep working.
- **The text map lists routes first.** `run` counts the scripts and stylesheets that answered in one line with each kind and lists the routes and the rows a finding is about: a page with 201 such files gives 7 map rows where it gave 206. `crawl` lists routes and finding rows before the assets. `-all-rows` lists every row, and `-json` keeps every row.
- **`export -format urls` lists the URLs the run got a live answer for.** `-coverage all` lists every URL as before. Archive debris is dropped with a counted reason, and one stderr line says how many URLs were left out and how to list them. `jsonl`, `query` and `targets` are unchanged.
- **`params` asks one half a level when narrowing a name,** not both: 43 requests where it took 50 for one name read on a page of 6,453 names, 72 where it took 92 for three. The names found are the same.
- **`params` lists a name that only changes the size when it repeats on three asks,** each differing from every control by more than the spread the controls show. A switch asked with a short value (`debug=1`) is compared with names no page reads that carry the same value, so a page that answers 500 to every long value no longer lists every switch. The page's note counts the names that changed the answer and did not hold.
- **`run -h` gives the default request estimate per web service,** points to `azhaq plan` for a target-specific estimate and lists the checks that `-no-paths` skips.
- **The `ui` keeps the selected run, its status and its counts together** and moves longer records into Details. The graph has a compact toolbar and a legend that works on a narrow screen, with touch panning and keyboard navigation.
- **Every printed severity goes through one table of ceilings.** `export -format secrets` and the secrets table of the HTML report rate a secret as `hunt` and `report -findings` do: a guess from a name reads `info` (it read `medium` or `high`), and a secret of a known format keeps its severity. The `severity_guess` of a roles report never reads above `high`, the ceiling of a roles verdict, and a lowered guess says so in its `reason`.

### Fixed

- `run`:
  - A text file served as `application/octet-stream` or `binary/octet-stream` is read when its first 512 bytes are text, and `text/markdown` is read as a page. Behind nginx a README or a CHANGELOG came with that type and named nothing.
  - The outcome of a request is counted for its origin before the host slot is freed. A request waiting for the slot could pass its check just before the fifth timeout in a row was counted, so a dead origin could end with exit 0.
  - A verification read on a TCP connection that got no answer is asked once more after one second, through the same budget, pace, stop file and ledger. The summary says how many were sent again and how many then answered.
  - A DNS or SMB server is asked its version once in a run. Each stage that named the server asked again, because the request held random bytes and never looked like one already sent: one DNS server was asked nine times and was nine rows of `hunt`.
  - A port that answers a plain request with a page saying it speaks TLS is asked again over TLS, as the port scan already did. Before, the cleartext page was stored as the service's page, and its login page, certificate and product were never seen.
  - The first summary line names cut answers and failed sources. The help for `run` and `subs` explains `-strict-exit` beside the exit codes.
  - A failed write of the output is reported at exit beside the command's own error.
- `ports`: a `-timeout` stop or a signal keeps the UDP ports that had already answered, marked partial.
- The ledger and `-max-requests` count a request each time it is written. The HTTP client writes a request again, by itself, when the server had closed the pooled connection it was written on; such a request was one line and one request, so the ledger read under the wire (by 9.66% on one map of several hosts, and by 0.04% to 0.09% on the same maps now). Each further write is a line with the next `attempt`. After the second such request to one origin, the run asks that origin on a connection of its own for each request.
- `hunt`:
  - A listener and a product are one row. A detection template named a product by its own title, so a listener got "Jenkins 2.138" and "Jenkins API". The template's name is now evidence on the product's row (`detected_by`), with its version when the row has none.
  - One certificate at one address is one `tls-certificate` finding. A port row by address and a page row by name were two; the other spellings are listed under `also_at`.
  - The generic secret rule leaves out placeholders (filler words, parser words, runs of characters) and counts each by its reason in one line. A secret of a known format is not touched.
  - The same rule keeps random hex and base64: of 90 random values, 32 were listed before and all 90 are now. The entropy floor follows the value's alphabet and length.
  - A value whose letters read as words or names is left out and counted (`accessToken`, `signInWithPassword`, `loadFromRemoteURL`), a two-letter word or an end acronym included. Three bundled script files gave 9 such leads and give 0.
- `detect` and advisories:
  - A `Server: Werkzeug/2.2.3` header names Werkzeug 2.2.3. It matched the Flask pattern, so the run listed Flask 2.2.3 and matched a Flask advisory to a version it never saw.
  - A template's prefilter no longer turns down a page its own pattern matches. The literals a page must hold were joined across a repeat, a class or a choice, so some templates could not match whatever the page held. 9 detection templates and 2 root-page templates change, and `google-client-id` is in the root pack (369 templates, 368 before). Of the 570 patterns of the three packs none lost its prefilter. The technology matcher had the same fault and the same fix.
  - A MailEnable greeting of the form `Version: 0-3.13-` reads as 3.13, not 0.
  - The shipped template data is what the compiler writes from the release its source file names: `detectgen -check DIR` compares the two and CI runs it. Four product names that end in an acronym group change with it.
  - An advisory row shows the published fix for the matching interval and lists the conditions still open.
- `urls`: a URL with a second URL glued into its path after a comma or a space is dropped as debris, and so are more scanner payloads kept in an encoded query (`PG_SLEEP`, `EXTRACTVALUE`, a stacked `SELECT`, `shell_exec`). The query is decoded twice and past a stray `%`.
- `dirs`: an error page that echoes the asked path is folded whatever form the echo has: HTML numeric escapes, lower-case percent escapes, `%20` spaces and JSON escapes.
- `fuzz`: a `-preflight-var` or `-postflight-var` named like a field of the request (`user_token=user_token`) is said before the first request, on stderr and in the summary's notes, with the places it clashes in. Before, every login missed and the run ended empty and quiet.
- `report`: a roles report says on stderr how many rows it left out and why, grouped by verdict; with `-format json` it is one JSON line.
- Dependencies: `golang.org/x/net` v0.64.0, for GO-2026-7051 (CPU use in IDNA processing).
- Docs:
  - `README.md`, `ARCHITECTURE.md`, `CONCEPTS.md` and `TROUBLESHOOTING.md` state one rule for state-changing requests, and a test keeps them on it.
  - `CONCEPTS.md` and `OUTPUT.md` follow the lead tiers and the 20 Azure suffixes, and say what the advisory table leaves out and why.
  - The fit page and the README use the same passing bench checks.

### Bench and tests

- The README's head-to-head table gives the TCP connections each tool opened, where its last column was a dash in every row. ZAP's peak memory is read inside its container: the 12.4 MB listed was the `docker` command's own.
- The bench times azhaq built at other refs in the same turns as this build (`-also-ref REF,REF`), and checks that the whole map of the shop app takes at most 1.05 times the release before's on the same machine (`-before REF`).
- The whole-map row says where the time goes: the requests of each collector, how long the app alone takes to answer them again 1, 10 and 25 at a time, and what the path and product checks add (`-no-tech`, `-no-paths`) in requests, seconds, results, findings, identifications and leads.
- The `dirs` and `params` timings wait until the app has settled, and a failed `params` timing says when each request left and how long the page itself took.
- Tests that run the built binary read the source tree, so a kept result is not served after the code changed.
- Run tests ask only the listeners they start: a test no longer scans a named port list of the machine it runs on.
- The ledger test cuts the file before the next request is counted.
- CI runs errcheck and staticcheck on the non-test packages.
- The bench has an app of its own that serves 30 files of the kinds the exposure pack looks for and 12 decoys. A default run names 21 of the 30 and no decoy, with 1,971 requests; with `-no-paths` it names none.
- The passive head-to-head group compares `subs -live` with `subfinder | dnsx` and bbot, and fails when a bar is missed.
- The identification count of the head-to-head and parity runs also reads the products the findings report names.
- CI compares the exposure pack with a fresh build, as it does the two other packs.
- The CI comparison of two builds counts one listener and product once in the default list's precision, however many rows repeat it, and stops when the two runs did not read the same hosts.

## v0.30.0

### Added

- **More services named on their ports,** each from what it volunteers or from one read-only first message, with no "?" once read. Every request is a connect of the port's allowance, paced and in the ledger.
  - rsync, BGP, AJP, epmd, IPP, LPD, ident and PPTP. rlogin and rsh only from an error line they send unasked, since their first message carries user names.
  - msrpc (the bind to the endpoint mapper, read for its answer), rpcbind over TCP, nfs, mountd (from the rpcbind list of the same address), iscsi (one discovery login, no authentication) and ndmp.
  - WebLogic T3, IIOP, RocketMQ, Dubbo, ClickHouse, Riak and Hadoop IPC. ClickHouse's native hello, which carries a user name and a password, is never sent.
  - A port that matches one of 11 honeypot signatures is named "likely honeypot: NAME" and carries a `honeypot` field in `-json` and `-csv`. It is left out of advisory matching and of every `-verify` check. The check is one request, out of the port's allowance, and does not run on a port named only by its number, on a TLS port, or with `-detect none`.
  - The default port set grows from 1,075 to 1,093 ports, so `-p default` asks the usual ports of these services.
- **`-verify` reads more, with no credential and one request each.**
  - Redis `INFO keyspace` (databases and entry counts, never a key or a value) and Kafka `Metadata` (topic names).
  - An SMTP `EHLO`, the authentication plugin in a MySQL or TiDB greeting, and one fixed read each of Beanstalkd, ADB, Checkmk, Cisco Smart Install, ClamAV and Ganglia.
  - The Docker daemon's `/version` on port 2375.
  - A Nexus's anonymous repository list (`/service/rest/v1/repositories`): the evidence names the count, the formats and the repository names, never a URL.
  - The 15 plain web reads (OpenTSDB's `/api/config` and `/api/stats`, Elasticsearch, etcd and 12 more) run under `-verify` alone, one GET each. `azhaq plan` lists every request.
  - A result of kind `unauthenticated-handshake` is labelled `handshake`, never `proved`, since it read no data.
  - A Nexus plain read that is refused is counted in the verify note (answered, proved, not open).
- **`-verify-logins` tries two more sign-ins,** each one request of the budget through the scope, the pace and the ledger.
  - A plain FTP service gets `USER anonymous` and, on a 331, `PASS azhaq`. A 230 gets one `PWD` and a `QUIT`: no listing, no data connection.
  - A MySQL or MariaDB listener gets one handshake response with an empty user, no password and no database. An OK packet is a proved result and the connection closes at once, with no query.
  - A refusal is counted in the summary as tried, with its code. `plan` lists both.
- **Template path packs, asked by default in each web service's path sweep.** One GET per distinct path and web origin, with no payload or body.
  - Configuration, credential and secret files, backups and database dumps, version-control metadata, and development and CI files: 400 paths from 216 published templates.
  - Debug and status pages, logs and stack traces, API descriptions, unauthenticated API reads and directory listings: 151 more templates, 662 exposure paths per web service in all.
  - A hit needs the template's own words, patterns or expressions on the body or headers. It is an `exposed-file` finding labelled `proved`, named by the template's id and name, with an excerpt that keeps out secret values, URL passwords, private keys, hashes and the name part of an email address. `hunt` lists it with a `curl` line.
  - `plan` counts the checks. `-max-requests`, the pace, `-deny-path` and the kill file hold as for any sweep.
  - 22 more raw template blocks that only read a plain path compile into product checks: the sweep asks 9 more paths (1,272, from 1,263). The README gives the counts: 1,272 product checks and 662 exposure checks per web service.
- **A guard for the path sweep against a wildcard answer.** An answer is compared with the origin's reference answer for a path that cannot exist, with the root page and with login and not-found pages that name the path. Each dropped answer is counted under a reason in the summary's `path_checks` and in a note. The guard sends at most 2 control requests per web service, once an answer could be a hit; `plan` states them. Product checks go through it too: a host that gives one body to every path no longer names a product.
- **A product is named from any stored page of a host.** A header, title or generator on a crawled login page or a path check's answer is read as the root page is. The proof names the page. A path check's answer the guard kept is stored as a `detected` row, with no request added. A JSON root that states its own product and version (an Elasticsearch node's `version.number`) is named too, so `run -url` finds its advisories.
- **`plan` states more of what a run will do.**
  - A scope block (`scope` in `-json`) lists each `-allow`, `-deny` and `-deny-path` rule as given, and what it opens: a domain and its names, one host, a host on one port, or a range with its address count. `run` prints the same as `scope:` lines on stderr before its first request.
  - The pace line ends with the pace of the queries to the resolvers, which `-rate` does not set: "resolver queries: unpaced, N in flight" or "`-dns-rate` N a second to each resolver". The `limits` in `-json` carry it as `resolver-pace`.
  - The web, shots, verify and other stages get an `expected_range` beside the floor, in the plan and in the run summary. Each part says where its number comes from: counted from the code, or measured on the Juice Shop-, VAmPI- and DVWA-shaped fixtures. It caps nothing; `-max-requests` stays the only ceiling. Requests sent again are named as not in the range.
  - `plan` lists each kind of DNS lookup a run would send and what the scope holds.
- **`http_connections`** in the summary (text and JSON) and in the cost line: how many requests opened an HTTP connection. They are in `requests` and not in `connections`, which still counts the connects and handshakes azhaq makes itself. The cost's actual has it per stage.
- **The ports summary says the connect rate it achieved** (mean, peak, lowest, windows and the pace's back-offs), beside the pace the plan states. It is `connect_rate` in the JSON and is counted from the ledger's own `tcp` lines, in one-second windows.
- **The ledger says which connection a request used and which try it was.**
  - An `http` line has `conn` (`new` or `reused`) and, on a request sent again, `attempt` (2, 3, ...). A `tcp` line is still not written per connection, so counts do not change. Both fields are in the line's hash and are left out when empty, so a ledger written before them still verifies.
  - `ledger -csv` appends `purpose`, `vhost`, `body`, `attempt` and `conn` after the existing columns, which keep their places. `attempt` is 1 on a sent `http` line that is not a retry. `docs/commands/ledger.md` shows a join of the CSV with a proxy's log.
- **`stored` in `query`'s summary** is the stored rows its filters match, the number a command's summary gives for the same rows when URL templates fold them. `ledger -summary` gives `requests` and `probes`. `docs/OUTPUT.md` says what each count of `run`, `crawl`, `dirs`, `params`, `subs`, `urls` and `ports` is of.
- **27 more takeover providers** from the public lists, each with its documented "nothing here" page: Agile CRM, Airee.ru, Anima, AnnounceKit, Gemfury, GitBook, HatenaBlog, Help Juice, Helprace, JetBrains YouTrack, LaunchRock, Strikingly, SurveySparrow, Uberflip, UptimeRobot, Worksites, Wix, Aha!, Canny, Cargo, Framer, GetResponse, Read the Docs, Short.io, SmartJobBoard, Softr and Wishpond.
  - A page beside a CNAME to the provider is verified; a page only the provider shows, with no CNAME, is a candidate. A page that matches but is not conclusive no longer stops the search of the other rows.
- **Two pages answer a question in one place.** `docs/CONCEPTS.md` has a State-changing requests section (what is held back, the words that declare a change, what is not held back, and the two flags that change it). `docs/OUTPUT.md` has one exit-code table that says when `complete`, `degraded`, `sources_complete` and exit 0 to 4 are true and what to do.

### Changed

- **`-retry` defaults to 1 for `run`, `crawl`, `plan` and `quickstart`.** A request that timed out waiting for headers, or was reset, by a host that had answered before is asked once more. A run may send one more request for each request that timed out.
  - `-retry 0` turns it off; `-retry N` asks N more times.
  - A request that may write (any method but GET, HEAD or OPTIONS) is asked again only when `-retry` was given.
  - A dead host still costs one attempt a request. A second timeout is the failure. The origin breaker counts requests that failed after their retries, so "5 in a row" still means 5 requests.
  - The second try is a ledger line with `attempt` 2 and counts in `requests` and `requests_by_purpose`. `plan`'s `not_in_range` names the retries with their bound.
  - `probe`, `dirs`, `shots`, `params`, `ports`, `subs` and `urls` keep their own behaviour and ask once.
- **`-verify` reads are sent while the sweep goes on.** A listener is read the moment a scan row names its service, and a web product's GET the moment a row names it, by one worker that shares the run's scope, budget, pace, kill file and ledger. The results and ledger lines are the same; only their order differs. Reads are queued data stores and brokers first, then consoles, then the rest. The progress line names the first proved finding and the time it took. `-verify-logins` and the advisory results stay after the stages.
- **The 15 plain web reads moved from `-verify-logins` to `-verify`.** Each is one GET with no credential. Before, each was sent twice, the second time with a wrong credential. A result is an `unauthenticated-read` ranked `info`, no longer an `unauthenticated-bypass` ranked `high`; stored rows of the old kind stay readable. `-verify-logins` sends sign-in attempts only.
- **A given `-rate` or `-port-rate` is held.**
  - Each bucket of a rate you give is now 4% of a second (a batch or one request at the least). Before, a tenth of a second of connects went at once, so the first second of the ledger held 10% over the rate (549 at 500). No second holds more than the larger of 5% and one over the rate.
  - This covers the scanner's rate, `run`'s `-rate` for web requests, `-host-rate`, and the per-host `-rate` of `dirs` and `params`. The adaptive pace's bucket is 4% of a second too.
  - Every connect of a scan counts against the adaptive pace and the `-host-rate` ceiling, the probes of an open port included. Through `-port-proxy` the stated pace is the fixed 1500/s.
- **`-passive` with a flag that asks the targets is a usage error** (exit 2, nothing sent, no Chrome started), for `run` and `plan`. The flags are `-screenshots`, `-browser`, `-probe`, `-fill-forms`, `-submit-forms`, `-path-climb`, `-known-files`, `-paths`, `-dirs`, `-params`, `-ports`, `-ports-on`, `-ports-udp`, `-login`, `-graphql`, `-verify`, `-verify-logins` and `-advisories-confirm`. A value of `none` (`-ports none`) asks nothing. A line that gave `-passive` with `-ports`, `-dirs` or `-params` to leave the web stages out now stops: give the flag without `-passive`, or use its own command. The drop-in commands keep their own `-passive`.
- **`resume -h`, `-help`, `--h` and `--help` print the page `azhaq help resume` prints and exit 0.** Before, they exited 2. With no `-db` and no help flag, `resume` still exits 2. `help` takes `-help` as it takes `-h`.
- **`run` costs about half the CPU per request on a shop-shaped app.** On a single-page app with megabyte scripts, 2.5 ms of CPU a request became about 1.2 ms (2.48 ms before and 1.23 ms after on the cleanest pair; the after figure was 0.43 to 0.50 of the before figure in every round, with 2,061 requests a run both times). The script readers read only the bytes a match can be made of, and the router, the earlier-error read and a few allocations were fixed. The rows, observations and ledger of a run are the same. A workspace that cannot be written opens without a new index and is given it at a later open.
- **Every DNS question and every redirect hop is held to the scope.**
  - The check is where a question is sent. Before, a name server's name under `-axfr`, the Team Cymru names of `-asn` and a CNAME followed by a trace were asked outside `-allow`, with no rule on the ledger line.
  - A held question is not sent and returns the status `held`. The summary counts each kind in `lookups_held` (`names`, `reverse_names`, `cname_targets`, `wildcard_zones`, `redirects`) and a note names the first few. Every `dns` line carries the rule of the name it is about, `-proxy` included.
  - Names asked for a name in scope (the name servers of a zone in scope, the Team Cymru names) are asked under its rule. The resolver itself is not checked.
- **`-urls-timeout` is the time of each Wayback page,** retries included, not of the whole source. The Wayback Machine is read by pages of 10 index blocks (up to 30,000 rows) after asking how many pages there are. A large domain stays complete by default and the run is bounded by `-timeout`. A page that fails after its retries is skipped; three in a row, or a page past `-urls-timeout`, end the reading, and the source says "4 of 5 pages read; page 2 failed: ...", exit 3. Derived domains keep their 15 s for the whole source.
- **A session is checked at the start of every `roles` stage.** The controls and the write replay ask each signed-in role's canary first, whatever `-canary-every` says (0 still means no checks at all). That is 2 more requests for 2 roles at the writes and 2 at the controls. A session found gone is renewed; one that does not come back sends nothing in that stage. The summary names the role, the stage and how many requests, controls or writes were left out, and the command exits 3.
- **`roles` refuses a ledger it cannot open,** as `run` and `fuzz` do: exit 3 before any request, naming the file, with `-role-cmd` helpers' requests included. A ledger that fails during the run halts every send and exits 3, not 4. A kill file seen during the replay still gives exit 4.
- **Two runs on one `-ledger` file keep one valid chain.** Each write takes an exclusive file lock and reads the tail again when the file grew. A ledger that fails halts every send and the run exits 3 with the file and the error. A file that cannot be locked is refused before any request, with a hint to use a local disk.
- **A path sweep under `-max-requests` asks its two controls first,** so the checks in flight cannot spend the budget before the first answer is checked. A resume's `path_checks` counts are its own, not added to the run it continues.
- **`change-password`, `changepassword` and `change_password` are state-changing words,** and are held back and listed under skipped. The bare word `change` is not one (it names `/changelog`). `/.well-known/change-password` is exempt.
- **`-strict-exit` names itself.** A run that exits 3 only because of `-strict-exit` says so in a note.
- **The summary's head line says what is in its requests** (connects, UDP datagrams, HTTP connections opened) and counts one as "1 request". The ledger note calls its first part "web requests".

### Fixed

- `ports`:
  - A name with several addresses asks pass 1 of every address before pass 2 of any. Under `-max-requests` the later addresses could be left unasked while the first was asked twice. The first-pass count is held from the moment a task starts, so another task's second pass cannot slip in between.
  - A cap that stops a name keeps a checkpoint row for each address it had finished, so `resume` asks nothing it asked. On a loopback test, 43,942 repeated connects before.
  - `addresses_open`, `stopped` and `not_asked` come from one count of the stored rows. After a stop in pass 2, `addresses_open` said 0 beside open ports. An address kept out by `-deny` is no longer counted as not asked.
  - A port sweep that a cap stopped while the budget had room runs again once a reserve is given back, from the port it stopped at. With `-max-requests 300` and two services, 252 were sent before.
  - A UDP-only scan no longer says "no port answered among the 0 asked; `-p default` adds 193 service ports".
  - A telnet daemon is named on any port. A login prompt, or banner text before the options, left the port unnamed. A port silent to the whole HEAD is sent one 3-byte `IAC DO SUPPRESS-GO-AHEAD`, on the same connection.
- `run`:
  - A read cut at the same length twice says "cut at N of M bytes, twice", is repeatable and not retryable, and is left out of `-retry-failed` and the resume hint. The summary counts it in `repeatable`.
  - What a `-dirs` sweep already asked is no longer counted as left past `-depth`. The depth note counts the URLs whose rows are capped and offers a `resume -depth N` that asks them. `-probe` fixes the depth, so its note offers no resume.
  - A cap inside the path sweep no longer loses its answers: the summary said "its sweep left no record". The answers its guard checked with every control, its record and the guard's counts are kept, and a resume asks only the checks not yet asked.
  - A host row's status and title come from one web answer on a port the row lists as open, and the proof names it (`title=... on :8008`). Before, they could be the answer of another listener.
  - Progress `ends_by` names `-max-names` and `-max-time` when they are the limit nearest.
  - A request refused for the scope is marked blocked in the page's log at once, so a page read in between no longer says `unloaded` and names the pace instead of the blocked hosts.
  - `resume`'s `-permute` note counts the names asked in the whole run, so a name that two varied names make is not asked again.
- `roles` and sessions:
  - A check page that still answered as before no longer hides pages below it that redirect to the sign-in page. Pages that answered 200 with the session are kept as check pages too, and when the check holds but an answer redirected to sign-in (or was a 401), the run signs in again or stops with the session failure.
  - A row's proof says `auth=cookie` only when the session was accepted for that answer. A 401 or a redirect to sign-in, at any hop, says `auth=refused`, so `hunt` still reads the route as one that wants a session.
  - `roles` starts from a clean request policy. A `-role-cmd` sign-in in a process that ran another command first was held to that command's `-max-requests`, and every request was refused as over budget.
  - A control that the budget or the kill file refused is no longer counted as sent.
- `detect` and advisories:
  - Product names lose the words of the check ("Nexus Repository Manager (NRM) Instance Detection Template" is "Nexus Repository Manager"), so the row, the finding and the advisory lookup carry the product and the index matches. 16 names change.
  - A `-dev`, `-rc`, `-alpha`, `-beta` or `-snapshot` tail in a version header is kept ("PHP/8.1.0-dev" is no longer cut to 8.1.0). 547 rules are widened; other tails (`-ubuntu4`) are not taken.
  - A listener named by product alone, with no version read, gets a run note, so its missing advisory is not taken for none.
- `dns`:
  - A name whose answer comes and goes (an address one question in two, an empty answer the rest, as some names behind a traffic manager do) is asked again at another resolver up to three times after an empty answer, and the first address ends it. It was left without an address about one run in four. On one such name, with two public resolvers, 87 of 100 lookups found it, against 75 before. An NXDOMAIN keeps its one second opinion, and a brute force or permutation run still asks an empty name once.
  - A CNAME to a `.fly.dev` name that does not resolve stays a `dangling-dns` record and is no longer checked as a takeover. The sources do not show such a name as claimable.
- `params`: names found for a URL given with a query reach its map row. The map lists a path's found names on every row of that path.
- `plan`: a collector that asks nothing says so. `azhaq-prefix` (arithmetic on the prefix) read as a third-party request that `-sources none` did not stop; the `dns` and PTR collectors say they ask the run's resolvers.

## v0.29.0

### Added

- **TLS certificate findings from the handshake already made.**
  - `run`, `crawl` and `probe` record the certificate on every `https` answer, with no new connection. The certificate is judged for the name sent in SNI.
  - An expired certificate, a self-signed one, or one that is not for the name asked becomes a `tls-certificate` finding: low severity, labelled `observed-certificate`, one per host:port. Its `reproduce` line uses `openssl s_client`.
  - A plain `http://` request to a TLS port that ends in a bare EOF now says "this port may speak TLS; try https://HOST:PORT".
- **`sources_complete`,** next to `complete` in `urls`, `subs` and `run`'s subdomain and archive stages.
  - It is false when a source you asked for failed, was cut by `-source-timeout`, or was still running at a stop. A text line names those sources.
  - Exit 3 when every source of one kind failed, since the results are then short. If some answered, the run exits 0 with the field false.
- **`urls -raw-urls`** (and `run -urls-raw-urls`) prints each distinct string as the archive gave it, as gau does. `-json` carries both `url` and `normalized`.

### Changed

- **The default connect pace follows the answers.**
  - It starts at 1500/s and rises to 20,000/s while answers come back in time.
  - On loss it drops to 70%, with a floor of 200/s or `-min-rate`. Ports lost to a back-off are asked again, up to 3 passes.
  - A given `-rate` or `-port-rate` stays fixed. UDP, proxied scans and the probes of an open port keep 1500/s.
  - `plan` gives the time at both rates. On a lossy loopback stand-in, a full-range scan took 15.4 s instead of 43.6 s, with the same open ports.
- **Product checks cost about 60% less CPU,** with the same names and the same requests: connections are kept, workers reused, and a repeated body is scanned once.
- **`params` asks fewer requests on a sparse page.** It asks the other halves of a group together at the end, with the same names found. On 19 random layouts that was 931 → 821 requests.
- **The crawl requests the scripts a last-level page loads.**
  - A script keeps its page's depth; only links to further pages count against `-d`.
  - Library builds a page loads are requested and listed as `observed`, but not read for routes. They count toward `-max-scripts`.
- **The examples in help and docs no longer aim `ports` at scanme.nmap.org.** Its owner allows scans with Nmap only. The ports benchmark drops that leg.

### Fixed

- `roles`:
  - A role's map stops when its token is gone. The run checks its session by the `-canary` URL, as `-cookie` and `-header` runs do, and the first answer that shows the session gone stops that role: exit 3, with a `session_lost` note that names it. A role with a `-role-cmd` gets a new token and goes on. `-canary-every` sets how often the run checks.
  - A replayed write that changed the sender's own object is a row, with the field before and after and whose object it is, no longer folded into "changed nothing".
- `subs`:
  - A sampled source cut at `-source-timeout` is named as cut, and the names it had already given are kept.
  - The `-permute` note counts the names the scope held out, so its numbers add up.
- `urls` keeps a URL's default port when you ask for the archive's strings (above). Before, gau's `:80` and bare forms were folded into one line with no way to get both.

## v0.28.0

### Added

- `-verify` reads more without changing anything:
  - the JDWP VM version (`VirtualMachine.Version`);
  - the bound names of a Java RMI registry (`list()`, read as strings only, with every length bounded).
- The login catalog has a documentation app's published default account, proved against the two controls like every entry. A time-series database's config and stats APIs are unauthenticated reads, and their evidence masks the value of any key that names a password, secret, token, key or credential.
- `-role-cmd` commands run behind a loopback proxy that azhaq runs for them. Their plain HTTP requests go through the scope, `-deny-path`, the kill file, the budget, the pace and the ledger. Their HTTPS `CONNECT` is held to the scope and written as `CONNECT host:port`.
  - A refused request fails the role's sign-in with its reason.
  - `-role-cmd-direct` keeps the old way.
  - The summary and `plan` name each command's mode.
- `params -od DIR` and `run -params-od DIR` keep the request and answer of each reported name, as `dirs -od` does. No request is added.
- Each source map read is a `sourcemap` row: its status, every source name, and whether and how much code each file carried. `show URL.map` lists them.
- A named port set narrower than `default` (`top-1000`, `top-100`) says which of default's service ports it leaves out, in a note and in `ports_left_out`. A host with no open port among those asked says what `-p default` would add. No port is added unasked.

### Changed

- **`-p default` asks the ports of every service azhaq checks.** It grows from 1,040 to 1,075 ports, adding a message broker's console and wire ports, a queue manager's console and a graph database's API, among others.
  - Each login and unauthenticated-read entry carries its product's ports.
  - A test fails when a checked service's port is not in `default`.
- **Conditions an advisory states.** The index reads the preconditions a record's description states (HTTP/2, HTTP/3, a module, a configuration, an enabled feature), with the quoted clause.
  - Such a match is `conditional` with that quote, and ranks below version-only matches. Every match stays listed.
  - A stored HTTP/2 answer settles the HTTP/2 condition.
- **A favicon alone is a lead.** A product named only by a favicon hash is a `favicon-match` lead, with no advisory, ranked below identifications.
  - azhaq asks one read from the product's own detection template.
  - A matching answer names it, with its version. Any other answer stays a lead and says what came back.
- **One listener, one read.** A read that does not depend on the name (a data store's INFO, a debug port) is sent once per address and port. It gives one finding that lists the names that reached it. Before, it was one per name.
- **Names on a listener row.** "Also answered as" lists only the names whose own answer named the same product and version. A name on the same address that serves something else keeps its own row.
- **Dangling CNAMEs.** A dangling CNAME is a finding in its own right. With `-no-takeover`, `dns` still makes it from the name's own answer, and asks nothing about the target's domain. The takeover lead's "unverified" is about who can claim the name.
- **A prefix's error page.** A hit (300 or above) that names its own path, and is also the answer of a name that cannot exist under its prefix, is listed with the label "this prefix's catch-all" and ranked last. It is never dropped. The control is one request per prefix, at most 8 a sweep, and the estimate's `at_most` counts them.
- **`probe -deny-path`.** A target held by your own `-deny-path` is a skip, not a failure, and `probe` exits like `run`.
- **`-axfr`.** The help says that each `-resolvers` address is asked for the zone too, and the ledger line names the resolver as the reason.

### Fixed

- A `run` stopped by the kill file, a cap or a deadline during the range port stage could end `complete: true`, exit 0, with every address counted as scanned. It now exits 4, says what it left, and counts only what the ledger shows; `resume` asks the rest. A resumed run no longer asks the second pass's ports twice: one address, capped and resumed to the end, went from 113,017 connects to 65,535.
- A redirect's row held the body of the page it led to, so an empty 302 could read as "answers 500 with a stack trace". Each hop keeps its own answer.
- `show` opens the `host:port` label that `hunt` prints, by address or by name.
- A stopped `subs` said "sources asked: 0" while its ledger held their requests. It now counts the sources it was still asking.
- `-permute`'s size counted names that do not resolve and are never varied. `plan` says its size is an upper bound.
- A PTR lookup's ledger line had no scope rule. It now carries the rule of its address.
- With several domains, the coverage note gives one line per domain, then the total as a sum.

## v0.27.0

### Added

- `dirs -od DIR` and `run -dirs-od DIR` keep the request and answer of each match in one file, as `fuzz -od` does. The row names its file in `resultfile`. A body over 5 MiB is cut and the row says `resultfile_cut`.
- `-max-scripts N` on `run` and `crawl` raises the per-page caps: scripts (256), routes (4096), source maps, manifests and chunk names.
- `run`, `plan` and `resume` take `ports`' `-connect-timeout`.
- `plan` prints a lower bound on a scan's time when connects ÷ pace is over a minute. For example: "16,776,960 connects at 1500/s take at least 3.1 h".
- `plan` and the summary state a `-permute` job: the distinct names the generator asks, and the time at `-dns-rate`. The progress line counts them, and a stopped run says how many are left.
- The start page, `run -h`, `help hunt` and the command pages say how to read a run that is still going: `run -stream`, or `hunt -db` / `query -db` from a second shell.

### Changed

- **Default logins need controls.** `-verify-logins` proves a default login only against two controls, sent first: the same request with no credential, then with a wrong one.
  - The pair is accepted only when its answer differs from both.
  - A page that answers the same without a credential proves nothing, and a note says so.
  - The evidence gives all three outcomes, the reproduce commands show all three, and the controls are in the ledger and the count.
  - The message broker console entry asks a gated page.
- **Headers a `-proxy` adds.** Through an http or https `-proxy`, the run asks the proxy for its own answer once, and drops a target answer's header equal to one the proxy showed.
  - The ask counts like a target request: it spends from `-max-requests`, is paced, and counts in `requests`.
  - When the proxy cannot be asked, header-only identifications are marked `via_proxy` and get no advisory.
- **Advisories fold by label.** The run line, the `hunt` row and the findings Markdown name a service's top three advisories and count the rest by label. JSON and the jsonl keep every record.
- **Local and physical flaws are conditional.** The index keeps each record's CVSS attack vector. A local or physical flaw is `conditional`, with the vector's condition.
- **Template versions.** A detection template's extractor gives every match. The version is the first value shaped like one, so a copyright range no longer hides it.
  - Templates whose paths are one inline payload list now compile. phpMyAdmin's panel is one of the eight.
- **Script bases.** A script's call is joined onto a base only when it is made on the client the base was bound to, and a path already under the base is not joined again. No more `/api/api/` routes.
- **Script caps.** A per-page script cap counts what it left. `-fail-on-capped` treats a reached cap like `-depth`: exit 4.
- **One findings population.** `report -findings` has a record for every finding `hunt` proves, so `hunt`, `report` and the run's `tiers` count the same findings:
  - SQL error text and debug pages in 5xx answers;
  - directory listings;
  - GraphQL schema reads and IDEs;
  - proved `-roles` verdicts, read through `-roles FILE`.
- **The findings headline** gives issues and records ("2 identifications (17 records)").
- **URL flags** split a comma-joined list where a second `http(s)://` starts, the same way in every command. `fuzz -u` refuses a second URL.
- **`-interact`** counts only the routes a click named, leaving out slash variants of listed routes and catch-all answers.
- **Product checks.** They share an answer's body before copying it, hold less of the template set, and keep as many checks in flight as `-host-parallel` allows (6 on a signed-in run). A Juice Shop run went from 20.6 s to 12.7 s in the paired bench, with the same routes.
- **Full-range connect scans.** A silent port's wait follows the address's measured round trip. `run -rate` sets the connect pace past 1500/s.
- **`params`** sends a page's first check once when its name groups run side by side.

### Fixed

- A signed-in run whose session ended let 9 to 19 requests out under CPU load. An answer that may be the end now holds new requests at the first hop's headers. CONCEPTS gives the bound: `-host-parallel` + 4.
- A killed `fuzz` run could keep matches without the inputs it had asked. A checkpoint and the final write now keep both in one transaction.
- `export -format targets` reduces an answer read at a path to its origin, instead of leaving it out.
- The screenshot estimate has a `shots` stage, and Chrome's requests count there, not in `other`.
- `dns` keeps its own arguments with its run, not the process's.

## v0.26.0

### Added

- `run -stream` prints a `found identified HOST:PORT product version (label)` line as soon as a listener is named. It prints a `found finding …` line as soon as a read proves something. Both use `hunt`'s own rows and fold rule, so each line matches the `hunt` row it becomes. Once the first listener is stored, the progress line names `azhaq hunt -db PATH`, which reads a workspace whose run is still going without blocking it.
- A `WWW-Authenticate` realm names a console, by its vendor's exact realm string or by the title rules. The default-login catalog then asks it.
- `ingest` reads naabu's default `host:port` text.

### Changed

- A `Server` or `X-Powered-By` token names only its own product:
  - `Apache-Coyote`, `ApacheBench` and `Apache-HttpClient` are no longer Apache HTTP Server, and get none of its advisories.
  - `Apache Tomcat` and `Apache Traffic Server` keep their whole names.
  - A detection template whose only evidence is another product's header gives no hit.
- A product name matches the default-login catalog and the advisory index with or without its vendor prefix (`Apache ActiveMQ` is `ActiveMQ`). A bare vendor matches nothing.
- An advisory whose record's own CNA names another component (a bundled library) ranks after the product's own, and its line says so. The advisory index is rebuilt.
- A plain HTTP answer that asks for TLS leads to a TLS handshake, and the port is listed as `https` with its certificate. The signals are a 400 or 426, a redirect to `https://` on the same port, or the server's own "speaking plain HTTP to an SSL port" page.
- `roles -replay-writes-verify` proves a cross-role write only when it measures one:
  - the owner's value changed to the value the write set, read before and after, on an account known to be the owner's;
  - a `login:` step was refused before the write and works after.

  A step can no longer overrule an owner readback that showed no change. A change measured on an account not known to be the owner's says whose account was not established. A replayed POST finds the object it created through a `read:URL/{field}` step or the route the map knows.
- A signed-in run whose start page looks the same signed in and out now notices the end of its session. A page that answered 200 with the session and now answers 401, 403 or a redirect to a sign-in form stops the run, or renews the session with `-login`.
- Without `-resolvers`, names in zones the root zone does not delegate (`.internal`, `.lan`, `.corp`, …) and under `home.arpa` are asked of the system's resolver, not the default public resolvers. So are the reverse names of loopback, private and link-local addresses. The note says how many there were and how many the system resolver answered. `rdap` and the search sources skip such names, as `subs` and `urls` did.
- `diff` compares a URL by one identity: query names in any order, and token-shaped or per-visit values folded. It leaves out what records when or how something was asked (`asked_at`, `observed_at`, cookies, a DNS message id, capped-scan progress, the sweep's sent counts). Measured on two run pairs of unchanged lab networks: one pair went from 8 lines to none; the other went from 35 to 18, each a real change in what the target served.
- `params` lists a name found by size alone only when the change repeats. On a page that has shown no variation of its own, only the first such name is asked again.
- `dirs` and `run -dirs` match 308 by default. `fuzz` keeps ffuf's own default `-mc`, so a ported ffuf line gives ffuf's report.
- The findings header of `hunt` reads "what the answer itself shows, as measured", not "proven".
- `hunt` counts a stack trace as one `error-disclosure` finding, as `report -findings` does, so the run's `next` line and its `tiers` agree.
- Product checks:
  - A page repeated at many paths is scanned once, and equal bodies share one copy.
  - Measured side by side on one runner, a run of Juice Shop went from 12.3 s and 249 MB to 11.0 s and 214 MB, at 0.88× katana's CPU. Single runs vary with the runner: the benchmark table's run took 20 s.
  - The scan memo is keyed on the body alone, so a per-answer header no longer defeats it.

### Fixed

- `fuzz -resolvers` asks the given resolvers. Before, a reset of the egress policy dropped them and the system resolver answered.
- The failure of a request sent before `-max-requests` is kept as a failure row in `fuzz`, `dirs`, `run -dirs` and `params`, and a resume does not count it twice.
- `urls` drops fuzzer keywords followed by symbols (`FUZZ[url`, `FUZZ•`, `FUZZ***`) as junk.
- A resumed run whose path sweep is larger than `-max-requests` no longer stops on `no task finished` while the sweep is still moving.
- `verify-logins` masks a published password only where it is a credential, so `/admin/queues.jsp` is no longer rewritten for the password `admin`. `report -redact` no longer masks a host name inside other words, and `roles` no longer masks the scheme word `Bearer`.
- Help names only flags the command has. A test now walks every command's help.
- `crawl -builtin-paths` help says the sweep also sends the product checks.
- Every reader of `azhaq-ports` and `azhaq-http` rows decodes one row type each (`portscan.Row`, `httprow.Row`). Contract tests fail on a field a writer emits that the type lacks. Strict decodes of 31 recorded workspaces passed: 3,293 port rows and 38,271 web rows.

## v0.25.0

### Added

- Products are named by nuclei-templates' technology and panel detection templates (v10.5.2, MIT), compiled into azhaq with no runtime dependency: 2359 template requests, with the ones left out and why in `internal/detect/SOURCE.md`. Every web answer and favicon is matched. Each web service is also asked the paths the templates ask (about 1,130):
  - These requests have the ledger purpose `product checks`, `plan` counts them, and they are asked after the path checks.
  - A path that declares a state change is never asked. `-no-tech` turns them off.
  - They cost time and memory: a `run` of Juice Shop alone takes 11 s and 286 MB instead of 2 s and 110 MB. That is still under katana's 14 s, at about katana's CPU.
  - A match is stored as `detected` on the answer and as a `detected` row of the path sweep.
  - A detected product is an identification (`named by detection template`), and with a version it is matched against the advisories.
  - On four lab networks it named the product of 28 of 37 found services. nmap `-sV`, httpx `-td` and nuclei's tech and panel templates together named 24. The whole run took 51–125 s, while their identification step alone took 241–547 s.
- `run -session-every N` sets how many requests may pass between session checks (default 50; 1 checks before every request).

### Changed

- `watch` and `diff` compare ports per address, whichever scan reached it:
  - Each line names the address and the names that resolve to it.
  - An address of a finished range with no row had nothing open.
  - A scan that a limit stopped makes no port new and no port gone.
- `watch` and `diff` change lines carry the product and version the run stored, including what detection templates named. A product change names the product before and after. A name that points nowhere is in a `dangling` field.
- `watch` and `diff` compare URLs by identity: the path with identifier segments folded, and the query names without their values. Static files are left out by class.
- A signed-in run checks its session:
  - at the start of each stage that sends many requests;
  - at the next request once 10 s have passed since the last good check;
  - every `-session-every` requests.
  
  The request that revealed a lost session counts in `asked_since_good_check`.
- An advisory whose version a service stated inside the range, with no other precondition checked, is `version-read` at info, not `proved` at medium. Old workspaces read the same. A CNAME to a name that answers NXDOMAIN is `observed-dangling`.
- `report -findings` and `export` fold one answer served at an address and at a name into one record with `also_at`, by `hunt`'s rule. `hunt` and `report` count tiers with one function, and each count says what it counts.
- The `watch` closing summary is named `notify` and carries the run's exit, `complete`, `stopped` and request count, so it matches the exit code.
- `dns`: `status_code` is the code the resolver returned for the question asked, as in dnsx: a CNAME whose chain ends at a name that does not exist is `NXDOMAIN` (the chain stays in `cname`, its end in `cname_status`), so `-rcode nxdomain` lists it.
- `urls`: an archive that failed after giving URLs makes the results short, so the run exits 3 with `complete: false` and the sources line says why; before, it exited 0 with `complete: false`. An archive that failed at once while another answered still exits 0 with the failure counted.

### Fixed

- A servlet session id (`;jsessionid=`) in a path no longer makes every page a new URL on every visit.
- `roles`:
  - A canary write that the owner's object does not show is read back on the sender's object, and the row then says `landed_on: sender`.
  - A write answered 405 or 501 by every other role has a verdict of its own. It is no longer "only its owner writes it".
- The browser's sign-in tab sends a write only when it carries the run's user name or password, or is the sign-in form's own navigation. Page scripts' posts are held and listed as not sent.
- `mcp`: `azhaq_status` lists the calls in flight with the `-max-requests` each was handed. `used` counts finished calls only.
- Every reader of port rows reads the ports of a naabu or nmap import, which stores them as strings, as it reads the scanner's own.
- A resumed run whose path sweep is larger than `-max-requests` says `no task finished` only when it kept no new answer. Before, it said so while the sweep was still moving, and a loop that stopped on it left the map short; each resume reads back the answers kept and asks the rest, so the processes together send what one run sends.
- `probe -json` keeps an input URL's fragment in `url` when `-path` or `-p` rewrites it; the request and `path` stay without it.

## v0.24.0

### Added

- A CNAME whose chain ends at a name that answered NXDOMAIN is a `dangling-dns` finding (severity low) with the chain, the answer, the resolver that gave it and a `dig` command that asks again, whether or not the target is on a provider list; the takeover stays a separate lead; `hunt` ranks it with the findings.
- Each name on a shared listener gets an identification row for the application its root page names (its title through the port scan's title rules, a generator tag, `X-Powered-By`, `Server` or the technologies), with the source on the row; libraries, CDNs and analytics are left out by their technology category; `-verify-logins` asks a catalog product a page title names, and says why when it asked nothing.

### Changed

- `hunt` is the one worklist after a run: beside routes and hosts it lists an identification row for each listener the run named (product, version or `no version seen`, the top advisory with its label, the proof excerpt and the command that reproduces it), read from the same records as `report -findings`; rows rank findings, then identifications with a version, then those without, then leads, and the summary says what `-limit` left out.
- Every `run` that stored rows starts its `next` lines with `azhaq hunt -db PATH   (F findings, I identifications, L leads)`, in text and JSON, terminal or not; the JSON summary keeps one line per advisory lead and counts `not affected` matches without listing them, so a summary of four servers went from 62 KB to 5 KB.
- Under a request cap, every address gets its first port pass before any address gets its second.
- A full-range connect scan with naming off runs at the pace of `nmap -sT` (0.45 s, 36 MB on loopback, from 0.55 s and 68 MB): the ledger reuses its buffers, a refused connect allocates nothing, and a scan takes at most 4 cores.

### Fixed

- One service reached by address and by name is one `hunt` row that lists the other names with the same answer, and one listener with the same product under several names is one identification; `run` names `-verify-logins` as a next pass, with what it would send, when it identified a product the default-login catalog lists.
- `roles` keeps a session the site answers with 404 or 410 where the visitor gets 401, 403 or a sign-in page alive; `-replay-writes-verify` signs in as the owner's application user (named on the step with `;user=NAME`, or learned by the run) and says `refuted` only for a user it was sure of; `report -redact` masks the user in a write's route; the held-GET note names the stages that sent it; a run option before `--` says to put it after.
- `addresses_scanned` counts a range block once across resumes, progress lines carry `addresses_done` and `addresses_left` during a port scan, and a scan stopped by a limit says in its first summary line (and a top-level `not_asked`) how many ports of how many addresses were not asked, with the `resume` command.
- A PEM private key is a secret only with its whole block (a body that decodes and its end line), a begin line alone is an info lead; `subs` coverage notes count the same names as the raw tier; `urls` drops boolean SQL fragments, a lone quote, scanner names and comma-glued URLs as junk and gives records read per archive (kept + duplicates + junk + outside); `fuzz` names the cause of failed requests by class with a failure row `query -failed` lists; `params` marks a name already in the given URL.
- A screenshot refused for the budget says how much was left at that moment and what each collector had sent; a Chrome that refuses its sandbox is detected from its output and the fallback starts at once instead of after the launch timeout; `mcp` takes `-proxy` and `-chrome-proxy`, fixed at start and applied to every tool.
- `subs -live` asks a batch's wildcard probes and registration questions together instead of one after another, and the keyed sampled source holds `-source-timeout`.
- No data race between a port scan's progress count and another name's task on the same address.
- `ports` never prints a range inferred from protocol features as `version`: PostgreSQL's startup answer and an Active Directory functional level give `version_range` with the evidence (`version_range_basis`), and no advisory is matched on them; `dirs` takes ffuf's `-b`; `probe` counts every row of a port and path matrix.

## v0.23.0

### Added

- A port that speaks first in binary is named from its greeting by a table built from the protocols' public specifications: ActiveMQ OpenWire (`openwire`, with the version the frame states), ZeroMQ ZMTP 3 (`zeromq`) and Ceph msgr2 (`ceph-msgr2`); `-verify`, `-verify-logins` and the advisory lookup see the product.
- Every web row keeps its response headers and the first 1024 bytes of its body (marked cut, with the full length), with no flag: `query -fields headers,body_excerpt,…`, `show` and `export` show them, a `Set-Cookie` value is kept out, `diff` ignores them, and `-sr` still keeps whole bodies.
- Every TLS service `run` and `ports` find records its certificate from the handshake already made (subject, names, issuer, validity, self-signed, expired, name mismatch), and an expired, self-signed or mismatched one is a lead; a service probe's ledger line holds the bytes sent (`sent`); `plan` prints the ledger's expected size; a plain request to a TLS port says `this port speaks TLS; try https://`.

### Changed

- Advisory leads are one per listener (address and port) and product, with the most specific version seen and the names the listener was reached by; a version that cannot be ordered against a range is `conditional`, not `not affected`; a version the chosen one does not refine is named (`also seen as`); a lead whose matches were not read says `range match only, no precondition checked`; `tiers.identifications` counts one per lead for its unchecked range matches and the note counts distinct advisories, where one old version made hundreds of identifications. The export keeps every record, each naming its `lead`.
- An estimate that is a floor reads `at least N` in `plan`, before a run and in its summary; `not_counted` names the further asks of a silent UDP port and a crawl's control requests; a ceiling `-max-requests` caps prints the stage's own beside it (`at_most_without_cap`).
- `run` folds silent UDP ports into one line per address (`silent-udp`), treats a reference the pages load as media as an asset whatever its name (not requested, folded), and `ports` over a range prints each open port as it is found.

### Fixed

- A `-cookie` or `-header` session that no page shows live, where a page answers it as it answers a visitor (a 401, or a redirect to a page whose form takes a password), does not hold: the run stops with `the session does not hold: …` and exit 3 before any other request, where it went on as an anonymous visitor and exited 0.
- `-deny` holds a zone transfer from a `-resolvers` address it names: the resolver gets its lookups, as any resolver named, and the run and `plan` say so before anything is sent.
- Each `urls` archive row says where every record went (`read`, `kept`, `duplicates`, `junk`, `outside`, `over_cap`, which add up), the summary counts `duplicates`, and an archive that failed at once is no longer called a partial set beside `complete: true`.
- `hunt` no longer lists a header or field name as a secret (`{tokenHeaderName:"X-Api-Token"}`), a file's row names its strongest secret, and the source maps of a host are one row weighted by whether they carry the app's code.
- `resume` of a `params`, `probe`, `crawl`, `ports` or `urls -live` run a limit stopped reads the lists the command wrote for it, now kept next to the workspace, where it exited 1 on a temporary file that was gone.
- `probe`'s counts partition its rows (`answered`, `without an answer`); a host with no web port is a note. The next-pass lines send what they count: the usual ports left out alone, and the rest of the range with the ports asked held out (`-ep`, `-port-skip`), naming the addresses that answered nothing after the default scan.
- A row names only what was observed: a refused or empty read is `declined`, not `version-only`; `hunt` says `authentication requested` for a 401 and `forbidden` for a bare 403, which weighs less; the roles report calls a refuted write `Write not applied`; `subs -live` marks answers that are all loopback or private (`private_answer`); a read of a version ranks `info`, not `high`.
- The egress flags (`-resolvers`, `-ledger`, `-seal-to`, `-proxy`, `-allow`, `-deny`, and for web commands `-deny-path`, `-rate`, `-max-requests`) are on every command that sends; `plan` takes a target as written, as `azhaq TARGET` does; `dns -maxtime` takes a duration or a number of seconds.
- A body cut short keeps what came: `closed after 234 of 4096 bytes (HTTP 200, text/html)`, with the status, headers and bytes received on the row; the note on held wordlist requests counts each directory with `-dirs-depth` above 1.
- `run -stream -json` has a line for a row the map lists as held back, so the stream holds every row of the map, and a summary says a note once where two paths reached the same fact.

## v0.22.0

### Added

- The advisory index, built by `go run ./scripts/advindex` from the CISA KEV catalogue and the NVD records, with their CPE version ranges, of the products azhaq fingerprints (the product map is `internal/advisory/cpemap.tsv`); `azhaq version` and `plan` name it as `advisory index DATE (N records)`.
- Every finding carries its proof in fixed fields: `observed_at`, the request sent (`method`, `target` and, for a probe that is not HTTP, `request_bytes`), the excerpt of the answer that shows it (`status`, `content_type`, `excerpt`, `excerpt_part`, `excerpt_offset`), `how` (the stage that found it) and `reproduce`, one `curl`, `printf | nc` or `openssl s_client` command that shows the same thing without azhaq. The proof is what was received, cut to 240 characters, never fetched again. `azhaq export -format findings` and `azhaq report -findings` have it on every finding and identification, and print the excerpt and the command under each in Markdown. A `-verify` read, a stack trace, a secret of a known format, a takeover shown by the service's own page and an exposed file or panel are the kinds of finding.
- The first 1024 bytes of the body of an answer to a path that names a file or a panel (`/.env`, `/.git/HEAD`, `/admin`, `/actuator`, …) are stored in the web stage's row (`head`, `head_kept`), and a stack trace's bytes with their offset (`trace_excerpt`, `trace_offset`); a script's secret has its offset and the text before it with the value redacted (`offset`, `context`); a page with a password field has `login: true`.
- `run` with a domain target that `-allow` or `-scope` names guesses names by default, from the 5000 words of SecLists' `subdomains-top1million-5000` (MIT, unchanged; source, commit 61060549 and licence in `internal/collectors/brutecol/words/NOTICE`), asked at the run's resolvers, with the wildcard handling `subs -w` has: a name that answers as the zone's wildcard does is not a name and is counted apart. `-dns-brute FILE` asks the words of FILE instead, `-dns-brute none` guesses nothing, and `-dns-brute default` asks for the built-in list where no scope names the domain. `-passive` and `-probe` guess nothing unless the flag asks. `plan` shows the DNS queries (the words of the list) and the built-in list's size.
- Every name found in scope, by any means, is tried as a virtual host on each web service of the addresses in scope: one request for each (name, address, port) with the name as `Host` (with the port when it is not the scheme's own), compared with what the service answers two made-up names under the name's domain (status, redirect, size, words and lines with the Host and the address taken out, or the shape the pages share when only numbers differ), as `ffuf -H "Host: FUZZ"` with calibration does, using the page-similarity code `-dirs` and `fuzz` calibrate with. A name whose answer differs is a web service of its own, mapped by name and crawled as the others are: a name that resolves to no address is connected to the address that answered, and one that resolves only elsewhere is recorded and not crawled. A name that resolves to the address and is asked there by name is not asked twice. The `Host` is held to the scope, and `-max-requests`, `-max-time` and `-rate` bound the requests. `-no-vhost` turns them off; `plan` says what they are.
- A GET whose own path, query or API operation names `run`, `execute`, `exec`, `start`, `stop`, `restart`, `kill`, `shutdown`, `reboot`, `install`, `setup`, `upload`, `import`, `init`, `initialize`, `reinit`, `restore`, `revert`, `rollback`, `sync`, `trigger` or `start_over` (also `startOver`, `start-over`) is held back like `/logout` and `/createdb`: `/start_over`, `/install/ajax.php`, `fetch("/api/ScriptCron/run")`, `/admin/restart` and `/api/jobs/execute` were all sent before. Each word is read whole and as written: `/startup-guide`, `/running-jobs`, `/runtime`, `/runners`, `/uploads`, `/installed-plugins` and `/stopwatch` are sent. A GET whose name is outside the list is sent. `stop`, `start`, `restart`, `kill`, `shutdown` and `reboot` were read in a query value only and are now path words too; `halt`, `terminate`, `flush`, `disable` and `enable` stay query-value words.
- A query value that is itself a path is read as a path, whatever the parameter is called: `/server/index.php?s=/user/logout` and `?r=/api/x/run` are held (`?next=/home` and `?q=run` are not).
- `-verify-logins` (`run`, `ports`; off by default), two checks for the services a run confirmed, each counted against `-max-requests`, paced, held to the scope, `-deny-path` and the kill file, and a ledger line of the collector `azhaq-verify-logins`. Published default logins: one sign-in attempt per published default credential pair for a product `internal/verify`'s catalog names (18 products, each sourced to a vendor page or an advisory), in the catalog's order, stopping at the first success and, for that host, at a lockout sign, a `429` or a captcha on the sign-in page (read first with a plain GET, no credential ever sent to a page that carries one). Unauthenticated reads: for 13 products whose own docs say a resource needs a sign-in, one GET of it with no credential compared with the same GET carrying a deliberately wrong credential; a finding only when the unauthenticated GET shows the protected content. A success is a `verify` row (`default-login` ranks `critical`, `unauthenticated-bypass` ranks `high`), in the findings tier with its proof: the exact request, an excerpt of the answer and a `curl` command that asks for the password rather than writing it; a password is never printed or stored, only as "the published default". No session is kept after a check; a logout is sent where the product has one. `plan` lists every catalog entry and its source before anything is sent.

### Changed

- A `run` with a range or an address among its targets and no `-ports` scans `-ports default`: pass 1 asks 1040 TCP ports (nmap's top 1000 and the 40 usual ports of the services azhaq names that it lacks) of every address, pass 2 asks the other 64495 ports of each address that answered pass 1. `plan` and the estimate show both passes; `-max-requests`, `-max-time` and `-rate` bound them, and `stopped` names the pass a limit cut. `-ports default` means the same, and `ports` follows it; `-ports none` asks no TCP port. The default asked 163 ports before; `-ports top-100`, `top-1000`, `full` and lists keep their meaning, and the next-pass line for the usual ports now adds them as a list (`-port-skip` is new).
- `run` and `ports` match the products and versions they confirmed against an advisory index built into azhaq, with no flag: each match is a lead (`affected`, `not affected` or `conditional`) with its CVE id, its NVD URL, the version range that says why, whether CISA lists it as exploited and its CVSS score. It is a lookup and sends nothing. `-advisories=false` turns it off, `-advisory-source FILE` adds your own OSV records to the index instead of being required, and `-advisories-confirm` is unchanged and still off by default. A technology a page names with its version (`WordPress:6.4.2`) is matched like a `Server` header. The advisories of one service are one lead and one line, not one each: its top advisory (those that apply first, CISA-listed ones before the rest, higher CVSS first) with the count by label, `kev_count`, `max_cvss` and the whole sorted list in `advisories`; the JSON summary, the stored row and the findings records keep every advisory, and the Markdown findings show the first ten ids and "and N more". `-verify` makes one version-evidence row for a service, and `-advisories-confirm` reads once for each origin and path, whatever the number of advisories. The summary's note counts the advisories by label; a `not affected` record off the CISA KEV catalogue is counted there and not listed.
- `export -format findings` and `report -findings -format jsonl` have three tiers, counted apart and listed in this order: `{"type":"finding"}` (proven: the answer shows the thing named), `{"type":"identification"}` (a product and version a service stated, with the advisory match where there is one; `proved`, `version-only` and `conditional` stay on it) and `{"type":"lead"}` (inferred from a name, a path or a guess, with the `check` that would prove it). The advisory and version rows that were `finding` lines are `identification` lines, and every record has a `tier`. A service whose product and version a stage read with no advisory matched is an `identification` of kind `software-version`. The empty set is `{"type":"findings","findings":0,"identifications":0,"leads":0}`, the Markdown headings are `## Findings (n)`, `## Identifications (n)` (with `### Proved`, `### Version-only`, `### Conditional`) and `## Leads (n)`, and the counts are said on stderr by `report -findings` and `export`. The summary of `run` and `hunt` has `tiers: {findings, identifications, leads}`.
- A path that names a file or a panel is a finding only when its answer differs from the host's baselines and holds what the path names: the file's own signature (`NAME=value` lines for `.env`, `ref: refs/` for `.git/HEAD`, `PK` for a zip, `-----BEGIN` for a key, `CREATE TABLE` for a dump, SQLite's, KeePass's and gzip's bytes) or the panel's own title (admin, dashboard, phpMyAdmin, Adminer, Swagger UI, a GraphQL IDE, phpinfo) or content (an actuator's `_links`, Prometheus text). It is dropped, neither finding nor lead, when its answer is the soft 404 (a 200 page titled not found), the host's index page, one body that answers three or more paths, the host's login page or the redirect to the login other paths get; it is a lead otherwise (a redirect, a 401 or 403, a login form of its own, a page that is not the file, a path no answer can show such as `/config`, or an answer whose body was not kept), with its check.
- `hunt` has two tiers: its rows are findings (a signal proven by the answer: an exposed file or panel shown by its own bytes or title, a secret of a known format, a strong takeover, a `proved` cross-role verdict, a directory listing, a parsed API description, a GraphQL schema or IDE, SQL error text, a debug page or a stack trace) listed first, then the leads apart (every other signal), each with `check`, what an answer must show to prove it. A path whose answer equals a baseline of the host is no row. The text output has `findings (N)` and `leads (N)` headings, and the JSON rows have `tier`, `check` and, on a path finding, `proof`.

### Fixed

- A range that ends at its last affected version no longer places a version before its start inside it; versions written `8.0.0.Final`, `3.2.1.RELEASE`, `9.0.0.M1` and `1.10.0-rc1` compare as the release or pre-release they are, and a listed version matches however it is written (`8.2p1`, `8.2-p1`).
- `urls -mc`, `-fc`, `-mt` and `-ft` judge only the rows whose archive recorded the status or the type, as gau applies them only where the archive answers with those fields, and keep the rest. A URL with no recorded status is no longer dropped by `-mc`: with OTX alone on vulnweb.com, `-mc 200,301 -ft text/html -blacklist png,jpg,svg` listed 11 URLs and lists 42 (59 without the filters; gau's 67 include the junk `urls` drops). The summary counts the rows each filter left out, by archive (`counts`: `left out by -mc`; the archive's row: `left_out`), the rows that had no status or type to judge (`no_status`, `no_type`), and says which flags the Wayback Machine, Common Crawl and arquivo.pt applied in their own query, where what they left out cannot be counted (`filtered_by_archive`). The `.exe` and `.xsl` files that gau lists and `urls` leaves out are scanner probes and were already counted in `dropped as junk`; the docs now name them.
- A source of `subs` that answers a 500, 502, 503 or 504 (or another 5xx but 501 and 505), such as subdomain.center's `503 {"error": "server busy (64 queries in flight)"}`, is asked again like a 429: after its `Retry-After` or 2, 4 and 8 s, up to three times, and never past `-source-timeout`; its row counts `retried_5xx` and `gave_up_5xx`. A source that still fails says why in its reason: the status and the first words of the server's body (`api.subdomain.center answered 503: server busy (64 queries in flight)`, `web.archive.org answered 429: an HTML page titled "429 Too Many Requests"`), not the bare status.
- `-rate` paces the port connects, the UDP datagrams and the DNS queries to a target's own name servers as it does requests: one pace for everything a run sends to targets. The port stage is held to the lower of `-rate` and `-port-rate` (`-port-rate` alone keeps its meaning, and `-port-min-rate` never takes it over `-rate`), and an address in 127/8 is unpaced only when no rate of any name is given. Before, `run -ports 55555-55564 -rate 1` sent 10 connects in 0.03 s, and a sweep at `-rate 75` sent about 262,000 connects in 9 s. `plan` prints the pace of each stage in a `pace:` line.
- An address that a target names and a swept or scanned range holds is asked each port once, in either order, and pass 2 of the default scan is not repeated for it: `-url http://127.0.0.1:P/ -allow 127.0.0.0/29 -sweep -ports 55555-55559` sent 45 connects against an estimate of 40, and now sends 40; ten such addresses on a /24 full-range scan no longer cost 655,350 connects more. A port only the target adds (its URL's) is asked on top.
- Every request of `roles` goes through the transport the runs were given: the read that asks a refused role for the reason (`role bob was refused wherever a session matters (the site said …)`) and the sign-in of a renewal now use `-proxy`, `-resolvers`, `-rate` and `-max-requests` as the sign-ins, the maps and the replay do. Before, that read went straight to the target, so a counting proxy saw 23 requests where the ledger listed 24. The new contract test runs `roles` with a Chrome sign-in, a refused role and a renewal, and `run`, through a counting proxy and checks ledger and proxy agree.
- A `-proxy` that cannot be reached is named: `run -url http://127.0.0.1:P/ -proxy http://127.0.0.1:1` fails with `proxy 127.0.0.1:1: connection refused`, not a bare `connection refused` that reads as the target's. The request had no byte leave, so its ledger line carries `"not_sent": true` and is in no count of requests sent: not the summary's `requests`, not `cost.actual`, not the lines to targets of the ledger note (`1 request not sent (the -proxy could not be reached; not counted above)`), not the request budget. `ledger -summary` and `-csv` show it apart.
- A GET whose pooled connection the server had closed, and whose retry on a new connection the kill file refused at the dial, is made again on a connection of its own, as one whose pooled connection was closed already is: the ledger had listed a request the server never read.
- A word of a `dirs` wordlist (or `run -dirs`) that is held back is a skipped row of its own URL in the workspace, with its reason and the word, so `azhaq query -db DB -match purge` and `-coverage skipped` find it; it was one note attached to the directory it was asked under, which `dirs -db` then stored as skipped itself. `fuzz -db` stores each held input the same way. The summary's `state_changing` lists each held GET with its word and the flag that sends it.
- `azhaq diff` no longer reports a change between two identical runs when only the body bytes kept as proof differ (a metrics page's counters): `head`, `trace_excerpt`, `trace_offset` and a path answer's `answer_hash` are volatile, like `body_hash` and `length`, and so is a source row's `waited_seconds`.
- Bench: the fuzz check that compares the JSON report with ffuf's leaves out the results azhaq holds back by default, as the other fuzz checks count them on neither side.
- `run -all-rows` and `run -json` print every dead, wildcard and unresolved name as a row of its own, as the docs say; only the text map folds them into a summary row. A name whose DNS answer makes it a takeover candidate is never folded, in any view: with two dangling CNAMEs, `-all-rows` printed one and counted the other as `folded`. The summary's `results` counts the rows printed.
- With `-stream`, every row the map prints has its `found` line: a name that does not resolve and the domain's own row are lines at the end, before the map.
- Every command read the whole header of the built-in advisory index to name it in the plan, about 1 MB of memory for nothing: the header's product-name map is no longer decoded there, and `ports -p 1-1000` is back to v0.21.0's private memory.

## v0.21.0

### Changed

- The default run home is `./.azhaq` in the working directory instead of `~/.azhaq`, so each folder keeps its own runs; `AZHAQ_HOME=~/.azhaq` gives back the machine-wide home and `-home DIR` reads another folder's. A run that cannot make its home fails before it sends anything, naming `-db` and `AZHAQ_HOME`.

### Fixed

- The `urls` summary has `complete: false` when an archive failed after giving URLs (it is in `partial_sources`), as the docs say; the exit code is unchanged.
- `ports` exits 2 with `every target is outside the scope` when `-allow HOST:PORT` leaves out every port it would ask, before anything is sent; a scan whose scope held some ports out no longer counts them as asked or suggests `-p full`.
- `probe -p` gives a name with no address a failed row for each port, and `failures` counts them.
- With no `-allow` and no `-scope`, a URL target named with a port holds its host to that port: a link, a script's URL, a redirect or Chrome on another port of that host is not requested and is listed under `skipped`; a URL on the default port holds the host to 80 and 443, and a bare name or address keeps every port.
- `subs -live` counts guesses and names only a wildcard answered as `wildcard answers left out`, with a note naming the wildcard, not as `did not resolve`.
- A `watch` interrupted by a signal during a cycle ends stopped with exit 4, naming the cycle; the notification the signal cut is reported as not sent, not as a failed delivery.

## v0.20.0

### Fixed

- `fuzz` with `-preflight` or `-postflight` runs each input's preflight, request and postflight as one sequence, one at a time, so a session's CSRF token is no longer replaced by a later preflight and the right password is found at the default `-t`; the summary says so.
- `run -stream` prints a page the map folds into a templated row (`/redirect?to={v}`) once, as that row, just before the map, not each concrete URL; the stream's keys are the map's keys.
- `fuzz` says when two wordlists share a keyword: they are joined into one list (8 and 3 words are 11 requests), where ffuf's clusterbomb combines them (24); name a keyword for each list to combine them.
- The docs say a `dirs` word is always a path (`#`, a space and `%` are encoded, `?` starts the query) and a `fuzz` word goes into the URL as written, so `#` starts a fragment that is not sent.
- `urls`: an archived URL with a second URL glued into its path or query (`/admin/create.sqlA01http://example.org/artists.php`) is junk, labelled `glued-url` and never asked by `-live`; the URL it holds is listed on its own when in scope.
- A GET whose action value or path is a verb run into `all` (Supervisor's `?action=stopall` and `?action=restartall`, `/api/deleteall`) declares a state change and is held back by default; both Supervisor links were sent before.
- A `-login` run whose session ended right after the sign-in is noticed at the first check (the page the sign-in ended on answered 2xx in Chrome; a 401 or a redirect to the sign-in page with the session means it ended), and a run that cannot sign in again stops with the session failure, exit 3, instead of going on as a visitor.

## v0.19.0

### Fixed

- `report` writes up `roles read the same sensitive fields`, the same values of sensitive fields several signed-in roles read, as excessive data exposure to those roles, low to start; it was skipped, and refused with `-url`.
- `dns -axfr` notes each server that transferred the zone and its record count before the ones that refused; a zone the resolver gave no longer reads as a failed transfer.
- An address of `-cidr`, `-asn` or `-list` that answers HTTP is crawled, its scripts read and its built-in path checks asked, like a URL given; the run no longer fails with `its sweep left no record` for it.
- `azhaq resume -retry-failed` asks again a path sweep the run listed and left no record of, and clears that failure once the sweep records; `query -failed` lists it as retryable.
- `run -login`, `roles -role-login` and the MCP `login` resolve names through `-resolvers`, as the run's own requests do; a name only those resolvers answer no longer fails with `net::ERR_EMPTY_RESPONSE`, and a connection Chrome's guard cannot open is named in the error with its address and reason.
- The requests `roles` sends between the runs (the replay, history reads, controls, writes and a renewal's sign-in) go to the addresses the runs' `-resolvers` give.
- A sign-in whose page has no password field says what Chrome showed: the final URL, its status, title, size and inputs, or Chrome's own load error.
- On an MCP server started without `-allow-writes`, `azhaq_map` and `azhaq_plan` with `graphql: true`, and `azhaq_resume` of a workspace started with `-graphql`, are refused before anything is sent; the introspection and schema-recovery POSTs were sent before.
- A target an MCP call names whose own path or query declares a state change (`/api/user/logout`) is held back and listed as skipped, and `azhaq_plan` lists it as held back, unless the server was started with `-send-state-changing`; a URL you type on the command line is still never held back.
- `ports -verify` labels a protocol handshake (JDWP, Java RMI, Kafka, SQL Server, SMB, RDP, Oracle TNS, AMQP and the rest) `unauthenticated-handshake`, not `unauthenticated-read`, which stays for the checks that read state or information (Redis, MongoDB, memcached, ZooKeeper, LDAP, DNS, AFP, Minecraft); findings records and exports carry the kind.
- A DNS server that refuses `version.bind` (REFUSED, NOTIMP, SERVFAIL, or no TXT answer) is `version-only`, severity info, with evidence such as `rcode REFUSED`, not `conditional`/low with the raw reply; evidence that is not text is printed as `\xNN`.
- An API base a page's inline script builds from `window.location` (ShowDoc's `DocConfig.server`) is evaluated against the page; the calls, the app's request helper and the URL values built on it are listed under it (`/server/index.php?s=/api/item/info`) with their method and body fields, not at the origin root.

## v0.18.0

### Added

- `export -run ID` writes an earlier run of a workspace, as `query -run`, `show -run` and `diff -run` read one.
- A run whose scope names a host and not its domain (`-allow www.example.org`) asks the archives for that host and lists its archived URLs.

### Fixed

- A `-resolvers` file is stored in the run as the resolvers it holds, so `azhaq resume` asks the same ones when the file is moved, edited or gone.
- The subdomain sources, search engines, RIPEstat, program lists and advisory feeds cut an answer that never ends at 64 KiB or 2 s, and the summary names the read that was cut.
- `-allow www.example.org` no longer stores a Domain row for example.org, which the scope does not hold.
- `azhaq resume -send-state-changing` asks the fuzz inputs a run held back as state-changing GETs; the summary's `next` names it.
- `query -coverage` refuses a value no row can have, with a usage error naming the accepted values.
- `-dns-rate N` sends at most N queries to a resolver in any one second from the first query on; the pace no longer starts with a burst.
- A plain `http://` request Chrome sends is listed and counted as the guard reads it on the wire: a retry that reached the server is two requests, a try that did not is none, a request let go and never sent is given back. Chrome's events could not tell these apart: the ledger missed a retried try, or listed one that never left.
- `azhaq_roles` passes `-send-state-changing` on when the MCP server was started with it, as the other tools do.
- An MCP server holds a `-resolvers FILE` as the resolvers the file held, so a file changed or removed later changes nothing a held run asks.
- A crawl with `-browser` folds a script address answered with the app's catch-all page as the catch-all, counted with the control it matched, not a script hint.
- A hostname that answers is mapped like a URL given: its pages, scripts and built-in path checks are asked, each name on its own, virtual hosts on one address too. A name from `-list`, `-domain` or `-dns-brute` was probed and never crawled or swept; a run of names now sends those requests too.
- A path sweep the run listed that left no record, with no stop to explain it, makes the run incomplete (exit 3) and names the service in `failed`; a sweep left for `azhaq resume` is not a failure.
- `ingest` skips a line that gives nothing to keep (a `url` that does not parse) with its line and reason; the per-format counts no longer run past `results` unexplained.
- An unknown flag that ends a prefixed flag is hinted: `plan -detect` names `-port-detect`.
- An API operation whose operationId or summary opens with a read verb is a read, not held back for a later word of its summary ("Lists all rules: active or deleted").
- Webpack chunks of a relative public path are asked where the browser asks them, against the page; no doubled `public/build/public/build/` paths and their redirects.
- With `-graphql`, a GraphQL endpoint at a usual path named at the last wave is introspected; without the flag it stays a hint.
- The strict `-dns-rate` limiter no longer shares a key's count between two locks, a data race.

## v0.17.0

### Added

- Every run is kept in one place: `~/.azhaq/runs/<time>-<command>-<target>/` (or `$AZHAQ_HOME/runs`), one folder per run of `run`, `quickstart`, `resume`, `roles`, `watch`, `ingest` and the drop-in commands. A folder holds `run.json` (the command line with secrets masked, the version, start and end, the exit code and the command's own summary), the workspace and its ledger. Folders are mode 0700; a command refused for its flags leaves none. `AZHAQ_HOME=none` keeps the old places.
- `azhaq runs` lists the kept runs, newest first, with how each ended, the requests it sent and what it found; `-rm ID` and `-older 30d` remove them.
- `azhaq ui` shows the kept runs in a browser on this machine: what each asked, did and got, in three sentences counted from its summary, workspace and ledger, and its graph on a canvas in columns (domains, hosts, addresses, ports, routes). Routes fold per host, findings are red, map hints are a dot, third-party-only entities are dashed, and each node carries the glyph of the capability that observed it; a click shows an entity's observations with secrets masked and a `curl` line. An Execution view puts azhaq's eight capabilities around it, marks the ones the run used, and opens each to its collectors with what they sent, observed and failed. System, light and dark themes. Loopback only, read-only, embedded and offline.
- The summary says `Chrome ran with its sandbox` when a command started Chrome with its sandbox.
- `azhaq docs start`, a page of at most 800 words that walks the four first jobs in order; the README links it and the last line of `azhaq quickstart` names it.
- `fuzz -send-state-changing`.
- `dirs -ic` and `run -dirs-ic`, which ignore wordlist lines that start with `#`.
- Summary `connections`, `datagrams` and `probes` (the ledger's probe lines, apart from `requests`).
- Summary `path_checks`, per web service: the built-in path checks listed, sent, already answered and skipped, with the reason.
- `azhaq query -runs` lists the runs of a workspace; `query -run ID`, `show -run ID` and `diff -db W -run ID` read an earlier run; `show` finds a key in an earlier run when the newest has not seen it.
- A run into a workspace that holds earlier runs says so in its notes.
- `-verify` checks every service the scan names that answers a no-credential version or info read: ZooKeeper, PostgreSQL, Kafka, SQL Server, Cassandra, Oracle TNS, LDAP, DNS, RTSP, SIP, SOCKS5, SMB, NetBIOS, RDP, X11, JDWP, Java RMI, Elasticsearch transport, AFP, Minecraft, MQTT, AMQP, STOMP and XMPP, besides Redis, MongoDB and memcached; the services with none are listed with their reasons in CONCEPTS.
- `ports` and `run` name `-p LIST,default` in `next:` when a list left out ports azhaq names and checks, with the number of ports and the connects.
- `ports` and `run` name `-verify` in `next:` when a service with a read-only check was found and `-verify` was not given.
- `shots`, `run -browser` and `crawl -browser` summaries carry `browser_requests` and the line `browser requests: N sent, A answered, U unanswered, B blocked by scope or held`; N is the ledger's Chrome lines and A + U = N; an unanswered request (a long poll) is counted and is not a failure.
- `crawl -builtin-paths` asks the 51 built-in paths and the source map next to each script.
- A run given `-interact` that clicked no page says so in a note, with the reason.
- `dns` rows carry `takeover-not-asked`, and the summary notes the CNAME targets and wildcard zones left unasked because they are outside the scope.
- The `urls` summary's `counts` has `static files listed`, the rows labelled `asset`, and a note says they are in `results`, not in `dropped as junk`; the docs state how `results`, `dropped as junk` and `static files listed` relate.
- `export -format urls|names` take `-coverage visited,hint,…` and `-json` (`{url|name, coverage, status, source}`), so a list says which entries were visited or only named.
- `ingest` reads arjun's JSON, gowitness's JSON lines, asnmap's JSON and nmap's XML (services, versions and script output kept as evidence); every row names its tool and none is `visited`.
- `run -o FILE` writes the rows it prints, as `crawl`, `probe` and `ports` do; the summary lists it under `wrote`.
- A stack trace in an answer already received (3 or more consecutive frame lines of one runtime: Java, Python, Node, PHP, .NET, Ruby) is stored as `stack_trace` on the `probe`, `run` and `dirs` row and listed by `report -findings` as a proved `error-disclosure` of low severity, with the URL, status, first exception line and frame count; nothing more is sent.
- `subs` and `urls` take `-allow`, `-deny`, `-scope` and `-program`; a held-out name or URL gets no query or request (also under `-w`, `-permute` and `urls -live`), is not listed, and is counted as `held out by scope`; `subs` reports `guesses held out by scope`.
- `urls` takes `-ledger`.
- `subs` says why a tier has no coverage estimate: `coverage (TIER): not estimated: N independent source(s) gave names (NAMES); an estimate needs two`, with failed sources and their errors.
- `plan`, the pre-run line, the summary's cost line and `roles` print `at most N` beside the floor where flags bound a stage (`at_most`, `at_most_by`, `no_ceiling` in the JSON); `-max-requests` is the ceiling of a stage nothing else bounds; `-params` has an estimate.
- Bench: a `run` row on Juice Shop holds azhaq's CPU seconds at or below katana `-jc -jsl`'s

### Changed

- With no `-db`, `run` keeps its workspace in its run folder instead of `azhaq-TIME-PID.db` in the current directory, and the drop-in commands, `dns` and `fuzz` keep theirs there instead of a temporary one (so `resume` works on them). `roles` puts its databases in the run folder's `roles/` instead of `azhaq-roles-TIME/`.
- The stages of the summary's `cost`, of `plan`'s estimate and of their text lines carry the names of azhaq's capabilities: `map` is `web`, `dirs` and `params` are one `fuzz` stage, `screenshots` is `shots`, and `advisories` is `verify`, which also holds the `-verify` reads (they were counted under `other`). `sources`, `names`, `ports`, `sign-in`, `notify` and the roles stages keep their names.
- `docs/TROUBLESHOOTING.md` says when Chrome runs sandboxed, what refuses it and how to tell.
- A word of a wordlist (`dirs -w`, `-dirs FILE`, `-paths FILE`, `fuzz -w`) whose own path or query names a state change is held back like a GET found on the way: a note before the first request, one `held back` row per word, and `-send-state-changing` sends every word, as ffuf does; the one difference from ffuf is in docs/MIGRATING.md.
- The held-back reason no longer says "found on the way".
- `addresses_scanned` and `addresses_open` count distinct addresses.
- A proved `-verify` read ranks `high` only for a data store's state (Redis, MongoDB, memcached, ZooKeeper), `info` for the others; a binary answer's evidence is its first bytes in hex.
- A service the scan found inside TLS is verified inside TLS.
- `crawl -sweep` means what it means on `run`, `plan`, `quickstart` and `ports`: the IPv4 ranges in `-allow` and `-scope` are start URLs; the built-in paths moved to `-builtin-paths`; `crawl -sweep` without a range is a usage error naming the new flag.
- `run -max-time` bounds the whole run, brute force, permutations and probing included, and exits 4 with the rest resumable (it bounded only the wait for sources before).
- The takeover check no longer asks the registration of a CNAME target outside the scope; add the domain to `-allow` to ask it. A zone outside the scope is no longer probed for a wildcard.
- The leads of `report -findings` and `export -format findings` leave out the hints the map folds; they are counted by class (`folded` records, a "Folded hints" section), and leads plus folds equal `query -coverage hint`.
- A guess with no stored DNS answer in a stopped `subs -live` run is counted as `not checked`, and the stored row's `guesses` list holds every guess kept, so the summary and the row agree.
- The `-w` and `-permute` implicit `-allow` of the domains given applies only without your own `-allow` or `-scope`.
- The connects an open port's identification makes (page-body GETs, the fallback TLS handshake) come out of its 25-connect allowance, so an open port costs at most 26 after the first.
- Reading the scripts of a single-page app uses about 30% less CPU on a Juice-shaped fixture (3.52 s to 2.49 s user, median of 3): a pattern with a literal in every match is tried only where one is; the map's rows are unchanged.
- Bench: the small jobs' memory bar is 2 times the reference's peak private memory (RssAnon); the resident peak, which counts the binary's shared file pages, is printed beside it.
- Bench: a hit of ffuf's that azhaq holds back by default as a state-changing GET is named in the `dirs` and `fuzz` rows and counted on neither side.

### Fixed

- The `azhaq_map`, `azhaq_plan` and `azhaq_dirs` tool descriptions and `docs/MCP.md` say a found GET declaring a state change is held back and listed as skipped (sent only by a server started with `-send-state-changing`), as `plan` does.
- A GET whose query names an action (`?action=stop`, `?cmd=delete`, …) is held back like one whose path does.
- `dirs` and `run -dirs` no longer drop lines that start with `#`; they are words, as in ffuf.
- An address in a `-cidr` range that was also given on its own was counted twice in `addresses_scanned` and `addresses_open`.
- The summary left the built-in path checks of a service unaccounted for when fewer than listed were sent.
- The graph of an earlier run of a workspace could not be read after a later run.
- A UDP service no longer gets a TCP `-verify` read.
- A sweep with a budget smaller than itself gives a web service's reserve back once the service is mapped.
- `azhaq resume` of a stopped `ports` run given `-resolvers` as a list no longer exits 2 on a deleted temporary file.
- `run` and `crawl` no longer request the keys of a bundle's module table (`{"/HAE":function(t,e,n){…}}`); they are counted under rejected strings as module keys.
- `dns -all -w` exited 2; it now asks every type of each generated name.
- A run made a DNS lookup of a name outside its scope (a CNAME target's registration, a parent zone's wildcard probe).
- ASN and Prefix entities given to `ingest` were dropped.
- The GraphQL schema query, the RDAP and archive lookups, the h2c and HTTP/2 probes and the advisory confirmation read held a stream that never ends until their timeout; they cut it at 64 KiB or 2 s, as the other readers do, and the summary says which read was cut.
- A `-source-timeout` under one second is no longer 0 in a source's session.
- After a Chrome sign-in, `roles` looks for a role's session check among the GETs the signed-in page made (a "who am I" call), read with the session and once without it (a control counted in the controls stage and the ledger); the summary names the URL and the control's answer.
- A write canary keeps the shape of the recorded value (an email stays an email, digits stay digits of the same length), so a format check no longer answers 400; a canary write answered 400 or 422 is listed as "canary rejected".
- The `dirs` and `run -dirs` summaries count the answers the calibration filtered (`N answers matched the calibration's …`), so the words asked are the paths listed, folded and filtered.
- An MCP call with a `Host`, `X-Forwarded-Host`, `X-Host` or `X-Original-Host` header inside the scope sends it, and one outside is refused with the scope's reason, as on the command line; before, the tools refused every one.
- The `verification` stage of `roles -replay-writes` counts every read it can send in its ceiling (the owner's object before a write, the read-backs, the steps' reads); a create's verification, whose reads the answers decide, says `no_ceiling` instead of a number it passes.
- `run -stream` with ports panicked when the request budget was spent before the ports stage held a reserve for web work; it stops with exit 4, its summary and a sealed ledger.
- The summary's `wrote` names the screenshots (and saved HTML) `shots` and `run -screenshots` wrote in this run.
- A name with only IPv6 addresses, on a machine with no IPv6 route, made the web stage panic in the TLS handshake; it is dialed at those addresses, and a dial with no address is an error.
- The `command` of a finding names `run` for a run's flags, so the line reproduces it.
- A stop at `-max-names` that held guesses back is one `azhaq resume` continues: it asks the rest, up to its own `-max-names`, and not the guesses the stopped run asked.
- A request the kill file refused at its dial was listed in the ledger and counted, and the run exited 3; it is given back, and a request let go before the file that is made again after a dead pooled connection is sent and listed once.
- `roles` reads a body that is a JSON object or array as JSON whatever its content type, so a 2xx answer that says it failed (`{"status":"fail"}`) is a refusal, not an accepted write.
- `probe` names a target whose name has no address in the summary's `failed`, as it counts it in `failures`.

## v0.16.0

### Added

- `takeover` rows have `status`: `candidate` (what was observed does not show the name is free) or `verified` (the service's own documented "nothing here" page, read from the name's front page, beside a CNAME to that service). The summary counts them apart: `takeover_candidates`, `takeover_verified`.
- The `run` summary has `session_lost` when a signed-in session ended and could not be renewed: the URL whose answer first looked like the end, the GETs answered after it (already in flight) with their URLs, and the GETs asked since the last check that held.
- `subs -live -guesses=false` leaves subdomain.center's guesses unlooked (no query, none printed, counted as `guesses held back`).
- `subs -fresh`: with `-db`, ask the sources again instead of continuing a stopped run.
- `subs` on a workspace that holds a stopped `-live` run of the same domains continues it: the names with no DNS answer yet are looked up, the sources are not asked again, and the summary says so. `azhaq resume` of a subs run no longer asks the sources again.
- `subs` says how many guesses were looked up, in how long, and how many resolved. A stopped run labels its estimate of the unchecked names that would resolve and gives its basis. The coverage estimate says it is an estimate (Chao1) and from how many names.
- `fuzz`: a match says which matchers held and what each held on (`matched` in `-json`, `Matched:` in the line): the status, size, words, lines or time for `-mc -ms -mw -ml -mt`, and for `-mr` the text with 24 bytes around it and whether it is in the headers or the body. With `-ac`, a match that is a calibration answer's own says so (`control`).
- `dirs`, `run -dirs`: a catch-all inside a directory is folded. One name that cannot exist is asked in each directory two hits are found in, and the hits that answer as it does, byte for byte, fold into one line with their count and the control; `-json` keeps every row, marked `fold`.
- `-send-state-changing` on `run`, `crawl`, `dirs`, `params`, `urls -live` and `azhaq mcp` sends the GETs found on the way whose own path or API operation declares a state change. By default such a GET is held back: not sent, listed as skipped with the word and the flag, and counted in the summary's `state_changing_held`.
- `state_changing` entries in the summary carry `status` (`sent`, `held back`, `not requested`) and `send`.
- `diff` lists what changed between two runs (a route whose methods or fields changed, a page that answers differently, a host whose open ports changed) as `changed` rows and counts them in its summary, the same changes `watch` reports.
- The summary's `wrote` names every file a run wrote besides its database (ledger, name history, `.azhaq-last`, `.azhaq-index`, archived URLs).
- `-history-dir DIR` for the name history.
- The ledger lists each probe a port identification writes on its connection as a `probe` line (new `proto` field; `ledger -csv` gets a `proto` column).
- A run's summary splits its requests by purpose (`requests_by_purpose`: pages, scripts, assets, controls, description checks, path checks, sent by workers), adding up to `requests`; each ledger line carries its `purpose`.
- `docs/claims.tsv` ties every claim of the README and of every command page to a passing test (about 1,280 rows, with about 450 new tests); the claims check covers every command page with no list, lists unproved sentences with `-list PAGE`, and fails a proof whose test always skips.
- Bench rows for small one-shot jobs: `dirs` on six words against ffuf, and `ports` 1-1000 of one address against `nmap -sT` and `nmap -sT -sV`.
- `run` with `-ports`: the summary has `addresses_scanned` and `addresses_open`.
- The `-rejected` reason "the end of a route with a placeholder".
- A test runs the azhaq column of docs/MIGRATING.md through each command's flag parser.
- `dirs -json` rows have `position`, the place of the input among the sweep's inputs, from 1, as ffuf counts it. The `dirs` summary observation has `repeats`.

### Changed

- The evidence of a `dangling` or unregistered-domain row begins with what was observed and says it is a candidate; the text summary prints `! takeover candidate|verified`, `-silent` prints `[takeover] name -> target (service, strength, status)`.
- `dns -cname` alone asks a name that has a CNAME for A once more to see where the chain ends.
- The failure of a lost session says which requests may have been answered without it: those answered after the first answer that looked like its end, or, with no such answer, the GETs asked since the last good check. It no longer counts every GET since the last check as answered without the session.
- With a `-dns-rate`, the guess lookups of `subs -live` keep at most four seconds of the rate in flight, so a name a source gave is no longer queued behind the whole batch.
- `dirs`: `results` counts the rows that are listed; the folded ones are in the summary's `folds`.
- The note "answered N URLs with the one page every unknown path gets" says "the page it gives a path that cannot exist".
- The screenshot bench row also holds azhaq to 1.25 times gowitness's requests, counted at a proxy in front of each page. A forward proxy given to Chrome is bypassed by loopback pages, so it cannot count them.
- A GET found on the way (a link, a script's route, an API description's operation, a GET form's action, a built-in `-dirs` word) whose own path, operationId or summary names create, delete, reset, logout and the other documented words is no longer sent unless `-send-state-changing` is given. A target you give, a wordlist you give (`dirs -w`, `-dirs FILE`, `-paths FILE`, `fuzz`) and `-deny-path` rules are unchanged.
- The `-dirs` estimate and `plan` leave out the built-in words that are held back.
- The classifier reads a request's own name only: its path (not its query, not a static file), and an operation's operationId and summary. Descriptions are never read.
- The name history defaults to `azhaq-data/` beside `-db` (the current directory without one) instead of `$XDG_DATA_HOME/azhaq` or `~/.local/share/azhaq`. `$AZHAQ_DATA_DIR` or `-history-dir` name a shared one. A history kept in the old place is not read.
- `report -o` with several reports is always a directory (an existing file is refused). One report to a path that is not a directory is written as a file, not an array.
- The ledger note of a run with probes says how many went on the counted connections. `ledger -summary` counts them as kind `probe`.
- A scan with no ports named asks the top 100 plus the usual port of every service azhaq can name and check (163 ports, including Redis 6379, MongoDB 27017, memcached 11211). `-p top-100` is the old default. `default` is a list name in `-p` and `-ports`.
- A page is asked once under every spelling that names the same resource (RFC 3986 normalisation: case of scheme, host and escapes, `%61` for `a`, the default port, an empty path, a fragment).
- A command that keeps no workspace opens a scratch one without fsync, and a workspace's schema is made once (stamped), not checked on every open: a small `dirs` run went from 55 ms to 36 ms.
- The command pages say what the code does where they said more (roles, show, gallery, subs, dns, probe, params, crawl, fuzz, shots, export, report, ingest, resume, urls, ports, run).
- `ports -min-rate N` is a floor under the pace: the pace is the higher of the default (or `-rate`) and `-min-rate`. It no longer sets loopback to N.
- `-detect none` (`-port-detect none`) puts no service name on any row, TCP or UDP. The other modes still mark a name taken from the port number with `?`.
- The next-pass line of a `run -ports` takes its address count from `addresses_scanned`, not from connects divided by ports per address.
- The `-source-timeout` help says any duration holds to the millisecond.
- Bench: `subs D: -source-timeout 800ms ends the run within 4 s`.
- `cost.*.connects` no longer includes UDP datagrams; they are in `cost.*.datagrams`. The purpose of a UDP line is now `datagrams`, not `connections`.

### Fixed

- `dns -cname` (and `-aaaa`, `-txt`, ... without `-a`) gave a dangling CNAME no `cname_status` and no `takeover`; the target is now checked whichever types were asked.
- A signed-in run reads a relative `Location` (`login.php`, as DVWA sends it) against the page asked, so a redirect to the sign-in page ends the session check at once, not at the next check 50 requests later.
- While a signed-in run signs in again, no other request is sent with the session that ended; they wait for the new one. A request that finds a check running waits for its verdict.
- A 401 or a redirect to the sign-in page answered to a page Chrome loads (`-browser`) sets the session check.
- `roles`: a note says `its -role-cmd gave a new one` only when a renewal ran and gave a session that passed its check; a role with no `-role-cmd` or `-role-login` says it could not be renewed, and a failed renewal says so.
- A `-live` run stopped by a limit kept none of the answers of the batch it was checking, and judged live answers against wildcards after the stop. `looked_up` counted names never sent.
- A continued `subs` run no longer counts names a later lookup answered as "not checked", nor the source that left them as failed (exit 3).
- The "looked up in DNS" note no longer sums the shared pool of subdomain.center and the history twice.
- `run -dirs`: a path the sweep found that the http check proved to be its directory's catch-all page stays `visited` no longer: the sweep's own row does not override it.
- `shots` of a URL or a `host:port` asks it as given. It no longer also asks the name in it on ports 443 and 80 (two requests nobody asked for, and the note "no web service on 443 or 80"). A bare name, an address, a range or a scan file are asked on 443 and 80 as before.
- `GET /` of an API whose description says the app "was created" was named as changing state; it is no longer named.
- A summary said "this run sent it" for GETs it never sent. `sent` is now said only for a request the run recorded, and held back or not requested otherwise.
- `report -o DIR` without a trailing slash no longer joins the reports into one file while naming that file for each.
- A run no longer writes under the home or XDG directories by default.
- `plan` and `run` estimate a port scan of a range (`-cidr`, `-sweep`, a range given to `ports`) over every address it holds after `-allow`, `-scope` and `-deny`. A /24 with the top 1000 ports is 256,000 connects, not 1,000. An address given with its own port (`host:port`, `-ports-on`) is counted by those ports. `-port-discover only` counts no UDP.
- An estimate marked as a floor is never above what the run sends. It leaves out the favicon, the guesses of an API description (the stage says how many), paths a `-deny-path` rule holds back, the same URL counted twice, and a second path sweep for a name and its URL. It uses the right paths under `-known-files`.
- Every DNS query is counted in the names stage of the summary, whichever collector sent it.
- Routes a script calls through a client with a declared base (`baseURL`, `prefixUrl`, `defaults.baseURL`, a query-string dispatcher such as `index.php?s=`) are joined onto that base instead of being asked at the site root.
- A connection error on a URL containing "429" is no longer listed as a rate limit.
- `ports -proxy` with a proxy that cannot be reached is a failure named in the summary (exit 3), not closed ports and exit 0. `-wn` no longer calls an address up on it.
- A `-source-ip` that is not an address of this machine is a usage error before anything is sent.
- A single address's scan error and a range's error now reach the summary's failures.
- `dirs`, `params`, `fuzz` and `roles` cut an answer that never ends (an event stream) at 64 KiB or 2 s, as `probe` and `crawl` do, instead of holding the run until the timeout. The row says the body was cut.
- A script route with a placeholder (`"/y/${id}/z.php"`, `"/y/{id}/z.php"`, `"/y/"+id+"/z.php"`) no longer makes a request for its tail (`/z.php`). The tail is listed with `-rejected` and never asked.
- A crawl or run stopped by `-max-items` no longer says `-depth` left URLs unasked; the note counts only URLs found past `-depth`. A resume at the same cap that sends no request says so.
- A URL that failed and answers on `resume -retry-failed` shows the new answer in its status and proof.
- The 429/503 note says azhaq waited only when it waited; with `-backoff` off it says it did not.
- `subs -source-timeout` under one second is honoured by every source; the sampled source (subdomain.center) kept whole seconds and ran 30 s.
- crt.sh's "no answer in" says milliseconds under ten seconds.
- `diff` and `watch` no longer report a change between two runs of an unchanged site. A catch-all row's control is compared by its answer (status, type, title), not by the directory it was asked in, which depended on which request finished first (about 1 run in 10).
- `roles`: `-replay-max` is one count for the history reads and the replay together, as its help says; the replay used to get the whole count after the history reads had used it, and the plan now caps the replay the same way.
- `roles`: a replayed write answered with a redirect (not followed) is no longer called refused; it has its own verdicts, `the other roles' writes were redirected (3xx, not followed): neither refused nor accepted` and one for redirects among refusals or 5xx.
- `roles`: the next pass for the histories' writes says "at least N requests more" and counts only what is always sent (each write once for each other role); it used to count reads the answers may make unnecessary.
- `-known-files` (`crawl -kf`): a comma list is refused at the flag; the MIGRATING row names the one-value forms.
- `dns -all` help and docs name the nine types it asks.
- `urls`: a run in which no archive answered in full (an archive that failed after giving some URLs counts as failed) is a partial set: it exits 3 with `complete: false`, and a note says so. It exited 0 whenever the run had found URLs. One archive answering in full keeps exit 0.
- `dirs`: a word that is in the wordlist twice, or two blank lines, is listed once for each input that matched, as ffuf lists it, so `results` is ffuf's count for the same list. Each row has a `position`, and the summary says how many inputs repeated an earlier one. The workspace still keeps one entity for each URL.
- `-max-requests` no longer stops a port sweep it has room for. A budget that was not reached used to make a finished `run` exit 4 with "N tasks known and not done" because the reserve for web mapping (54 requests per open port) refused the sweep's last connects; only a budget smaller than the sweep stops it now.
- UDP probes are datagrams, not connections. The ledger note lists `U UDP datagrams` apart from connections, `cost` amounts have a `datagrams` field and `connects` counts TCP only; the parts add up to `requests`.

## v0.15.0

### Added

- `run` and `ports` take `-advisories` with `-advisory-source FILE|URL`: every product and version the run confirmed (a service's banner, a `Server` header) is matched against OSV advisory records, and each match is printed as a lead with the advisory's id and URL, labelled `affected`, `not affected` or `conditional` (naming the precondition). Matching sends nothing to a target, and azhaq ships no advisory data: the user names the records, a file or a URL read once as a source.
- `-advisories-confirm` makes, for each affected or conditional lead, the one benign read the advisory names (a GET of its documented version or info path, or of `/`), and labels the lead `observed`, `inferred` or `claimed` with what was read: no payload, no login, no state change. The reads are in the ledger and count against `-max-requests`. A lead is never a proven finding.
- `run` and `ports` take `-sweep`: the IPv4 ranges and addresses that `-allow` and `-scope` hold become targets too. Without it the scope stays a fence, and a note says how many addresses it holds and how many of them the targets name. IPv6 ranges are left alone, with a note.
- `-chrome-no-sandbox` starts Chrome without its sandbox where the system gives it none, and the summary says so (see Changed).
- `ports` names a port that answers only an HTTP GET (a Jenkins agent listener) `http`, with the product its answer gives, and a Java RMI registry `java-rmi` from its protocol answer. Nothing is named from the port number. An open port costs at most 25 connects after the first.
- Servers limited to RSA key exchange or DHE suites are reached: when the usual TLS handshake fails with such a server's alert, a second connection uses a fallback TLS client (github.com/zmap/zcrypto, Apache-2.0) for `probe`, `crawl`, `run`, `fetch`, `fuzz`, `ports` and the TLS collector, through the same resolver, proxy, scope, kill file, ledger and budget. Port rows carry `tls_version` and `cipher` (also in `-csv`, `-lof` and the map). Chrome keeps its own TLS stack.
- `query -failed -run ID` and `resume -retry-failed -retry-run ID` read and retry the failed targets of an earlier run of a workspace, not only of the newest; a note names an earlier run that still has retryable failures.
- The run summary has `folded`, the rows folded into a templated or dead-names row, so `results + folded + left_out = stored` can be checked without the docs.
- `crawl` requests the stylesheets a page loads, as katana does, and reads them for `url()` and `@import` URLs; images and fonts stay listed and unrequested.
- `subs` takes `-ledger`. In `azhaq mcp`, `azhaq_probe`, `azhaq_ports` and `azhaq_subdomains` without a workspace write the server's ledger, `server.ledger.jsonl`, sealed by each call; `azhaq_status` names it.
- A killed or stopped `ports` scan keeps the ports it finished (about every second, up to 30 s apart), and `resume` asks only the ports after them; a stopped UDP scan keeps its rows, and `resume` continues each port from the request it reached.
- `internal/contract`, a test package run in CI, builds the binary and runs every command that sends against local labs. The requests the wire saw, the ledger's lines and the summary's count must agree; the counts must add up to the rows; the exit code must follow the outcome a lab forces; the promises the docs make are run. A reference matrix checks azhaq's default output against curl, nmap -sV and katana.
- `run` and `ports`: `-verify` makes the enumerated safe read-only checks (Redis `INFO server`, MongoDB `isMaster`, memcached `version`, each sent with no credential) and labels each result proved, version-only or conditional with the exact request sent and an excerpt of the answer; advisory leads are labelled the same way from their confirmation read. `plan` lists each check and its precondition.
- `azhaq report -findings -db WORKSPACE.db` and `azhaq export -format findings|findings-md`: one findings record per qualifying stored row (kind, severity, host/port/URL, product and version where confirmed, advisory id where matched, evidence excerpt, the command that produced it), proved first with version-only and conditional kept distinct and unproved hints listed as leads; a workspace with no qualifying rows writes an explicit empty record set and exits 0.
- `docs/claims.tsv` covers the safety sections of docs/CONCEPTS.md (scope, budget, pace, kill file, the ledger, what is sent), docs/MCP.md (what the server holds and refuses) and the exit codes of docs/OUTPUT.md; each sentence there that reads as a claim names the test that runs it. `@cover FILE#Section` covers one section of a page.
- docs/RECIPES.md opens with the four jobs (first map, compare two sessions, verify a service, hand over findings) as commands to run.
- `roles` locates the object a replayed create made (from its `Location`, its answer, or the collection read before and after), records whether its identifier already belonged to another role, and reads it with every other role; a create that displaces another role's object is reported apart from a fresh sender-owned create, and one that cannot be located is `unverifiable` instead of a negative result.
- `roles -replay-writes-verify` attaches a user-named verification step (a sign-in, or a read of a named field) to a replayed write; the row and `report` report it `proved`, `accepted-not-verified` or `refuted`.
- `subs` rows carry `tier` (`candidate`, `dns`, `http`); the summary counts `raw candidates`, `DNS-confirmed` and `HTTP-confirmed` apart, says which tiers were not asked, and estimates coverage per tier.
- `subs -http` asks each live name one `GET /` and marks the names that answered `"tier": "http"` (`-http-proxy`, `-web-ports`); `subs -guess-samples N` also applies without `-live`.
- `urls -json` rows carry `normalized`, `raw_url`, `archived` and `junk` / `junk_reason` (`asset` for a static file); `-keep-junk` lists the URLs left out as junk, labelled.
- `urls` summary: `sources.queries` and `sources.partial_sources`, and a note that the set is partial naming the failed archive.
- `urls -live` spot-checks URLs against the live site at `-live-rate` (default 10 a second); `-live-max N` asks N; rows say `verified`, `verified_status` or `verified_error`; `-live-proxy`.
- `failures` in every summary: how many failures the run has (the sum of `count` over `failed`, plus unreachable targets it does not name; `probe`: its rows without an answer).
- `-strict-exit` on run, crawl, probe, subs, urls, dns, dirs, fuzz, params and shots: any failure exits 3, as before this release; `-fail-on-errors` is now the same flag.
- `error` in the JSON summary; `left out as not URLs` in crawl's counts.
- `run` and `crawl` count the rows a control request proves say nothing (the page every unknown path gets, 404s by template, images and fonts no request asked for, strings only scripts name) in one line of their class each, with the control answer; `-all-rows` lists every row, `-json` marks each row's `fold`, and the summary has `folds`.
- `-host-guesses N` caps the guesses (built-in paths, `-dirs`, `-params`, GraphQL field names) one host is sent, for `run` and `crawl`; `plan` states what each technique sends to a host and the cap; the summary lists what the cap kept from being asked, and the run exits 4. `-params-all` searches the pages `-params` leaves out.
- `plan` estimates a run's requests, connects, DNS queries and source queries by stage and by collector, naming what an answer leads to as `not_counted`; `azhaq plan roles` and `roles -plan` do the same for roles' stages. `run` prints the estimate before sending when it is over 1000 contacts (never with `-quiet` or `-json`; no prompt, no cap), and the run and roles summaries have `cost`, each stage's estimate beside what it sent.
- `azhaq TARGET` and `azhaq quickstart TARGET` print the plan and its estimate, run the scoped default map and end with the wider passes and their costs; finished runs end with costed `next pass, not run` lines (the unasked port range, `-live` after `subs`, `-replay-writes` when histories hold writes never replayed); the `-sweep` note says what the sweep would send.
- `ports -udp-rows` prints each UDP port that stayed silent (`open|filtered`) as a row of its own.
- The bench's `ports` row takes a full-range scan of 127.0.0.1 at `-rate 10000` against `nmap -sT` and holds azhaq's CPU and time to 1.25 times nmap's, with the open ports nmap found all found.
- `dns -json` rows have `cname_status`, the code of a CNAME's target when it is not NOERROR.
- A `shots` target with no picture has a row of its own: a failure (timeout, refusal, a name that does not resolve) has `failed: true` and `error`; an answer that is no failure (no web service on the guessed ports, scope, `-shot-codes`) has a `note`. `-csv` has an `error` column, and the summary counts the rows under `without a screenshot`.
- `-extra-wait` (default 5s): the sources azhaq adds to subfinder's default set (commoncrawl, hudsonrock, rapiddns, sitedossier, thc, waybackarchive) are cut this long after every source of that set has answered; the cut source is listed as failed and its names so far are kept; 0 waits as long as `-source-timeout`; a source named with `-sources` is not cut.

### Changed

- Chrome no longer starts without its sandbox unless asked. Where the system gives it none (a container, AppArmor, no user namespaces), every command that starts Chrome (`shots`, `run` and `crawl -browser`, `-login`, `roles -role-login`, `mcp`) exits 2 before any request and names `-chrome-no-sandbox`. `-chrome-require-sandbox` is still accepted and changes nothing; `AZHAQ_CHROME_NO_SANDBOX=1` stays.
- `roles` holds `-max-requests` for the whole command (every role's run, the sign-ins, the history reads, the replay, the controls and the writes), exits 4 naming the stage that reached it, and the summary says the budget and what was sent. With `-ledger` it writes one ledger for the whole command.
- A port that accepted `run`'s HTTP request and then closed or reset at once, and was not named http or https, is a not-a-web-service answer (what `ports` calls tcpwrapped), not a retryable failure.
- `-detect banner` sends nothing after the connection: a bare 220 greeting stays `ftp-or-smtp` with its banner, and only `-detect all` asks EHLO or SYST. `-detect none` asks a UDP port one datagram.
- A TLS failure reads `TLS error:` followed by what the handshake said, and failures group by reason.
- Generated names (brute force, permutations, a source's guesses, the name history) are asked 2 times, as dnsx does (`azhaq dns -retry N` sets the count for the `dns` command; `subs` has no such flag). On a zone whose servers do not answer, `subs -live -dns-rate 10` takes 25 s where it took 39 s (dnsx 26 s).
- A fast `ports` scan writes the ledger lines of a batch of up to 32 connects in one write, takes their pace in one wait, reuses idle workers and collects garbage less often: a full-range scan at `-rate 10000` uses 1.84 CPU-seconds where v0.14.0 used 2.34 (nmap -sT 1.28).
- The addresses of a range are asked UDP on as many at once as the rate keeps busy.
- `plan -graphql` says how many POSTs schema recovery may send: 2 per endpoint and up to 96 more.
- `crawl` counts the rows the default extension list leaves out, with a note naming `-assets`, and apart the rows `-em`, `-ef`, `-mr` and `-fr` dropped.
- `subs` and `run` say in one note which name history file was read or written and how many names; the docs list exactly which names are stored.
- The params pages state one rule: `params -X POST|JSON|XML` is its own opt-in, as `-m POST` is for arjun; only `run -params-method` takes `-params-writes`.
- The `archives-*` tag workflow (`bench-archives`) is retired; the main benchmark (`bench.yml`) already compares archived URLs with gau by overlap.
- Found lines of kind `ports` (with an `open` list) are now kind `port`, one per port.
- `go run ./scripts/claims` reads the pages of docs/ too, and a claim proves only the sentences its text touches; CI fails when a test named as the proof of a claim does not build, was skipped, or did not pass.
- When a role's session dies during the replay and cannot be renewed, `roles` pauses that role's remaining work (and asks no writes of it) instead of spending the budget on suspect answers; the summary separates its proved, suspect and not-attempted answers and says how to supply a renewed session.
- Added: `plan` and `run` name the GET requests among the targets whose own name or API description declares a state change (create, delete, reset, populate, logout and the like), each with the `-deny-path` rule that would keep it out; a run also names the ones it finds on the way in its summary's `state_changing`. Nothing is withheld by the list.
- Added: MCP tools `azhaq_dirs`, `azhaq_params`, `azhaq_dns_brute` and `azhaq_roles_writes`, and UDP ports on `azhaq_ports` (`udp_ports`), each held to the server's scope, budget, lock and ledger.
- Changed: an MCP server now asks no third-party source and reads or writes no name history unless started with `-sources` naming sources or with `-history`; `azhaq_params` with a body method and `azhaq_roles_writes` need the new `-allow-writes` at start.
- Changed: `azhaq_plan` and `azhaq_map` build their requests through one code path, so the plan is what the call would send.
- `subs` without `-live` prints every name the sources gave; subdomain.center's guesses are candidates marked `"unverified": true`, and `-guesses=false` holds them back.
- `commoncrawl`, `sitedossier` and `waybackarchive` are in the default source set, each bounded by `-source-timeout`.
- The Wayback Machine is asked for the capture time too (`fl=timestamp,original`).
- Exit 3 means the run's own job failed or is incomplete: nothing it was given answered, a failure names no target (a lost session, a bug, the `-exec` connector), or a note says the results are short or misleading. A run that did its job and names its failures exits 0 with `complete: true` (one of several targets down, a subdomain source that timed out while others answered, a page the crawl found that fails). The rule is in OUTPUT.md "Exit 3", per command. A run given only addresses or ranges (`ports`, `asn`, `notify`, `watch`, `roles`) keeps "any failure exits 3".
- A summary that disagrees with its rows or the ledger ends with exit 1, `complete: false` and an `error` (internal error), instead of a note or a complete run.
- The default `crawl` list and `run` text map no longer hold the folded rows; they are in the workspace, in `-json` and in `-all-rows`.
- A GraphQL candidate that refuses the introspection query and its shorter form the same way gets those two POSTs and is dropped and named in the summary; endpoints a script or description names are asked before ones a path sweep found; `run -params` does not search a page whose own answer was the catch-all page or a refusal (401, 403, 405), and says why in a note. A page you named is always searched.
- A budget stop names the stage whose request used the last of the budget; `azhaq help` groups commands by task and opens with `azhaq TARGET`.
- `ports` gives the UDP ports of an address that stayed silent as one row (`ports`, `silent`, `asked`, `refused`; plain `host/udp open|filtered N of M ports: LIST`), not one row each. The summary's `open|filtered` still counts ports; `-oX`, `-oG` and the workspace list each port.
- An address of a range that answered nothing on UDP has a stored row with its silent ports (`udp_silent_only`, `udp_open_filtered`), and the summary says how many ports were asked of each.
- `ports` at `-rate 1000` and up connects each batch of ports with one poll, not a goroutine each: a full-range scan of 127.0.0.1 at `-rate 10000` used 1.50 CPU-seconds against nmap -sT's 1.21 and now uses 1.20.
- `ports` names the product and version of more greetings: Bitvise WinSSHD, MikroTik RouterOS sshd, Cisco SSH, SunSSH, OpenSSH for Windows, Serv-U, NcFTPd, Gene6, Titan, MikroTik and GNU inetutils ftpd, ProFTPD without a version, MDaemon, Kerio, IceWarp, Lotus Domino, Google gsmtp, Microsoft Exchange POP3 and IMAP.
- A dns row's `status_code` is the code of the name asked: a name that is a CNAME is NOERROR, so `-rcode nxdomain` no longer lists the owners of dangling CNAMEs; their takeover finding is unchanged.
- `shots` exits 3 when no target gave a picture, and a name that does not resolve is named in the summary.
- A polite `subs -live` no longer waits the full `-source-timeout` for a slow extra source such as sitedossier.
- `urls` and `run` ask each archive without a pause between requests and with no page cap by default, as gau does; `-urls-pause` and `-urls-pages N` still set them.

### Fixed

- `crawl` no longer requests or lists the `./name` keys of a webpack module map as routes; `crawl -rejected` shows them with a reason.
- A GraphiQL or Playground page no longer sends up to 96 recovery POSTs when another URL of its origin already gave the whole schema.
- `roles` replay: when a replayed create makes the sender's own object, every other role now reads it once, so a cross read is reported (`reads another role's object`, `owner_by` naming the create).
- `plan` and `azhaq_plan` list a URL seed that a `-deny-path` rule keeps out under `skipped`, as `run` does, not as a target.
- A `subs -live` run stopped by `-max-time` no longer says the DNS lookups failed for the names it did not reach: the row names the time limit and counts them as `not_checked`, and a resume that checks them all exits 0.
- `resume -retry-failed` no longer drops the flag that follows it.
- A UDP scan stopped by a limit no longer prints and stores nothing.
- Two scans of one address that run together no longer write one ledger line more than the summary counts.
- A benchmark job whose build of azhaq or install of a reference tool failed now prints the tool's output, names the units it stopped and writes a record with a failed check for each; before, it printed `go build: exit status 1` and the merge said "no result".
- `run -stream` printed the host's whole open-port list again for each new port; it now prints one `found  port` line per port row (`address:port/protocol`), once, and `-json` found lines carry `ip`, `host`, `port`, `protocol`, `state` and `service`.
- An advisory confirmation read refused by a `-deny-path` rule no longer fails the run; the lead stays claimed and a note counts the reads not sent.
- docs/CONCEPTS.md and docs/TROUBLESHOOTING.md said the `roles` replay does not look for `roles.stop`; it does, and the kill file ends the history reads and the replay too.
- `probe` of a name that does not resolve exited 0 with `complete: true`; it now exits 3 when no input answered.
- The ledger lists a request when it is written and a connect when its socket is about to connect, and the summary counts only those. A request a stop (`-timeout`, the kill file, Ctrl-C) cancelled before it left has no line and is given back; a fast `ports` scan stopped between its batched ledger lines and their connects no longer lists connects it never made. What a line means per kind is in docs/OUTPUT.md.
- `crawl` without `-json`: routes with a parameter, views and sockets that plain output cannot ask are counted as `left out as not URLs` and named in a note; the "hints and named URLs left out" note no longer counts a row the extension list already left out.
- `subs -max-names`: `from sources` counts every name the sources gave (the cut ones included), and a name two sources gave is cut once.
- A GraphiQL page that refuses every POST no longer spends the request budget before the endpoint's schema is read.
- A server that greets after more than 4.5 seconds (sshd looking the client up) was `ssh?` with no product; the second look and the last connect of a silent port now wait six seconds, as nmap does.
- `diff` no longer reports a changed observation for every catch-all row of two runs of one unchanged app; the control is compared by its answer and directory, not its random path.
- `shots` gives one row and one file per target given: the destination of a redirect (http to https) is in `final_url` and is no second target, and a URL you name is no longer also tried as a bare name on both schemes.
- A run stopped by `-max-requests` and resumed no longer sweeps the origin's paths a second time from another URL: the sweep claim made before the run sends is kept in the workspace, so a resume continues the stopped sweep.
- The estimate of a run with `-permute` (subs, run, plan) counts the variations of names given as targets and names the permutation queries it leaves out in `not_counted`.
- `urls` stopped reading the Wayback Machine at the first page with no rows; it now reads until the archive answers 400 or sends an empty body.

## v0.14.0

### Added

- `azhaq resume -retry-failed` asks again the failed targets the summary marks retryable (a timeout, a closed connection, a cut answer, a 429 or a 5xx) and says how many were asked again and how many still fail; with no task left, `resume` names them and the flag instead of "every run finished".
- The summary has `dns_queries`, the queries sent to resolvers (retries and wildcard probes included), equal to the ledger's DNS query lines, with or without a ledger.
- The summary has `stored`, the map rows the database holds; the counts add up to it, and `results` is smaller by the rows folded into templated rows and dead or wildcard name rows.
- A templated row has `capped`, how many of its URLs a limit kept from being asked.
- `bench/images.env` lists the lab images with tag and digest; `labs.sh`, `bench/compose.yaml` and the bench's lab table must name the same ones, and a test fails when they differ.
- A deploy lab on 127.0.0.1:5040 (`bench/truth/deploy`) with `$HOME/lab/deploy v1|v2`, started by `labs.sh`; the bench unit `once:deploy` runs `watch` on v1, again with no deploy (`no change`), then on v2, and compares the change set with `expected.md`.
- `go run ./bench -checklist` and the `checklist` workflow run the capability checklist as commands (exit codes, counts that agree, scope, no write method without its flag, `-deny-path`, a lost session, the MCP lock, the budget, the kill switch); a push to next runs it, and the release workflow refuses a tag whose commit has no passing run.
- The trial workflow publishes each review part's scores as an encrypted `scores.json.age`; `.github/ci/history.sh` prints each item across the last reviews with the spread between samples.
- `run` has `-catchall-after N` (default 3, 0 asks every path) and `-no-catchall`. Once an origin has answered 3 paths with the page every unknown path gets, `run` stops asking the paths scripts name in directories whose own control is that page; their rows stay as coverage `skipped`, the summary says how many were not asked and why, and `catchall` and `skipped` are counts of their own. `-no-catchall` leaves those rows out of what `run` prints and of `results`, and `left_out` says how many.
- A `dangling` takeover finding carries `list`: the public takeover list's entry and the date azhaq read it. `docs/CONCEPTS.md` says what each dangling service rests on and how to confirm it.
- A create another role sent that nothing shows to cross roles is `create accepted: nothing shows it crosses roles` (report class `create_accepted`); roles rows carry `created_owner`, and `owner_by` says whose object the create made.
- `azhaq mcp` takes `-resolvers`, `-sources`, `-skip` and `-no-takeover`, held for every tool call like `-allow`; `azhaq_scope` and `azhaq_status` show them as `run_options` and `azhaq_resume` keeps them. With `-sources none` the plan lists no collector that asks a third party and `azhaq_subdomains` is refused.
- The workspace keeps every archived URL a run read in `DB.urls.jsonl` beside it (`run`, `url`, `source`), written as the pages arrive; a stopped run keeps what it read and `azhaq resume` adds to it.
- `docs/claims.tsv` ties each claim of the README and of the `plan`, `mcp`, `worker`, `query` and `ledger` pages to a test or a bench check; `go run ./scripts/claims`, a step of the checks job, fails on a claim with no proof, a reworded claim or a proof that is gone, and lists the pages not covered yet.
- `fuzz -quiet` prints no matches and no progress, only the summary; `-db` and `-o` still keep the matches.
- `diff` takes `-json` like every command that prints rows (`-jsonl` stays as the same flag).
- The `crawl` summary counts `linked routes`, URLs a page links that the crawl did not request, apart from observed, hint and named; `-json` marks those rows `class: linked`.

### Changed

- `run` summary counts are disjoint and cover every stored row: `pages` replaces `URLs` (api, auth and forbidden are no longer counted inside it), and scripts, assets, source maps, manifests, dead and wildcard hostnames, addresses, domains and prefixes have counts of their own; each is a `query` filter (OUTPUT.md).
- A prefix row lists the open ports of every address of the range and `addresses_open`, not those of the last address scanned.
- A `-cookie` or `-header` run takes the page a visitor without the session is sent to as its sign-in page; the docs say what is promised (an answer that looks like the end is noticed before the next request, others within 50 requests).
- `ports -rate N` runs on one core for each 15,000 connects a second (not more than the machine has; `-min-rate` and `GOMAXPROCS` keep every core): a full-range scan at `-rate 10000` used 12.9 CPU-seconds on 20 cores against nmap's 2.5 and now uses about 4.2 (8 hosts: 103 s against 19 s, now 29 s).
- The ledger counts what it records, so a run no longer reads its ledger twice at the end (about 0.8 s after the last connect of a full-range scan); a plain ledger line is marshalled once and written without reflection.
- The bench measures azhaq's memory on a copied binary: a freshly linked file showed 30 MB against 14 MB for the same bytes, for a small `dirs` sweep whose own cost (calibration, workspace, ledger) is below the noise.
- `hunt` lists a dangling CNAME as `takeover-candidate` (weight 20, `unverified: NXDOMAIN does not show the name is free`), after every strong row and every row a server answered.
- `hunt` ranks a route only a script names whose GET answered 404 or 410 after every row the server confirmed, with no path-word weight and the reason `named by a script, not confirmed: GET 404`; a 405, 400, 415 or 422 shows the route exists and keeps its path words.
- `fuzz -ac` and `dirs` read the page the calibration answers are (title, tags, shared words) when no size, word or line count is shared, hold back matches that look like it and count them in the summary; when they cannot filter at all the matches are said to be unfiltered and the exit is 3.
- `roles` and `report` call a create `creates in another role's collection` (`Missing authorization on create`) only when the anonymous role was let to create or the object it made belongs to the replayed request's role; any other accepted create is `create accepted` (a guess at low severity).
- `export -format urls` writes every URL the workspace learned: the map's URL rows and every archived URL of the run; `query` lists the graph's rows and says how many archived URLs they stand for.
- `azhaq mcp` follows the initialize lifecycle: before `initialize` only `ping` is answered, a second `initialize` is an error, and everything but a tool call is answered in the order it was sent; `azhaq_export` passes the command's notes on.
- `plan` and `azhaq_map` no longer say a map sends "GET requests only": `docs/CONCEPTS.md` states the promise once (no write method without its flag; a GET can change data and is requested; `-deny-path` keeps a URL out), and the other pages, the help of `-fill-forms` and the MCP descriptions carry it.
- `crawl` says that a route a script names is a line only when the crawl asked for it (`-hints` lists the others, a larger `-depth` requests more) and under `-silent` prints the count it left out on stderr.
- MIGRATING's dnsx section lists the extra row `dns -a -json` gives a dangling CNAME and how to filter it; its katana section says `-jsl` routes need `-hints` at a depth that does not reach them.
- The README starts Juice Shop and VAmPI pinned, marks the 190-row summary as an example, names the build, the lab image list and the command behind each benchmark row, explains the roles table's cells, and counts 51 built-in path checks, not 32.
- `notify`: the docs say a webhook's host is shown in errors and the ledger, so a secret belongs in its path, query or user part, never in the host name.
- `crawl`'s default list holds the URLs the crawl requested and the URLs pages link to or load (anchors, forms, scripts, stylesheets), as katana lists them; rows no request asked are marked `class: linked`, the summary counts `linked routes` apart, and a note (`-silent` too) says how many listed URLs were not requested. `hint` and `named` rows stay behind `-hints`; images, fonts and media stay on the default extension list, listed by `-assets`.
- The note of a resume that finished no task names its work in the command's own terms: connections, one per port to connect, for `ports`; requests for the others.
- `subs -max-time` is the whole run's wall-clock bound (the shorter of it and `-timeout`): sources, subdomain.center's guesses and the DNS checks of `-live`, `-w` and `-permute` all end with it; the run exits 4, `stopped` names `-max-time`, and a note counts the names not asked. `run` and `plan` keep waiting only for the sources.

### Fixed

- A `-cookie` run no longer goes on anonymous for up to 50 requests after a `/logout` that only redirects to the login page; it stops at the next request and the failure names the answer.
- Write replay no longer calls a row refused when one other role got a 5xx and another a 401: the verdict names both and says nothing was accepted.
- The depth note no longer advises `resume -depth N` for work a larger depth cannot ask (a `dirs` sweep, a finished resume), counts each URL once, and equals the capped rows `query -coverage capped` lists.
- `query -coverage capped` returns templated rows that hold capped URLs.
- `resume` of a `dirs` sweep no longer spends `-rate` on words whose answers are stored.
- `run` no longer calls a CNAME target `unresolved` at `-depth 0` when the answer that named it held its address: the name is `live` (or `sibling`) with that address in `proof`, at any `-depth`.
- `hunt` no longer lists a translation reference such as `@Button_Cancel` under a name containing "Password" as a generic secret.
- `urls` drops `/FUZZMultiple`, a fuzz keyword behind stray symbols (`%CB%93%E2%86%92FUZZ`, `FUZZ000003:C=200`), `/../` inside a query name and an injection glued to a value (`1union select`, `from information_schema.`) as junk.
- A `-cookie` or `-header` run no longer measures a route without its session after an answer that looked like the end of the session, which made it take a revoked session's answer for a live one, miss the end and exit 0; it stops with exit 3, and a response that gives the user's cookie another value asks for a check too.
- `export -format openapi` no longer lists the address the description was read from (`/openapi.json`) as a path of the API it describes, unless the description lists it.
- A signed-in run's session check no longer sends a request without the session while a logout is in flight: its measurement of a check page waits until no request is in the air and holds the others back while it is out, and answers that clear or replace the user's cookie, a 401 or a redirect to the sign-in page are noticed as they arrive.
- `subs -live` asks subdomain.center again until the names it has seen are most of the pool its repeats estimate, not only while a round gives a new live name: a name one call held was missing in about a third of runs when few names in the pool are live, and in about one in twenty now. The ceiling, the 20 s budget and `-source-timeout` still bound it and are named in a note.
- A name no resolver answered is not asked a second time when 16 of the failed names, spread over the list, stay silent in the second pass: a zone whose servers are down cost every failed name twice its paced queries (a polite `subs -live` on such a zone: 2520 to 1476 queries, 183 s to 115 s, same counts and exit code).
- MIGRATING and ARCHITECTURE say when a bare `host:port` is asked over the other scheme: when the first is not answered, and after plain HTTP also when it is answered 400.
- `fuzz -db` that is killed (SIGKILL, a crash) leaves its workspace, the command and the inputs asked, kept every second, so `azhaq resume` continues it; a write the killed run sent is never sent again, and the summary, written after the ledger is sealed, says what was asked again or held back.
- A workspace keeps no secret of the run that made it: `fuzz -db` stores its command without `-b`, a credential `-H` and a proxy's password, with its files by full path (a resume says what it was not given again); `probe` keeps the requests of its stored answers without credential headers and body; the proxy flags of `run` and `dns` are stored without the password.
- `azhaq resume` of a fuzz workspace takes run's `-quiet` and `-timeout` (fuzz's `-maxtime`).
- A UDP scan reads a CoAP answer's payload past its header, token and options: a 0xff in the random message id was taken for the payload marker about once in 128 scans, and the banner began inside the header.
- `run` held the API routes scripts name on an app whose unknown `/api/` paths answer an error page or the app's shell, so `roles` found fewer endpoints that differ between roles and a URL only a held route links to was missing from the map. A directory's other script-named paths are now held only once 3 of its own answered with the catch-all page (a success or a redirect) before 3 answered anything else; its paths go one at a time until it is decided, and the scripts a page loads are always asked.
- `azhaq resume` asked again every script-named path the stopped run had not got to on a catch-all origin; a resumed run now goes on with what the stopped run had learned (which URLs scripts named, how they answered, the directories it held). Paths lent to workers (`-serve`) are asked whole.
- `resume` of a `ports` range stopped before any address finished no longer reads the empty list of finished addresses as the default port list: it skipped about a hundred addresses of a /24 and counted 101 addresses.
- `crawl -assets` lists the library script (`jquery-3.2.1.min.js`) and the stylesheet a page loads.
- `subs -w -permute -max-names N` asked every guess (1,493 for N = 2): a `-max-names` you give now caps the words and variations together, exits 4 and counts `guesses held back by -max-names`; without it nothing is held back. A live row is no longer marked `unverified`.
- `ports -detect all` names vsftpd when its greeting states no product, from its own literal pre-login refusal, as nmap -sV does; no version is guessed.
- `shots` and `run -screenshots` make a picture exactly the size `-shot-size` asks for (headless Chrome kept part of the window, so it came out shorter by a fixed amount), and fail a page whose picture cannot be made that size instead of writing a smaller one.

## v0.13.0

### Added

- `ports` names the Nping echo server (`nping-echo`, product "Nping echo") from its opening handshake on any port, and keeps what an answer says beside product and version as `extrainfo`: the rest of a `Server` header (`Python/3.11.15`) or an SSH line's comment and protocol. It is in `-json`, `-csv`, `-oX`, `-oG` and a port row's proof. A binary first answer keeps its first bytes in hex as the banner.
- The bench record keeps each comparison's peak memory for both tools beside the times, the check details give the memory ratio beside the time ratio, and the report and the README table show the peak in each cell.

### Changed

- Every failure now exits 3: a source that failed while others answered for the same domain (`partial`), a fan-out failure and a degraded `subs` run no longer exit 0. The summary still lists what failed and why. `-fail-on-errors` is accepted and is the default, and no flag turns a failure back into exit 0. Ports nmap did not name a web service that give no page are counted in a note, not listed as failures.
- `shots` and `-browser`: with no `-shot-wait`, a page is taken as soon as it has painted, after its load event, when nothing can still change it: no script, frame, object or refresh, no running CSS animation or transition, no autoplaying video or audio (0.9 s against 2.4 s for one local page). Any other page still gets 1.5 s. A value given is waited out as before.
- No default cap on the tasks a run starts (it was 2,048, and katana and httpx have none); `-max-items` and `-max-names` hold for each run, so a resume at the same cap goes on, and `-max-names` defaults to 200,000. The summary names the limit that held work back with its flag, `-depth` leftovers are counted in a note, and `resume -depth N` asks them.
- A port is one row per address, port and protocol, however many names point to the address; the names are on the row (`names` in `-json` and `query -fields`), and the summary and query counts no longer grow with aliases. The `ports` command's own rows are unchanged.
- `-skip` takes `ports`, `urls`, `subs` (with or without `azhaq-`), and an unknown name is a usage error; before, those names matched no collector and skipped nothing.
- `crawl` lists the routes it observed by default. Routes with a parameter, views, routes called with another method (`hint`) and strings only named in scripts (`named`) are listed with `-hints`; `-json` marks each row's `class`, and the summary counts the three classes apart.
- `subs` without `-live` no longer prints the names only subdomain.center guessed: they are held back and counted as `guesses held back`, and `-guesses` prints them (marked `unverified` in `-json`). `-live` looks them up as before; `-guesses` with `-live` is a usage error.
- `subs -live` checks the first sample of subdomain.center's guesses in full at any `-dns-rate`, as `subfinder | dnsx` does with the one answer subfinder takes; a guess costs one query. Further samples are taken while the last found a new name that resolves, up to 12, if they fit a 20 s budget that starts after the first. `-guess-samples N` takes up to N samples with no time budget. The row says why sampling stopped (`sampling_stopped`), and a note says how many samples were left untaken and names the flag.
- The `subs` coverage note says first that it is what the independent sources know, not every name that exists, prints no percentage, and counts the names outside the pool apart. The JSON `coverage.share` is unchanged.

### Fixed

- Chrome no longer tries to connect outside the scope: its sign-in, update, search, Google API and safe browsing lookups are switched off at launch (the component updater off, service addresses pointed at `chrome-off.invalid`, a name that never resolves and that the guard refuses without counting, a new profile with sign-in, safe browsing, password leak checks and suggestions off), and the password leak check on a sign-in is gone. The guard still refuses any attempt, and the summary note appears only if one was made (an existing `-chrome-profile` can enable a service).
- Chrome starts where the system gives it no sandbox (containers, AppArmor on Ubuntu 24+, no user namespaces): azhaq starts it once more without the sandbox and the summary says so, as gowitness does. `-chrome-require-sandbox` refuses that second start. `AZHAQ_CHROME_NO_SANDBOX=1` is no longer needed.
- `dirs` and `@common` no longer send `render?url=https://www.google.com`, `render/https://www.google.com` and `dns-query?name=google.com&type=A`, which asked a target to fetch or resolve an outside address (the built-in list is 4,747 words).
- A route that streams events for ever (`text/event-stream`, `multipart/x-mixed-replace`) is answered with its status, headers and the first 64 KiB or 2 seconds of its body, not held until the timeout.
- `ports` (and any run that scans a range) gave its Port rows `scope: fanout`, so `query -scope target` and the MCP `azhaq_query` listed none of them; a range seed now makes its own entity the target.
- `export -format graphml` named a URL the run's scope had refused (a link to another port); it now leaves those out, as the other formats do.
- `resume` honours `-skip`, `-passive` and an active technique's missing flag on the tasks the stopped run kept (they end, and a note counts them), and `-skip` on a resume adds to the stored one.
- `resume` of a range scan asks only the addresses a stopped block had not finished: a resume of a /24 swept in full repeated ~182,000 connects.
- A refused 443/80 of a name met on the way (the host of a URL with its own port, a name a source found) is the "no web service" note, and a refused certificate read is no certificate, not a failed target. A URL or `-web-ports` port you gave that refuses is still one failed target, and the rest of the run is mapped.
- A `-max-requests` smaller than the port sweep keeps what mapping each web service found open takes (the number `plan` gives), so the services found are mapped; the summary says how the budget went by stage.
- A resumed `dirs` sweep asks the same calibration names as the stopped one and reuses their answers, so both halves are judged by one calibration and the resume sends none again.
- `probe` keeps every `Server` line of an answer, as httpx's `webserver` does: a proxy or gateway that adds its own line no longer hides the product behind it.
- `params` no longer reports a name on a size, line or body change alone when the page varies by itself: such a name is checked against four names no page reads, and what that check sees widens the noise for the names that follow.
- `hunt` ranks sign-in, sign-up and reset pages at 10 (still listed). An input that at least 5 pages and 40% of an origin's fetched pages carry (a search box in every header, 77 of the top 100 rows in the v0.12 evidence) is one row for each origin and name, on the page it was first seen on, with its page count and `template` in `-json`; the pages that only carry it no longer rank for it.
- `roles` says before it sends which field each write canary sets and why the others are left, and says when no field qualifies. `-replay-writes-field NAME` names a field you accept the risk of setting; either canary flag without what it needs is a usage error.
- `roles.db` keeps a row for each owner of a route: two roles' POSTs to one collection are two rows, `roles show` prints both (`-owner` picks one) and `report` writes each. An older `roles.db` is read as it is.
- `-replay-max` counts every redirect hop, as the summary's requests do, and names the URLs the budget left unasked (exit 4).
- `urls` drops fuzzing placeholders (`/FUZZ`, `/FUZZ/FUZ2Z`, `/{payload}/…`) and pasted request lines (`/HTTP/1.1`) as junk, counted by reason; `-raw` keeps them. Crawl and script extraction share the rule.
- `subs` no longer retries crt.sh's JSON API once every other source has answered with names and crt.sh alone is left, as subfinder asks it once; the retries still run while others are running or none has given names.
- A generated name (a guess, `-w`, `-permute`) that answers NOERROR with no address and no CNAME is no longer confirmed at a second resolver (2 queries instead of 3), and a zone whose first wildcard probe answers NXDOMAIN gets one probe instead of two.
- Under `-dns-rate` a DNS query is no longer hedged with a second attempt beside it, which spent a slot of your rate on every answer that was merely slow; it is asked again when its attempt times out, as dnsx does.
- `subs` and `run` wait 3 s for a DNS answer, as dnsx does, not 2 s: names a slow zone answered in 2 to 3 s were reported as not checked (exit 3).
- `subs` no longer waits the whole `-source-timeout` on crt.sh's database when its connection hangs: the attempt is left at a quarter of the time and the JSON API gets the rest.
- `urls` drops fuzzing placeholders and pasted request lines in query names and values too (`?artist=FUZZ`, `?artist=FUZZFUZ2Z`, `?artist={payload}`, `?artist=1HTTP/1.1`), counted under the same junk reason; `?q=fuzz`, `?proto=HTTP/1.1` and `?id={id}` stay.
- `dns -response-type-filter a` with no type flag keeps every answered name that has no A record in `-json`, `-raw` and `-output-template`, as dnsx does: names with only AAAA, TXT, MX or SRV, NODATA, names that do not exist, and CNAME-only names (before, only the CNAME-only ones). The docs no longer say `-a -json` gives a row for every answered name: it gives rows for names with an A, as dnsx does, and MIGRATING states the difference with no type flag.
- `azhaq resume` reads the pace flags of a stopped `ports`, `dirs` or `params` run by the command's own names: `resume -db FILE -rate 1000` replaces the stored rate (`-t` and `-workers` likewise), where before the run went on at the old rate.
- The install notes say `install.sh` is `scripts/install.sh`, downloaded first or run through the pipe.
- `roles`: a control request that fails (a refused connection, a timeout, an answer cut short, a refused scope) is no longer dropped. The row keeps its verdict and holds the reason in `control.failed` and its evidence, a note counts the cross reads not checked with a made-up identifier, and the run exits 3. A `-deny-path` rule keeps its request out without failing the run.
- `roles`: a replay read, a history page, a write or the read-back of the owner's object that gets no answer is recorded and noted (a write row holds it in `failed`), and the run exits 3; so do a role whose session failed its check and did not come back, and a `-role-cmd` that failed when the replay asked for a new token.
- `roles`: a replay interrupted with Ctrl-C stops the run with exit 4 and `stopped: interrupted`, not a note and exit 0; an answer cut short is a failed request, not half a body compared as a whole one; a database whose seeds cannot be read ends the run with an error instead of an empty scope.
- A small command used more memory than it needed. `ports` read the whole 2.4 MB CDN/WAF/cloud table (17 MB allocated) for each scan and now reads only the CDN and WAF ranges, peak 34.6 MB down to 23.0 MB. Every package-level regular expression compiles on first use instead of at start (about 2 MB less for every command), and `dirs` no longer parses its 4,750 built-in words to print its help.

## v0.12.1

### Changed

- The repository moved to github.com/lilsadfoqs/azhaq, and the Go module path with it: `go install github.com/lilsadfoqs/azhaq/cmd/azhaq@latest`. The image is `ghcr.io/lilsadfoqs/azhaq`. `install.sh --require-signature` accepts a release signed by the release workflow under either name, so the releases up to v0.12.0 still verify.

## v0.12.0

### Changed

- A flag that takes a value and is followed by another flag of the command is a usage error (exit 2, nothing sent): `run -screenshots -max-requests 50` took `-max-requests` as the screenshot folder and ran with no cap. Write `-flag=-value` for a value that starts with a dash.
- `subs -live` lists a name that is only a CNAME, as `subfinder | dnsx -a -cname` does (v0.10.1 left it out): the row has `"cname_only": true` and no address, it is counted as `CNAME only` and is still in `results`, a note names how many there are, and one whose target is gone keeps its `takeover` lead.
- `-allow HOST:PORT` (and `127.0.0.1:3001`, `[::1]:80`) now allows that host on that port only; an entry without a port still allows every port, and a port in `-deny` still denies the host on every port. Requests, redirects, links, script URLs, Chrome, port scans (TCP and UDP) and the commands an `azhaq mcp` server runs are refused before any connection; URLs left out for their port are listed under `skipped` and port scans count the ports they left out. Before, the port was dropped and the whole host was allowed. Write the host alone to keep that.
- `-H` and `-header` are one flag on every command: `run` and `plan` take `-H`, and `probe`, `crawl`, `dirs`, `params`, `shots` and `fuzz` take `-header`; a secret header given either way is kept out of what resume stores.
- `run` takes `-sr`, `-srd` and `-ob` (the layout of `crawl -sr`: `DIR/HOST/SHA1.txt` with an `index.txt`, bounded by `-max-response-size`, off by default), and `query` has a `response_file` field with the path of a URL row's stored response.
- A root seed now reads API descriptions and GraphQL endpoints at well-known paths at any `-depth`, from 19 more framework locations (`v3/api-docs.yaml`, `swagger/doc.json`, `api-json`, `api/graphql`, …); the row's proof says which URL exposed it (`exposed_by`). A GraphQL endpoint that refuses the GET (405, a 500 that says POST only) is named, and with `-graphql` its schema is read by a POST introspection.
- `dirs` takes `-proxy`, and `fuzz` takes `-proxy` as an alias of `-x`; `-proxy` sends every request through the proxy, loopback targets included. The environment's `HTTP_PROXY`/`HTTPS_PROXY` keep Go's rule (a loopback target stays direct), now stated in the docs.
- `roles -replay-writes` lists `creates in another role's collection` by default, not only with `-all`.
- `ports` help and docs say `-rate` is a ceiling and `-min-rate` is nmap's floor (a loopback scan is unpaced by default: 20000 ports in 0.3 s with `-detect none`).
- `crawl`'s summary says what the GETs of routes scripts call with another method answered; the crawl page lists the kinds of request a crawl sends and what `-backoff` costs on a 503.

### Added

- `ports` identifies the transport port of Elasticsearch (9300 to 9303, and other silent ports last): it sends the 6-byte keep-alive ping and names the port `elasticsearch-transport` when a node of 7.x or later answers it. An older node ignores the ping, so a silent 9300 reads `elasticsearch-transport?`, a guess by port.
- `subs` opens its summary with `DEGRADED: N of M sources failed: SOURCE (REASON, K domains), …`, and the JSON summary has `degraded_by` (source, error, domains for each failed source of the default set).
- `azhaq plan -axfr` lists the zone transfers `dns -axfr` would try: the lookups, the connections, and the resolvers also asked.
- The summary counts the questions the takeover check asked the resolvers about CNAME targets outside the scope, and `-no-takeover` (`run`, `dns`) turns the check off.

### Fixed

- The kill file is looked for at every send, not by a 100 ms poll: no request, connection or query starts after the file exists, and a wait for `-rate` ends at once. The docs say what it does not reach: a request Chrome had already been let send, an open WebSocket, a response being read.
- `roles` counts every request it sent in its summary: redirect hops followed by the replay, and the Chrome sign-in of a session renewal, were missed, so the summary read one or more short of the ledger. It now equals the ledger's lines to targets.
- `run -ports` no longer exits 3 for an open port that is not a web service (an FTP or SSH banner with `-port-detect none`): the port keeps its `Port` row, is named in a note ("open, but not a web service") and is not a failed target; a server that resets, times out or closes without answering is still a failure. It also spends fewer requests on ports it did not probe: a port above 1024 is asked plain HTTP first, as `probe` does, and a plain reply that is not TLS skips the second scheme.
- `report` writes up `creates in another role's collection` (the verdict `roles -replay-writes` lists by default) as "Missing authorization on create", with the owner's request, each role's answer, a low severity that rises to medium when a request with no credential was let to create, and a note when the create was not read back. Before, the default run skipped it and `report -url … -method POST` refused it.
- `run -stream` prints one line per map row: the front page found twice, or a URL found by the crawl and answered later, printed twice, and the address row (`127.0.0.1`) never printed. A key now prints once under its map key, an `address` line covers an IP host and the IPs a name resolves to, and URLs the map drops are not streamed.
- A header that names a port is held to the `-allow HOST:PORT` rule like a URL: `-H 'Host: 127.0.0.1:5002'` under `-allow 127.0.0.1:3001` is refused with exit 2 and nothing sent, in every command, and `roles` no longer widens `-allow HOST:PORT` to the whole host for headers. Through an HTTP proxy, a plain-HTTP request names its URL in the request line, so a `Host` header can no longer send the proxy to another host or port (as curl `-x` does).
- A link to another port of an `-allow HOST:PORT` host is outside the scope: `crawl` and `run` no longer print it as a result row (text, `-json`, `-jsonl`, stream); the summary's `skipped` names it and `crawl -do` lists it.
- A page Chrome never requested (refused by `-deny-path` or the scope, or its tab never opened) gives its request count back, so the summary and the ledger agree on the requests of `-browser`, `-interact` and `-screenshots` runs.
- `crawl -browser`, `run -browser`: a page whose scripts did not load as JavaScript (the network failed them, the server answered an error, or answered an HTML page where a script should be) is named in a `-browser:` note, with why; before, the app drew no menu and called no route, and the summary said only `0 clicks`. With 0 clicks the `-interact:` note adds the first error a script of the page threw.
- `probe` with `-p` (or `-path`) now ends every input's port (path) as a row of its own, a failed one included, in text and JSON: before, one port answering hid the others' failures, and a name asked on several ports kept only the last port's error. The summary names each failed URL once.
- `ingest` of naabu JSON now makes `Port` rows as azhaq's own scan does: `query -type Port`, the summary counts and the MCP tools list each open port, the lines naabu repeats fold into one row, and a naabu udp line is a udp port.
- A worker no longer waits a minute and ends with a lost-run error when the run finishes between two of its claims: three refused connections in a row end it as an ended run.
- `subs` with `-max-time` read the name checker's count and time while a sampled source it had cut short could still be writing them (a data race, seen with `-race`).
- `params` keeps what a spent `-max-requests` established: the page's row carries the names found so far and a note says how many names were judged; exit stays 4 and `azhaq resume` searches the page again.
- `query -type Port` printed each host/port pair twice (a prefix's scan and the scan of an address in it each made a row). A port is now one row for each host, port and protocol, with a `state` field (`open` or `open|filtered`). The summaries of `run`, `query` and `ports` count `open` ports and `open|filtered` ports apart, so a silent UDP port is never counted as open.
- A streamed answer that is the page every unknown path gets (an app shell) ends with `(catch-all: the page any unknown path gets)`, and has `"catchall": true` with `-json`. The summary names each origin that answered three or more URLs that way and, for a bare address, says to ask again with the name (`-H 'Host: NAME'`).
- `hunt` no longer lists a CSS module's class name (`tokensUsage: "_tokensUsage_dypaw_41"`) or a value that repeats its own name as a generic secret. Each candidate shows its name, the value redacted, the rule that listed it and its entropy; `export -format secrets` adds the name and rule columns.
- A 500, 502, 503 or 504 from crt.sh's JSON API was never asked again, because the check read the end of an error text the session words differently. It is asked up to 4 times, as far as `-source-timeout` leaves time.
- Resolvers named with `-resolvers` now answer every name in every command, special-use names (`.test`, `.local`, single labels) included, and HTTP, port, TLS and Chrome connections look names up through them; the system resolver is never asked. Before, `run -dns-brute` sent 110,000 questions to the system resolver and found nothing, and a seed URL was resolved there. `localhost` still connects to loopback with no lookup.
- `dns -axfr` with `-allow` or `-scope` no longer connects to a name server whose address is outside the scope because its name is inside it; the summary names the skipped server and says to add its address to `-allow`.
- The summary's request count now includes the TLS handshake the TLS collector makes to each name's port 443, so it matches the ledger's lines to targets, and `-max-requests` holds those connections.
- `run -cidr` with `-ports` now hands each address to the web stage at its first open port, and each web port as it is named, instead of when the whole 256-address block ends: a full sweep has HTTP results in its first minute, not after the sweep.
- A DNS query sent again beside a late one no longer shares its message with the first attempt (packing it raced the copy; seen with `-race`).
- `crawl` and `run`: a page with two forms, where a select was left open in the first, no longer crashes the run with `index out of range`; the form reader forgets the select when a form opens or closes and at `</select>`.
- A collector that panics, or a goroutine it started, now fails its task instead of ending the process: the panic and its first frames are in the summary's `failed` list, what the task found is kept, the other collectors finish, the ledger is sealed, and the run exits 3 with `complete: false`. Workers and Chrome's page loops are covered the same way; see TROUBLESHOOTING, "A failure that starts with `panic:`".
- MCP `azhaq_status` reports a workspace from its database: a map the budget stopped is `stopped by a limit` with `tasks_left`, the `requests` it has sent and the `azhaq_resume` call, and a later query of the workspace no longer turns it `complete`.

## v0.11.0

### Changed

- One package, `internal/egress`, opens every outbound connection: HTTP clients for targets, third-party sources and the user's own endpoints, dialers, DNS exchanges and Chrome launches all come from the run's policy, which holds the scope, `-deny-path`, the budget, the pace, the proxies and the kill file. A lint rule and a test forbid building a client, a dialer, a DNS client or a Chrome allocator anywhere else, and a contract test runs every command that sends something behind a counting proxy: the server's count, the proxy's, the ledger's and the summary's must be one number, and the budget, `-deny-path`, the kill file and the scope must hold.
- The ledger lists every request, connection and query a run sends, by class: `target`, `source` (subdomain sources, archives, RDAP, RIPEstat, search engines, scope platforms, notifications, crt.sh's database, a mail server) and `dns` (each query to a resolver, a zone transfer or a system lookup). Ledgers written before keep verifying and read as targets; an older azhaq cannot verify one with classes. `ledger -summary` counts by class, `-csv` has a `class` column.
- Every GET found in scope is requested, `/logout` and `/createdb` included, by the map, `dirs`, `params` and Chrome (`-interact` clicks too): a URL's name says nothing reliable about what a GET does on the server, so no name keeps a URL out any more. Writes (POST, PUT, PATCH, DELETE, forms, a page's own writes in Chrome, the roles' write replay, body methods of `params`) are still sent only with their flags, by method. `plan` lists what will be sent and the ledger what was sent.
- A signed-in run checks its session: a page that answers differently with and without it is asked every 50 requests, at the end, and after a 401, a redirect to the sign-in page or a response that clears a session cookie. With `-login` the run signs in again and asks again the pages sent since the last good check (`the session ended after /logout was requested; signed in again; 37 requests asked again`). With `-cookie` or `-header` it stops its signed-in work with a failure (`the session ended: …`), exit 3, and never goes on as an anonymous visitor. Workers of `run -serve` report what they see and the run renews or stops for them.
- `coverage: skipped` and the `skipped` list now mean only a request a `-deny-path` rule kept out; `export -safe` leaves out exactly those routes. The summary line for requests azhaq did not send reads `not requested, REASON`, not `left alone`.
- `azhaq COMMAND -h` shows azhaq's own flags and the reference-tool flags people use (fuzz's matchers and filters, dns's record types, probe's output fields and matchers) under task headings, and ends with a count of the rest; `azhaq COMMAND -h all` (also `help COMMAND all`) adds the other names kept for httpx, ffuf, dnsx, katana, naabu, subfinder, gau, notify, gowitness, arjun and asnmap command lines, the other names of a flag, the flags accepted with no effect, and the rarely needed ones (`run`'s `-dirs-*`, `-params-*`, `-port-*`, `-urls-*`, `-shot-*`). Every flag still works. `probe -h` went from 222 lines to 87, `crawl -h` from 111 to 88, `fuzz -h` from 109 to 86.
- `azhaq help` leaves `new`, `worker` and `bench` out of the command list and ends with `more commands: azhaq help all`; they still run and keep their pages. `azhaq help -json` marks what `-h` leaves out with `"hidden": true` and a `"why"`.
- The flag tables of the command pages hold the shown flags under the same task headings and the hidden ones in a folded second table with the reason for each.
- `run` requests every URL of a template by default, as `crawl` and katana do (it asked 3 and listed the rest). `-per-template N` still limits it and lists the others.
- `ports` scans a CDN or WAF address in full by default, as naabu does. `-ec` and `-exclude-cdn` (`run`: `-port-exclude-cdn`) limit it to ports 80, 443, 8080 and 8443. `-cdn-full` and `-port-cdn-full` are accepted and do nothing.
- `ports -pu LIST` without `-p`, `-tp` or `-pf` asks only those UDP ports, as `nmap -sU` does (it also scanned TCP top-100 first and, at a low `-rate` under `-timeout`, never reached the UDP port). A UDP scan a limit, `-timeout` or a signal stopped says how many of a port's payloads were asked.
- README opens with the workflow (scope, plan, run, hunt, roles, report) and three features (`subs -permute`, `-browser -interact`, `fuzz -preflight`); the table of replaced tools sits under "Already use httpx, katana, ffuf…?".
- `-permute` asks every kind of variation for each name (about 800 for `api.example.com`, every one of alterx's default patterns' names among them): the cap of 120 is gone, and the word in place and `dev.api.example.com` are asked, as the help says.
- `fuzz -d` sends `Content-Type: application/x-www-form-urlencoded` when no `-H` gives one, as ffuf does.
- `worker` without `-server` or a token, `watch` without `-db` or run options, `new` without `-db` and `-scope PLATFORM` without `-program` exit 2 (usage), not 1.
- `dirs` keeps calibration on when you give `-fc`, `-fs`, `-fw`, `-fl` or `-fr`, as ffuf's `-ac -fs` does: the catch-all answer your filter does not remove is hidden too (25 rows became 5 on a catch-all app). `-ac=false` (`-dirs-ac=false` for `run`) turns it off, and the filters are then yours alone. `fuzz` is unchanged.
- `fuzz -preflight-var-auto` and `-postflight-var-auto` name the source between colons: `TOKEN:form:user_token` (or `meta`, `cookie`, `header`). The older `TOKEN:[form]user_token` still works, and a name with no source still tries all four; when a name that starts with a source name finds nothing, the error says how to pin the source.
- A DNS query that is late is no longer waited out for the whole 2 s timeout (`subs -live`, `dns` and every command that resolves): the next attempt is sent beside it once it is later than 1.5 times what 19 in 20 answers took (250 ms at least, half the timeout at most), the first answer wins, and the attempts in all stay as many as before. With 20 percent of queries lost, 1800 names took 5.9 s where they took 18.2 s.
- The ledger note in a run's summary names what was recorded by class (`ledger: 215 recorded in FILE: 214 to targets (210 requests, 4 connections), 1 DNS query, sealed …`), where it said `215 requests`; the lines to targets are what `requests` counts, port connects included, and a note gives both numbers if they ever differ.
- `-list`, `-in` and `-org` of `run`, and `-l` and `-dL` of the commands that read a target file, refuse a second, different value with a usage error (exit 2) instead of keeping the last.
- `run -sources none` asks no third party: no subdomain source, archive, RDAP, RIPEstat or search engine, only the resolvers and the targets, and `plan` says so (`source queries: none`). `-urls-sources`, `-urls-archive` and `-asn` with it are a usage error. Before, it still sent `GET https://rdap.org/domain/NAME`.
- `run -probe` runs the collectors a flag asks for (`-dirs`, `-params`, `-ports`, `-ports-udp`, `-screenshots`, `-browser`, `-dns-brute`, `-permute`, `-graphql`) instead of dropping them with exit 0 and no note; flags only a collector `-probe` turns off reads are a usage error naming both flags.
- `crawl` asks the catch-all check (a path that does not exist) for the root and each top-level directory, not for every directory below, so at a low `-rate` it no longer spends up to 24 requests katana does not. A deeper directory with an unknown-path answer of its own then lists those answers as `visited`; `-sweep` asks every directory, as `run` does.
- `run -list` with a bare name or address no longer exits 3 when the guessed 443 and 80 refuse: it is a note ("no web service on 443 or 80"); a `-web-ports` port that refuses is still a failure. `-web-ports` now applies to a bare address of the list.

### Added

- `dns -ledger FILE`, so its queries can be listed.
- `-deny-path REGEX` (repeatable; `run`, `crawl`, `probe`, `dirs`, `fuzz`, `params`, `shots`, `roles` run options, `watch`, `mcp`, and the workers of `run -serve`): a URL whose path or query matches is never requested, by any collector or Chrome, and is listed under `skipped` with `-deny-path REGEX`. A bad regex is a usage error (exit 2). `plan` prints the rules.
- `next:` lines in the text summary that follow from what the run measured, for a person at a terminal (at most two, never with `-silent`, `-json` or `-jsonl`, off a terminal only with `-v`, hidden by `AZHAQ_NO_HINTS=1`, not in the JSON summary): `subs` that found names without `-permute` suggests it, with two of the variations it would ask; `crawl` and `run` suggest `-browser -interact` when three or more URLs answered with the catch-all page behind an empty-shell front page; `fuzz` suggests `-preflight` when most answers were 403 or 419 and the request sends a fixed token field; a signed-in `run`, or `hunt` on a workspace with a signed-in run, suggests `roles`; a drop-in command on one target suggests `azhaq run`, once for each workspace.
- A mistyped flag's error names the closest flags of the command, hidden ones included: `-proxyy` gets `did you mean -proxy?`.
- `crawl`'s summary counts `requested`, `answered`, `not requested`, `templates`, `assets` and `rejected strings`, and the crawl page says which rows plain and `-silent` output prints.
- Three recipes (subdomain variations, routes only a click shows, a form with a CSRF token), each command line run by a test. `docs/CONCEPTS.md` has a Sessions section.
- `fuzz` counts the answers it got and how many were 403 or 419.
- `run -ports` gives each open port a map row (`Port`, `host:port/tcp`, with service, product and version, as `ports` shows them); `query`, the exports and MCP carry them, and the summary counts `ports`. `-probe` probes the web services found on open ports.

### Removed

- `-all-gets` and `-get-words`; `azhaq resume` ignores them in a stored run, with a note. The name-based skips: found GETs, `dirs` and `params` words under a session, the logout guard, POST forms by address, `-interact` clicks by label, the roles logout-path guard, and the hunt signal `state-change`.
- `crawl -fill-forms`: crawl asks GET forms by default, so it did nothing; it is a usage error that names `-no-form-fill`. `run -fill-forms` stays.
- `run -cloud` and the `azhaq-cloud` collector: `-l` takes the same domains, hosts and URLs. `azhaq resume` drops `-cloud` from an older run and says so. The `CloudAccount` seed type stays for connectors.

### Fixed

- A host outside the scope can no longer be reached through a header: every request to a target is refused when its `Host`, `X-Forwarded-Host`, `X-Host` or `X-Original-Host` header, or its `-sni`, names a host the scope leaves out, before it leaves. `fuzz` had that check only in its engine.
- The kill file now stops DNS queries, zone transfers, third-party source requests, notifications, Chrome's connections and port connects as well as requests to targets.
- The JARM, HTTP/2 and pipelining checks of `probe` are in the ledger; before, they connected without a line. `params -oB` sends its replay through the target client, so the scope and the kill file hold it.
- Chrome: a URL that is itself a download was sometimes listed as a leftover with no page, when Chrome told of the download after the page was read; the page now waits for it.
- `subs`: a signal or `-timeout` while names wait for DNS ended the run as complete (exit 0) with every name counted as "did not resolve". A cancelled DNS batch is now left undone: exit 4, `complete` false, the names are counted as `not asked`, and `azhaq resume` asks them again.
- `subs -live`: names every resolver failed on (timeout, REFUSED) were counted as "did not resolve" with exit 0. They are now `no answer`, exit 3, with a note naming the resolver, the number of names and the reason. A first DNS pass that mostly failed is no longer repeated at a quarter of the speed.
- `probe -ip`: `host_ip` and `a` were blank for a literal IP through a proxy; a literal IP is now its own address, and a name's `host_ip` is its first resolved address when no connection address is known.
- Chrome starts with its background networking off (updates, sync, field trials, time and hint services). Connections Chrome's own services still attempt are refused by the guard and counted in the summary.
- `install.sh --require-signature` without cosign now says how to get it (go install, brew, pacman, apk, nix, the release URL); the README's install notes say the same.
- `azhaq plan` with `-interact` said no click is made on a log out or delete link; every click is made, and a write it would send is refused by its method and mapped (sent with `-browser-writes`).
- Docs: a `-role-cmd` command's own requests are not azhaq's: not in the ledger and not held to the scope (roles page, concepts, output, flag help).
- Docs: Migrating's asnmap table lists asnmap's real flags; `crawl` asks every URL of a template (Migrating said 3); `params -json` rows list the fields they print; each command page holds the facts that lived only in Troubleshooting, Migrating or Architecture.
- `run` and `roles` with `-login` or `-role-login` no longer miss a session that a logout link ended silently (no cleared cookie, a start page that answers alike): the run takes a JSON answer a visitor is refused as its check page, tests a 401 by signing in again, finds the request that ends the new session and does not ask it again. Roles signed in with Chrome read every row as 401 because of it.
- After a session is renewed, the `-dirs` and `-params` sweeps and the `-browser` and `-screenshots` page tasks that ran since the last good check run again with the new session, once each; before, their requests were only counted.
- `fuzz -preflight` carries the cookies a flight's answer sets (the session cookie that makes a token valid) to the next flight, the fuzz request and the postflight, per request or per thread, merged with `-b`. Before, a CSRF-protected login was fuzzed without its session and the right word was missed.
- `run -params` keeps the parameters `params` finds on the page's row of the map (`query -fields params`); before, the row had none.
- `subs` keeps the names DNS answered before a stop (SIGTERM, Ctrl-C, `-timeout`): they are rows, and `azhaq resume` asks only the names that were not answered.
- `subs -live` asks a sampled source's next round while the last round's names are looked up, so a round costs the longer of the call and the check, not the sum.
- `params` tests the parameters the input URL already carries (`?q=apple`, `?id=1&Submit=Submit`): a name is reported, with its `why`, when renaming it or giving it another value changes the answer twice. A parameter the page ignores is not reported.
- `-permute` varies a name a source gave even when another name's variations had asked for it (`www` is a word), so `www-dev.example.com` is found.
- A signed-in run no longer sends its requests as a visitor while it signs in again with Chrome: the new session is set whole when Chrome is done. This also stops false "the session ended" notes, extra sign-ins and re-asked requests; `roles` on Juice Shop with Chrome read rows as a visitor's because of it.
- A race between a session renewal and the probe row and GraphQL collector reading the session headers.
- `run -dns-brute` and `-permute` keep the DNS answer of each name they find, so at `-depth 0` those names are live rows with their addresses, not `unresolved`.
- `-interact` stops clicking at the first request the budget refuses, so a capped browser crawl ends promptly with exit 4 and its tasks left for `azhaq resume`; before, it could run on long after the budget was spent.
- `-interact` keeps a page's rows when a click leaves the scope (the link is listed as skipped, outside the scope); before, the page's requests, links, click routes and the `-interact:` note were dropped, so `crawl -browser -interact` mapped 9 rows where `crawl -browser` mapped 167.
- `run -url A -url B` maps both addresses, where it mapped only the last without a word; `roles … -- -url A -url B` therefore compares the endpoints of both.
- `crawl -browser -interact` behind a slow `-proxy` (or on a loaded machine) mapped only what the static pass found, clicked nothing and left the `-interact:` note out, exit 0, because an app brought up late had drawn nothing when the page was read. A page read now waits until none of its requests is out (up to 5 s more), a page with nothing to click is looked at again while it draws, and `-interact` always gives its note.
- `crawl` maps the page a link redirects to at the link's own depth: `/my-account` redirecting to `/login` lists `/login` at `-d 1`, as katana does; before, the redirect's destination counted as one more step of `-depth` and was left out although the redirect had fetched it.
- `run -dirs` rows are `visited` (or `gone`, or what their status makes them) with their status when no limit was hit; before, every hit was `capped` with no status.
- Every command that sends through egress records a request in the ledger, and counts it, when it gets its first live connection, not before: one written to a pooled connection the server had closed (a proxy that drops idle connections) was in the ledger and the summary but never reached the server (`fuzz` with flights counted 11 where a counting proxy saw 10). A connection found closed is not written to, and a request that fails on one the server closed unseen is sent again once on a new connection and stays one line.
- `fuzz -preflight`: a request retried after a failure carries the new preflight's token; before, the retry was sent with the token already spent.
- `watch -notify`, `-notify-config` and `notify`: every notification request is in a ledger and counted. `watch` appends them to the workspace's ledger after the run's seal and seals it again, and prints a summary of its own; each try is a `source` line naming the webhook's host only. `notify` has `-ledger FILE`. Before, a webhook POST was in neither the ledger nor any count.
- DNS under a pace is no slower for the attempts sent beside a late one: one is sent only once the first has left the pace and is late, so under `-dns-rate` no name spends a second paced slot while it waits.
- `run -permute` varies the names `-dns-brute` found whatever `-depth` is (at `-depth 1` it varied none and exited 0 with no word), and says how many names past `-depth` it could not vary because they were not resolved.
- A redirect that a command follows is a request: `fuzz -r` and every other client that follows redirects count each hop against `-max-requests` and `-rate`, in `requests` and in the ledger, and the run stops with exit 4 before a hop the budget does not cover (`-max-requests 1` sent two requests and said one).
- Progress lines count what has left: a request waiting for the `-rate` pace or one Chrome did not send after all is not in `requests`, so `shots`' progress no longer ran ahead of the summary, fell back or gave a negative rate.
- `subs -live -max-time` ends the wait for subdomain.center as well: its rounds and the DNS checks of its guesses no longer keep the run going past the bound; the names gathered by then are kept and those not checked are listed.
- `run -probe` prints every row the summary counts: the paths a `-dirs` or `-paths` sweep found were in the database and the summary but missing from stdout.
- A `host:port` that fell back to plain HTTP has its answer on the URL that answered, not on the https guess with the http URL left as a `hint`.
- `plan` lists the work of `-screenshots` and `-browser` (the collectors, Chrome loading the page and its subresources, where the pictures go); a test checks that every collector flag of `run` appears in the plan.
- `subs -live` and every command that resolves many names: names a public resolver dropped under load (it answered some and timed out the rest) are asked again in the slower second pass; before, a first pass where more than half failed was taken for dead resolvers, and on a large domain hundreds of live names were left out as `no answer`.

## v0.10.1

### Fixed

- `azhaq resume` of a run that was killed (SIGKILL, a crash) never sends a write again: it reads the ledger after its last seal and holds back every non-GET request the killed run sent (by method, URL and body; Chrome's by method and URL), lists each under `skipped` (`sent before the run was killed, its answer was not stored: not sent again (POST URL)`) and says so in a note, for every later resume too. Reads whose answers were lost are asked again, and the summary counts them. The ledger line gains a `body` field, a short hash of the request body.
- `dirs` sends one request per word and nothing else: it no longer asks the service's front page first (and its redirect target), so a sweep of N words with a filter is N requests and `-max-requests N` is enough. A service that does not answer ends the sweep after its first requests and is listed as unreachable.
- `azhaq resume` of a `dirs` run prints as `dirs`: its paths (not those an earlier run printed) and a summary with `command: dirs`. A resumed run of another drop-in command names that command in the summary and prints the map's rows instead of nothing.
- `probe` names a bare `host:port` that nothing answered by the scheme asked last, as httpx does (`127.0.0.1:9` is `http://127.0.0.1:9`), in the failure row and the summary's failed and unreachable targets.
- `dirs`, `fuzz`, `params`, `probe`: a `-timeout` or `-maxtime` that fell while a run waited for its `-rate` ended the run as complete with exit 0 after a few requests, and `resume` found nothing left. It is a stop: exit 4, `complete: false`, the words not asked left, and `resume` asks exactly those. The host pace, `-rl`, and the params, port and DNS pacers had the same flaw.
- `subs`: crt.sh's database is asked with `LIMIT 10000` first, as subfinder does, in a quarter of the source's time, so a slow database no longer holds a live run for 30 s; a full page of 10,000 rows is asked again without the limit, then from the JSON API, and the source's note says which path gave the names.
- `probe -path` with a full URL input joins onto the URL's path and keeps its query, as httpx does (`http://h/a?q=1` with `-path /login` asks `/a/login?q=1`); it replaced both. A bare host still asks the path at the root.
- `urls -mc` and `-fc` judge OTX's URLs by the `httpcode` it records and urlscan.io's by the page `status` (`-mt` and `-ft` by its `mimeType`); a URL with no recorded status is not kept by `-mc` and not dropped by `-fc`. Before, OTX's URLs were kept unfiltered under a note that OTX has no status, so `-mc 200` printed URLs recorded as 0 and 404.
- `dns -axfr`: a zone that no server transferred is a failed technique, listed under `failed` with exit 3, in text and `-json` alike; before, the run ended complete with a note.
- `probe -p` replaces the port of a `host:port` or URL input, as httpx does: `-l 127.0.0.1:3001 -p 5002` asks port 5002, and `input` stays the line as given. Without `-p`, an input still asks its own port once.
- `urls` without `-subs` keeps the `www.` URLs of the domain: the Wayback Machine answers `example.com/*` with `www.example.com`'s captures too, and gau prints them; azhaq dropped them as a subdomain (26 of gau's 150 for vulnweb.com).
- `fuzz`: `azhaq resume` no longer asks again what a stopped run already asked: a run stopped by `-max-requests`, `-maxtime`, the kill file or Ctrl-C keeps the exact inputs it asked, and the resume asks only the others and counts only what it newly did. Before, answers that came back out of order were forgotten (15 requests for 10 words).
- `shots -nmap` takes every open TCP port of the scan, as `gowitness scan nmap` does, instead of only the ports nmap named http (a web port nmap guessed wrong, `nessus` for Juice Shop, was a usage error). Ports not named a web service are tried over https then http as fan-out: one that does not answer is listed with `"fanout": true` and the exit code stays 0; a dead port nmap named http or https still exits 3. New `-service-contains` and `-skip-port`; the summary says how many ports were tried and how many answered.
- `dns`: without a type flag, `-json` prints only names that have an A record, as dnsx does; `-rcode` prints the others. `results` equals the rows, and `asked − did not resolve = results`.
- `subs -live` no longer prints a name whose CNAME chain ends without an address (a CNAME to a deleted service): it is counted as `CNAME without an address` and stays in the summary's `takeover` list and the `[takeover]` line. A CNAME whose target resolves, such as a CDN, is live.
- `ports`: a `host:port` keeps its port when `-p`, `-tp` or `-pf` is given: `-host 127.0.0.1,127.0.0.1:10025 -p 3001` scans 3001 and 10025.
- `dirs`: `-fc`, `-fs`, `-fw`, `-fl` or `-fr` turns calibration off, as ffuf does: the filters are the user's, no guesses are sent, and every answer they do not remove is listed. Before, `-fs 2410 -mc all` dropped valid 200s as catch-all answers.
- `urls` and `subs`: the `sources` block has each source's `requests`, retries included, and a note adds them up; the docs say the top-level `requests` counts requests to the targets, which `urls` never sends.
- `run` and `crawl -browser` no longer count, ledger or hold to the scope the requests Chrome makes to its own pages (`chrome-extension:`, `chrome:`, `data:`, `blob:`, `about:`, `file:`): a page that embeds a PDF added 19 such lines to the ledger and the request count, which no server received. The ledger and the count now equal what the server received.
- `subs` asks crt.sh's public PostgreSQL first, with subfinder's query and no `LIMIT`, and the JSON API only when the database fails or has no names: seconds where the JSON API takes 20 to 40 s on a large domain. A SOCKS5 proxy carries the connection; with an HTTP proxy the JSON API is used and the row's note says so.
- `fuzz` reuses the buffers that read each answer instead of allocating 37 KB per request: a 4,700-request sweep uses about 30% less client CPU.
- `dirs` asks the base URL for an empty line of the wordlist, as ffuf does (`http://host/` with nothing appended), and counts it like any word; before, it dropped the line without a word.
- `params` finds a field that shows only once the earlier ones are present, such as the required fields a validator reports one at a time (VAmPI's login reads `username` and `password`; `-X JSON` found only `username`). When the page refuses a request without its input (400 or 422), the names not found are asked again after a pass, with the found names in every request, against a reference taken the same way, up to 3 passes, for every method; such a name's `why` says what was present (`body, once username was present`).
- `ports -host 127.0.0.1,127.0.0.1:10025` scans both: each entry stands for itself, so the bare host keeps its default ports (or `-p`) and the `host:port` entry adds its port. Before, the pinned port replaced the bare host's default scan.
- `subs -w` counts the guesses that did not resolve: the summary has `asked by guessing`, `did not resolve` includes the unresolved guesses, and the `count:` note adds up to the names printed even when no source gave a name.
- `show` and `query` list every port an ingested naabu line names: the address's open ports are the newest azhaq scan's joined with the imported rows' ports, with `via` naming both. A naabu file of two lines showed one port.
- `shots -u http://host/` gives one row: the host name derived from a front-page URL is no longer also shot on both schemes (a bare name or `host:port` still is).
- `probe -json` prints a URL input's `url` as it was given, with its slash, query and fragment, as httpx does; a bare host keeps httpx's form without the slash.
- `urls` drops links ending in a period and links shortened to `...` from every source (OTX included), counts them in the junk note, and `-raw` keeps them.
- The `dns` summary says `13 records of 12 names` when lines are records (`-resp`, `-resp-only`, a transfer); it said `13 names`.
- `-fill-forms` help said "GET only"; it says one GET request per form, and that a form that posts is not sent unless `-submit-forms`. `azhaq ingest` help said it prints "the map of what was added"; it prints only its summary, and the help says so.
- `azhaq report` was documented with four verdicts; it writes up five, and it exits 0 with a note when no row qualifies.
- The docs said 4 requests in flight per host (it is 10, `-host-parallel`), that azhaq never clicks (`-interact` does), and that `ports` scans every address of both families (it scans the first two of each, all with `-sa`); they now match the code.
- `export -format openapi` of a workspace with no API route (a run whose target did not answer, exit 3) writes a valid OpenAPI 3.0.3 description with no paths and a stderr line `no API routes found on ORIGIN: wrote a description with no paths`, and exits 0; it printed nothing and exited 1.
- Pages of one route that differ in which ID-like query names they carry (`?productId=1` and `?productId=1&storeId=1`) are one template row of the map, and its `params` list every name; a word that names a page (`?category=Gin`) stays its own row, and `crawl` still lists every URL.
- The help of `plan` no longer says a run sends "GET requests only": it names what is planned besides GET (Chrome's HEAD and OPTIONS, a port scan's HEAD, UDP probes, POST bodies, sign-in).
- `ports` identifies a silent port in a few waits, not one per protocol: the protocols that wait to be asked are tried a few at a time (3, then 6, then 12, as many as the scan has free workers), the first in the list that answers is the port's, and a `HEAD` that stays unanswered for half a second is waited on while the TLS handshake and the list are asked beside it. Every connect is still paced, counted and in the ledger, and the cap of 24 after the first holds. On 15 local services the scan took 2.8 s, from 8.1 s, with the same rows; a port named by a late protocol may cost a few more connects than before.
- A `ports` scan that `-max-requests` or the kill file stopped counts the addresses it asked, wholly or in part, in its summary (`counts.addresses`), so it agrees with the rows; it said 0 for a single address that had printed two open ports.
- `dns -resp` and `-resp-only` print each record's value exactly as the resolver sent it, as `-json`, `-ot`, dnsx and dig do: a DMARC TXT keeps its `DMARC1` (it printed `v=dmarc1`), and so do CAA values, SOA mailboxes and target names.
- `urls` drops as a scanner probe a query that is only punctuation or a dot and an extension (`?.`, `?.tst`, `?.bak`) and any URL with a NUL byte (`%00`), which archives keep beside the clean URL (146 and 58 of them for vulnweb.com); they are counted in the junk note, `-raw` keeps them, and `?v=1.2` or a name and value stay.
- `crawl` lists every script and stylesheet it finds on the pages it reads by default, fetched or only found, as katana's default output does (`main.js`, `styles.css`, lazy `chunk-*.js`); images, fonts and media stay out, and `-assets` brings them back (it only added scripts and styles before). On ginandjuice.shop the default list lacked at least 19 real scripts and styles that katana printed.
- `crawl -f`, `-ot` and `-sf` take a `method` field (`-ot '{{method}} {{url}}'` prints one line per method of a route), and the summary counts the listed routes scripts call with a method other than GET (`/snippets/fixes`, `/logger`: a GET answers 404) and those only scripts name; `-json` has their `methods` and `proof`.
- A library served from the app's own origin under a versioned name with an underscore (`angular_1-7-7.js`) is no longer read for routes, so a string in it (`"binary/"`) is not listed as a URL.
- The notify examples in MIGRATING, RECIPES and the README name the provider config they need (`-pc provider-config.yaml`, with a sample in MIGRATING) instead of stopping with exit 2, and the examples that need a wordlist, a lab, a tool or a program handle of yours say so beside them.
- `crawl -submit-forms` sends a POST form that posts to its own page (an empty action or its own address, the usual shape of a sign-in or sign-up form); before, it skipped every form that posts to its own page, so it sent none of DVNA's three. The summary names each POST form it leaves alone and why, including one that posts outside the crawl's scope, and a GET form to its own page is asked filled with `-fill-forms`.
- A URL with a complete query that a script names (`/catalog?category=Gin`, as ginandjuice.shop's catalog page holds its filters in an inline script) is its own row and is asked, as a link of the page is, instead of being folded into its route with only the query names; a name with no value (`?current=`) still stays the route's. `-per-template` bounds how many variants are asked, and the rest are listed as `hint`; a template row says `(30 urls, 27 not asked)` and `-json` rows carry `not_asked`.
- A polite `crawl` of a single-page app waits less on its scripts: each script is read as soon as it loads, while the next is fetched, and what the scripts name is handed to the scheduler before their secrets are gathered; secret patterns run only on scripts that hold their words. On a local app with two 1 to 2 MB bundles at `-rate 5`, the run is 0.18 s over requests divided by rate, from 2.8 s.
- `-proxy` now covers Chrome's plain `http://` requests: an HTTP proxy is asked for each as a proxy request it can read, where it was only given a CONNECT tunnel it could not see (or refuse by port), so its log and the ledger disagreed. `shots` takes `-proxy` (its own probe was not proxied); pages over TLS still go through a CONNECT tunnel.
- A header that names a host (`Host`, `X-Forwarded-Host`, `X-Host`, `X-Original-Host`) is held to the scope in every command that sends headers: with no `-allow`, `-deny` or `-scope`, a host you name in a header joins the targets you named, so `fuzz -u http://10.0.0.5/ -H 'Host: app.example.com'` and `-H 'Host: FUZZ.example.com'` run as in ffuf; with a rule, a header naming a host outside it is refused before anything is sent (exit 2), in `fuzz` (each word of a keyword's Host too), `dirs`, `params`, `probe`, `roles` and the commands that already did. Before, `fuzz -u http://127.0.0.1:3001/FUZZ -H 'Host: secret.lab' -allow 127.0.0.1 -deny secret.lab` sent both requests. A host from a `-request` file, `params -i`, `probe -rr`/`-vi` or a `-role-cmd` was not typed by you and is held to the targets even with no rule. The MCP server refuses these headers in a role's `header` too.
- `fuzz` calibrates only when `-ac` is given (`-acs`, `-acc` and `-ach` imply it), as ffuf does: `fuzz -u '…/search?q=FUZZ&x=BAR' -w w1:FUZZ -w w2:BAR -mode clusterbomb -mc 200` returned 2 of the 4 matches ffuf returns because calibration was on by default and filtered the answers of size 30. `dirs` still calibrates.
- `urls -mc`, `-fc`, `-mt`, `-ft` and `-from` ask an archive that keeps no status, type or date (OTX, urlscan.io) and list its URLs unfiltered, as gau does, with a note (`otx has no status of its captures: its 13 URLs are not filtered by -mc`). Before, `urls -d hackerone.com -providers otx -mc 200` printed nothing.
- The docs say `-rate` paces every request, the calibration guesses of `dirs` and `fuzz -ac` included, while ffuf's calibration is unpaced, so at a low rate a sweep takes about (guesses ÷ rate) seconds longer than ffuf's and stays within your rate.
- `azhaq resume` of a `ports` scan that `-max-requests` or the kill file stopped prints the open ports it finds, as `ports` does (`host:port` lines, `-json` objects, `-quiet` the summary only), and its summary says `ports` and counts those rows; ports an earlier run printed are not printed again. Before, it printed nothing, and the summary's `results:1` was the map's one row. `query` and `show` now read the newest scan's open ports, not the first stopped row's (`open=[5002 5030]` of five open), and the summary lists a silent port once, not once for each stopped run.
- `ports` names the UDP ports a host refused with an ICMP port unreachable in its summary (`1 UDP port closed (ICMP port unreachable): 127.0.0.1:9`, up to three as `address:port`, then `and N more`), so a UDP scan that found nothing says what it saw; the row has `udp_closed_ports`, and in a range the addresses that refused ports and showed nothing else are counted.
- `subs` leaves out the domain it was given, as subfinder does, with or without `-live` and in `-json`, `-silent` and the `-oD` files; the summary counts it as `the domain itself` so the names still add up. `run`'s map keeps the domain as the target it is.
- `subs` shows the source that gave a stored name again before `history`, so `source: "history"` means only the history held the name; those names carry `"unverified": true`, and the docs and help now say exactly which names are unverified (only subdomain.center's guesses or only the name history, with no source this run).
- Each subdomain source gets 30 seconds by default (`-source-timeout`), subfinder's limit, so `subs` waits no longer than subfinder for crt.sh; `-source-timeout 60s` or more waits for crt.sh on a large domain. It was 60 s.
- GraphQL schema recovery without introspection also tries the field, argument and type names the map already found in the origin's scripts and HTML (`query {…}`, gql tags, `{"query":"…"}`), and words derived from names known in any root type, the built-in generic words and `-graphql-wordlist FILE` (`deleteAllPastes` from `pastes` in Query). The payload and the summary say how many fields each root type has, how each was found (client, probe, suggestion), how many words were tried, and `complete: false`: recovery never proves there are no more. The built-in wordlist holds no lab app's names.
- `ledger -verify FILE -seal HASH` (or a file of seals, as `-seal-to` writes) checks that the chain still holds that seal, catching lines removed and the rest re-chained to look intact, which recomputing the chain alone cannot; a run's new `-seal-to FILE` (or URL) keeps a copy of its seal where the run's own files are not.
- A write replay reads back another endpoint the map already knows (a debug or admin listing of everyone's fields) when the object's own GET can't show the field a write sets, and confirms a POST's create at the member URL the map already has; `-replay-writes-canary` changes one field of a replayed body to a value unique to each role, so a write that would otherwise replay the owner's own value back can still be proved.
- `azhaq mcp` serves `azhaq_status`: the scope, the request budget (limit, used, left) and the pace, and every workspace's state (complete, stopped by a limit with what `azhaq_resume` would continue, or failed), read-only and sending nothing.
- The docs no longer say a sign-in tab sends only its sign-in form: it sends every method until its session is read, including whatever the page's own scripts send meanwhile (Juice Shop's sign-in opens a socket whose polling sends `POST /socket.io/...`), all in the ledger.
- A source or archive that answers 200 with a quota page or a JSON error has failed, with the server's words, instead of giving zero names: `subs -sources hackertarget` printed 0 names, 0 failed and exit 0 while hackertarget said `API count exceeded`. It is now `api.hackertarget.com answered 200 with an error, not names: API count exceeded - Increase Quota with Membership`; the same holds for crtname, rapiddns, hudsonrock, thc, scanmalware, threatcrowd, the archives of `urls` and the rest. An empty list, an empty page and Common Crawl's `No Captures found` are still honest zeros.
- The `subs` and `urls` summary has a `sources` block (`asked`, `answered`, `failed`, `off_by_default_failed`, `names` or `urls`, `seconds`, `failed_sources` with each reason) and its last line says why the exit code is what it is (`23 of 33 sources answered, 10 failed (listed above); exit 0 because other sources answered for the same domain (-fail-on-errors makes it 3)`); under `-silent` a failed source is said too. CONCEPTS no longer says crt.sh's failure makes exit 3: it is `partial` like any other source's.
- `urls` waits out an archive's 429 or 503 by its `Retry-After` (seconds or a date, no 20 s cap) or 2, 5, 10, 20, 30 s for as long as `-urls-timeout` and `-timeout` allow, asks again after a refused connection 3 times, and ends at once, with the reason, a request whose wait is longer than the time left. A failure says its tries and the server's words (`wayback: failed after 4 tries, 429 Too Many Requests`), each archive's row has `requests`, `retried` and `waited_seconds`, and a note gives each archive's URL count. `-retries N` is a count again.
- `urls` says in the summary how many URLs it dropped as junk and why (`7 URLs dropped as junk (3 scanner payload, 2 scanner probe, …; -raw keeps them)`), with `junk` by reason in the `-json` summary.
- A takeover candidate is on its row in `dns -json` and `subs -live -json` (`takeover`) and, under `-silent`, a `[takeover] name -> cname (service, strength)` line on stderr; stdout stays one name per line.
- `subs` names the source that holds a run: the progress line says `still waiting for crtsh (30s, 3 domains)`, the `sources` block has `seconds` per source, and a note names a source that took far longer than the rest (also with `-v`). crt.sh is the tail of a large domain's run (39 s for hackerone.com; 60 s on three roots while the other sources finished in 3.4 s); `-source-timeout 30s` stops where subfinder does.
- A key a source sends in its URL (`?key=`, `&apikey=`) is left out of the source's error in the summary and the workspace.
- `ports` lists a silent UDP port as a result: a row with `"state":"open|filtered"` in `-json` and `-csv`, `host:port/udp open|filtered` in plain output, counted in `results`, with a note that says what the state means. Before, an address with no open UDP port printed nothing and the note was missing. In a range, an address that answered nothing on UDP is counted in the range row instead of listed; past 64 silent ports on one address the rows are not printed and `udp_open_filtered` in the workspace row keeps them.
- `ports`, `run -cidr` and `dns` exit 2 and name the targets when every one is outside the scope (`every target is outside the scope (1 left out): 127.0.0.2`). A range no allow rule touches counted as in scope, and `dns` exited 0 with nothing asked.
- A port whose connect timed out is asked again after the others and a connect timeout (at most 3 s), so a listener whose accept queue was full (Linux drops the SYN) is found instead of called filtered. The retry counts against `-max-requests` and is in the ledger.
- `plan` says what a run sends: TCP connects and the probes of open ports, UDP datagrams, POST bodies (`-params-method`, `-graphql`, `-submit-forms`), a sign-in, DNS guesses. It said "GET requests only" with a port scan planned, and with `-passive -ports` it said nothing goes to the targets.
- `ingest` takes its files as arguments, several at once (`azhaq ingest a.jsonl b.jsonl`), besides `-in` and `-`.
- `install.sh` can require the signature (`-s`, `--require-signature`, `AZHAQ_REQUIRE_SIGNATURE=1`): without cosign it stops before downloading anything, and a failed signature stops it. It checks every tool it needs (curl or wget, tar, gzip, sha256sum or shasum) before the first download.
- SIGTERM and SIGHUP stop every command as Ctrl-C does: it stops sending, seals the ledger, prints its summary and exits 4. Before, `kill` ended a run with exit 143, no summary and an unsealed ledger. The MCP server interrupts the tool calls in flight and exits.
- A command still working after 10 s prints a progress line every 10 s on stderr (`azhaq: 1m30s, 62 requests sent (1/s), 38 tasks left; -max-requests 80 ends it in about 18 s`; a `{"type":"progress"}` object with `-json`; none with `-quiet` or `-silent`), and a run paced slowly says so as it starts. The old line came every 30 s and not at all with `-json`.
- A string in a script that is only the start of a path (`"/rest/user/" + id`, or `this.hostServer + "/rest/web3"` when calls build routes under it) is no route: it has no row, is never requested, and is kept as a rejected string (`the start of a path a script joins more to`, listed by `crawl -rejected`). On Juice Shop, eight such prefixes were listed as `api` routes answering 500.
- Every URL row says how it is known: Chrome's own requests are `browser`, apart from a script's `called`, and a URL you named that nothing answers or names is `given` (`query -evidence`, `[browser]` and `[given]` in the text map). A 5xx that azhaq's plain request got from a route that takes names (query or body) carries `answer: "500 without input"`.
- `hunt` weighs a 5xx by what the answer shows: SQL error text 50, a framework's debug page 35, a parameter that came back 30, a stack trace 25, another role's answer 40; a bare 5xx weighs 10 and a 500 to a request without the route's input 3 (before, 20 each, which ranked `/rest/user/security-question` third).
- `hunt` ranks sign-in, token and password-reset routes, search and filter routes, routes that take an XML body and upload routes up, and a write that sends named fields weighs more. A not-asked route that a script or a description gives methods for counts in full.
- `hunt -roles` prints the real directory in its `next` command (`azhaq roles show -dir /path/azhaq-roles-… URL`) instead of `DIR`: from the row's new `dir` field (set by `roles -json`), else the `-roles` file's folder, else the newest `azhaq-roles-*` folder.
- `watch` no longer reports a renamed placeholder (`{id}` to `{orderId}`) as a new or gone URL, no longer shows a `GET` for a route a script only names (or the start of a path it joins more to), and reads the body fields of calls whose body is in a variable, `XMLHttpRequest.send(…)`, `URLSearchParams` or a `FormData` built with `append`, so `+ PATCH /api/admin/users/{userId}/level {level}` shows the field.
- `shots` marks a page whose requests were blocked as outside the scope as partial: the row has `blocked` and `blocked_hosts`, the text line ends `partial (3 off-scope assets blocked: cdn.jsdelivr.net)`, the note says which `-allow` loads them, and the gallery tags it the same way. The exit code does not change, because the scope is yours: only a picture whose own in-scope assets did not load exits 3. Nothing outside the scope is loaded by default.
- `dirs` and `fuzz` send no `Accept` header, as ffuf does: an app that picks its answer by it (Express's redirect body: 56 bytes to a browser's `Accept`, 28 to ffuf) now gives the size ffuf counts, so a `-fs` taken from ffuf filters the same hits. The `User-Agent` stays a Chrome's, and `-H` wins. The docs say that a wordlist sweep asks every word, `/logout` included, as ffuf does; only the map leaves state-changing GETs alone.
- `dirs` asks its calibration guesses together, up to `-t` at once, so a slow service is waited on for one round trip instead of four (28 requests to a server taking 300 ms each: 1.84 s, now 0.94 s).
- The technology fingerprints load in about a quarter of the time and allocation (0.6 s and 154 MB, now 0.14 s and 42 MB): the literal prefilter no longer unrolls every `x{1,250}`. A 5-URL `probe` takes 0.2 s, not 0.46 s; the prefilter and the results are the same.
- `probe` gives every input line a row of its own: `https://h/`, `h` and `h:443` that reach one page were one answer and `no answer` rows (exit 3) for the others; each is now a row from the one request.
- A webhook that fails a send no longer has its answer printed: only a bare error code is kept (`channel_not_found`), since a server may echo anything (`500 Internal Server Error echoed SECRET_ECHO_TOKEN` was printed whole).
- A port scan that `-max-requests` or the kill file stops keeps the open ports it found and the ports it asked; `azhaq resume` asks only the others and its row holds every open port. Before, the stopped scan's results were dropped and `resume` asked every port again, so a scan larger than the budget never finished.
- `roles` sends every request through `-proxy`: the role runs, the history reads and the replay. The replay went direct (a proxy saw 93 requests of 144); `roles -proxy URL` sets it for all of them, and `params -proxy` is accepted.
- `probe` asks what it is given and nothing more, as httpx does: a URL or a `host:port` is one request. The name in it was also asked on ports 443 and 80 (two more GETs per input, a second GET to a public host whose one request timed out, and a second row that contradicted the first). A bare name is still asked over https, then http.
- A `-header` that names a host (`Host`, `X-Forwarded-Host`, `X-Host`, `X-Original-Host`) outside the scope is refused before anything is sent: `-allow 127.0.0.1 -deny secret.lab -header 'Host: secret.lab'` sent 35 requests that a front end routing by Host would serve as the denied host. The MCP server refuses those headers outright, and the ledger records the Host sent (`vhost`) when it is not the URL's.
- Write replay no longer calls a server error a refusal: when every other role's write got a 5xx (a unique key the server already held: SQLAlchemy's 500), the verdict is `the other roles' writes failed with a server error (5xx): neither refused nor accepted`.
- `ingest` reads naabu's JSON lines for an address, which carry `ip` and no `host`; they were refused as a format it does not know.
- `azhaq mcp` answers a `shutdown` request (sent by clients built on the language-server pattern) instead of `method not found`, and ends when stdin closes.

### Added

- `azhaq docs COMMAND` prints a command's page (`azhaq docs ports`): every command has one in `docs/commands/`, with its synopsis, examples, what it does, output fields, exit codes, details and flags, and the pages ship in the release archive.
- `azhaq docs -flags COMMAND` prints a command's flag table and `azhaq docs -flags-into DIR` (or `go generate ./docs`) rewrites the tables of the pages, both from the data `help -json` lists; a test fails when a table is stale, a command has no page, or a link in the docs leads to no heading.
- CONTRIBUTING.md: commit messages follow Conventional Commits, checked by a commit-msg hook (`.githooks`) and on CI.

### Changed

- The documentation is rewritten for reading, every fact kept (two audits compared the old and new text, number by number). The README is a landing page of about 2,300 words, from 9,100. Each command's behaviour lives on its own page, shared ideas once in CONCEPTS.md, the output contract in OUTPUT.md (2,400 words, from 22,700), and MIGRATING, RECIPES, TROUBLESHOOTING, ARCHITECTURE, MCP and CONNECTOR have one heading per tool, task, symptom or mechanism. Sentences over 40 words went from more than 300 to 3, paragraphs over 200 words from more than 60 to none.
- MIGRATING has an asnmap section (`azhaq asn`), checked against asnmap 1.1.1.

## v0.10.0

### `subs`

- `subs -live` is no slower than `subfinder | dnsx` at the same DNS rate, and lists live names it did not. subdomain.center is asked again only while a round gave a name that resolves and no other source had; each round's new names are looked up before the next round is asked, and no name is looked up twice. With `-dns-rate`, the guesses cost at most half what the real names did.
- A name that is only a CNAME is a live name with `-live`, as dnsx `-a -cname` lists it (tesla.com: 25 such names that `subs -live` left out).
- A DNS answer too big for 512 bytes (a long CNAME chain) is asked for with EDNS0 and read over TCP when truncated; before, names such as `autodiscover.tesla.com` failed with `buffer size too small`.
- A resolver whose NXDOMAIN answers a second resolver has confirmed 64 times in a row is checked on one in 16 (and every time again after one it gets wrong), so a dead name costs one query instead of two.
- A source that answers 429 is asked again after its `Retry-After` (2, 4, 8 s when it gives none), up to three times; the summary says what the waiting cost, and a source that keeps refusing is listed as having given up.
- Without `-live`, `subs` looks nothing up: a name only subdomain.center guessed, or only the name history held, is listed with `"unverified": true` and counted, and a guess is not added to the name history until a run has seen it resolve.
- The summary's counts add up: `from sources`, `did not resolve`, `unverified`, `not checked`, `CNAME only`, and a `count:` note that writes the sum.
- crt.sh is asked again after 1, 2 and 4 s and not past 12 s (it was 2, 4 and 8 s): a down crt.sh set the time of every run.
- Cert Spotter pages with `after=` when a key is given, and says it read the first page only when it is not.
- subfinder is v2.14.1-0.20261026103132-98ef8711acb9 (main), with its archive and windvane fixes.
- subfinder's input and flags: `-d` takes comma lists, URLs and trailing dots (IP addresses are left out with a note); `-m`, `-f`, `-match-regex`, `-filter-regex`; `-ls` (`-json`); `-cs`, `-oI`, `-oD`; `-o` appends; `-recursive`; `-stats`; `-version`; `-nW` and `-oJ`; `-source-rate`, `-source-rates`, `-max-results`, `-max-time`, `-max-body`, `-source-proxy`; `$SOURCE_API_KEY` and `$VAR` in provider files; `-t` is `-parallel`. An unknown name in `-sources` is said, and alone is a usage error.
- `-max-names` on `subs` (default 200,000 per domain, not 20,000); names cut are counted and the run exits 3. `wildcard_certificate` marks a name a certificate gave as `*.name`.
- Without `-live`, a domain's names are printed when its sources have answered, not when the last domain has.

### `dns`

- `dns` asks any record type: `-a -aaaa -cname -ns -txt -srv -ptr -mx -soa -caa -any`, `-all` (every type, with `-e` to leave some out) and `-axfr`, and prints dnsx's rows: `-json` has dnsx's fields (`ttl`, `resolver`, `mx`, `soa`, `all`, `status_code_raw`, `cdn-name`, ...) and leaves empty ones out; `-resp`, `-resp-only`, `-output-template`, `-omit-raw` and `-raw` are dnsx's forms.
- `dns -json` gives a row for every name a resolver answered, one that does not exist too, with its `status_code`; `-rcode` and `-response-type-filter` select by code and by missing record.
- `dns` takes a CIDR range, an AS number, a comma list and `-d`/`-w` as a file, a list or stdin, and looks addresses up with `-ptr`; there is no cap of 20,000 names and names are read as they come (`-stream`). A 100,000-name list is asked in 2 s against dnsx's 7.7 s.
- `-resolvers` (and `-r` in `dns`) takes a file or a comma list with `udp:`, `tcp:`, `dot:` and `doh:` prefixes, in every command; every question carries EDNS0 (4,096 bytes), and `dns -proxy socks5://` sends DNS through a proxy.
- `dns -t`, `-rl`, `-retry` and `-timeout` mean what they do in dnsx (names in flight, names a second over all resolvers, attempts per question, wait for one answer); `-timeout` is no longer the run's time (`-maxtime` is, and exits 4 with the `-start` to go on from). `-dns-rate` stays per resolver.
- `dns` no longer asks MX, TXT and NS for every apex name it never printed; `-w` accepts labels with an underscore (`_dmarc`) and prints hits as they come; `-o` appends; `-hf` reads the hosts file; `-trace` follows delegations from the roots; `-asn` names the autonomous system; `-no-wildcard` and `-wd` control the wildcard filter.
- `run -dns-brute` guesses labels with an underscore too (`_dmarc`, `_domainkey`); `dns -hc` asks each resolver a known name and says how it answered. `-all` does not include AXFR (`-axfr` asks it, held to the scope); `dns -r` resolvers are asked for every name, `localhost` and `.test` included, as dnsx does.
- The DNS lab answers MX, TXT, NS, SRV, CAA, SOA and AAAA, has a reverse zone for 127.0.0.0/24 and a zone transfer, truncates long UDP answers, and counts what it was asked (`-stats`).

### `probe`

- `probe -rl N` (`-rate-limit`, `-rlm` per minute) paces services as httpx does: a target's first request waits its turn, its favicon, redirects and second scheme follow at once. It was `-rate`, which paces every request: at the same setting a run took twice httpx's time (45 s against 22 s for 107 hosts at 5 a second). `-rate` still paces each request.
- A target whose name does not resolve says what DNS said (`no such host`, `the name has no address`, a special-use name such as `.invalid`) and is one row: before, a name with no record was `no answer and no failure recorded`, and a URL's name that DNS refused was listed again as a target of its own.
- `probe` follows no redirect unless given `-fr` (with `-maxr`, `-fhr`, `-rhsts`), as httpx does. A row's status, title, length and content type all come from one answer; with `-fr` they are the last answer's and the chain is in `chain_status_codes` and `final_url`. `run` keeps following.
- `probe` takes httpx's matchers and filters over the response as sent: `-mc/-fc`, `-ml/-fl`, `-mlc/-flc`, `-mwc/-fwc`, `-mfc/-ffc`, `-ms/-fs`, `-mr/-fe`, `-mcdn/-fcdn`, `-mrt/-frt`, `-mdc/-fdc`, `-fd`, `-fpt/-fep`. The summary says how many rows they left out and which conditions could not be judged.
- A target that is dropped for a wildcard answer, or that gets no answer, is a row with `failed: true` and an `error` (`-probe` prints `[FAILED]`), and the summary counts it. A name that resolves only through a wildcard is probed, not dropped.
- `probe` stores and prints responses: `-sr`, `-srd`, `-ob`, `-store-chain`, `-rstr`, `-rsts`, `-irh`, `-irr`, `-irrb`, `-include-chain`, `-debug`, `-debug-req`, `-debug-resp`, `-ss` (screenshots).
- `probe` reports `tls` (`-tls-grab`, read from the handshake the request made: no extra connection), `cname`, `resolvers`, `asn`, `hash` (`-hash`), `jarm_hash`, `body_preview`, `extracts` (`-er`, `-ep`), `favicon_md5`, `favicon_path`, `favicon_url`, `websocket`, `http2`, `pipeline`, `vhost`, `sni`, `cpe`, `wordpress`, `knowledgebase`, `csp`, `body_fqdn` and `body_domains`.
- `probe` takes httpx's input flags: `-p` ports and ranges with `http:` and `https:` (also for addresses), `-path`, `-nf`, `-pa`, `-e`, `-sni`, `-no-decode`, `-tls-probe`, `-csp-probe`, `-im burp`, `-vi`, JSON target lines, address ranges, AS numbers, comma lists, globs, `*.example.com`; its display and output flags: `-sc -cl -ct -title -td -server -ip -rt -lc -wc -location -method -cdn -cname -asn -ldp`, `-csv`, `-csvo`, `-md`, `-oa`, `-eof`, `-lof`; and its request flags: `-rlm`, `-delay`, `-retries`, `-req-timeout`, `-maxhr`, `-proxy`, `-auto-referer`, `-random-agent`, `-cff`.
- A bare `host:port` is asked over plain HTTP first on port 8080 and on ports above 1024, as httpx does, and asked again over TLS when plain HTTP is answered 400. `probe` accepts TLS 1.0 and 1.1 servers and sends no `Accept` header.
- `probe -x`, `-body` and `-rr` send the methods, body or raw request you give to the targets in scope, counted, paced and in the ledger; the summary says non-GET requests were sent. They can change data on the target.
- A page in Shift-JIS, GBK, Big5 or another declared charset has its title read in UTF-8; httpx reads only GBK, Big5 and EUC-KR.

### `crawl`

- `crawl` prints katana's JSON lines with `-jsonl`, its fields with `-f`, `-ot` and `-sf`, filters the printed URLs with `-em`, `-ef`, `-ndef`, `-mr` and `-fr`, and stores answers with `-sr`.
- A page's links are no longer cut at 64: every link is listed and asked, bounded by templates and `-max-items`.
- `crawl` follows links to the start host's subdomains with `-fs rdn|fqdn|dn|REGEX`, `-cs`, `-cos` and `-ns`, and `-do` lists the links it left out of scope; the summary counts them.
- `crawl` sends only what a crawler sends: no built-in path sweep, no favicon request and no source-map guesses; `-kf all|robotstxt|sitemapxml` asks the known files and reads every entry, `-sweep` brings the 32 paths back.
- Pages are read at every markup sink katana reads (`img`, `srcset`, `area`, `video`, `button formaction`, `object`, `hx-*`, `meta refresh`, the `Link`, `Content-Location` and `Refresh` headers) and redirect hops are listed.
- Strings in scripts and pages that katana's patterns take (`users.php`, `admin/`) are URLs when they name a page of the app; every other one is kept as a rejected candidate with its reason, listed by `-rejected` and counted in the summary. Unquoted code that the page pattern reads as a path (`a.number/t.doc` gives `a.number/t.do`) and a string a script searches for (`ua.indexOf("Trident/")`) are rejected candidates too: on Juice Shop they were five catch-all "pages" and five requests.
- GET forms are asked once with neutral values; `-submit-forms` sends POST forms (it changes data, each submission is counted and in the ledger).
- `crawl` waits and asks again on 429 and 503, retries after a timeout, carries cookies the target sets, and takes `-hrl`, `-hrlm`, `-rlm`, `-mdp`, `-mrs`, `-rd`, `-iqp`, `-pc`, `-proxy`, `-r` and `-c`, `-p`, `-rl`, `-ct`, `-dr` as katana's names; a scheme-less `:80` or `:8080` target is asked over http and `-u a,b` is split.
- `crawl -json` rows carry `tech`.
- `-browser -interact` clicks the buttons, links and menus of each page and maps the routes and requests they bring; the writes a click would send are mapped and not sent, and a click on log out or delete is not made.

### Screenshots and `gallery`

- `-tabs` is 6 by default (it was 4), as gowitness runs 6 threads: five lab apps are shot in 3.4 s against gowitness's 4.2 s; with 4 tabs the fifth page waited for a second round and the run took 5.1 s.
- A screenshot at a polite `-rate` is no longer silently blank. Four pages of 42 requests at `-rate 2` gave four pictures with no images, exit 0 and no note. A page's deadlines now run from when it last moved, not from when it started, tabs open as the pace can fund them, and the tab's icon, which no screenshot shows, is not fetched. The same run gives four complete pictures (0.000% of pixels differ from the `-rate 0` ones), at most 3 requests in any second at the server, and the summary, the ledger and the server count the same requests.
- A screenshot is taken once the page has stopped asking for what it shows: a single-page app (Juice Shop) asks for its product images only after a script's request is answered, which at `-rate 5` came after the picture was taken. A screenshot of Juice Shop at `-rate 2`, 5 and 10 is the one an unpaced run takes with `-shot-wait 5s` (0.000% of pixels differ); at the default wait the unpaced one lacks the last row of images (2.4%).
- A screenshot taken before its page's images, styles or scripts were loaded is saved with `"partial":true`, says so in a note, and the run exits 3.
- Look-alike screenshots are grouped by a DCT perceptual hash (`p:` and 16 hex digits). A login form, the nginx default page and an admin page were one group of the old 9×8 brightness hash; they are three now, and thirty copies of one portal are still one.
- `export -format html` embeds each screenshot (scaled to 560 pixels wide), so the report opens from any directory and after the screenshot folder is gone; it was `<img src="DIR/file.png">` relative to the run's `-dir`. A picture marked `partial` says so in the report.
- `shots` takes more targets: a URL with a path or query is shot (it used to give 0 results and exit 0), `-u 192.0.2.0/28`, `-p` port lists (numbers, ranges, `small`, `medium`, `large`), `-no-http`, `-no-https`, `-random`, `-nmap FILE` and `-nessus FILE`.
- `shots` and `run -screenshots` have flags for the picture and Chrome: `-shot-size`, `-shot-fullpage`, `-shot-wait`, `-shot-timeout`, `-shot-format jpeg`, `-shot-quality`, `-shot-js`, `-shot-codes`, `-shot-html`, `-chrome`, `-chrome-proxy`, `-chrome-profile`. Chrome's restricted ports (6000, 10080, …) are allowed (`-unsafe-ports=false` keeps its refusal).
- A page's row in `shots -json` has what Chrome saw: response code, headers, TLS session, the technologies of the rendered page, console messages and the network log, at no extra request. `shots -csv FILE` writes the scalar columns.
- A page's own request waits for the pace when Chrome sends it, not when it is counted, so four tabs no longer send four pages' documents together.
- `shots` and `run -screenshots` no longer fetch the favicon for the map (one request less per page), and Chrome no longer fetches `/favicon.ico` for a screenshot.
- A page that calls `alert()`, `confirm()` or `beforeunload` on load is accepted and shot in the normal time instead of timing out after 31 s with nothing.
- `azhaq gallery -db FILE` serves a workspace's screenshots to a browser on this machine: a grid of thumbnails with URL, title, status and technologies, filters (status, technology, host, title, partial, look-alike group), one tile per group of look-alikes, search of URL, title and kept page text (`title:`, `body:`, `tech:`, `header:`, `status:`, `p:`, `-term`), a page per shot (picture, headers, cookies, TLS, network, console, the `azhaq show` command) and the pages that gave no picture. It is embedded, works offline, reads the workspace read-only and sends nothing to any target (a test asserts it). 5,000 pages page and filter in under 10 ms, and `/api/` gives the same data as JSON.
- `gallery -workspace DIR` merges the workspaces of a directory in one view; a database that is not a workspace is skipped with a note, one that cannot be read is skipped and exits 3, as do pictures missing from disk.

### `ports`

- `ports -unnamed N` (`run -port-unnamed N`) sets how many open ports of an address may go unnamed before its other silent ports get their banner only; the default 6 guards against a host that accepts every connect, `-1` lifts it.
- `ports` names a service by what it answers, not by its port number. A port that says nothing and does not answer the HTTP probe is asked one harmless request of each of about 30 protocols until one answers: Redis (with `redis_version`), PostgreSQL, MongoDB (with `buildInfo`), MQTT (Mosquitto's version), AMQP (RabbitMQ's), memcached, LDAP (anonymous root DSE), SMB2, DNS over TCP, Kafka, ZooKeeper, SQL Server, Oracle TNS, Cassandra, Kerberos, RDP, X11, SOCKS5, STOMP, XMPP, RTSP, SIP, AFP, Minecraft and others. An open port costs at most 24 connects after the first, every one paced, counted and in the ledger; after six open ports of one address that nothing could name, the rest are not run down the list, and the row's `unprobed` and the summary say how many.
- Greetings are read without a request: Telnet, IRC, NNTP, RTSP, SIP, ManageSieve, VNC (protocol version in `version`), `ICY`. A greeting inside TLS (IMAPS, POP3S, SMTPS, LDAPS) is read before the HEAD. A binary answer to the HEAD is kept as a banner, a connection closed without a word is `tcpwrapped`, and a web port whose HEAD was refused (405, 501) is asked `GET /` for its title and product (Mailpit, Tomcat, etcd, Kubernetes, Docker).
- UDP: TFTP, rpcbind, the SQL Server Browser, SIP, NAT-PMP, Ubiquiti discovery and IPMI/ASF-RMCP are asked on their ports, the default list is 25 ports, and a port with no known protocol is asked DNS, then SNMP (v1; v3 engine id on 161), then memcached's version, then an empty datagram. A sysDescr names Linux, Cisco IOS, JUNOS or Windows as `product`.
- A host that refuses some UDP ports but leaves others silent may be rate-limiting its ICMP replies: up to 80 such ports are asked again one at a time at its pace, and more are left `open|filtered` and counted in `udp_limited` and the summary. Only an ICMP unreachable for the port makes it `closed`.
- `ports` scans a range or an AS number without a cap: `ports 10.0.0.0/16 -p 22,443` takes CIDR (IPv4, IPv6 down to /104) and `AS13335`, asks the addresses in blocks, and sends no reverse DNS query per address. Before, `-l` over 2,048 addresses stopped, and CIDR and ASN were refused.
- `-host a,b` takes several targets, `host:port` asks that port when `-p` is not given, bare arguments and `-no-stdin` work, `-p -` is every port, and `-tp`, `-pf`, `-ep`, `-eh`, `-ef`, `-iv`, `-sa` and `-r 1.1.1.1,8.8.8.8` are as naabu's. `-host a,b` used to scan nothing and exit 0.
- Output: `-csv`, `-oX`, `-oG`, `-oA`, `-lof`, `-eof`, and `cdn` and `cdn-name` in `-json`, whose timestamp is now UTC.
- Timing: `-connect-timeout`, `-retries` (`-max-retries`), `-c` (`-workers`), `-min-rate`, `-T0` to `-T5`, `-pts`; `-timeout` stays the run's limit, and `-timeout 500` says to use `-connect-timeout`. The default rate is 1500, and as many connects are in flight as the rate allows.
- `-cdn-full` scans a CDN or WAF address in full; the default still asks 80, 443, 8080 and 8443, and now says so in the summary.
- `-sn` lists the addresses that are up and `-wn` scans only those (a connect to 80 or 443 accepted or refused).
- Ports are asked in random order, the likeliest first; `-order asc` and `-seed N`.
- `-detect none|banner|all` sets how much an open port is asked (naabu's one connect per port with `none`); `-proxy` (SOCKS5), `-source-ip` and `-cp PAYLOAD`.
- `top-1000` has 5985 and 5986 (WinRM), not 3007 and 3013, as naabu's list.
- A name costs 2 DNS queries (A, AAAA), not 5 for an apex name; a name that does not resolve is listed in the summary.
- `run -cidr/-asn` with `-ports` scans the prefix itself and no longer stops at `-max-ips`.
- An AMQP broker on another port, which answers the HTTP probe with its version header and closes, is asked AMQP on a new connection: `RabbitMQ 3.13.7`, as nmap names it, not only `amqp 0-9-1`.

### `dirs`

- `dirs -u https://host/api/` sweeps `https://host/api/WORD`. It used to sweep nothing and print `0 paths` with exit 0 for any URL with a path. A query or fragment on the URL is dropped, and a note says so.
- `dirs` has a built-in wordlist, SecLists' `common.txt` (4,750 words, MIT): `azhaq dirs -u URL` works without `-w`, and `-dirs @common` names it for `run`.
- `dirs` takes ffuf's matchers and filters: `-ms -mw -ml -mr` and `-fc -fs -fw -fl -fr`, with the values and rules of `fuzz`, and `run` has them as `-dirs-ms` and the rest. A bad value is a usage error.
- `dirs -mc` accepts `all`, and the default is ffuf's whole `200-299` range, so a 250 is reported.
- `dirs` counts words and lines as ffuf does, over the whole body (newlines + 1): the body `a b c` and two blank lines is `Lines: 4`, where it said 1. A `-fl` value from a ffuf run carries over.
- `dirs` keeps one connection per thread. Before, about every third request opened a new one: 45,000 words left 13,500 sockets in TIME-WAIT on loopback (now 45, ffuf 40), and each new connection to an https target cost a handshake.
- `dirs` against a target that answers every guess (5,000 hits in 50,000 words) took 6.9 s against 1.5 s for the same list with no hits. Hits are now written to the workspace in batches, and the same run takes about 1.3 to 1.9 s.
- The catch-all check hides a guess whose size differs from the not-found answers only where those answers differ in size among themselves, or repeat the path they were asked for. A real page close in size to a static not-found page is no longer hidden.
- The calibration requests are paced by `-rate`, as the guesses are; they were not.
- A word with a `?` starts the query, as in ffuf (`render?url=…`, `dns-query?name=…`); it was sent as part of the path.
- A sweep whose guesses were answered 429, and one with paths that got no whole answer, say so in the summary and exit 3. Before, a rate-limited target gave 0 paths and exit 0.

### `fuzz`

- `fuzz -o FILE -of json|ejson|csv|ecsv|html|md|all` writes ffuf's report files, and `-od DIR` the raw request and answer of each match; a report that cannot be written is a failure in the summary.
- `fuzz -request FILE -request-proto` reads a raw request as Burp saves it.
- `fuzz -x` sends through an http, https or socks5 proxy; `-replay-proxy` sends each match once more through one, outside the ledger, budget and pace.
- `fuzz` decodes gzip, deflate and brotli bodies, so `-fs` counts match ffuf's when `Accept-Encoding` is given.
- `fuzz -mt` and `-ft` match and filter on milliseconds to the first byte.
- `fuzz -p`, `-maxtime-job`, `-recursion-strategy greedy`, `-sf`, `-sa`, `-se` (and `-se-after`), `-acs`, `-acc`, `-ach` and `-config` (ffuf's TOML file) work as in ffuf.
- A `fuzz` line that gives its own `-fc`, `-fs`, `-fw`, `-fl`, `-fr` or `-ft` no longer calibrates, as in ffuf; `-ac` turns it on.
- `fuzz -enc` with all of ffuf's encoders, `-input-cmd`/`-input-num`/`-input-shell`, `-mode sniper`, `-D`, `-w a,b`, `-ignore-body`, `-raw`, `-sni`, `-http2`, `-cc`/`-ck`, `-data*` and `-cookie` aliases, `-V`, `-c` colours, `-debug-log`.
- `fuzz` reaches servers that speak TLS 1.0 and 1.1.
- `fuzz -preflight`/`-postflight` with `-…-var`, `-…-var-auto`, `-preflight-mode` and `-preflight-error`: a token or session read from an answer goes into the next request; the flight requests are scoped, paced, counted and in the ledger, and a captured value can never change the host.
- `fuzz -control FILE` steers a run (rate, pause, filters, queue, save); stderr on a terminal shows one status line a second.
- `fuzz` with two long wordlists in clusterbomb no longer allocates a byte for each combination.
- `fuzz -json` and the reports carry `scraper`, `resultfile` and ffuf's `FFUFHASH` input.

### `params`

- `params` no longer says `0 pages` and exits 0 for a server that rate-limits it. A 429, 418 or 503 the page did not give before is waited out (its `Retry-After`, else 1, 2 and 4 s); if it persists the page fails, exit 3, with the names found so far kept and a note. Requests that got no answer fail the page too, and a page left alone (it changes between identical requests, is not text, HTML, JSON or XML, or is past `-params-per-host`) says why in a note.
- `params` has a built-in list: `azhaq params -u URL` needs no `-w`. `-w small|medium|large` are 1,000, 3,000 and 6,500 names, from SecLists' `burp-parameter-names.txt` (MIT) and names Azhaq's own passes found.
- `params` takes the names a page's own form fields, scripts and short replies hold first, and asks `debug`, `test`, `admin` and about 70 more with the values `1`, `true`, `yes` and `on`.
- `params` finds names by a changed header set, a changed `Location`, a changed line count, and a name the page prints back, as well as status, size and a reflected value. The `why` of each name says which.
- `params` sends 5 groups at once (`-t`), and finds the longest query a server takes (nginx's 8 KB, a 2 KB proxy) instead of failing on it; a group of 500 names or 7.6 KB is the most it sends first. Requests per page are fewer than arjun's on the same list.
- `params -X POST|JSON|XML` sends names in a form, JSON or XML body. It needs `-allow` or `-scope` to name the targets, or a single page; every request is counted in the budget, paced and in the ledger; the row and the summary say writes were sent.
- `params` takes `-i` (a Burp XML export or a raw request, with its method, body and headers), `-include`, `-casing`, `-passive`, `-c`, `-d`, `-stable`, `-T`, and writes `-oJ` (arjun's file), `-oT` (`URL?name=1234&…`) and `-oB HOST:PORT` (replay through Burp).

### `urls`

- `urls` prints each URL as its page arrives when stdout is not a terminal, so a pipe starts at once; `-sort` (and a terminal) waits and sorts. A stop by Ctrl-C or `-timeout` keeps what was found: the file is written and the summary says which archives were cut short.
- `urls` asks for the host alone by default, as gau does; `-subs` asks for `*.DOMAIN` too. `run` keeps the broader default (`-urls-subs`). otx and urlscan answer for the domain with its subdomains, and those URLs are printed too, as gau prints them (vulnweb.com: 80 URLs against gau's 70, 61 shared; gau's others are cut-off links such as `cart.php.[` and static files).
- `-mc`, `-fc`, `-mt`, `-ft`, `-from`, `-to` filter on what the archive recorded, sent in the query as gau sends them; an archive that cannot apply one (OTX; urlscan.io keeps dates only) is not asked, and the summary says so. A bad value is a usage error.
- `-blacklist EXT,…` and `-fp` leave URLs out by extension and by host and path; `-raw` prints every row as the archives gave it.
- `-providers wayback,otx,…` chooses the archives; the API-key file is `-provider-config` (a path given to `-providers` still works).
- `-proxy`, `-retries`, `-threads` (`-urls-threads`), `-urls-pages`, `-urls-pause` and `-urls-max` set the transport; an archive that stopped at its page cap is marked `capped` and noted, and `-fail-on-capped` exits 4.
- `-o` appends; domains may be arguments; `-config` and `~/.gau.toml` are read; `-version`; `-archive NAME=URL` asks a mirror.
- OTX is asked as a hostname for a name with a subdomain; Common Crawl's "no captures" answer is an empty result, not a failure.

### Notifications

- A webhook URL no longer leaks. A transport error printed the whole URL, token included; errors now name the host and the cause, and no error holds a URL's path or query or a token, even where a server echoed them back. Of a failed answer only a bare error code is kept (Slack's `channel_not_found`): a server may echo anything.
- `watch -notify @FILE` reads webhook URLs from a file and `AZHAQ_NOTIFY` holds more, so a URL need not stand on the command line where `ps` shows it.
- `notify -v` names, on one line, the settings `config.yaml` changed; the file notify writes holds every flag at its default, and those are not listed.
- Notifications are tried again on a 429 or a 5xx, honouring `Retry-After`, and a text longer than a service takes is sent in labelled parts, not cut (Discord's cut lost the rest of a change set).
- `azhaq notify` is a drop-in for projectdiscovery/notify: its flags (`-pc`, `-p`, `-id`, `-bulk`, `-cl`, `-mf`, `-rl`, `-d`, `-proxy`, `-config`), its `provider-config.yaml` schema and its message boundaries, the same as notify's for the same input.
- Providers: Slack (webhook, threads), Discord (webhook, threads), Telegram (parse mode, threads, preview), Pushover, SMTP, Microsoft Teams (connector and workflow), Google Chat, Gotify and custom webhooks with formats and Sprig templates.
- `watch -notify-config`, `-notify-provider`, `-notify-id`, `-notify-format`, `-notify-rate`, `-notify-proxy` and `-notify-lines`; `watch` and `notify` exit 3 when a message did not arrive, where it was printed on stderr and exit 0.

### Fixed

- `-sources none` (no passive source, for a run that only resolves the names `-dns-brute` guesses) is accepted again; the check for unknown source names had made it a usage error.
- The kill file stops sending within a tenth of a second, also for requests that were already waiting for `-rate`. Before, at `-rate 2`, requests counted before the file appeared still went out for up to 2.7 s (Chrome's included). A bench check now measures this on every path.
- MCP calls that send requests run one at a time. Before, calls made at once each spent the whole budget and each kept the pace on its own.
- A request Chrome answers from its cache is neither listed in the ledger nor counted. Before, a signed-in run of a multi-page app listed every page's shared scripts and styles.
- A `-timeout` reached while requests wait for `-rate` stops the run: exit 4, and `resume` continues. Before, it failed them with exit 3. `-H 'Host: x'` now sets the Host the request goes with.
- A bad port list is a usage error, caught before anything is sent.
- The text summary of a `subs` run in which sources failed says `DEGRADED: N of M sources failed` on its first line; the exit code is unchanged, as documented.
- `probe -silent` and the other quiet commands no longer print the standard library's "Unsolicited response received on idle HTTP channel" lines on stderr.
- A screenshot directory that is a file is a usage error that names `-dir`.
- The docs no longer say an active collector needs an `-allow` scope (the targets given are its scope), and the roles recipe says a role of headers does not show behaviour that needs a cookie.

### Bench

- Every finding of the reviews that was fixed without a test now has one, in Go next to the code or, where it needs the local apps or this machine, in a `regress` section (`go run ./bench -only regress`; `$AZHAQ_REFBIN` names the reference tools). Findings still open have a skipped test that says so.

- `go run ./bench -profile default|polite|both` runs every comparison twice, with the default flags of both tools and politely (`-rate 5`, `-dns-rate 10` with dnsx `-rl 10`, ports at `-rate 100`, the reference at the same rate), and names each check and each measured run with its profile.
- Every comparison row passes only when Azhaq's results, counted only when something other than Azhaq confirms them (a server log, a second resolver, `ss`, the app's source), are at least the reference's and its time is at most 1.05 times the reference's (the median of three runs below 20 s); the old shares and ratios stay in the record.
- New comparisons: `fuzz` against ffuf (hits, matchers, filters, JSON report), `dns` record types and `-ptr` against dnsx on a zone the bench serves, `urls` against gau, `ports` service and version against `nmap -sV` on the services lab, `notify` against notify on a local stub, and `crawl` against katana; DNS brute force runs on the DNS lab and needs no public zone.
- A `lab` section checks the DNS lab without docker: the UDP port scan, `subs -w -live`, the wildcard subzone and the dangling CNAMEs.
- The MCP budget check also calls `azhaq_ports` after the budget is spent; the scope trap also covers `-browser`, `-login`, `shots` and `crawl -browser`.
- `probe` is held to rows + failed + skipped == inputs; `subs -live` to "every confirmed live name subfinder | dnsx finds is in Azhaq's list or its source is named as failed"; the docs are checked for lines that say active options need `-allow` or a scope, for "GETs only" without HEAD, and for a README benchmark label that is not the release; the OpenAPI exports of Juice Shop, VAmPI, DVGA, ginandjuice.shop and a `/blog` and `/blog/` fixture are validated by the bench's own checker; small Go tests (`bench/smoke_test.go`) hold rows that were one assertion each.
- `go run ./bench -readme` writes the README's benchmark table from the newest record. The bench no longer stops the docker apps afterwards (`-down` does), and takes reference tools from `-refbin DIR` before `bench/.work/bin`.

- A `claims` section checks every safety claim on every path a request takes, unpaced and at `-rate 10` and `-rate 2`. Each run's summary count, its ledger and an independent logging proxy (or the listeners, for TCP and UDP) must agree exactly. The paths: HTTP, Chrome, sign-in, roles, write replay, path and parameter sweeps, fuzz, ports, MCP, budgets and the kill switch.

### Docs

- `docs/MIGRATING.md` (and `azhaq docs migrating`) puts the flags of subfinder, dnsx, httpx, katana, ffuf, gau, arjun, naabu, nmap (`-sV`, `-sU`), gowitness and notify next to azhaq's, with what differs on purpose, three command lines and what azhaq adds for each.
- `azhaq docs` without a topic prints an overview: what azhaq is, six commands to start with, where to find the rest, then the list of topics.
- The README starts with what azhaq replaces and adds, links MIGRATING, and no longer carries numbers that no benchmark row measures (start-up memory, a request count for Juice Shop, per-page request counts of the parameter comparison).
- Sentences the code did not support are fixed: `-detect` says an open port costs at most 24 more connects, not 3 (help and OUTPUT.md); `-udp` says 25 ports, not about 20; `params` is not paced at 20 requests a second per host; the resume request counts and the worker overhead are no longer quoted; `probe`'s `a`, `aaaa`, `cname` and `resolvers` are listed as present when the name resolved, not always; duplicate troubleshooting entries are gone; a connector that fails ends the run with exit 3, not 1; `crawl -fs` says its default is `rdn` for a name and the origin for an address; the `ingest` summary names dnsx, nuclei and gau; the UDP and per-source timeout figures agree with the code.
- A test fails when a document names a flag its command does not have: in a command line, in a MIGRATING table, or in a sentence about a command.

## v0.9.1

Fixes from two independent reviews of v0.9.0.

### Fixed

- The request ledger and the request count now hold exactly what Chrome sent. Before, a screenshot of Juice Shop at `-rate 2` counted 51 requests, listed 36 in the ledger, and an independent proxy got 35.
  - A request that waited for the pace when the page closed was counted but never sent. It is now neither counted nor listed.
  - A request Chrome dropped and retried on a new connection was listed although it never left. A request is now listed once Chrome says it went out.
  - A WebSocket's line had only the host; it now has the handshake's path and query.

  The same run now counts 35, lists 35 and the proxy gets the same 35.

- `dirs` no longer reports an answer cut off mid-body as a hit of length 0. A server going down while it answered made five catch-all pages pass the calibration filter. A cut-off answer is now asked once more; if it is cut off again, the path is not judged and the summary says how many such paths there were. `fuzz` asks a cut-off answer once more too, then counts it as an error.
- The request ledger shows lines cut from its end. A run that ends writes a seal line, and its summary names the seal. `azhaq ledger -verify` exits 3 when lines follow the last seal: a run killed, crashed or still running, or a file whose end was removed.
- RDAP lookups are no longer in the ledger: the registry is a third-party source, like those of `subs` and `urls`.
- `run -passive` on a domain under a TLD no registry runs (`azqlab.lan`) no longer asks the archives, and ends cleanly; `subs` already skipped its sources. A name under a private suffix such as `github.io` is looked up in the sources again.

### Ports

- Port lists combine names, numbers and ranges: `-pu top,5354`, `-p top-100,8888`. A TCP list name given to `-pu`, or a UDP one to `-p`, says which to use.
- A UDP port with no known protocol is asked a DNS query first, then an empty datagram, with no extra datagrams sent. A DNS server on an odd port (5354, 8053) is now `open`, service `dns`.
- An SSH, FTP or mail port that sent no greeting gets one more connect after the scan: sshd drops greetings when many connects arrive at once. A greeting that arrives in reply to the HTTP probe is read as one.
- A web port whose answer names no product gets the page's `<title>` in a new `title` field, and its `<meta name="generator">` as product and version.

### Output

- `probe -no-follow` and `run -no-follow` ask each URL once and record the redirect. With `-web-ports 443`, a program-scoped probe stays at one request per host.
- The `subs` coverage note adds up with the names printed. It says how many names came from the history, from guesses checked in DNS or as CNAME targets, which the estimate leaves out.
- `subs` names a source that set the wall time, even without `-v`, and gives the flags that bound it or drop it.
- `subs` also says when checking guessed names in DNS took long: for example, 1,591 subdomain.center guesses for hackerone.com took 452 s at `-dns-rate 5`. The note gives the flags that pace that check or skip it.
- A run stopped by `-max-requests` says the cap holds for each run. `azhaq resume` sends up to that many more requests, or as many as its own `-max-requests` allows.
- `-o` naming a directory is a usage error that says what `-o` is for. `shots` adds that its PNG files go to `-dir`.
- An export that finds nothing says why on stderr.
- `watch` no longer notifies the first run, the baseline; it notifies changes only. `-always` sends every run, the baseline included.
- MCP: `azhaq_map` and `azhaq_plan` take `graphql`, which asks for each GraphQL endpoint's schema. `docs/MCP.md` lists what no tool starts, on purpose: writes and bodies the client chooses, wordlists, DNS brute force and UDP scans.
- Exit code 2 now says it also covers targets that all fall outside the scope given.

## v0.9.0

Two reviews of v0.8.1 ended the same way: adopt azhaq for some jobs, keep another tool for the others. This release goes after both halves:
- the jobs where reviewers kept ffuf, naabu/nmap, subfinder or gowitness;
- the work none of those tools do: deciding where to look first, noticing what a deploy added, writing the finding up, and proving what was sent.

### New

- `azhaq hunt -db FILE`: the mapped surface ranked by where to look first. Each row says why and gives the command to run next. Signals:
  - cross-role reads and writes from `roles` (`-roles FILE`);
  - exposed secrets and source maps;
  - admin, debug and internal paths;
  - backup and key files, directory listings;
  - API descriptions and GraphQL;
  - object identifiers in routes;
  - parameters that take a URL, file, command or redirect;
  - writes without credentials, file uploads, takeover candidates and what is new.

  On the five local labs, every known issue the map holds ranks in the top 20 (top 25 for DVWA).
- `watch` reports the API routes a deploy changed: a new route with its method and body fields, a method or field added, a route gone from the bundle. Each change names the script that calls the route, and notifications carry it. Two runs of an unchanged app report nothing.
- `azhaq report -dir DIR`: each finding `roles` listed, written up in Markdown or JSON, ready to submit:
  - steps to reproduce, with curl commands;
  - the owner's and the reader's answers;
  - the made-up-identifier control, and why the object is the owner's.

  `-redact` masks hosts, tokens and identifiers. A report never states what the evidence store does not hold.
- The request ledger. Every run with a workspace writes `DB.ledger.jsonl` next to it: one hash-chained line for each request or connection sent to a target (HTTP, Chrome's requests, TCP and UDP probes), with its time, target, scope rule and collector.
  - `azhaq ledger -verify` catches an edited line; `-summary` and `-csv` make it ready for a client or a blue team.
  - It matched an independent counting proxy request for request: VAmPI 41 of 41, Juice Shop 190 of 190, a path sweep 56 of 56.
- A kill switch. `-kill-file PATH` (default `DB.stop`): create the file, and within half a second nothing more is sent; exit 4, and `azhaq resume` continues once the file is gone.
- `azhaq fuzz`: ffuf's flags and counting.
  - The keyword can go in the path, query, host, headers (Host included), method or body.
  - Matchers `-mc -ms -mw -ml -mr` and filters `-fc -fs -fw -fl -fr`, auto-calibration, `-recursion`, `-e`, and clusterbomb or pitchfork over several wordlists.
  - It gave the same results as ffuf 2.3 in every comparison on the local labs. On VAmPI, common.txt took 6.6 s against ffuf's 7.3 s.
- `ports -udp` (and `run -ports-udp`): UDP inventory without root, reporting open, open|filtered or closed. It sends protocol-correct requests to 20 common UDP services. On 127.0.0.1 it agreed with `ss` on all 1,030 ports scanned.
- Open TCP ports now carry `product` and `version`, read from greetings, headers and version handshakes: OpenSSH 9.6p1, Apache httpd 2.4.25, Werkzeug, CUPS, Express, Ollama, MySQL/MariaDB, PostgreSQL, Redis, MongoDB and Elasticsearch.
- `subs` keeps a per-user history of the names it found. Later runs ask it as a source, and its names count only if they still resolve (`-no-history` to skip).
- `subs` estimates its coverage with Chao1, and gives a sampled source's population with Schnabel. A tesla.com run holds about 1,400 of the roughly 1,609 names the independent sources know.
- Every map row says how it is known: answered, described, called, linked, archived or guessed (`query -evidence`; `evidence` in exports; `x-azhaq-evidence` in OpenAPI). A GraphQL schema recovered with introspection disabled is marked partial everywhere it is shown or exported.
- `roles -har NAME=FILE` and `-burp NAME=FILE` take each account's saved browsing as the whole input. Its GETs are the pages it reached, its latest Authorization and Cookie headers its session; an anonymous role is added, and nothing is crawled without `--` run options. On VAmPI two HAR files alone gave the cross-account book reads (proved, both ways) and the debug endpoint's passwords.
- A cross-role write answered 2xx whose change no GET of the owner's object can show (VAmPI's password change) is listed as `writes another role's object: accepted; the change cannot be read back to confirm`, instead of being hidden as "changed nothing". A write is proved in the field it sets.
- The local DNS lab used by trials: `go run ./bench/labdns` serves azqlab.lan (real names, a wildcard subzone, CNAMEs to deleted cloud names) and forwards the rest.
- `dns -d DOMAIN -w FILE` brute-forces as dnsx does.
- `scripts/install.sh` installs a release after checking its sha256, and its cosign signature when cosign is present.

### Changed

- Memory: CDN and WAF ranges and the page-parsing patterns load on first use. `azhaq version` takes 16 MB (was 29). `dirs` and `params` leave technologies to `probe`: 28 MB for 200 paths (was 55).
- Fewer requests for the same map. Path checks stop once an origin has served an API description. Juice Shop takes 148 requests (was 190) with the same 70 of 77 known routes; VAmPI takes 31 (was 41).
- `subs` counts the sources asked and answered, and counts failures of off-by-default sources apart. `degraded` is set when a default source failed.
- `shots` says when the request budget left no room for a page: "the page needs about N requests". Five local apps take 4.6 s against gowitness's 34.4 s.
- The output contract (exit codes, `stopped`, `complete`, summary counts against the rows written) is tested for every case a review or hunt has found.

### Fixed

- The MCP subdomain tool is held to the server's scope. It used to ask third-party sources about any domain.
- `roles`: a request budget spent during a role's Chrome sign-in is a limit (exit 4), not an error.
- GETs that would spend a one-time token (`?token=`, `?reset_token=`), and one-word verbs such as `resetpw` and `dataerasure`, are left alone.
- `roles` lists sensitive fields the server sent masked as masked, instead of leaving them out.
- The summary says when URLs fold into templated rows ("44 map rows, 65 URLs").
- The docs no longer say active options "need a scope": the targets given are their scope.
- `dns` says how many names it asked and how many did not resolve.
- `-browser` says when Chrome found nothing the static pass had not.
- `export -format hosts` lists addresses given as targets.
- A screenshot directory that is a file is a usage error naming it.
- A `redir` parameter is recognised as a redirect target.
- A guessed name whose CNAME points at a name that no longer exists is found (`-w`, `-permute`), so its takeover check runs; with `-live` it is reported as a takeover candidate, not as a live name.
- `fuzz` stopped by the kill file, the request budget or `-maxtime` says which, and gives the command that goes on from the first input not answered (`-start N`). With `-db`, `azhaq resume -db FILE` runs it.
- `subs` asks no third-party source about a domain whose TLD has no registry (`corp.internal`, `azqlab.lan`), and says why.

## v0.8.1

### Changed

- `subs` asks subdomain.center again while its answers keep adding names. Without a key it returns a different random 500 of a domain's names per call (about 5,500 for tesla.com, about 7% of them live), so one call is a lottery: subfinder's live names that azhaq lacked on tesla.com all came from it. Six calls in a run (it allows five, then one per ~12 s) gave 42 live tesla.com hosts subfinder lacked, against 16 the other way, all of them from subfinder's own draw; checked with two resolvers (azhaq and dnsx). A key pages the whole set in one call, as before. A longer `-source-timeout` buys more rounds.
- DNS: a resolver that leaves a third of its queries unanswered is asked one turn in sixteen until it recovers. Quad9 dropped about half the queries for names under a CDN zone, each costing a two-second timeout: resolving 2,135 tesla.com names took 43 s, now 15–21 s with none failed (dnsx with the same resolvers: 24 s, 194 failed).
- `ports` does not pace this machine's loopback unless `-rate` (`-port-rate`) is given: a full scan of 127.0.0.1 took 218 s at the default 300 per second, now 3.4 s, with the same 20 open ports `ss` lists.
- Technology detection: a page that loads a library from cdnjs is no longer reported as behind Cloudflare (Wappalyzer's cdnjs → Cloudflare implication; DVNA on 127.0.0.1 was).
- Defaults at full strength, as the strongest tool for each job: parameter and path guesses are not paced (as arjun and ffuf; `-params-rate` was 20/s, `-dirs-rate` 100/s), DNS is paced only by the queries in flight (as dnsx; `-dns-rate` was 100/s per resolver), ports go at 1000/s (naabu's; was 300), 10 requests in flight per host (katana's; was 4). Set `-rate`, `-max-requests` and the per-job rates to slow a run down.
- The active options (`-ports`, `-dirs`, `-params`, `-dns-brute`, `-permute`, `-graphql`) take the targets given as their scope when no `-allow` or `-scope` names one, as the drop-in commands did; `roles -replay-writes` writes only to the `-url` hosts unless told otherwise.
- `-timeout` stopping a passive source is the run hitting its limit, not a failure: exit 4 with `azhaq resume -db FILE -timeout 0`, which asks the cut sources again (was exit 3, and resume found nothing to do).
- `subs -live` prints the live names DNS met as another name's CNAME target (tesla.com: 9 the workspace held and the output left out) and counts them in the summary; `dns` says how many names it asked and how many did not resolve.
- Benchmark: katana runs with its jsluice parser (`-jc -jsl`, its strongest static setting), and a new "bundle grep" column counts the known routes among the quoted paths in the scripts katana fetched, the by-hand baseline a reviewer measured. Juice Shop: Azhaq 70/77, katana `-jc -jsl` 1/77 (1.4 GB), bundle grep 37/77 as bare strings. The README states the reference commands.
- Benchmark: `params` runs at its defaults against arjun's on the local apps, and both at 20 requests per second on ginandjuice.shop (Azhaq alone was held to 50).
- The v0.8.0 notes said `-source-timeout` defaults to 30s; it shipped at 60s.

## v0.8.0

A raw subdomain count is a trap: most of the names a passive collector returns do not resolve (stale certificate logs, wildcard noise, numbered junk). Against a well-sourced subfinder, azhaq returns far fewer *raw* names but **more live ones** (hackerone.com: 14 live vs 12, from 42 names vs 529; tesla.com: 494 vs 480) — it was losing a comparison it actually wins, because the output did not show it. v0.8 makes the resolvable surface and its provenance visible, and fixes the reliability and speed rough edges found alongside it.

### Changed

- `subs` shows where its names came from and the live/dead split. A run prints a per-source credit line (`sources: crtname 32, rapiddns 20, anubis 15, …`), and `subs -live` reports `14 live names (42 collected, 28 did not resolve)` — so a thin-looking count is self-explaining and a raw total is read next to what it actually resolves to.
- `subs` keeps what the sources gave when a limit cuts the run. A deadline (`-timeout`) now stops waiting on slow sources a moment early and emits the names collected so far (marked `partial`/`degraded`), instead of discarding everything: `subs -all-sources -timeout 60s` returns its by-then names, never zero.
- `-source-timeout` (default 60s, v0.7.3's fixed limit) bounds each passive source apart from the run's `-timeout`, so one slow source (crt.sh) cannot starve the rest; a source past it is listed and retryable, and when others answered it is only a warning.
- `dirs` runs 40 path guesses in flight, as ffuf, so `-rate 0` matches ffuf's speed instead of running at half its threads; the default pace is still limited by `-dirs-rate`.
- `export -format openapi` marks the operations the active mapper left alone as state-changing with `x-azhaq-skipped: true` and a reason, and `export -format openapi -safe` leaves them out — so importing the description into another tool does not turn `/createdb` back into an actionable request.
- A capped run behind a sign-in prints a resume hint with the credential flags (`azhaq resume -db app.db -login-user me -login-pass …`): the session is not stored, so resume signs in again.

## v0.7.4

### Changed

- A crt.sh failure no longer makes `subs` exit 3 on its own: when the other sources returned the domain's names, a crt.sh timeout or gateway 5xx is listed (`partial`) and the exit code stays 0, like any other source. crt.sh is flaky, and a run that got its names should not fail a CI gate over it; `-fail-on-errors` still turns every source failure into exit 3.
- `-allow` and `-deny` accept a `host:port` copied from a URL's authority (`-allow 127.0.0.1:5013`): the scope is matched by host, so the port is ignored. A run whose only target was excluded by a mistyped scope already prints why; the port no longer silently leaves the target out of scope.

## v0.7.3

### Fixed

- `subs` gives a slow source the time it needs: crt.sh takes about 30 seconds for a large domain (hackerone.com, tesla.com) and the 30-second request limit cut it off before it answered, so a direct `subs -d` run reported it as a timeout and exited 3 most of the time. The limit is now 60 seconds; a source that genuinely fails or stays slow past it is still reported and still makes the exit code 3.

## v0.7.2

### New

- `-get-words exec,import` requests the URLs left alone for these words only (finer than `-all-gets`).
- `-no-paths` turns off the built-in path checks; `plan` counts them.
- `urls -json` says which source gave each URL (`source`); `run -urls-source` adds it to the url rows.
- A site with a sign-in form and no session given suggests `-login` in a `next:` line.

### Changed

- Chrome downloads nothing: a download a page starts is refused before it is saved, and listed under "left alone" (`Chrome would download it`). Before, `-browser` let the target's files land in `~/Downloads`.
- Links in `javascript:` hrefs, `on*` handlers and `data-*-url` attributes are read (DVWA's `view_source.php`, `view_help.php`).
- Routes a script builds as `this.host + "/orders"` are no longer also listed at the site's root (`/orders`); paths that are keys of an API description embedded in a script are left to the description.
- `-browser` renders pages without images, fonts, media and socket polling (half of Chrome's requests on Juice Shop); screenshots and the sign-in still load everything.
- A scanner's own test files (`acunetix_…`, `bxss.me` hosts) and random-named executables from archives never enter the map.
- `roles -replay-writes` claims a write on another role's object only when it is proven: the owner's object is read as the owner before and after, and must have changed the way the write asks (or be gone). A 2xx that changed nothing is `answered 2xx but changed nothing of the owner's`; a POST to a collection is `creates in another role's collection`; both are listed with `-all` only. Routes that only take a write (`PUT /users/v1/{username}/email`) are filled with each role's identifiers without a HAR.
- A static document (a PDF, an image) no longer tops `roles` as the same answer for a session that did not find it.
- A name is called dead only when a second resolver, of another operator, agrees.
- An origin that leaves 5 requests in a row unanswered is stopped for the run: what was left for it is `capped`, listed under "left alone" with the reason, and `azhaq resume` retries it (exit 4).
- Work is ordered by value: front pages and API paths first, other pages next, archived URLs last; archived static files (images behind query strings, media hosts) are listed and never requested.
- A directory named after a verb (`/vulnerabilities/exec/`, `/admin/user/add/`) is a section with a form, and is requested; `/exec`, `/import_paste` and a directory under an API path (`/api/jobs/run/`) are still left alone.

### Fixed

- An answer of 401 or 403 is never a catch-all: a route that exists but is gated is kept and marked `auth`/`forbidden`, not dismissed as the page an unknown path gets, and its coverage no longer flips between `visited` and `catchall` from one run to the next (which made `diff` and `watch` report phantom changes).
- `roles` whose replay was cut short by `-replay-max` reports it: exit 4, `complete:false`, and a `stopped:` line, instead of a clean exit 0 that hid an access-control comparison left unfinished.
- A path in a directory past the 24 whose unknown-path answer is asked is compared with the nearest directory above it, not the site's root: Juice Shop's `/rest/…` error page for unknown paths is no longer taken for a route.
- `params -rate 0` (`-params-rate 0`) sends without a pace, as arjun does: five lab pages and 6,453 names in 0.9 s; 0 used to mean the default 20 a second.
- MCP tools take a single string where a list of strings is expected.
- The release archives carry the recipes, concepts and troubleshooting pages and the benchmark's README.

## v0.7.1

### Fixed

- Chrome keeps the scope it started with; a later reset of the run's settings raced with the requests it was still deciding.
- The run's resolver is swapped whole: a request a finished run left behind (a source past its deadline) raced the next run's reset.
- `golang.org/x/net` v0.62.0 (GO-2026-6866, GO-2026-6860 in its HTML parser).

## v0.7.0

### Changed

- Chrome is held to the scope: every request a page, frame or worker makes is intercepted, and one to a host outside the scope (without one, outside the site) is refused before it leaves, WebSockets included; refused URLs are listed as skips (`outside the scope (Chrome)`), and Chrome's requests count against `-max-requests`. A sign-in that goes to an identity provider outside the scope says so (`add it with -allow`). This covers `-browser`, `-login`, `roles -role-login` and `shots`. Windows a page opens are closed, Chrome's requests keep to `-rate`, WebRTC sends nothing past the guard, and the local relay Chrome connects through serves Chrome alone.
- `azhaq mcp` does not start without `-allow` or `-scope`, unless `-unlocked` says so.
- `params` checks every signal against a control of random names and values: a page that echoes its query string (Juice Shop's error page) no longer reports every name in the wordlist; a page that answers names it does not read is noted and not searched.
- `roles` claims "reads another role's object" only for an identifier of that kind of object (Juice Shop's `bid` is a basket's, not a basket item's), lets the object's own answer decide (an owner or reference field that names another role clears the claim), and says why in `owner_by`.
- A crt.sh failure is never partial: it makes the exit code 3.
- A query value that switches something (`?phpids=on`, `=off`, `=enable`, …) is left alone like a state-changing name.
- An `http://` URL of a site the run was given as `https://` (from an archive, a link) is mapped as https when the http front page redirects there or serves the same page: the budget is not spent twice.
- A link's query names belong to the link's row, not to the page that holds it.
- Links and forms honour `<base href>`; an export never lists a URL left alone as state-changing as an operation.

### New

- `roles` results you can trust and replay: each cross read says how sure it is (`proved`, `likely`, `guess`) and why (`evidence`); a made-up identifier of the same shape is asked as a control, and a route that answers it like a real object is `answers any identifier`; access that works both ways is said; each session is checked on a canary during the replay and renewed (`-role-cmd`, `-role-login`), and what it answered while possibly dead is `session_suspect`; the site's `200 Access denied` page is learned as a refusal (or given with `-refusal`); `azhaq roles show -dir DIR URL` prints the kept answers side by side, a field-level diff and a curl per role with its session as a shell variable.
- Scripts on other hosts the scope allows (a CDN, `api.example.com`) are read, and the routes they call there are mapped on their own host, with the script that names them; without a scope, hosts of the same site.
- The views of an app's router (Angular, React Router, Vue Router): rows of kind `client-route` (`http://app/#/administration`), with the `guard` that protects a view (`canActivate`); never requested.
- Build manifests: Next.js `_buildManifest.js` and `_ssgManifest.js` (`/admin/users/[userId]` as `/admin/users/{userId}`), Create React App, Vite, Angular service worker and Nuxt.
- Source maps without a comment: the `SourceMap` header, or `<script>.map` guessed (at most 10 per origin, kept only when it is a source map).
- WebSocket endpoints (`new WebSocket`, socket.io) as rows of kind `websocket`, never requested as pages.
- Chrome is GET-only by default: a page's own POST, PUT, PATCH, DELETE and beacons are refused before they leave, mapped as the route's operation (`source: browser`) and listed as left alone; `-browser-writes` lets them go.
- API descriptions are looked for under each API base a run's routes reveal (`/identity/api/v2/openapi.json`, springdoc's `v3/api-docs` and `swagger-config`, springfox's `swagger-resources`), not only at the root: up to 8 bases per origin, 10 requests each.
- Map rows name the parameters worth trying first (`watch`: `returnUrl (redirect)`, `file (file)`, `cmd (command)`, `isAdmin (debug)`, …).
- Subdomain takeover candidates in the summary of `subs -live`, `dns`, `probe` and `run`: a CNAME to a name on Azure, Elastic Beanstalk or Fly.io that does not resolve, a CNAME to a domain nobody registered, or a hosting service's page for a name nobody claimed (GitHub Pages, S3, Heroku, Shopify, …), each with its evidence.
- GraphQL with introspection turned off: the root fields, their types and required arguments, read from the server's validation errors (`"recovered":"suggestions"`); no document asked can pass validation, so nothing runs. Endpoints that run queries sent with GET are marked `get_queries`.
- Docs: `azhaq docs recipes`, `concepts` and `troubleshooting`.
- `roles -replay-writes post,put,patch[,delete]` asks each role's writes with every other role's session: its own from a HAR (`-har alice=alice.har`), and the PUT and PATCH (an empty object, the owner's first; a server that replaces on PUT may clear the owner's own object) and DELETE its routes take on its objects; `[bob writes alice's object]` on Juice Shop's basket items. Opt-in, inside the scope you name; `-dry-writes` lists them without sending.
- `run -stream` prints the names, URLs, answers and open ports as they are found, before the ranked map.
- `dirs` prints and keeps each hit as it is found, so a stopped run keeps them; a drop-in run given `-db` resumes with `azhaq resume` (the workspace keeps its target list).
- Forms with an empty or `#` action submit to their page; forms carry their encoding and file inputs, and `export -format openapi` holds every form (GET forms as query parameters, POST forms as urlencoded or multipart bodies) and the pages found with a query string.
- The summary suggests `-graphql` when a GraphQL endpoint was found and not introspected.

### Fixed

- `ingest` skips and counts the lines it cannot read instead of refusing the file; katana's request-only records (headless) are read.
- Apache and nginx directory-listing sort links (`?C=N;O=D`) are no separate URLs.
- An OpenAPI description's state-changing GET (`/createdb`) is `skipped` with its word and listed as left alone, like a link's.
- Docs: the port scan's one `HEAD /` to a silent port; the drop-ins' targets are their scope; workers repeat what they share.

## v0.6.3

### Changed

- `roles` catches every signed-in session dead at once (tokens copied together expire together): when no signed-in role reads anything the anonymous role is refused, each is judged alone. It exited 0 with the access-control rows silently gone. The note quotes what the site said when the role asks again (`the site said "Signature expired. Please log in again."`).
- A JSON Web Token a role carries is read for its `exp` before anything is sent: an expired one is said at once, and the run's end says whether the session died or the site still took it (`check that it verifies token expiry`).
- A name answered SERVFAIL on every attempt, by two resolvers or more, on two passes, is dead (`result` `servfail`), not a failure: one lame delegation among 1,500 names made `subs -live` exit 3.
- MCP arguments are checked against the schema `tools/list` publishes: a wrong type, a missing field or a value outside an enum is refused with -32602, naming the argument, what it takes and what was given (`roles[0] … must be an object …, not the string "anon"`). Tool descriptions and schemas agree.
- MCP `azhaq_export` pages by unit (OpenAPI paths with the components they use, GraphQL types, SDL definitions, Burp scope entries, HTML rows, GraphML nodes, lines), so each page parses on its own; `offset` counts units.
- A route found only in scripts, by a call whose method is unknown or not GET, is `hint` when a GET answers 404, not `gone`.
- `azhaq plan` counts the queries to third-party sources (the subdomain sources, archives, RDAP, keyed engines) and bounds the requests to the targets (about 34 per web service before its links, and the cap that applies), instead of claiming to print exactly what a run sends.

### New

- `roles -role-cmd 'alice=./token.sh alice'`: a role whose headers a command prints, run before its run and again before the replay, for tokens that live minutes.
- Where each route was found: `found_in` names the script, `line:column` and the call as written (`main.js:6472:88  this.http.post(…/rest/2fa/verify…)`), in `show`, `query -json` and `run -json`.
- A method is followed through one wrapper function: `logQuery('/logger')` with `logQuery(url) { fetch(url, {method: "post"}) }` gives `POST /logger`.
- Markdown links a page's scripts render (DVNA's lessons) are read as links.
- The summary suggests `-browser` when a target page leaves its links to its scripts and the map is thin.
- `ports` asks a port that neither accepted nor refused a connect once more (when few did), waits for the greeting of a service that speaks first (a loaded sshd), and counts silent ports in `filtered` (`filtered_ports` lists up to 64) with a summary note.

### Fixed

- `ingest` of httpx, katana and ffuf output feeds `export -format targets`, `burp`, `html` and `openapi` like a run's own rows (`targets` printed nothing after an httpx ingest). katana's POST requests and forms are routes and forms; ffuf's `-json` lines are read.
- `query -fields body` holds every operation's body fields, those from an OpenAPI description too.
- JavaScript string noise left the map: `/pQ`, `/SQ`, `/juice-shop/juice-shop`, `..` paths; a version prefix alone (`/v3`) stays only when something answers there.
- `help dirs` named a `run` flag (`-dirs-threads`) for `-rate 0`; the README's roles section says where `-dir` keeps each role's database.

## v0.6.2

### Changed

- Without a scope, a redirect is followed only within the site (the same registrable domain or address). A redirect to a third party is recorded with its `Location`; its page is never reported as the target's (`probe` reported a CDN's title and technologies for a host that redirected there).
- A third-party source that fails while other sources answered for the same domain is listed with `"partial": true` and no longer makes the exit code 3; `-fail-on-errors` (now also on `subs` and `urls`) counts it.
- subdomain.center is back in the default sources, behind a check: a name only it gave is kept when it resolves, not to a wildcard. rapiddns, thc and hudsonrock join the default keyless sources.
- `query` lists every name as its own row (the map still folds names nobody resolved).
- `scope` prints text; `-json` gives the object.
- MCP: `azhaq_query` returns compact rows by default; `limit` is capped at 1,000; unknown arguments are refused (-32602); export returns its content (16 KB per call, `offset` for more) and names files right (`.html`, not `.html.html`).

### New

- MCP `azhaq_resume`: continues a workspace's run stopped by the budget, a timeout or a cancel. Summaries point at it instead of a command line.
- `ports` names services that wait to be asked: one `HEAD / HTTP/1.0` on the open connection (`http`, with the `Server` header as banner), else a TLS handshake (`tls`, `https`, and the certificate's `subject_cn` and `subject_an`). `run -ports` hands HTTP and HTTPS ports on with the right scheme. A name's IPv6 addresses that cannot be reached are said in the summary.
- `watch` and `diff` see a JSON listing grow or shrink (`/users/v1: [200] 5 items → [200] 6 items`).
- `roles` finds each role's own objects without `-id`: it learns who each role is (JWT claims, its `/me`-like answer, what a Chrome sign-in left in storage and the login's answer) and which list items are whose (an `owner`, `user`, `userId`, `email` … field), then asks the other roles for them: `[u1 reads u2's object]` on VAmPI's books and Juice Shop's baskets and users.
- `roles` says when a role's session looks dead (refused wherever a session matters) and exits 3.

### Fixed

- `roles`: a redirect to a login page is a refusal (cookie-session apps were all `status differs`); URLs found by `-paths` are compared with their real bodies (they were 0 bytes, so a users API with password hashes was missed); a flag only one role gets in list items is not a field difference; the summary counts listed rows apart from the others.
- `probe` dropped a host whose front page another target redirected to (tesla.com → www.tesla.com): it was answered from the redirect, and reported for neither. Every target now ends as a row, a failure or a skip; one that has none is listed as failed.
- `dirs` reported 1,048,576 as the length of a larger body; it reports the whole body's length, as ffuf.
- `ports` never asks a raw printing port (9100–9107) anything: it would print the request. A second name on the same address has its web and TLS ports asked again under its own name (Host header, SNI). A TLS port is handed on to the HTTP collector.
- MCP: arguments out of range are taken as their default (a huge `offset` ended the server); a failing call ends that call, not the server; `azhaq_roles` holds to the server's budget; `azhaq_resume` refuses a run started with options no tool of the server starts (`-all-gets`, `-dirs`, …).
- `roles` prints redirect targets without their query, fragment or path parameters (they can carry a role's credentials), never takes a session's id for a user's, and calls a session dead only where the anonymous visitor was asked to sign in (401, 403, a sign-in page).
- `diff -db` on a workspace with one run says so instead of printing nothing.
- MCP: no response is sent for a cancelled request; progress notifications start after a second; error texts no longer carry command-line hints; temporary target lists are removed.
- "tasks left" in a stopped run's summary is "tasks known and not done": the count can grow as a resume finds more.

## v0.6.1

### Changed

- `azhaq resume` no longer asks again what the stopped run asked: a run keeps its answers (and its path guesses) in the workspace until it is complete. Juice Shop capped at 50 requests and resumed until done: 211 requests in all, against 982 before and 205 for one run.
- `probe -json`: `status_code` is the first answer, as httpx prints it (a 302 stays 302); `final_status_code` and `final_url` say where an in-scope redirect ended.
- `-scope` given with targets of your own filters them; it adds the program's targets only when you give none.
- `query` prints every row that matches unless `-limit` is given.
- `diff` counts as removed only what answered before; names and URLs that were only heard of and not heard of again are `not_seen_again`, with the sources that failed.
- Names under a domain you gave are `live`, not `sibling`.
- A route scripts only call with POST or PUT is a `hint` when a GET answers 404 or 405, not `gone`.
- A query value that names a page (`index.jsp?content=about.htm`) is not folded into a template; `-per-template N` sets how many URLs of one template are requested.
- MCP results are sent once, as compact JSON (no `structuredContent` copy).
- subdomain.center is out of the default sources: it answers 500 random names per call.
- Catch-all and calibration paths are random names that do not name the tool.

### New

- `subs -w WORDLIST` and `subs -permute`: DNS brute force and permutations of the names found.
- `ports` scans IPv6 addresses too where they are reachable, and takes `-allow`, `-scope`, `-deny` and `-max-requests`; each connect counts against the request budget. `dirs` and `params` take `-allow` and `-all-gets`.
- `roles`: a cross-tenant test. Each role's own objects (an identifier only its answers held, or one given with `-id ROLE:NAME=VALUE`) are asked with every other role: `bob reads alice's object`. Answers are compared by nested JSON fields; sensitive fields (passwords, secrets, keys, card numbers, a token several sessions share) are named, and `anyone reads sensitive fields` is listed by default. New verdicts: `only one role reads it`, `roles read the same sensitive fields`. Rows carry `owner`, `readers`, `sensitive`.
- `query -failed`: every failed target, the list to retry; summaries name up to 100 targets per failure.
- `-dirs-rate 0` (and `dirs -rate 0`): no pace but the threads, as ffuf.
- `show HOSTNAME` lists the name's web services and the error of one that failed.
- `export -format graphql` (introspection JSON) and `-format sdl`; `-graphql` keeps the whole schema and the map lists each query, mutation and subscription with its arguments; OpenAPI exports carry the GraphQL endpoint as one POST with `x-azhaq-graphql`.
- `export -format burp` writes the run's scope as resolved when it started, excludes included.
- Script calls inline in a page with a page-relative path (`xhr.open("GET", "util/status.jsp?host=" + h)`) are read.

### Fixed

- With a session, `dirs` and `params` no longer send words that read like an action (`delete`, `reset-db`, `logout`); they are listed as skipped. Summaries no longer list as skipped a URL a guess requested.
- URLs carrying a scanner's payload kept by an archive (`/etc/passwd`, `;curl …oast.live`, `<script>`, SQL) never enter the map.
- OpenAPI exports are valid: operationIds are unique, every path parameter is declared, same-shape templates are one path.
- MCP port scans count against the server's request budget and follow its `-rate`.
- `roles`: a 4xx, or an error answered with 200, is a refusal (an owner-only object was `signed-in only`). With `-json`, stderr holds the summary only.
- `watch` exits with its run's code.
- With `-json`, every line on stderr is JSON: failures and limits are in the summary, and an error is a summary with `error` and `exit`.
- A name behind a CDN is scanned on its web ports only on every address, IPv6 included (CloudFront's IPv6 ranges read as plain AWS).
- A GraphQL server that refuses the full introspection query for any reason but having introspection off is asked for the names.
- `plan` and options refused as a usage error leave no database file behind.
- `show URL -json` (flags after the argument) works for every command.
- Hosts on a provider's shared domain (an S3 bucket, `*.herokuapp.com`) are not enumerated or looked up in RDAP as if they were the tenant's domain.

## v0.6.0

Every line Azhaq prints can now be trusted by whatever reads it, a person, a script or an assistant.

### Breaking changes

- `run -json` prints the map as JSON lines on stdout; the summary is one JSON object on **stderr** (`"type":"summary"`). `run` no longer prints `db …`, the stats line and a JSON summary on stdout.
- Exit codes: 0 complete, 1 error, 2 usage, 3 finished with failures, 4 stopped by a limit. `-fail-on-errors` and `-fail-on-capped` now only widen what counts (fan-out failures, depth caps).
- `probe -json` uses httpx's meanings: `host` is the name (it was the address), `host_ip` the address, `a`/`aaaa` the addresses the name resolved to, plus `port`, `scheme`, `path`, `input` as given. Empty fields are left out. The favicon is hashed only with `-favicon`, and probe sends one request per service (no catch-all check).
- Requests to targets carry a current browser's User-Agent instead of `azhaq/VERSION` (`-header 'User-Agent: …'` replaces it).
- Found URLs whose names say a GET would change something (`logout`, `delete`, `save`, `reset`, `create`, …) are no longer requested (`-all-gets` restores it). `logout` left the built-in paths.
- `roles -jsonl` rows carry `answers`, `verdict`, `found_by` and `template`; which rows are listed follows the verdicts (`-all` lists every endpoint).
- Default subdomain sources: crt.sh is read from `/json` natively; riddler, recon.cloud, sub.md, threatminer and certificatedetails.com are out of the default set, reconeer needs a key.
- Names nobody resolved are `unresolved`, not `live`.

### New

- `azhaq help COMMAND`, `help -json` (every command and flag), `--version`, `azhaq docs` (offline documentation).
- A summary on every command: failures (retryable or not), unreachable targets, skipped targets and requests with the reason, the limit that stopped the work, the command that resumes it. `-timeout` everywhere.
- Scope, pace and budget flags on every command that sends requests; targets outside the scope are listed, never requested.
- `azhaq plan`: everything a run would take, skip, run and send, without sending anything.
- Scripts: the requests they make (method, query names, body fields) worked out from literals, template literals and variables.
- API descriptions: per-operation parameters by location, body fields, security; the document kept; parameterless GETs asked; Swagger UI pages that build their document's URL at run time.
- `export -format openapi` keeps the target's own description and adds what scripts call and forms send. New `-format names`.
- `roles`: an access matrix; every endpoint asked with every session, path parameters filled from identifiers in the answers, answers compared by status, size, body and JSON fields.
- `azhaq query` and `azhaq show`.
- `azhaq ingest` reads subfinder, dnsx, httpx, katana, naabu, nuclei, gau and ffuf output and Azhaq's own export.
- `azhaq mcp`: an MCP server with the scope and budget locked at start.
- `watch` reports removed URLs and pages that answer differently, and ignores query values that change on every request.
- `subs -db` keeps every name; `subs -json` gives each name's sources.
- `-browser` reaches the pages of hash-routed apps and carries the login's sessionStorage.
- HTTP connects to the addresses the run resolved, IPv6 first where routable.
- Release checksums are signed with sigstore.

### Fixed

- A failed request is `error`, not `visited`; failures and refusals are never silent.
- The catch-all check compares JSON by fields and size.
- Error pages are not crawled for links; junk URLs (`NaN`, cut-off archive links, scanner payloads) stay out.
- Free-text scope entries are one skipped entry; registrars are not owners; parser tables are not secrets.
