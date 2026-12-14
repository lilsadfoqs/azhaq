# What azhaq prints

Every command follows the same contract, so a script or an assistant can read any of them the same way. `azhaq help -json` lists every command and flag with its type and default; what `azhaq help` and `-h` leave out carries `"hidden": true` and a `"why"` (`compat:TOOL`, `alias`, `accepted`, `rare`, or the reason a command is left out of the list). Each command's own fields are on its page: the command table in the [README](../README.md) links them, and `azhaq docs COMMAND` prints one.

## stdout and stderr

- **stdout** carries results only: one per line, or one JSON object per line with `-json`.
- **stderr** carries progress, failures as they happen (the first three of each kind) and a **summary** at the end.
- With `-json`, every stderr line is JSON, and the summary is one object with `"type":"summary"`.
- With `-silent`, the summary is printed only when something failed or was cut short. A source or archive that failed counts, whatever the exit code is.
- The **exit code** says whether the work is complete: see [Exit codes](#exit-codes).

With `-json`, the drop-in commands use the field names of the tool they stand in for, so existing `jq` filters keep working.

### When results are printed

- `probe`, `dns`, `ports`, `dirs`, `fuzz`, `params` and `shots` print each result as it is found. `ports` over a range prints each open port when its address finds it, not when the range ends.
- `subs` without `-live` prints a domain's names when its sources have answered.
- `subs` with `-live` prints them when the run ends. A name is live only once DNS has answered for the whole run.

### Takeover lines with -silent

A takeover candidate is reported, not left as a note. `-silent` prints one line for each on stderr, and stdout stays one result per line:

```
[takeover] shop.example.org -> gone.azurewebsites.net (Azure, dangling, candidate)
```

### Progress lines

A command that is still working after 10 seconds says so every 10 seconds. A run paced at a request a second is then not taken for a hung one.

```
azhaq: 1m30s, 62 requests sent (1/s), 38 tasks left; -max-requests 80 ends it in about 18 s
```

- `requests` counts what has left: a request counted and still waiting for the pace, or that Chrome did not send after all, is not in it, and the number never goes down. The pace is that of the last interval.
- The tasks are those known so far.
- A port scan covers a range in one task, so `tasks_done` stays at 0 while its addresses finish. When the run has port work, the line adds the addresses done and those left of the tasks known (`1 task left, 64 of 256 addresses done`; `addresses_done` and `addresses_left` with `-json`). `addresses_left` is left out while a task names addresses the run does not know yet (a name, or a range larger than a /24 before it is split into blocks).
- `ends_by` names the limit the run meets first, at the pace of the last interval: `-max-requests`, `-max-names` (when you gave it: the guesses `-dns-brute` and `-permute` ask), `-max-time` or `-timeout`, each as the flag you gave and its value, and the summary's `stopped` names the same one. Once `-max-names` holds guesses back the line says so (`-max-names 50 is reached: the guesses past it are not asked`) and `ends_in_seconds` is 0. A line printed after the time bound has passed names no limit.
- Once the run has stored its first listener row (a product it named on a `host:port`), the line adds `; azhaq hunt -db PATH for the rows so far` (`hunt` in the object with `-json`), on every line from then on: [`hunt`](commands/hunt.md#a-workspace-whose-run-is-still-going) reads the rows stored so far, while the run goes. It is left out when the run's workspace is temporary (nothing to read after the command ends), and it is read from the workspace every few seconds, so it can come a few seconds after the row was stored.
- With `-json`, the line is an object:

```json
{"type":"progress","seconds":90,"requests":62,"requests_per_second":1,"tasks_done":70,"tasks_left":38,"ends_by":"-max-requests 80","ends_in_seconds":18}
```

A run paced slowly says so as it starts: `-rate 1 paces requests to 1/s: the cap of 80 requests …`. `-quiet` and `-silent` print neither line. A run that ends within 10 seconds prints no progress line. Nothing of this goes to stdout.

## Exit codes

This table is the one place that says what `complete`, `degraded`, `sources_complete` and the exit codes 0 to 4 mean, when each is true or given, and what to do. The README, `help`, the start page, the troubleshooting page and the command pages link here.

| Code or field | True, or given, when | What to do |
| --- | --- | --- |
| `complete` | True when `exit` is 0 and false for every other code: the two agree, a `urls` archive that failed after giving URLs included (the results are short, so it exits 3: see [Exit 3](#exit-3)). A run that did its job and names its failures is complete; a run a limit stopped, or whose job failed, is not. | Read `exit` for the reason. `complete` is not "nothing failed" (that is `failures`) and not "every source answered" (that is `sources_complete`). |
| `degraded` | `subs` only: true when a source of the default set failed (`sources failed` is above 0), so the names may be incomplete; absent when none did. A source that ran only because of `-all-sources` does not set it. It does not decide the exit code: that is 0 while a source answered for each domain, and 3 when none did for a domain of a run given one, or with `-strict-exit`. See [subs](commands/subs.md#degraded). | `degraded_by` names each failed source, why and for how many domains, and the text summary opens with `DEGRADED:`. The names the other sources gave stand. |
| `sources_complete` | `subs`, `urls` and `run`: false when a source the run asked failed (one cut by `-source-timeout` included) or was still running when the run stopped; true when every source answered. A source that was not asked (off by default without `-all-sources`, or no key) does not count. It is absent when no source was asked. `complete` stays true for a run that did its job, whatever this says. | A script that needs every source reads this field, not `complete`. `sources` and `failed` say which source failed. |
| exit 0 (complete) | Nothing failed, or the run did its job and its summary names every failure (`failures` counts them). An open port that closes or resets at once on `run`'s HTTP request, and was not named HTTP, is an answer (not a web service), not a failure. | Use the results. Read `failures` and `failed` when it is above 0. |
| exit 1 (error) | The command could not do its job, or its summary disagreed with its rows (an internal error). | Read the message. |
| exit 2 (usage) | Bad flags or input. Nothing was sent. | `azhaq help COMMAND`. For a scope refusal, check the target, `-allow` or `-scope`. |
| exit 3 (failed or incomplete) | The run's own job failed or is incomplete: nothing it was given answered, every source of one kind failed, a failure names no target, or a note says the results are short or misleading. With `-strict-exit`, any failure. See [Exit 3](#exit-3). | The summary lists each failure, whether it is worth retrying, and its targets. |
| exit 4 (stopped) | Stopped with work left, by a limit, the kill file or a signal. | `azhaq resume -db FILE` continues where it stopped. With a kill file, remove it first. |

`watch` and `ledger` add their own rules: see [watch](commands/watch.md#summary-and-exit-codes) and [ledger](commands/ledger.md#summary-and-exit-codes). The last summary on stderr is the command's outcome: a `watch` that sent notifications ends with a `notify` summary that carries the run's `complete`, `exit`, `stopped` and `requests`, so a script that reads the last summary line gets the exit code of the process.

### Exit 1

- The command could not do its job: a database it cannot open, or Chrome missing for `-browser`.
- The summary disagrees with the rows it summarises or with the ledger. The message and the summary's `error` say which number: `internal error: the summary disagrees with the rows and the ledger it summarises (results, against the rows emitted: the summary says 5, the rows say 4)`. The summary has `complete: false`. This is a bug in azhaq: the rows already printed are as they were, and the numbers beside them are not to be relied on. See [what is checked](#what-the-summary-is-checked-against).

### Exit 2

- The targets are all outside the scope given: `every target is outside the scope (2 left out): 127.0.0.2, 127.0.0.3`. The message names them. A range that no allow rule touches counts. `ports` and `dns` say it too. For `ports`, a host that `-allow` names only with other ports (`-allow HOST:PORT`) is outside for every port asked.
- A header names a host (`Host`, `X-Forwarded-Host`, `X-Host`, `X-Original-Host`) outside a scope rule. For example `-H 'Host: secret.lab'` with `-deny secret.lab`, or a request file's or import's header whose host is not a target. See [Hosts named in headers](CONCEPTS.md#hosts-named-in-headers).
- A flag that takes a value is followed by another flag of the command: `-screenshots -max-requests 50` would take `-max-requests` for the directory. Give the value, or join the flag and a value that starts with a dash with an equals sign.
- Chrome would start without its sandbox, because the system gives it none (a container, AppArmor, no user namespaces), and `-chrome-no-sandbox` was not given. The message names the flag. This holds for every command that starts Chrome: `shots`, `crawl` and `run` with `-browser` or `-screenshots`, a sign-in with `-login`, `roles` with `-role-login` (tried before the first request), and the tools of `azhaq mcp`.
- Nothing was sent.

### Exit 3

One rule decides it, for every command, in one place of the code: the step that writes the summary. A run **did its job** when at least one target it was given answered and each failure is named in the summary (`failed`, `unreachable`, or a row without an answer): it exits 0 with `complete: true`, and `failures` says how many failed. A run **failed** (exit 3, `complete: false`) when any of these holds:

1. **Nothing it was given answered.** Every target the command can count failed: a `probe` of two dead hosts, a `run` whose only URL refused, `subs` for a domain no source answered, a `dns` run in which no resolver answered any name, a `fuzz` run in which every request failed.
   Likewise when every source of one kind failed: every archive for `urls`, every passive source for `subs`, and for `run` either kind. The results are then short, and `sources_complete` is false. When some sources of the kind answered the exit stays 0, `sources_complete` is false and `failed` names the others.
2. **A failure is the run's own.** It names no target: a signed-in run that lost its session (`azhaq-session`), a report that could not be written. Or it is a bug (`panic:`), or the failure of the `-exec` connector you gave.
3. **A note says the results are short or misleading.** Names cut at `-max-names`, names `-live` could not check or got no answer for, a role whose session is dead, a picture short of its page (its own assets did not load; a page drawn without assets of hosts outside the scope is noted and exits 0), a `fuzz` run that stopped on a target that stopped answering, a calibration that filtered nothing, wildcard answers among a sweep's paths, a path sweep the run listed that left no record with no `stopped` to explain it, a `urls` archive that failed after giving URLs (`partial_sources`). A count in a note cannot name each one, so these are not "done with failures".
4. **The command was given nothing it can count.** An address list, a range or a file of ports has no answer to tell from a failure, so any failure exits 3 (`ports`, `asn`, `notify`, `watch`, `roles`, and `run` with only addresses, ranges or an organisation; `gallery` and `ledger` have rules of their own).

What a command counts as a target it was given, and so as a failed one:

| Command | A target is | It failed when |
| --- | --- | --- |
| `probe` | each input row (a port or a path of an input is a row of its own) | the row has no answer (a refused connection, a timeout, a name that does not resolve): `failures` counts these rows. A row your own `-deny-path` holds back is a skip: no row, named under `skipped` with the rule, and the run exits as `run` does |
| `run`, `crawl`, `dirs`, `shots`, `urls`, `params` | each URL and each domain given | the URL is `unreachable` (every request failed), or no third-party source answered for the domain. A page it found that fails is a failure, not a target |
| `subs` | each domain | no source answered for it |
| `dns` | each name asked and finished | no resolver answered (with `-axfr`, no server transferred the zone) |
| `fuzz` | each input asked | its request failed after one retry (the `failed` entries name the class of error: see [fuzz](commands/fuzz.md)) |

`failures` is the sum of `count` over `failed`, plus each `unreachable` target no entry of `failed` names (`probe` counts its rows without an answer). It is in every summary, `0` when nothing failed, under both behaviours.

`-strict-exit` restores the rule before 0.15 for one release: any failure exits 3, a target among many included. `-fail-on-errors` is the same flag. Without it the exit code is the rule above, and a script that must alarm on any failure reads `failures` or passes `-strict-exit`. The summary says which part of the rule it met on its last line. A run that exits 3 only because of the flag says so in a note. `partial` and `fanout` failures are failures of a target like any other: they are counted and listed, and do not alone make a run fail. See [Failures](CONCEPTS.md#failures-fan-out-partial-and-degraded).

An [internal error](#exit-1) comes before this rule: a summary that disagrees with its rows exits 1, whatever the outcome of the run was, and is never a run that did its job. `failures` counts what failed in the work and `error` says the summary itself is wrong; they are different fields, and a run can have either, both or neither.

### Exit 4

- A limit stopped the run: `-max-requests`, `-timeout`, `-daily-requests`, `-max-items` or `-max-names`. A signed-in run that lost its session (see [Sessions](CONCEPTS.md#sessions)) exits 3 even then: the lost session is the failure. The `stopped` text names it with its flag. What `-depth` leaves unasked is a note, not a stop: the URLs and names found past it are counted there, and `azhaq resume -depth N` asks them. The URLs counted are those found past `-depth` whose rows `query -coverage capped` lists (a URL a `-dirs` sweep asked is `visited`, and not counted, here or in the work left for `azhaq resume`): the note prints the scheduler's own count, and a URL a budget such as `-max-items` left unasked is `capped` in the map too, but the note does not count it, and a stop by `-max-items` is not blamed on `-depth`. Scripts a page holds beyond `-max-scripts` (256), and the routes, source maps and manifests beyond the limits that scale with it, are left the same way: a note names how many, the run is complete with exit 0, and `-fail-on-capped` makes it exit 4 with the limit and what it left in `stopped`; they are not resumed, a larger `-max-scripts` reads them ([run](commands/run.md#what-one-pages-scripts-are-read-up-to)). The note is made only when a larger `-depth` has something to ask: a `dirs` run has none (its `-depth` is the sweep's own, and the paths it found are rows it asked), and a run that has finished its tasks says nothing about work it cannot do. Under `-probe`, which fixes `-depth`, the note names the URLs and offers no resume.
- The kill file stopped it: `-kill-file`, default `DB.stop`. See [the kill file](CONCEPTS.md#the-kill-file).
- A signal stopped it: Ctrl-C, `kill` or SIGHUP. All three stop a command the same way, with its summary printed and its ledger sealed.
- `gallery`, `mcp` and `watch -every` are servers, and a signal is how they end: they exit 0, and `watch` only when the signal does not cut a cycle: one that cuts its run or its notification exits 4 ([gallery](commands/gallery.md#summary-and-exit-codes), [mcp](commands/mcp.md#summary-and-exit-codes), [watch](commands/watch.md#summary-and-exit-codes)). `mcp` first interrupts the commands in flight, which seal their ledgers.
- Work is left. `azhaq resume -db FILE` continues. See [Workspaces, runs and resuming](CONCEPTS.md#workspaces-runs-and-resuming).

## The summary

```json
{"type":"summary","command":"run","version":"0.10.0","complete":false,"exit":4,
 "results":148,"stored":160,"folded":12,"counts":{"pages":84,"api":33,"auth":12,"scripts":14,"hostnames":9,"ports":8},"seconds":7.4,"requests":195,
 "db":"app.db","run_id":"…",
 "unreachable":["http://testphp.vulnweb.com/"],
 "failed":[{"collector":"azhaq-http","error":"timeout","retryable":true,"count":34,
            "targets":["http://testphp.vulnweb.com/login.php","…"]}],
 "skipped":[{"target":"engage.tesla.com","reason":"outside the scope"}],
 "stopped":"the request budget of 500 is spent, 41 tasks known and not done (the cap holds for each run: azhaq resume sends up to 500 more, or as many as its -max-requests says, 0 for no cap)","resume":"azhaq resume -db app.db",
 "notes":["…"],"next":["azhaq query -db app.db -type Hostname"]}
```

| Field | Meaning |
| --- | --- |
| `type`, `command`, `version`, `seconds` | Always `summary`, the command, azhaq's version, and the run time in seconds. |
| `complete`, `exit` | Defined in [the table](#exit-codes). |
| `sources_complete` | Defined in [the table](#exit-codes). |
| `failures` | Always present: how many failures the run has, 0 when none. The sum of `count` over `failed`, plus the `unreachable` targets no entry of `failed` names (`probe`: its rows without an answer). It is there under `-strict-exit` too. |
| `repeatable` | Present when above 0: how many of the `failures` came the same way again (the `count` of each `failed` entry with `"repeatable":true`, a read cut at the same length twice). Not retryable: see [failed](#failed). |
| `results` | What the command printed on stdout: names, web services, map rows. |
| `counts` | A breakdown of the results, per command. For `run` the counts are disjoint and cover every stored map row: see [run's counts](#run-counts). |
| `stored` | `run`: the map rows the database holds. The counts add up to it. `crawl`: the URL rows of the crawl's scope, which the `from_*` counts add up to. `query`: the stored rows its filters match, which its `results` equals unless URL templates fold rows or `-limit` cuts. `results` is smaller when templated URLs and dead or wildcard names fold into one row. |
| `folds` | `run`, `crawl` and `dirs` (its catch-all entries only, one for each directory): the URL rows by fold class (`catchall`, `not-found`, `beyond-depth`, `unrequested`, `silent-udp`), each with its `count`; a catch-all or `silent-udp` entry has its `origin` and the `controls` its answers matched (`url`, `status`, `type`, `size`, `title`), a not-found entry its `templates`. The text view prints one line for each entry in place of its rows, `-all-rows` and `-json` print the rows. See [run](commands/run.md#folded-rows). |
| `folded` | `run` only, always present: the stored rows a printed row holds (templated URLs, dead and wildcard names, and in the text view the lines of the folded classes). `results + folded + left_out = stored`, with `left_out` (`-no-catchall`) absent when 0. |
| `requests` | Requests sent to targets, port connects and UDP datagrams included (`connections` and `datagrams` say how many of them), and the one request to the `-proxy` itself, which the proxy may forward to the target; a note names it (`1 request to the -proxy itself`). The head line says what is in it: `9 requests (5 connects, 4 UDP datagrams)`, with `41 HTTP connections opened` among them for the web requests that opened one. What each number is of is in [What each count is of](#what-each-count-is-of). DNS queries and requests to third-party sources are not in it: the queries are in `dns_queries`, and a source's requests are in `sources` (`subs`, `urls`) and in the ledger's `source` lines. |
| `connections`, `datagrams`, `probes` | What the ledger holds for the run's lines to targets, by kind: `tcp` lines, `udp` lines and `probe` lines, each total apart. `requests` is the lines of kind `http` and `chrome` to targets and to the `-proxy` itself plus the `connections` and the `datagrams`; `probes` are the writes `ports` makes on a connection it already opened (one ledger line each) and are not in `requests`. So the ledger's lines for the run are `requests` + `probes` + `dns_queries` + the lines to third-party sources and to endpoints of your own. A total that is 0 is absent. `connections` counts the connects and handshakes azhaq makes itself (the `tcp` kind, listed under [the ledger](#the-ledger)), never the connections of its web requests: those are in `http_connections`. |
| `http_connections` | Commands that send web requests and keep a ledger: how many of the `http` lines to targets say `conn: new`, the web requests that opened a connection. They are in `requests` and not in `connections`, so the connections a run opened to its targets are `http_connections` + `connections`, except at the edges [the ledger page](commands/ledger.md#connections-and-requests-sent-again) lists, and except that the connections of the requests workers sent (they are in `requests`) and Chrome's own are in neither. The text summary says it next to the requests (`1333 requests (41 HTTP connections opened)`), and so does the cost line (`sent 1332 requests (41 HTTP connections opened), 1 connect`; the cost's requests leave the connects out). A total that is 0 is absent. |
| `connect_rate` | Commands that scan ports and keep a ledger: `{pace, mean, peak, lowest, windows, backoffs}`, the connect rate the scan achieved beside the pace it was given, counted from the ledger's own lines so that the two agree. `pace` is what [`plan`](commands/plan.md) says of the connects (`500/s`, `adaptive from 1500/s up to 20000/s, 127.0.0.1 unpaced`, or `1500/s, 127.0.0.1 unpaced` through `-port-proxy`, which keeps the start rate). The rest is of the `tcp` lines to targets that the port scan wrote (a port connect, and the connects that name an open port), in windows of one second. A silence splits the lines into stretches: a gap of at least one second and at least three times the stretch's mean gap so far, such as the wait before the silent ports are asked again, or the time between two commands; `-rate 1` is not split. Windows start at each stretch's first connect, and the partial window at the end of each stretch is left out, so the few connects that follow a silence are no window of their own. A window inside a stretch counts even when it holds no connect. `windows` is how many are counted, `mean` the connects a second over them (to 0.1), `peak` the most in one window and `lowest` the fewest. A scan with no stretch of a second, and a run with no ledger (`-ledger off`), have no `connect_rate`. A given `-rate` or `-port-rate` is a ceiling: no second of the ledger holds more than the larger of 5% over it and one over it (a bucket holds one at the least). Without one the pace is adaptive: `backoffs` is how many times it backed off on loss during the run, counted by the pace itself (0 when it never did, and with a given rate), and the pace itself never rises over 20,000 a second. The text summary says it as `connect rate: mean 498.7/s, peak 500/s, lowest 460/s over 3 one-second windows; the pace is 500/s`, with `; the pace backed off N times` when it did. |
| `path_checks` | `run`: for each web service, what became of the built-in path checks the plan lists for it (`plan`'s `builtin_paths`, 51 with the built-in list): `listed` (the checks the plan lists for it), `sent` (requests the sweep sent, the ledger's `path checks` and `description checks` lines for that service), `already_answered` (a request sent before, the favicon, had the answer: none is sent again), and `skipped` with its `reason` and the count of each reason. `listed` = `sent` + `already_answered` + `skipped`. The guesses of an API description stop at the first found (`an API description was already found`); a limit that refused a check names itself (`the request budget is spent`, `-host-guesses reached for this host`, `-deny-path …`). `controls` is how many requests the sweep's wildcard guard sent for the service (at most 2: none when no answer could be a hit, but under `-max-requests` the sweep asks both first, so its checks cannot spend the cap before an answer is judged; after `azhaq resume` it is the resume's own count, not added to the run it continues; they are in `requests_by_purpose` as `controls`, not in `sent`), and `dropped` counts, by reason, the answers it judged to say nothing of their path (the host's answer for a path that cannot exist, the same page as its root, a login or not-found page that repeats the path); they are among the `sent`, and a note names them. A product check whose template matched an answer the guard drops names no product: it is counted under `no product named: ` and the reason (a product check is not among the `sent`; a path check's answer that also matched a template is counted once, under the plain reason). A service with no sweep on record has `listed` and a `reason` only, and a note: the run ended before its sweep did, or it failed. |
| `requests_by_purpose` | `run` and `crawl`: what the requests were for, by name: `pages`, `scripts` (scripts, stylesheets and source maps), `assets` (images, fonts, media), `controls` (the requests for a path that cannot exist, which answers are compared with), `description checks` (the places an API description or a GraphQL endpoint is guessed at, and the description read), `path checks` (the built-in paths: `robots.txt`, sitemaps, `.git/HEAD`, admin pages), `product checks` (the paths published detection templates ask, to name a product), `exposure checks` (the paths of the exposure pack: configuration, secret, backup, version-control and development files), `wordlist sweep`, `parameter probes`, `browser` (Chrome's requests), `connections` (TCP), `datagrams` (UDP), `the -proxy itself` (the ask of the `-proxy` for its own answer), `sent by workers` (requests another process of the run sent, which has no purpose to name here) and `other`. A name appears when it has a request. They add up to `requests`, and each line of the ledger carries its own `purpose`. |
| `browser_requests` | `shots`, and `run` and `crawl` with `-browser`: `{sent, answered, unanswered, blocked}`, and the text line `browser requests: N sent, A answered, U unanswered, B blocked by scope or held`. `sent` is the ledger's Chrome lines (and the `browser` of `requests_by_purpose`), and `answered + unanswered = sent`. A request is answered when it got a response or a redirect, and unanswered when it left and got none before its page was read or Chrome closed (a long poll the server holds open): it is not a failure and does not change the exit code. `blocked` counts the requests Chrome was not let send: outside the scope, over the budget, held by a `-deny-path` rule or as a GET that declares a state change, and a write the run maps and does not send. It does not count what a page read for its requests leaves out (images, fonts, media, `socket.io` polling) or the tab's icon. A command that sent and refused no request has none. |
| `addresses_scanned`, `addresses_open` | `run` with `-ports`: the distinct addresses the port scan asked (a connect to each is in the ledger; an address that is in a range and also given on its own is one, and a range that stopped at a limit and was resumed counts once, never above its size) and the distinct addresses it found a port open on. An address a stop cut in the middle is scanned in part: it is counted here, and in `not_asked.addresses` for the ports it has left, so the two can add up to more than the range. In a stopped summary `addresses_open` counts every address that the port rows stored so far show a port open on, one whose pass 2 the stop cut included, so it is never 0 beside open ports; `addresses_scanned` less `addresses_open` is the addresses that answered nothing. `counts.addresses` is another number: the address rows the map holds. A next-pass line counts its addresses from `addresses_scanned`. |
| `not_asked` | `run` and `ports` with a port scan a limit stopped: `{addresses, ports, resume}`, how many ports of how many addresses were not asked and the `azhaq resume` command that asks them. A limit is the request budget, the kill file, `-timeout` or an interrupt. The ports are those the ledger shows are left, the second pass of the default scan (every port of an address that answered the first) included once an address has answered. The text summary says it on its first line. |
| `ports_left_out` | `run` and `ports` with `top-100` or `top-1000`: `{count, ports}`, how many service ports `default` asks that the set does not hold, and the first 8 by port number with their service; a note says it in text. |
| `dns_queries` | Queries sent to resolvers: every question, retries and wildcard probes included, and the ones to the system resolver. It is the ledger's `DNS queries` class, with or without a ledger. Absent when none was sent. |
| `lookups_held` | The lookups the scope kept from being sent, by kind: `names` (the questions about a name outside the scope, a record's target included; the name servers of a name in scope are asked), `reverse_names` (the questions about the PTR of an address outside it), `cname_targets` (the registration of a CNAME target's domain), `wildcard_zones` (a parent zone's wildcard probe) and `redirects` (a redirect hop to a host). A kind that held none is absent, and so is the field when none was held. Each count is of questions refused, not of distinct names. Each kind has a note that names the first few (`not asked: 2 questions about names outside the scope (a.other.test, …)`, `not followed: 1 redirect to a host outside the scope (away.other.test)`). The resolver a question goes to is not judged, only the name, or for a reverse name the address. See [Lookups the scope holds](commands/plan.md#lookups-the-scope-holds). |
| `cost` | `run` and `roles`: what the command was estimated to send, by stage, beside what each stage sent. `estimate` is the total (absent for a resumed run), `actual` the total sent, and each of `stages` has `stage`, `estimate`, `actual`, `collectors` and, where the estimate leaves out what answers lead to, `estimate_at_least` and `not_counted`, and the ceiling the flags give: `at_most` (requests, connects, datagrams and DNS queries together) with `at_most_by` when `-max-requests` gives it, or `no_ceiling` with what is open (on the total too). A stage with no ceiling of its own (`web`, `shots`, `verify`, and `other` with a session) also has `expected_range`, what it is likely to send, which caps nothing: `low` and `high` (requests, connects and datagrams, from the floor), `answers` and `per` (what each answer is), `parts` (each with `what`, `low`, `high` and `source`, which says `code:` or `measured:`) and `not_in_range`. The text line says it as `expected 1,961 to 2,103`. Each amount has `requests`, `connects` (the connects of `connections` above, not the web requests' connections), `datagrams` (UDP), `dns_queries` and `source_queries`: the stages' requests, connects and datagrams add up to `requests`, their DNS queries to `dns_queries`. An `actual` also has `http_connections` when some of its requests opened an HTTP connection: a part of its `requests`, not added to them, and the text line says it next to them (`sent 1332 requests (41 HTTP connections opened), 1 connect`). See [plan](commands/plan.md#the-estimate) and [roles](commands/roles.md#cost-by-stage). |
| `db` | The database the results are in. Absent when it was temporary. |
| `unreachable` | Targets you gave that never answered. |
| `takeover` | Names another party may take over: `host`, `service`, `target` (the CNAME target), `evidence`, `strength`, `status` (`candidate` or `verified`) and, for `dangling`, `list` (the public list's entry and when azhaq read it). See [takeover](#takeover). |
| `tiers` | `run` and `hunt`: `{findings, identifications, leads}`, the rows of the findings output counted apart. A **finding** is what its own answer shows, as measured (a file's own signature, a panel's own title, a version string, a stack trace, a key's own format). An **identification** is a product and version a service stated, with the advisory match where there is one. A **lead** is inferred from a name, a path, a guess or the hash of an icon (`favicon matches X`). `run` counts the rows of `azhaq report -findings` for its workspace; `hunt`, the rows it printed. One function counts both, so a finding is the same row in both (a stack trace, a secret, a takeover of strength `strong`, a path's file or panel, SQL error text or a debug page in a 5xx, a directory listing, an API description a route of which answered with data, a verify result; a `-roles` verdict is one when `report -findings` and `hunt` are given the same `-roles` file), so the findings counts agree on one workspace, but the identifications and leads are of different rows: `identifications_of` and `leads_of` say what each is counted from (`report`: the issues, and the hints and checks the findings output lists; `hunt`: the listeners named, and the routes and hosts with a signal), and the text summary repeats it in a `counted:` line. (In `hunt` an identification is one row for each listener and product, so its count is of listeners; a route that answered the same at several names of one address and port is one row, in `report -findings` too; a `-verify` read of a listener reached by its address and by names is one finding, with the names in `also_named`). Each row is in exactly one tier. The tiers count issues, not records: the advisory records of one service lead that no read settled (`version-only` and `conditional`) are one identification, and an advisory a read answered for is one for each listener whatever the products or records that name it, so the identifications can be fewer than the records the export lists (each advisory record names its lead in `lead`). The text summary says `tiers: N findings, N identifications, N leads`. The same counts are said by `azhaq report -findings` and `azhaq export -format findings` on stderr, with the records of a tier in brackets where it lists more records than it has issues (`2 identifications (17 records)`): the JSONL holds one row for each record. |
| `takeover_candidates`, `takeover_verified` | How many of the `takeover` rows have each `status`; they add up to the rows. A count of 0 is absent. |
| `failed` | Work that did not get its answer, grouped by collector, source and error, most frequent first. See [failed](#failed). |
| `skipped` | Targets and requests azhaq did not send, with the reason. See [skipped](#skipped). |
| `junk` | `urls` only: the URLs left out as junk, by reason. See [urls](commands/urls.md#junk). |
| `sources` | `subs` and `urls`: which sources answered, which failed and why, which were still running when the run stopped (`subs`), and what each gave (`urls` also has `records`: for each archive the records read and where each went). See [subs](commands/subs.md#the-sources-block) and [urls](commands/urls.md#summary-and-exit-codes). |
| `partial` (in `failed`) | A third-party source failed while other sources answered for the same target. |
| `degraded` | Defined in [the table](#exit-codes). |
| `degraded_by` | `subs` only, with `degraded`: an array of `{source, error, domains}`, one for each failed source of the default set. |
| `stopped`, `resume` | The limit that stopped the work and the command that continues it. |
| `notes` | Caps that were hit and other things worth knowing that are not failures. See [notes](#notes). |
| `wrote` | The files the run wrote besides the database and the files you named with `-o` and the like: the ledger, the name history files, the run home's `last` and `index.json` (`.azhaq-last` and `.azhaq-index` with `AZHAQ_HOME=none`), the archived URLs, and the screenshots this run took with their saved HTML (`shots`, `run -screenshots`; not those of an earlier run of the workspace). See [the workspace](#the-workspace). |
| `next` | Commands worth running next. See [next](#next). |
| Advisory details in `hunt` and `report -findings` | Each match includes `affected_range` and `fixed_in` (the published fix for the matching interval, empty if unspecified, omitted for older records that did not store this field). `open_preconditions` lists outstanding clauses or `none stated in the record`. A settled condition has its evidence in `settled`. A version-only match counts as an identification. |
| `advisories` | Unless `-advisories=false`: the known-issue leads, one for each listener (address and port) and product, with the most specific version seen, per lead line printed and per stored `advisory` row: `advisory_id`, `url` (its source), `label` and `affected_range` are those of its top advisory (the ones that apply first, `version-only` before `conditional`, CISA-listed ones before the rest, the higher score first), and `counts` (advisories by label, `not affected` ones counted and never listed), `kev_count` and `max_cvss` hold the rest. The summary has no list of every advisory: its text line names the top three of the lead and counts the rest by label (`then CVE-B (conditional, CVSS 7.5) and 41 more: 30 version-only, 8 conditional, 3 not affected`), and the whole list is in the stored `advisory` row (`advisories`: `id`, `url`, `label`, `range`, `kev`, `cvss`, `index`, `precondition`, `needs` and `settled` when there are some, and `confidence` when a read judged it), in the map and in `azhaq report -findings`, and a note says where. `target` (host:port, the first name of the listener), `address` (its IP address, when the run holds it), `names` (every host string it was reached by), `product`, `version_seen`, `affected_range`, `label` (`affected`, `not affected` or `conditional`: `affected` is the stored name of a match the version puts in range and nothing checked, which the text lines, the notes, `hunt` and `report -findings` call `version-only`; scripts keep reading `affected`, and `counts` is keyed by the stored label), `kev` (CISA lists it as exploited) and `cvss` (the score the record states) when the index has them, `source` (the built-in index and its date; absent for a record of your own), `precondition` when one is named (a record whose own CVSS attack vector is local or physical is `conditional`, with `needs local access` or `needs physical access` as its precondition; one whose own description states a protocol or a feature is `conditional` too, with `needs HTTP/2: "…"` or `needs mod_rewrite: "…"` and the names in `needs`; `settled` says what the run saw that answers one such need), and with `-advisories-confirm` also `confidence` (`observed`, `inferred` or `claimed`) and `read` (what was read, or why nothing was). They are leads, not map rows: `counts` still adds up to `stored` without them, and a note counts the leads, the listeners and the distinct advisories by label from these rows. See [Known-issue matching](CONCEPTS.md#known-issue-matching--advisories). |

### What the summary is checked against

Before a summary is printed, azhaq recomputes what it can from the rows it emitted and from the ledger, and a number that differs ends the run with exit 1 (see above) instead of printing as complete. Each command that prints rows counts them as they go out, apart from the numbers it publishes:

| Command | The numbers that must equal the rows |
| --- | --- |
| `run` | `results` is the rows printed; `stored - left_out` is the stored rows they stand for and `folded` the ones they hold beyond themselves; the counts add up to `stored`; and, when no printed row stands for several, each count is the rows of that kind. |
| `crawl` | Every URL row of the crawl's scope is listed or left out for one reason, and the four class counts add up to the rows listed and the rows the notes say were left out (the extension list, `-em`/`-ef`/`-mr`/`-fr`, the hints and named URLs without `-hints`, and the routes with a parameter, views and sockets that plain output cannot ask); `requested + not requested + templates` is the same total; `results` is the rows listed and the other lines printed. |
| `subs` | The names the sources gave, less what was left out, plus what DNS and the guesses added, are the names printed (the note beginning `count:`). |
| `ports` | `results` is the rows handed to the output. |
| `roles` | `results` is the rows printed, and each count is the rows with that verdict. |
| every command with a ledger | `requests` is the ledger's `http`, `chrome`, `tcp` and `udp` lines to targets, `probes` its `probe` lines and `dns_queries` its lines to resolvers, for this run. |

### Run counts

`run` counts every stored map row once, so `counts` adds up to `stored`, and `results = stored - folded`, where `folded` is the stored rows that a printed row holds (the JSON summary has `"folded":12`, the text summary says `12 folded into templated rows`). A key says what it counts and what it leaves out; each is the `stored` that `azhaq query -db FILE` gives in its summary for its filter (`query` folds URL templates as `run` does, so its `results` is the rows printed and its `stored` the rows they hold: see [What each count is of](#what-each-count-is-of)).

| Key | Counts | `query` filter |
| --- | --- | --- |
| `pages` | URL rows that are none of the kinds below: pages and routes | `-type URL -role page,app` |
| `api`, `auth`, `forbidden` | URL rows of that role. They are not also in `pages`. | `-type URL -role api` (or `auth`, `forbidden`) |
| `catchall` | URL rows that answered with the page every unknown path gets, whatever they are named as. They are in no other key. | `-type URL -coverage catchall` |
| `skipped` | URL rows named and not asked: a `-deny-path` rule of yours, a GET held back as a state change ([State-changing requests](CONCEPTS.md#state-changing-requests)), or a catch-all origin (`run` holds the paths scripts name in a directory once 3 of them answered with the catch-all page: see [run](commands/run.md#catch-all-origins)). They are in no other key. | `-type URL -coverage skipped` |
| `client routes`, `websockets` | URLs the app's router draws, and WebSocket endpoints | `-role client-route`, `-role websocket` |
| `scripts`, `assets`, `source maps`, `manifests` | The URLs of those roles. They are in the map, and in no other key. | `-role script` (`asset`, `sourcemap`, `manifest`) |
| `hostnames` | Name rows that are neither dead nor wildcard: live, sibling and unresolved names | `-type Hostname`, less the two below |
| `dead hostnames`, `wildcard hostnames` | Names that did not resolve (a dangling CNAME among them) and names a wildcard answers | `-type Hostname -role dead` (or `wildcard`) |
| `ports`, `open|filtered ports` | Port rows, one for each host, port and protocol: those the scan found open, and the UDP ports that neither answered nor were refused | `-type Port`, by `state` |
| `addresses`, `domains`, `prefixes`, `organizations`, and the other kinds | Rows of that type | `-type IPAddress`, `Domain`, `Prefix`, `Organization` |

The URL keys other than `catchall` and `skipped` count rows of the other coverages: add `-coverage visited,error,gone,hint,capped` to their filters when a run has catch-all or skipped rows. A key with no row is absent. The sum is one unit, the stored row. `results` is another, the printed row: a templated URL row holds `count` stored URLs and a names row holds `folded` names. `run -no-catchall` leaves the `catchall` rows, and the `skipped` rows a catch-all origin made, out of what it prints and out of `results`: `left_out` says how many, and `results = stored - folded - left_out`.

### What each count is of

Every number of the summary is the count of one kind of row or of one class of ledger line. Where two names give one number, the table says so once. The JSON field names are a contract and stay as they are; the text label is what the text summary prints.

**Requests and the ledger.** `azhaq ledger -summary FILE -json` gives the same numbers from the lines of the ledger, and its `requests` and `probes` are the two below.

| Text label | JSON field | Counts | Ledger lines |
| --- | --- | --- | --- |
| `N requests` (head line) | `requests` | Everything sent to targets and to the `-proxy` itself: web requests, connects and UDP datagrams. `-max-requests` counts the same. | Class `target` and `proxy`, kinds `http`, `chrome`, `tcp` and `udp`; a `probe` line is not one. |
| `(N connects)` in the head line, `N connections` in the ledger note | `connections` | The connects and handshakes azhaq makes itself: a port connect, a TLS handshake, a raw connect of a protocol probe, a login check; not the connections of its web requests (those are `http_connections`). Part of `requests`. The cost line calls them `connects` (`cost.actual.connects`) too. | Kind `tcp`. |
| `(N UDP datagrams)` | `datagrams` | The datagrams sent to targets. Part of `requests`. | Kind `udp`. |
| `(N HTTP connections opened)` | `http_connections` | The web requests that opened a connection. Part of `requests`, and not part of `connections`. | Kind `http`, class `target`, `conn: new`. |
| `N web requests` in the ledger note; `requests` in the cost line, in `cost.actual.requests` and in each stage and collector | `cost.actual.requests` | The web requests alone: `requests` less `connections` and `datagrams`. In the note and the cost line the word `requests` stands for these, and the head line's `requests` is the total above. | Kinds `http` and `chrome`, class `target` and `proxy`. |
| `N probes (not in the requests)` | `probes` | The writes `ports` makes on a connection it already opened, one for each. | Kind `probe`. |
| `N DNS queries` | `dns_queries` | The queries sent to resolvers. | Class `dns`. |

`ledger -summary` lists `classes.target` with the `probe` lines in it: `requests` + `probes` is its `target` count plus its `proxy` count. The summary's `requests` and the ledger's `requests` are one number: a run that finds them different ends with exit 1 and an internal error that names both (see [What the summary is checked against](#what-the-summary-is-checked-against)). A request that failed before any byte left (`not_sent`) is in neither.

**Rows.** `results` is what the command printed: its unit is the label after it (`names`, `web services`, `open ports`, `map rows`). `azhaq query -db FILE -json` says in its own summary how many stored rows its filter matches: `stored`, the number a command's count of the same rows is checked against. `results` is the rows printed, which is fewer when URL templates fold rows or `-limit` cuts; `stored` is not cut by either. The text summary says it: `16 rows (46 stored rows match, before templates fold and -limit cuts)`.

| Command | `results` and its counts |
| --- | --- |
| `run` | `results` is the rows printed; `stored` the map rows. Each key of `counts` is one `query` filter: see [Run counts](#run-counts). |
| `crawl` | `results` is the URL rows listed. `visited`, `catchall`, `error`, `gone`, `hint`, `skipped`, `capped`: the listed rows of that coverage, `query -type URL -coverage C`. `requested`: those rows that were asked and answered or failed (`visited`, `gone`, `catchall`, `error`). `answered`: the same less `error`. `not requested`: the other URL rows. `templates`: routes with a placeholder, never requested as written. `assets`: `query -type URL -role asset,sourcemap,manifest`. `observed routes`, `linked routes`, `hint routes`, `named strings`: every URL row by `class`, the field `-json` prints (query has none); they add up to `query -type URL`, as `requested`, `not requested` and `templates` do. `from_given`, `from_answered`, `from_linked`, `from_script`, `from_archive`, `from_none`: every URL row by `provenance`, the field `-json` prints (query has none): the URL given, a request that got an answer that is not a 404, a 410 or the catch-all page, a link, a script or an API description, an archive, and a row none of those places (shown only when above 0). They add up to `stored`, which for `crawl` is the URL rows of the crawl's scope, `query -type URL`. `from_answered` is not `answered`, which counts every requested row that got any answer. `left out as not URLs`, `left out by the extension list`, `left out by -em, -ef, -mr, -fr`: URL rows the list leaves out and query lists. `rejected strings`: strings kept out of the URLs, which no row holds (`-rejected` lists them). `folded CLASS`: the rows the text view folds into one line, which `-all-rows` and `-json` print. |
| `dirs` | `results` is the paths found: `query -type URL -coverage visited`. It has no `counts`. |
| `params` | `results` is the pages with a parameter: the URL rows `query -type URL` lists with `params`. `parameters found` and `given in the URL` are the names in the rows printed, the found ones and the ones the URL carried (`given`); the stored row lists the found names too, and `query` counts them. A name found on a path is listed on every row of that path, whatever its query. |
| `subs` | `results` is the names printed (with `-live`, `query -type Hostname`). `DNS-confirmed` and `HTTP-confirmed`: printed names with that `tier`. `found by guessing`: printed names only `dns-brute` found. `private answers`, `unverified`, `CNAME only`, `found as CNAME targets`: printed names with that property (`private_answer`, `unverified`, `cname_only`). `sources asked`, `sources answered`, `sources failed`, `sources still running`, `off-by-default failed`: the `sources` block. `from sources`, `raw candidates`, `collected`, `resolved from sources`, `asked by guessing`: names the sources and the word list gave, stored or not, and the words asked; no row or ledger line holds them, and the `count:` note adds them to the names printed. `the domain itself`, `held out by scope`, `did not resolve`, `wildcard answers left out`, `not checked`, `no answer`, `not asked`, `guesses held back`, `left out by -m/-f`, `listed under another domain`, `cut by -max-names`, `guesses held back by -max-names`, `guesses held out by scope`: the names the run dropped; they are in no row, and the same note subtracts them. |
| `urls` | `results` is the URLs printed: `query -type URL`. `static files listed`: the rows labelled `asset`, `query -type URL -role asset`. `duplicates`, `dropped as junk` and `left out by FLAG`: records the archives gave that are not rows; `sources.records` splits each archive's records into `kept`, `duplicates`, `junk` and `outside`. |
| `ports` | `results` is the port rows: `query -type Port`. `open` and `open|filtered`: those rows by `state`. `addresses`: the addresses a connect or a datagram went to, the distinct hosts of the ledger's `tcp` and `udp` lines (`addresses_scanned` of `run`; `counts.addresses` of `run` is the address rows). `advisory leads`: the `advisories` of the summary. `verify results`: its `verify`. `declined`, `did not resolve`: verifications and names that sent nothing: no row or ledger line holds them. |

### takeover

- Strengths, services and what each means: see [Takeover candidates](CONCEPTS.md#takeover-candidates). Confirm each by hand before reporting.
- `status` says how far a row is shown. `verified`: the service itself answered, from the name's own front page, with its documented "nothing here" page, and the name's CNAME is on that service. `candidate`: what was observed does not show the name is free, such as a target that answered NXDOMAIN or a page with no CNAME known. `evidence` begins with what was observed.
- The text summary prints each as `! takeover candidate` or `! takeover verified`.
- With `-silent` and nothing else to report, each is printed alone on stderr as `[takeover] name -> target (service, strength, status)`.
- `dns` and `subs -live` rows carry the same object as `takeover`.
- A web row (`probe`, `run`) whose answer is a provider's page carries `takeover_page`: `{service, text, answer}`, the provider, its words the page held and whether the status and headers were the ones the provider's template names. It is not a finding: the summary judges it beside the name's CNAME chain.
### dangling

- `dns` rows carry `dangling` on a name whose CNAME chain ends at a name that answered `NXDOMAIN`: `{chain, target, rcode, server}`, whether or not the target is on a provider's list. It is the measured fact, and the source of the `dangling-dns` record of `azhaq report -findings`: kind `dangling-dns`, tier lead, label `candidate`, severity info, with the chain, the answer, the resolver that gave it (`server`) and a `dig` command in `reproduce`. It is tier finding, label `observed-dangling`, severity low, only when the service's own answer shows the name unclaimed (a verified `takeover`).
- It is not a takeover claim. The `takeover` object, a lead (`claim the name at SERVICE (azhaq does not)`), is separate and only for a target on a provider's list or a domain nobody holds.

### certificate

- A `ports` row of a TLS port, and an `azhaq-http` row of an `https` URL, carry `certificate`: `{subject, sans, issuer, not_before, not_after, self_signed, expired, name_mismatch, asked}`, read from the handshake that was already made, with no request of its own. `self_signed`, `expired` and `name_mismatch` are there only when they hold; `asked` is the name `name_mismatch` was judged against, and is absent when the host asked was an address.
- It is the source of the `tls-certificate` finding of `azhaq report -findings`: kind `tls-certificate`, label `observed-certificate`, severity low, tier finding, with the facts the handshake showed and an `openssl s_client -connect HOST:PORT -servername NAME </dev/null | openssl x509 -noout -subject -issuer -dates` line in `reproduce`. A certificate with none of the three facts has no finding.
- A handshake that did not complete, an `http://` URL, a path check's row, a UDP port and an imported scan have no `certificate`.

### failed

- An answer whose body ended before its `Content-Length` says `closed after 234 of 4096 bytes (HTTP 200, text/html)`: how many bytes came, how many were promised, the status and the media type. The URL's row keeps the status, and `azhaq show` has the headers and the bytes that came, marked `cut`. It is a failure like any other.
- A read cut at the same length twice, in one run's `-retry` or by `azhaq resume -db FILE -retry-failed` asking it again, says `cut at 234 of 4096 bytes, twice (HTTP 200, text/html)` (`3 times` and so on after more tries): the server cuts it there every time. The failure is `repeatable`, not `retryable`; the row keeps `cut_times`. A cut at a different length each time stays `retryable`.
- `retryable` is true for timeouts, dropped connections, answers cut short, 429 and 5xx: a later try may work. `azhaq resume -db FILE -retry-failed` asks those targets again, and only those (and a path sweep the run listed that left no record, which is marked `retryable` too) (see [resume](commands/resume.md#retrying-failed-targets)). Failures that are not retryable (a refused connection, a certificate error, a 4xx other than 429) are not asked again: the same request would fail the same way, so they are for you to read and fix. A plain `resume` continues only the tasks a limit or a kill left, never a failed one.
- `repeatable` is true for a failure that came again the same way, so another try would not change it (a read cut at the same length twice). It is never `retryable` at the same time: `-retry-failed` does not ask it, and the hint `resume` prints does not offer it (it says how many fail the same way every time). `azhaq query -db FILE -failed` marks such a target `repeatable`. The summary's `repeatable` is the sum of `count` over these failures: they are in `failures` too, apart from the retryable ones, which are the `failed` entries with `"retryable":true`.
- `source` names a third-party source, such as `crtsh` or `wayback`.
- `targets` names up to 100. `azhaq query -db FILE -failed` lists every failed target of the newest run (`-run ID` reads another by its `run_id`): the list to retry.
- `azhaq-session` is a signed-in run whose session ended and could not be renewed (`the session ended: after /logout was requested …`). Every request after the check noticed the loss was refused, so nothing after that was answered as an anonymous visitor. The summary's `session_lost` has the URL whose answer first looked like the end (`first_answer`), the GETs answered after it, which were already in flight (`in_flight`, `in_flight_urls`), and the GETs asked since the last check that held (`asked_since_good_check`; for a session found by a page that answered 200 with it and later turned the visitor away, since that page answered). The exit code is 3: see [Sessions](CONCEPTS.md#sessions).
- `partial` and `fanout` failures are counted in `failures` like any other: see [Failures](CONCEPTS.md#failures-fan-out-partial-and-degraded) and [Exit 3](#exit-3).

### skipped

- The reasons: outside the scope, a `-deny-path` rule (`-deny-path REGEX`), sent before the run was killed, or a scope entry a run cannot use. azhaq lists nothing as skipped for what a URL is called.
- Chrome's requests outside the scope are refused before they leave. They are listed without their query string as `outside the scope (Chrome)`.
- A connection Chrome's own services tried and the guard refused is not in the ledger, because nothing was sent: the summary's `notes` counts it and names the hosts. On a new Chrome profile there are none.
- Without a scope, the reason is `outside the site (Chrome)`. The site is the registrable domain or address of the pages Chrome was pointed at.
- The first 100 URLs of a run are listed. `notes` gives the number of requests when there were more.
- Chrome sends GET, HEAD and OPTIONS only, besides the request that signs in: see [Chrome](CONCEPTS.md#chrome).
- A write a page or its scripts would send is refused before it leaves. That covers a POST, PUT, PATCH or DELETE, a beacon, and a form a script posts.
- It is listed as `a page's script would send a write`, by method and URL without its query: `POST http://127.0.0.1:3001/api/track`. Its route is mapped with that method (`ops` with `source` `browser`).
- With `-browser-writes`, pages send their writes, which change data on the target. Nothing is listed.
- A download is refused for the whole browser. A download is a URL that is a file, an `<a download>`, or a `Content-Disposition: attachment` answer. Chrome saves nothing to disk.
- It is listed as `Chrome would download it`, by URL without its query and the name Chrome would have given the file: `http://127.0.0.1:3001/ftp/incident-support.kdbx (incident-support.kdbx)`.
- The request itself was sent and counted. Only what it answered is dropped.

### notes

`notes` holds caps that were hit and other things worth knowing that are not failures. Examples:

- `ledger: 148 recorded in app.db.ledger.jsonl: 146 to targets (141 requests, 4 connections, 1 UDP datagram), 2 DNS queries, sealed … (azhaq ledger -verify app.db.ledger.jsonl …)`: the lines to targets are the summary's `requests`. A request that failed before any byte of it left, because the `-proxy` could not be reached, has a line with `"not_sent": true`: the note counts it apart (`1 request not sent (the -proxy could not be reached; not counted above)`), and neither `requests`, `cost.actual` nor the lines to targets hold it.
- `path checks: 28 skipped (an API description was already found)`: see [run](commands/run.md#notes-in-the-summary). `path checks on URL: N of the M listed were not sent: …` names a service whose checks a limit refused, or whose sweep left no record: the same facts as `path_checks`. `path checks on URL: N answers dropped, they say nothing of their path: REASON (n); …` names the answers the wildcard guard dropped and why.
- `app.db holds 3 runs; this one is ID, and the counts above are its own (azhaq query -db app.db -runs lists them; query, show and diff -run ID read an earlier one)`: a run into a workspace that already holds runs. The earlier runs are kept.
- `screenshot of URL not taken: …`: see [shots](commands/shots.md#screenshots-and-the-budget).
- `GraphQL URL: introspection disabled: schema recovered (…)`: see [run](commands/run.md#notes-in-the-summary).
- For `subs`, the `coverage` line: see [subs](commands/subs.md#coverage-estimate).

### next

`next` suggests a command to run after this one. A `run` that stored rows starts it with `azhaq hunt -db DB   (F findings, I identifications, L leads)`, whether or not stderr is a terminal; in a workspace of several runs its counts are the ones `hunt` then lists, every run, while the summary's `tiers` stay this run's own; see [run](commands/run.md#next-in-the-summary), which lists the next-pass lines too: a run that identified a product the default-login catalog lists and was not given `-verify-logins` is told what that flag would send, with the command. In the text summary each is a line `next: COMMAND   (why)`. A suggestion is not an instruction: nothing runs it, and it may widen what azhaq sends, so read the command before you run it.

A second kind of `next:` line follows from what this run measured. It is for a person at a terminal, and it is not in the JSON summary. At most two are printed. It is not printed with `-silent`, `-json` or `-jsonl`, and not when stderr is not a terminal unless `-v` is given. `AZHAQ_NO_HINTS=1` hides it everywhere.

| Command | The line | It appears when |
| --- | --- | --- |
| `subs` | `azhaq subs -d example.com -permute   (try variations of the 412 names found, such as …)` | the run found names and did not use `-permute`. The two names it shows are two that `-permute` would ask for one of the names found. |
| `crawl`, `run` | `… -browser -interact   (3 URLs of ORIGIN answered with the page every unknown path gets; …)` | three or more URLs of one origin answered with the page every unknown path gets, the origin's front page is an empty shell its scripts draw, and `-interact` was not given. `run` says nothing when its older `-browser` line above already points to Chrome. |
| `fuzz` | `azhaq fuzz … -preflight PAGE.req -preflight-var-auto TOKEN:csrf_token   (the request sends csrf_token with a fixed value and 98 of 100 answers were 403 or 419; …)` | at least 10 answers came back, 80% or more of them 403 or 419, the request sends a field named like a token (`csrf`, `xsrf`, `_token`, `authenticity_token`, `nonce`) with a value fixed on the command line, and no `-preflight` was given. It says what was measured, not that the token is the cause. |
| `run` | `azhaq roles -role anon -role 'user=…' -- RUN FLAGS   (the run was signed in: …)` | the run had a sign-in, a cookie or an `Authorization` or `Cookie` header, and found no `auth` row (the line for those is the one in [run](commands/run.md#next-in-the-summary)). |
| `hunt` | the same | a run in the workspace was signed in, and `-roles` was not given. |
| `subs`, `probe`, `crawl`, `dirs`, `urls`, `params`, `shots`, … | `azhaq run -domain example.com   (one command: names, services, crawl, files and a ranked map, in one workspace)` | a drop-in command ran on one domain or URL. With `-db` it is shown once for the workspace, and recorded in it only when it was shown; without `-db` there is no workspace, so it is shown each time. It is the last line, and is left out when two others are printed. |

## The ledger

The ledger is one JSON line for each request, connection or query a run sends, to a target, a third-party source or a resolver. What it is, the chain of hashes and the seal are in [Concepts](CONCEPTS.md#the-ledger-and-its-seal). `azhaq ledger` checks, counts and exports it: see the [`ledger` page](commands/ledger.md). It records what azhaq sends: a `-role-cmd` command's requests that go through its loopback proxy are in it, and the requests of a helper outside azhaq, such as a `-role-cmd` command that ignores the proxy variables or runs with `-role-cmd-direct`, are not.

A line has:

| Field | Meaning |
| --- | --- |
| `seq` | The line's number, from 1. |
| `time` | When it was sent, UTC. |
| `class` | What it was sent to: `target`, `source`, `dns`, `own` or `proxy` (the one request a run through an http or https `-proxy` addresses to the proxy itself, for its own answer; it is counted in `requests`, as a proxy may forward it to the target). A line without one, from a ledger written before classes, is a `target`. |
| `kind` | `http`, `tcp`, `udp`, `probe`, `dns`, `chrome` or `seal`. See below. |
| `method` | The HTTP method. For `dns`, the record type (`A`). On a `probe` line, the method of an HTTP request. Not on `tcp` and `udp` lines. |
| `proto` | On a `probe` line only: `http` or `https` for an HTTP request, else the protocol the bytes speak (`redis`, `smtp`, `payload`, …), `raw` when none is named. |
| `target` | The URL as sent, query string included, for `http` and `chrome`, and for a `probe` that is an HTTP request. `ip:port` for `tcp`, `udp` and the other `probe` lines. The resolver (`ip:port`, or its URL for DoH) for `dns`. |
| `host` | The host the request was for. For `dns`, the name asked. |
| `vhost` | The `Host` header sent, when it is not the URL's. |
| `body` | The first 16 hex digits of the sha256 of the request body, on an `http` line that has one (on a `probe` line, of the bytes sent): [resume](CONCEPTS.md#workspaces-runs-and-resuming) uses it to tell two writes to one URL apart. |
| `sent` | On a `probe` line only: the bytes written, in hex, so the probe can be sent again from the ledger. Inside TLS they are the bytes before encryption. A write over 1024 bytes has none, only its `body`. A ledger written before this field has none. |
| `rule` | The scope rule that allowed it (`-allow`, `-scope`). Every `dns` line and every redirect hop sent carries it, a reverse name by the rule of its address and a service asked about a target (`-asn`) by the target's. A `dns` line to a resolver you named for a zone transfer says `-resolvers ADDRESS`, and the lookup of the `-proxy` host's name says `-proxy`. Empty when the run has no `-allow` or `-scope`. |
| `collector` | What sent it, for the lines that say. |
| `purpose` | What a request to a target was for, on the lines of a run that says: `pages`, `scripts`, `assets`, `controls`, `description checks`, `path checks`… The summary's `requests_by_purpose` counts them. |
| `conn` | On an `http` line: `new` when the request opened a connection, `reused` when it went on one already open, and through a `-proxy` the connection to the proxy. Empty when the connect was refused or the line does not say, on every other kind, and in a ledger written before the field. The summary's `http_connections` counts the `new` lines to targets. [What it counts and where it differs](commands/ledger.md#connections-and-requests-sent-again). |
| `attempt` | On an `http` line sent again after the first try (`-retry`, `-backoff`, a source's retry): 2, 3, …. Empty on a first try, on every other kind and on a `not_sent` line; `azhaq ledger -csv` shows 1 on a first try. |
| `prev`, `hash` | The previous line's hash, and the hex sha256 of `prev` and this line's JSON without `hash`. |

- `tcp`: a connect of `ports`, or a TLS handshake of `ports` or `azhaq-tls`; for a `source`, the connection to crt.sh's database or a mail server.
- `probe`: what `ports` writes to a connection it opened to name the service on it, one line for each write, after the `tcp` line of that connection. An HTTP probe has its `method`, its `target` as `http://IP:PORT/PATH` (`https` inside TLS) and, when the `Host` header it sent is another, its `vhost`; any other has its protocol in `proto`. Each has the bytes written in `sent` and the start of their sha256 in `body`: `printf` of the decoded `sent` into `nc` (or inside `openssl s_client` when `proto` is `https`) is the probe again. A probe is not a request or a connection of its own: the summary's `requests` counts the `tcp` line of its connection, and the summary's `probes` (and the run's ledger note) says how many probes went on those connections. The handshake of a TLS connection is the `tcp` line, not a probe.
- `dns`: a query to a resolver, a zone transfer or a trace step. A retry or a second opinion is a line of its own. A question about a name or an address outside the scope is not sent, so it is not a line: the summary's `lookups_held` counts it.
- `source` lines are `http` or `tcp`, with no `rule`: the scope holds targets, not the third parties asked about them.
- `chrome`: a request Chrome sent, listed once it left. One that Chrome dropped before sending is not listed, and not counted.
- A Chrome WebSocket handshake is `ws://host:port/path?query`, and `wss://host:port` inside TLS.

### What a line means

A line says the request or connection left, and the summary's `requests` counts the same lines: a request counted and then cancelled before it left (by `-timeout`, the kill file, Ctrl-C or a request that failed its checks) has no line and is given back to the count. What leaving means for each kind:

| Kind | A line is made when | No line for |
| --- | --- | --- |
| `http` | The request has been written to its connection. Also when it failed with no stop to blame: a connect was attempted and failed, a TLS handshake began, the name had no address, or the other end dropped the connection before the write. | A request a stop cancelled before any of that: before a connection was tried, or on a connection that never took the write. |
| `tcp` | The socket is about to connect (`connect(2)`), so a stop that lands earlier leaves no line. A fast port scan (`-rate` of 1,000 or more) writes the lines of up to 32 connects together just before they start; those connects are not stopped by a kill file or a deadline that comes after the lines, and a stop that comes before them records none. | A connect refused by the scope or the kill file, with no address, or stopped before its socket connected. |
| `udp` | The socket to the port is open and the datagram is written at once. | A socket that could not be opened. |
| `probe` | The bytes of one probe are about to be written to a connection a port identification opened: the HEAD / it sends to a port that said nothing, a protocol's own request, the `SYST` of an FTP check. One line for each write. | A write that was never made. |
| `chrome` | A plain `http://` request: the guard every Chrome connection goes through reads it on the wire, each try of a retry included. Inside TLS, which the guard cannot read: Chrome says the request's headers went out, and a request Chrome was let send and nothing was heard of afterwards is listed when its tab closes, since it may have left. | A request Chrome dropped or answered from its cache; a plain `http://` request the wire never saw. |
| `dns` | The query goes to the resolver. | A query refused by the kill file or after the context ended. |

`azhaq ledger -verify` checks the chain and the seal, not this: it cannot say a line was sent, only that it was not changed afterwards.
- An `http` line is written when the request has a live connection, and a request is one line however many connections it took, and its `conn` says whether it opened one. One that fails to connect to its target (refused, timed out) is a line too; one that fails to connect to its `-proxy` is a line marked `not_sent`, which no count holds, for nothing of it left. A pooled connection the server had closed is not written to; a request that fails on one the server closed unseen is sent again once on a new connection, and is still one line. So the lines to targets equal the requests a proxy in front of them counts.
- A notification is a request to a third party: a `source` line, by the webhook's host. `watch` sends its notifications after its run has sealed the workspace's ledger, so they are lines after that seal, which `watch` seals again, and its own summary counts them: [watch](commands/watch.md#notifications). `notify -ledger FILE` keeps them in a file of its own.
- `seal`: the end of a run, with no target.
- A password in a `target` URL's user info is masked.

## The workspace

A workspace is one SQLite file, set with `-db`. Its files:

| File | What it is |
| --- | --- |
| `DB` | The workspace. |
| `DB.ledger.jsonl` | The [ledger](CONCEPTS.md#the-ledger-and-its-seal), next to the workspace. |
| `DB.stop` | The default [kill file](CONCEPTS.md#the-kill-file). |
| `azhaq-data/names/DOMAIN.json` | The [name history](commands/subs.md#name-history), in the folder of `DB` (the current directory when the database is temporary). |

Unless `AZHAQ_HOME=none`, a run's folder is under `./.azhaq/runs` in the current directory (or `$AZHAQ_HOME/runs`): see [azhaq runs](commands/runs.md). A run writes nothing else under your home or XDG directories and leaves nothing in the temporary directory. The files it writes besides the database are in the summary's `wrote`. A history shared between workspaces is one you name with `-history-dir DIR` or `$AZHAQ_DATA_DIR`.

- `run`, `ingest` and the drop-in commands (`subs`, `probe`, `dirs`, …) without `-db` keep `workspace.db` in the run's folder, or use the file `$AZHAQ_DB` names (not the drop-ins).
- With `AZHAQ_HOME=none`, a drop-in command without `-db` uses a temporary database and cannot be resumed, and `run` writes `azhaq-TIME-PID.db` in the current directory.
- A new workspace is remembered in `last` in the run home of the folder you are in (`.azhaq-last` in the current directory with `AZHAQ_HOME=none`), and `query`, `show`, `export`, `hunt` and `gallery` without `-db`, and `diff` without `-b`, read that file. `ingest` into a new file writes it too. A file named by `-db` or `$AZHAQ_DB` is not remembered.
- `azhaq roles` keeps its files in its `-dir`: `roles.ledger.jsonl`, `roles.stop` and `roles.db`.
- A source map a run read is kept in the workspace as its status and every source name, not its code. With `-sr` the whole answer is in a file, and `azhaq show -body MAP_URL` prints the app's own code from it: see [show](commands/show.md#a-source-map-the-run-read).
- `-od DIR` of `fuzz`, `dirs` and `params` (`run -dirs-od` and `-params-od`) keeps the request and the answer of each match, or of each parameter found, as a file in `DIR`, not in the workspace. The row names it as `resultfile`: see [dirs](commands/dirs.md#keeping-the-answer-of-a-match) and [params](commands/params.md#keeping-the-answer-of-a-name).
