<p align="center">
  <a href="https://lilsadfoqs.github.io/azhaq/"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/lockup-light.svg">
    <img alt="azhaq" src="docs/media/lockup-dark.svg" width="260">
  </picture></a>
</p>

<p align="center"><b>Open-source reconnaissance. Domains, services, routes and access, in one graph. One Go binary.</b></p>

<p align="center">
  <a href="https://github.com/lilsadfoqs/azhaq/releases"><img alt="Release" src="https://img.shields.io/github/v/release/lilsadfoqs/azhaq?label=release&color=366a54"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/lilsadfoqs/azhaq?color=366a54"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-366a54"></a>
  <a href="https://github.com/lilsadfoqs/azhaq/releases"><img alt="Linux, macOS, Windows" src="https://img.shields.io/badge/platforms-linux%20%C2%B7%20macOS%20%C2%B7%20windows-555"></a>
  <a href="#install"><img alt="Signed releases" src="https://img.shields.io/badge/releases-signed%20with%20sigstore-555"></a>
  <a href="docs/claims"><img alt="Documentation claims" src="https://img.shields.io/badge/docs-each%20claim%20has%20a%20test-555"></a>
</p>

<p align="center">
  <a href="https://lilsadfoqs.github.io/azhaq/">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="docs/FIT.md">Who it's for</a> ·
  <a href="docs/START.md">Start here</a> ·
  <a href="docs/">Documentation</a> ·
  <a href="#benchmark">Benchmark</a> ·
  <a href="https://github.com/lilsadfoqs/azhaq/releases">Releases</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/media/ui-results-light.png">
    <img alt="Azhaq showing a saved demo run, its summary and the results graph" src="docs/media/ui-results-dark.png" width="900">
  </picture>
</p>

azhaq is one Go binary for reconnaissance. For the [measured jobs](docs/FIT.md), it stands in for subfinder, dnsx, httpx, katana, ffuf, gau, arjun, naabu, gowitness and notify, with their flags and JSON field names. It adds what that chain does not do. It maps the routes an app's JavaScript calls and compares what each of your accounts may read and write. It holds every request to a scope and a budget, and records what it sent. Everything lands in one SQLite workspace you can query, export and diff.

## Try it

New here? [Start here](docs/START.md) walks the four first jobs in order: a first map, a comparison of two sessions, a check of one service and the hand-over, each with its commands, what to look at and the exit codes to expect. `azhaq docs start` prints it.

One short page for each job, with its safest command, the requests it sends, what to look at and its exit codes:

- [Passive subdomains](docs/TASK-SUBDOMAINS.md)
- [Archive URLs](docs/TASK-URLS.md)
- [One app's map](docs/TASK-MAP.md)
- [Ports of a range](docs/TASK-PORTS.md)
- [A roles comparison](docs/TASK-ROLES.md)
- [A watch](docs/TASK-WATCH.md)

```
go install github.com/lilsadfoqs/azhaq/cmd/azhaq@main
azhaq run -demo      # maps a small fixture site that azhaq serves itself on 127.0.0.1
azhaq ui             # http://127.0.0.1:7190/: what the run asked, did and got
```

Each run is kept in its own folder under `./.azhaq/runs` in the folder you work in, so an engagement's runs stay with it: the command line, its summary, the workspace and the ledger. `azhaq runs` lists the runs of the folder you are in, and `azhaq ui` shows them in a browser on this machine. See [runs](docs/commands/runs.md) and [ui](docs/commands/ui.md).

## How it works

```mermaid
flowchart LR
  C["Command<br/>run · subs · ports · roles …"] --> E["Engine"]
  E --> K["8 capabilities<br/>23 collectors"]
  K -- "what one finds feeds the next" --> E
  K --> G["Egress chokepoint<br/>scope · budget · pace · kill file"]
  G --> W["Targets · third-party sources · resolvers"]
  G --> L[("Ledger<br/>hash-chained, sealed")]
  K --> S[("Workspace<br/>one SQLite graph per run")]
  S --> R["query · show · export · report · ui"]
```

A command hands its targets to the engine. The engine runs the collectors of eight capabilities, and what one collector finds becomes the input of the next. Every request and connection goes through one chokepoint that holds the scope, the request budget and the pace, and the ledger records each one. What the run found lands in one SQLite graph that `query`, `show`, `export`, `report` and `ui` read.

## Capabilities

| | Capability | What it does | Related tools |
| --- | --- | --- | --- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/sources-dark.svg"><img src="docs/media/glyphs/sources-light.svg" width="22" height="22" alt=""></picture> | **Sources** | Query public sources for names, archived URLs, ownership and search records. | subfinder, gau |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/names-dark.svg"><img src="docs/media/glyphs/names-light.svg" width="22" height="22" alt=""></picture> | **Names** | Resolve names; expand subdomains; find ASN prefixes and reverse DNS names. | dnsx, asnmap |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/web-dark.svg"><img src="docs/media/glyphs/web-light.svg" width="22" height="22" alt=""></picture> | **Web** | Inspect HTTP and TLS; find routes in pages, scripts and API specs. | httpx, katana, jsluice |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/ports-dark.svg"><img src="docs/media/glyphs/ports-light.svg" width="22" height="22" alt=""></picture> | **Ports** | Find open TCP and UDP ports and identify their services. | naabu, nmap (port and service discovery) |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/fuzz-dark.svg"><img src="docs/media/glyphs/fuzz-light.svg" width="22" height="22" alt=""></picture> | **Fuzz** | Discover directories and parameters from wordlists; fold catch-all responses. | ffuf, arjun |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/shots-dark.svg"><img src="docs/media/glyphs/shots-light.svg" width="22" height="22" alt=""></picture> | **Shots** | Take screenshots of web services and group visually similar images. | gowitness |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/roles-dark.svg"><img src="docs/media/glyphs/roles-light.svg" width="22" height="22" alt=""></picture> | **Roles** | Replay requests across signed-in roles to compare read and write access. | manual work, Autorize |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/glyphs/verify-dark.svg"><img src="docs/media/glyphs/verify-light.svg" width="22" height="22" alt=""></picture> | **Verify** | Match versions to advisories and label results by available evidence. | manual work |

A comparison covers the capability described. Flag-by-flag differences from each tool are in [MIGRATING.md](docs/MIGRATING.md).

## One workflow

Each step reads the workspace the one before wrote. `acme` stands for your program.

```
azhaq scope  -scope bugcrowd -program acme                                 # what you may touch
azhaq plan   -scope bugcrowd -program acme -max-requests 5000              # what a run would send; sends nothing
azhaq run    -scope bugcrowd -program acme -max-requests 5000 -rate 5 -db acme.db   # names, services, crawl, files, ranked map
azhaq hunt   -db acme.db                                                   # where to look first: what the run named on each listener, and the routes and hosts, ranked; also: azhaq show, azhaq query
azhaq roles  -dir acme-roles -role anon -role "alice=Authorization: Bearer $TA" -role "bob=Authorization: Bearer $TB" -- -url https://app.acme.com/   # what one account reaches of another's
azhaq report -dir acme-roles -o findings/                                  # each cross-role finding as a submission
```

The summary of each ends with `next:` lines, commands that follow from what the run measured. Three features the default run leaves off, because they send more:

- `azhaq subs -d example.com -permute`, or `run -permute`: resolves variations of the names found (`api2`, `api-dev`) and finds the neighbours the sources never saw.
- `azhaq run -url URL -browser -interact`: Chrome clicks the buttons and menus of an app that draws its pages in the browser, and finds the routes only a click shows.
- `azhaq fuzz … -preflight page.req -preflight-var-auto TOKEN:csrf_token`: reads a fresh token before each request, to fuzz a form protected by a CSRF token.

Each has a recipe in [docs/RECIPES.md](docs/RECIPES.md).

## Already use httpx, katana, ffuf…?

The drop-in commands take your tools' flags and print their JSON field names. [docs/MIGRATING.md](docs/MIGRATING.md) puts each tool's flags next to azhaq's, says what differs on purpose and gives three command lines for each. `azhaq docs migrating` prints it offline.

### Related commands

| If you use | Run | Also |
| --- | --- | --- |
| subfinder | [`azhaq subs`](docs/commands/subs.md) | names checked in DNS with `-live`, takeover candidates |
| dnsx | [`azhaq dns`](docs/commands/dns.md) | wildcard answers left out per zone |
| httpx | [`azhaq probe`](docs/commands/probe.md) | takeover candidates, `catchall` pages |
| katana + jsluice | [`azhaq crawl`](docs/commands/crawl.md) | the routes scripts call, with methods and body names |
| ffuf | [`azhaq fuzz`](docs/commands/fuzz.md), [`azhaq dirs`](docs/commands/dirs.md) | scope, budget and ledger on every request |
| gau | [`azhaq urls`](docs/commands/urls.md) | a fifth archive (arquivo.pt), failures said |
| arjun | [`azhaq params`](docs/commands/params.md) | a control against pages that answer any name |
| naabu, nmap (service versions, UDP) | [`azhaq ports`](docs/commands/ports.md) | UDP without root, products and versions |
| gowitness | [`azhaq shots`](docs/commands/shots.md) | Chrome held to the scope and the budget |
| asnmap | [`azhaq asn`](docs/commands/asn.md) | AS numbers also expand to targets in `ports` and `run -asn` |
| notify | [`azhaq notify`](docs/commands/notify.md) | a lost message is exit 3 |

## What it adds

- **Routes other crawlers miss.** On OWASP Juice Shop v20.3.0, started fresh, azhaq finds 70 of the 77 routes the server defines that its frontend calls. It lists their methods and body fields, and names the script line that calls each. katana with its jsluice parser (`-jc -jsl`) lists 1. Grepping the scripts it fetched for quoted paths gives 37, as bare strings. It also saves reading bundles by hand.
- **Access control with evidence.** [`azhaq roles`](docs/commands/roles.md) signs in as each of your accounts, reuses each session against the others, and reports `[bob reads alice's object]` with why the object is alice's. `-replay-writes` extends this to writes.
- **Where to look first.** [`azhaq hunt`](docs/commands/hunt.md) ranks what the run named on each listener (product, version, advisory) and the mapped routes, hosts and files, each with the reasons for its score and the command to run next.
- **The API routes a deploy added.** [`azhaq watch`](docs/commands/watch.md) compares the routes scripts call from one run to the next and ties each change to the script that calls it.
- **A finding as a submission.** [`azhaq report`](docs/commands/report.md) writes each cross-role finding as a Markdown report: steps with curl, evidence, control, impact and remediation, in place of a template filled by hand.
- **Takeover candidates flagged.** A CNAME to a cloud name that no longer exists, a domain nobody holds, or a hosting service's page for an unclaimed name is listed with its evidence. Even a plain `subs -live` flags them.

Numbers for each job, against the tool it replaces, are in the [benchmark](#benchmark).

## Install

Download a binary for Linux, macOS or Windows from the [releases](https://github.com/lilsadfoqs/azhaq/releases), or:

```
curl -fsSL https://raw.githubusercontent.com/lilsadfoqs/azhaq/main/scripts/install.sh | sh
go install github.com/lilsadfoqs/azhaq/cmd/azhaq@latest      # Go 1.26 or newer
docker run --rm -v "$PWD:/work" -u "$(id -u)" ghcr.io/lilsadfoqs/azhaq run -domain example.com -passive
```

`azhaq help` lists the commands, `azhaq help COMMAND` shows one with examples, and `azhaq docs` prints an overview and the documentation offline. `azhaq help -json` describes every flag for a program to read. Start-up work is kept small: the CDN ranges are read the first time an address is checked.

<details><summary>What <code>install.sh</code> does, and verifying a download</summary>

`scripts/install.sh` installs the latest release for Linux or macOS (amd64 or arm64) into `$HOME/.local/bin`. The script is in the repository's `scripts` folder, not at its root. Run it through the pipe as above, or download it first and run the file (`sh install.sh …` below is that file, `sh scripts/install.sh …` from a clone):

```
curl -fsSLO https://raw.githubusercontent.com/lilsadfoqs/azhaq/main/scripts/install.sh
sh install.sh -h
```

- It downloads the archive and `checksums.txt`, and checks the archive's sha256 against it.
- When `cosign` is found, it also checks the sigstore signature of `checksums.txt` against this repository's release workflow.
- Nothing is written when the checksum does not match, or when cosign is found and the signature check fails.
- Without cosign, it installs after the checksum check, says the signature was not verified and prints the command that verifies it.
- `sh install.sh --require-signature` (or `-s`), or `AZHAQ_REQUIRE_SIGNATURE=1`, refuses that: the script stops before downloading anything when cosign is missing, and stops when the signature does not verify. From the pipe: `curl -fsSL URL | sh -s -- --require-signature`.
- To get cosign: `go install github.com/sigstore/cosign/v2/cmd/cosign@latest` (it lands in `$(go env GOPATH)/bin`), `brew install cosign`, `pacman -S cosign`, `apk add cosign`, `nix-shell -p cosign`, or a binary from <https://github.com/sigstore/cosign/releases/latest>. The script prints these when a signature is required and cosign is missing.
- `-v` picks a release and `-d` a directory: `sh install.sh -v v0.8.1 -d /usr/local/bin`, or from the pipe `curl -fsSL URL | sh -s -- -v v0.8.1 -d DIR`.
- `COSIGN=/path/to/cosign` names the cosign to use. The script stops if it is not an executable.
- It needs curl or wget, tar, gzip, sha256sum or shasum, awk, sed, head, mktemp, uname, cp, chmod and mkdir, and cosign (optional, required with `-s`). It names every missing tool before it downloads anything.

The release workflow signs the checksums file with [sigstore](https://www.sigstore.dev/). To check a download by hand:

```
cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt \
  --certificate-identity-regexp '^https://github\.com/(lilsadfoqs|trannghiach)/azhaq/\.github/workflows/release\.yml@refs/tags/v' --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
```

</details>

## Quick start

Only scan systems you are allowed to test.

- `localhost:3000` and `localhost:5000` are lab containers: `docker run --rm -p 3000:3000 bkimminich/juice-shop:v20.3.0` and `docker run --rm -p 5000:5000 erev0s/vampi:latest@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`. Start Juice Shop fresh: a used one (registered users, baskets, feedback) answers other rows, and the benchmark's 70 of 77 known routes are for v20.3.0 started fresh, with no flag but `-url` and `-db`.
- `$TA` and `$TB` hold two accounts' tokens. `alice.har` and `alice.xml` are those accounts' saved browsing.
- `-program` names a program in the platform's public list: `tesla` on Bugcrowd, `security` on HackerOne. `acme` in other examples stands for yours.

### First map

```
$ azhaq https://app.example.com/ -db app.db
```

A name, an address or a URL with its scheme is the whole command. [`azhaq quickstart`](docs/commands/quickstart.md) (the same) prints the plan and its estimate of what it will send, then maps the target as `azhaq run` does, and ends with the commands that go deeper in the workspace and the wider passes it did not make, each with what it would send.

### Map an app

```
$ azhaq run -url http://localhost:3000/ -db juice.db
  URL http://localhost:3000/rest/2fa/verify  target  hint  api  POST  [called]
      POST  body tmpToken totpToken
  URL http://localhost:3000/b2b/v2/orders  target  hint  api  POST  [described]
      POST  body cid orderLines orderLinesData
  URL http://localhost:3000/api/Users  target  visited  auth  POST  status=401 title=UnauthorizedError: No Authorization header was found
  URL http://localhost:3000/#/administration  target  hint  client-route  guard=canActivate  [linked]
  …
azhaq run: 190 map rows · 154 requests · 5.6 s · db juice.db
  next: azhaq query -db juice.db -role auth,forbidden   (what needs a session)
  next: azhaq export -db juice.db -format openapi > api.json   (for Burp, Postman, ZAP)
```

The summary also counts the rows by kind (pages, api, client routes, auth, forbidden, …; every key is listed with its `query` filter in [OUTPUT.md](docs/OUTPUT.md#run-counts)). The rows and counts are an example, not a measurement: they change with the app's build and state and with the flags. The number measured for the pinned build, a fresh `bkimminich/juice-shop:v20.3.0` and `azhaq run -url URL -db DB` with no other flag, is the 70 of 77 known routes in the [benchmark table](#benchmark); `go run ./bench -only apps -profile default` reproduces it (it needs Docker and a C compiler: [bench/README.md](bench/README.md)).

### Compare two accounts

```
$ azhaq roles -role anon -role "alice=Authorization: Bearer $TA" -role "bob=Authorization: Bearer $TB" -- -url http://localhost:5000/
  401 → 200:79 → 200:79  http://localhost:5000/books/v1/aliceBook  [bob reads alice's object] · sensitive: secret
  200:1.1k → 200:1.1k → 200:1.1k  http://localhost:5000/users/v1/_debug  [anyone reads sensitive fields: password]
```

Each column is one role's answer as `status:size`, in the order the roles were given: the size is bytes up to 1k, then `1.1k` or `2.0M`; `200:refused` is the app's refusal page answered as a success, `200:err` an error answered as one, and a trailing `?` a session that may have ended. A `-` is a role that was never asked.

Or give each account's browsing as it was saved, one file per account, with no headers to copy and no crawl: a HAR from the browser, Caido or Burp, or Burp's "Save items" XML. An anonymous role is added. The page on [`roles`](docs/commands/roles.md#history-files) says how each is used.

```
$ azhaq roles -har alice=alice.har -har bob=bob.har
$ azhaq roles -burp alice=alice.xml -burp bob=bob.xml -replay-writes put,patch
```

### Map a program inside its scope and a budget

```
$ azhaq plan -scope bugcrowd -program tesla -max-requests 5000      # what it would ask, sends nothing
$ azhaq run  -scope bugcrowd -program tesla -max-requests 5000 -rate 5 -db tesla.db   # in place of a script around the tools
$ azhaq resume -db tesla.db                                          # after the budget, Ctrl-C or a crash
```

### After a run

`juice.db` is the workspace of the first example. Runs into the same workspace add to it, and `azhaq diff` and `azhaq watch` say what changed.

```
azhaq query  -db juice.db -role api -method POST -fields key,body -json   # what the app's writes take
azhaq show   -db juice.db http://localhost:3000/rest/2fa/verify           # everything about one URL, and the line that calls it
azhaq hunt   -db juice.db                                                  # where to look first, instead of reading the map by eye
```

`azhaq export` writes the workspace for Burp, Postman, ZAP and nuclei. `azhaq watch` repeats a run into a workspace and reports what changed. More, task by task: [docs/RECIPES.md](docs/RECIPES.md).

## Reading the output

```
URL http://localhost:3000/rest/2fa/verify  target  hint  api  POST  [called]
│   │                                      │       │     │    │     └ how it is known, when the server did not answer it
│   │                                      │       │     │    └ methods its callers use
│   │                                      │       │     └ kind: app, auth (401), forbidden (403), api, page, script, …
│   │                                      │       └ coverage: what azhaq did with it
│   │                                      └ scope: target, or fanout (found on the way)
│   └ the URL; a template like /api/Users/{id} stands for many
└ what the row is: URL, Hostname, Domain, IPAddress, …
```

Coverage is one of seven states:

- `visited`: it answered as a page of its own.
- `catchall`: it answered with the page every unknown path gets.
- `error`: no answer.
- `gone`: 404 or 410.
- `hint`: known, not proven by a GET.
- `skipped`: not requested, because a `-deny-path` rule of yours keeps its path out.
- `capped`: not requested, because a limit ran out. `azhaq resume` continues.

A row that no request answered ends with how it is known, such as `[called]`. [Concepts](docs/CONCEPTS.md#evidence-how-azhaq-knows-a-url) lists the levels.

Every command prints results on stdout and a summary on stderr: what failed, what was not requested and which limit stopped it. `-json` makes both JSON. What `complete`, `degraded`, `sources_complete` and the exit codes 0 to 4 mean, and what to do about each, is one table: [Output](docs/OUTPUT.md#exit-codes). See also [Concepts](docs/CONCEPTS.md).

## Drop-in commands

Each reads targets from flags, a file or stdin, prints results as found, and with `-json` uses the field names of the tool it stands in for. It also keeps the tool's defaults: `dirs` and `params` have ffuf's and arjun's, and no pace unless `-rate` says so. Word lists are yours, one entry a line. `dirs` carries SecLists' `common.txt`, and `fuzz` has no built-in list. `probe -x`, `-body` and `-rr` send the methods, body or request you give and can change data on the target. The summary says so.

```
azhaq subs -d example.com -silent | azhaq dns -silent | azhaq probe -json      # subfinder | dnsx | httpx
azhaq urls   example.com -subs -mc 200 -blacklist png,jpg,css -fp | httpx      # gau --subs --mc 200 --blacklist … --fp
azhaq ports  10.0.0.0/16 -p 22,80,443 -wn -oA scan                                # a range, nmap XML and greppable files
azhaq ports  -host 192.0.2.7 -p none -pu top -json                             # the common UDP ports, no root
azhaq subs -d example.com | azhaq notify -bulk -pc provider-config.yaml        # text from a pipe to a chat, e-mail or a webhook (notify)
```

Every tool's own command lines, flag by flag, are in [docs/MIGRATING.md](docs/MIGRATING.md).

## Commands

| Command | What it does |
| --- | --- |
| [`quickstart`](docs/commands/quickstart.md) | A first map of one target: the plan and its cost, the map, how to go deeper. `azhaq TARGET` is the same. |
| [`run`](docs/commands/run.md) | Map a target into one graph. |
| [`plan`](docs/commands/plan.md) | Show what a run would send, without sending. |
| [`scope`](docs/commands/scope.md) | Read a program's scope. |
| [`roles`](docs/commands/roles.md) | Show where the answers differ between sessions. |
| [`report`](docs/commands/report.md) | Write each finding `roles` listed up to submit. |
| [`resume`](docs/commands/resume.md) | Continue a run that a limit stopped. |
| [`query`](docs/commands/query.md) | Ask a database a precise question. |
| [`show`](docs/commands/show.md) | Everything known about one URL, host or name. |
| [`hunt`](docs/commands/hunt.md) | Where to look first: routes, hosts and files, ranked. |
| [`watch`](docs/commands/watch.md) | Run again and again, and report what changed. |
| [`new`](docs/commands/new.md) | What a workspace first saw lately. |
| [`diff`](docs/commands/diff.md) | Compare two runs. |
| [`export`](docs/commands/export.md) | Write a database in another tool's format. |
| [`ingest`](docs/commands/ingest.md) | Add other tools' results to a database. |
| [`ledger`](docs/commands/ledger.md) | Check, count or export what a run sent. |
| [`gallery`](docs/commands/gallery.md) | Browse a workspace's screenshots. |
| [`runs`](docs/commands/runs.md) | List the kept runs: what each asked, sent and found. |
| [`ui`](docs/commands/ui.md) | See the kept runs in a browser, each with its graph on a canvas. |
| [`asn`](docs/commands/asn.md) | The prefixes autonomous systems announce. |
| [`mcp`](docs/commands/mcp.md) | Serve azhaq to MCP clients. |
| [`worker`](docs/commands/worker.md) | Take work from a run started with `-serve`. |
| [`docs`](docs/commands/docs.md) | Print the documentation offline. |

## Safety controls

These controls hold for everything azhaq sends to a target. [Concepts](docs/CONCEPTS.md) has the rules and the exceptions.

- **Scope.** No request to a target goes to a host outside the [scope](docs/CONCEPTS.md#scope), Chrome's included. Without a scope, requests stay on the site.
- **Budget and pace.** `-max-requests` caps what a run sends, and `-rate` paces it. `azhaq resume` continues a run that a limit stopped. `azhaq plan` prints what a run would send before anything goes out.
- **Kill switch.** Create the kill file (`-kill-file`, default `DB.stop`) and no request, connection or query starts after it exists.
- **Ledger.** Every request and connection of a run with a workspace is recorded in a hash-chained file that a seal closes. `azhaq ledger -verify` checks it.
- **What azhaq sends.** Without a flag, every request azhaq sends to a target on purpose is a GET, besides the kinds in the table linked below (port probes, Chrome's HEAD and OPTIONS, a sign-in). A write means a method other than GET, HEAD or OPTIONS: POST, PUT, PATCH, DELETE, POST forms, a page's own writes in Chrome and role write replays go only with their flags. A GET can change data or end a session, and azhaq asks it: every URL in a link, a script, a GET form (`crawl` fills and asks them by default, `run` with `-fill-forms`) or an API description is requested, except the GETs whose own name declares a state change, which are held back ([State-changing requests](docs/CONCEPTS.md#state-changing-requests)); a URL you give as a target is sent whatever its name is, and is printed before the run starts. No other name keeps a URL out; `-deny-path REGEX` does, for any collector and Chrome. `azhaq plan` lists the kinds of request and the seeds, and the ledger lists every URL sent. Chrome saves no download. [The promise in full](docs/CONCEPTS.md#what-azhaq-sends-and-what-it-cannot-know).
- **Sessions.** A signed-in run checks its session as it goes. If a request ends it, a `-login` run signs in again and asks again what the lost session answered; a `-cookie` run stops with a failure and exit 3 at the check that finds it, at once after an answer that looks like the end (a 401, a cleared cookie, a redirect to the sign-in page) and otherwise within 50 requests or 10 s, whichever comes first, or at the start of the next stage that sends many requests (`-session-every N` sets the requests); the failure counts what was answered without the session in between. See [Sessions](docs/CONCEPTS.md#sessions).
- **Kinds of request.** Pages, scripts, API descriptions, GET forms and 51 built-in path checks are GETs. So are 1272 product checks and 662 exposure checks on each web service: the paths published detection templates ask, to name the product, and the paths of configuration, secret, backup and development files, debug pages and logs. With the page and the favicon, a web service is asked about 1987 times before what its pages lead to; `-no-paths` turns off the 51, the product checks and the exposure checks, and `-no-tech` the product checks too (`azhaq plan` prints the counts). Guesses, UDP and wordlists go out only when you ask, and so do the ports of a name or a URL. A range or an address among the targets is asked its ports too (`-ports default`; `-ports none` asks none). A port (`-ports`) gets a TCP connect, and one that says nothing also a `HEAD /`. [Every row](docs/CONCEPTS.md#what-azhaq-sends).
- **Passive.** `-passive` sends nothing to the targets. Third-party sources, such as subdomain lists, archives and RDAP, are asked about your domains.

## For assistants: MCP

```
claude mcp add azhaq -- azhaq mcp -allow example.com -max-requests 5000 -rate 5
```

The tools run azhaq itself and return its summary and rows. The scope, the budget for all calls together, the pace and the resolvers and sources (`-resolvers`, `-sources none`) are fixed at start, and no tool argument can widen them. `azhaq_map` asks every GET it finds in scope except the ones [State-changing requests](docs/CONCEPTS.md#state-changing-requests) holds back, and only the `-deny-path` rules set when the server starts keep another URL out: a client cannot add one per call. An argument the schema does not take is refused. Without `-allow` or `-scope` the server does not start, unless `-unlocked` says so. Results are bounded, and exports come in pages that each parse alone: see [docs/MCP.md](docs/MCP.md).

## Benchmark

`go run ./bench` runs azhaq and the tools it replaces on the same targets, and prints the numbers, losses included. [bench/README.md](bench/README.md) has what is measured, the two profiles, the bar a row must clear, and the caveats.

- **Local:** Juice Shop and VAmPI in Docker (the lab images, each pinned by tag and digest, are listed in `bench/images.env`), the services lab (fifteen daemons), a DNS lab, and servers and a zone that the bench serves itself.
- **Public, at 5 requests per second:** ginandjuice.shop, testphp.vulnweb.com and demo.testfire.net.
- **Public, passive lookups only:** hackerone.com, tesla.com and vulnweb.com.

Every comparison runs twice, as a reviewer runs it: with the default flags of both tools, and politely. `go run ./bench -profile default|polite|both` picks. The record keeps the old shares and ratios too.

<!-- bench:begin -->
Latest run (2026-12-09, v0.30.0, commit e03124cc; profile: both; 224 of 227 checks pass). **Default** is the default flags of both tools; **polite** is `-rate 5` (HTTP; `probe -rl`, as httpx counts), `-dns-rate 10` (DNS; `dns -rl`, as dnsx counts) and `-rate 100` (ports), with the reference tool at the same rate. A result counts only when something other than azhaq confirms it, and a row is a win only when azhaq has at least the reference's results in at most 1.05 times its time. Each cell gives the wall time and the peak memory of the run (the median of 9 runs below 20 s, 3 below 60 s, one run above), and the record keeps the memory ratio beside the time ratio. The record, with every check and the commands, is `bench/history/*.json`.

| Job | Replaces | Profile | Azhaq | Reference |
| --- | --- | --- | --- | --- |
| Live subdomains, 3 domains, no keys (names that resolve at a third resolver) | subfinder + dnsx | default | 286 live in 53 s, 78 MB | 172 live in 154 s, 53 MB (0 only it found) |
| Historical URLs, vulnweb.com | gau | default | 87, including 79 of gau's 88, in 34 s, 55 MB | 88 in 47 s, 12 MB |
| DNS brute force, 5000 words, the DNS lab | dnsx | default | 9 confirmed in 0.1 s, 55 MB | 9 in 0.7 s, 57 MB |
| Wildcard zone, 3 real names of 50 | dnsx | default | 3 found, 0 fake | 50 without `-wd` |
| Record types (9) of 32 names on a zone the bench serves | dnsx | default | 12 answers right in 0.0 s, 51 MB, 289 queries | 12 in 0.5 s, 45 MB, 523 queries |
| Probing 107 hosts (the local apps and 100 local servers) | httpx | default | 107 answered, 105 confirmed; status, title and tech agree on 104 of 105 shared; 1.3 s, 170 MB | 105 answered, 105 confirmed; 1.6 s, 227 MB |
| Known routes of juice-shop v20.3.0, the whole map (`azhaq run`) | katana `-jc -jsl` | default | 70/77 in 22 s, 216 MB | 1/77 in 15 s, 1446 MB |
| Known routes of juice-shop v20.3.0, the crawler alone (`azhaq crawl`, katana's depth) | katana `-jc -jsl` | default | 53/77 in 2.0 s, 184 MB | 1/77 in 14 s, 1398 MB |
| Known routes of vampi, the whole map (`azhaq run`) | katana `-jc -jsl` | default | 12/12 in 3.0 s, 168 MB | 1/12 in 11 s, 50 MB |
| Known routes of vampi, the crawler alone (`azhaq crawl`, katana's depth) | katana `-jc -jsl` | default | 1/12 in 0.6 s, 169 MB | 1/12 in 11 s, 49 MB |
| Known routes of ginandjuice.shop, the whole map (`azhaq run`) | katana `-jc -jsl` | default | 3/3 in 417 s, 234 MB | 2/3 in 22 s, 745 MB |
| Known routes of ginandjuice.shop, the crawler alone (`azhaq crawl`, katana's depth) | katana `-jc -jsl` | default | 2/3 in 13 s, 179 MB | 2/3 in 21 s, 730 MB |
| Paths, 4750 words, Juice Shop and VAmPI | ffuf `-ac` | default | 22 hits, 2 false positives, 36 s, 78 MB | 22 hits, 2 false positives, 36 s, 25 MB |
| Fuzzing, 4750 words, Juice Shop and VAmPI, 4 runs | ffuf | default | 42 hits (38 confirmed), 36 s, 58 MB; JSON report equal on 2 of 2 | 44 hits (38 confirmed), 36 s, 23 MB |
| Parameters, 8 planted, 7 pages | arjun | default | 8 right, 0 wrong, 1.5 s, 58 MB | 8 right, 0 wrong, 7.2 s, 43 MB |
| Open ports, 127.0.0.1 1-65535 | `naabu -scan-type c` | default | 3 confirmed in 2.1 s, 69 MB | 3 confirmed in 134 s, 107 MB |
| Open ports, 127.0.0.0/28 (the bench's own listeners) | `naabu -scan-type c` | default | 4 confirmed in 0.0 s, 52 MB | 4 confirmed in 2.5 s, 57 MB |
| Services named right on 15 lab ports | nmap `-sV` | default | 15, 14 with a product, 3.1 s, 71 MB | 12, 11 with a product, 145 s, 89 MB |
| Screenshots, 8 targets (not blank) | gowitness | default | 8 in 4.7 s, 190 MB | 6 in 65 s, 230 MB |
| Notifications, 6 messages to 2 providers, as the stub received them | notify | default | 6 in 5.0 s, 47 MB | 6 in 5.0 s, 25 MB |
| Live subdomains, 2 domains, no keys (names that resolve at a third resolver) | subfinder + dnsx | polite | 21 live in 73 s, 70 MB | 18 live in 67 s, 46 MB (0 only it found) |
| Historical URLs, vulnweb.com | gau | polite | 87, including 79 of gau's 88, in 26 s, 55 MB | 88 in 46 s, 12 MB |
| DNS brute force, 310 words, the DNS lab | dnsx | polite | 9 confirmed in 30 s, 51 MB | 9 in 31 s, 45 MB |
| Record types (9) of 32 names on a zone the bench serves | dnsx | polite | 12 answers right in 3.0 s, 49 MB, 289 queries | 12 in 3.5 s, 45 MB, 523 queries |
| Probing 107 hosts (the local apps and 100 local servers) | httpx | polite | 107 answered, 105 confirmed; status, title and tech agree on 104 of 105 shared; 22 s, 166 MB | 105 answered, 105 confirmed; 22 s, 224 MB |
| Known routes of juice-shop v20.3.0, the crawler alone (`azhaq crawl`, katana's depth) | katana `-jc -jsl` | polite | 53/77 in 17 s, 213 MB | 1/77 in 17 s, 1446 MB |
| Known routes of vampi, the crawler alone (`azhaq crawl`, katana's depth) | katana `-jc -jsl` | polite | 1/12 in 0.6 s, 169 MB | 1/12 in 10 s, 49 MB |
| Known routes of ginandjuice.shop, the crawler alone (`azhaq crawl`, katana's depth) | katana `-jc -jsl` | polite | 2/3 in 13 s, 212 MB | 2/3 in 21 s, 752 MB |
| Paths, 257 words, Juice Shop and VAmPI | ffuf `-ac` | polite | 12 hits, 0 false positives, 104 s, 60 MB | 13 hits, 0 false positives, 103 s, 18 MB |
| Fuzzing, 257 words, Juice Shop and VAmPI, 2 runs | ffuf | polite | 12 hits (12 confirmed), 105 s, 52 MB | 13 hits (12 confirmed), 103 s, 18 MB |
| Parameters, 8 planted, 3 pages | arjun | polite | 8 right, 0 wrong, 43 s, 52 MB | 8 right, 0 wrong, 43 s, 36 MB |
| Open ports, 127.0.0.1 top-1000 | `naabu -scan-type c` | polite | 1 confirmed in 10 s, 67 MB | 1 confirmed in 31 s, 60 MB |
| Open ports, 127.0.0.0/28 (the bench's own listeners) | `naabu -scan-type c` | polite | 4 confirmed in 1.0 s, 51 MB | 4 confirmed in 4.5 s, 57 MB |
| Services named right on 15 lab ports | nmap `-sV` | polite | 15, 14 with a product, 3.2 s, 73 MB | 13, 12 with a product, 142 s, 90 MB |
| Screenshots, 4 targets (not blank) (gowitness has no rate option and ran at full speed: the times are not compared) | gowitness | polite | 4 in 13 s, 169 MB | 4 in 5.0 s, 242 MB |
| Notifications, 6 messages to 2 providers, as the stub received them | notify | polite | 6 in 1.0 s, 47 MB | 6 in 1.0 s, 25 MB |
<!-- bench:end -->

The Juice Shop truth is the 77 routes its server defines that its frontend calls (`bench/truth/juice_routes.py`, from the container's own code), not strings found by searching the bundle.

- Each app has two route rows: the whole map (`azhaq run`, which also reads API descriptions and asks common API paths) and the crawler alone (`azhaq crawl` at katana's depth: links and scripts only).
- VAmPI's routes are in its OpenAPI document, which a crawler never reaches, so only the map finds them.
- katana runs as `katana -u URL -d 3 -jc -jsl -silent -nc -timeout 10 -c 10`.

`go run ./bench -readme` writes the table above from the newest record in `bench/history`, so its numbers cannot drift from a run. The reference commands are pinned in `bench/tools.go`. The polite path and fuzz sweeps send a short list, not 4,747 words, because at 5 requests per second that is 16 minutes a tool and app.

<!-- compete:begin -->
### Head-to-head

Latest successful run on file for each group. Tool links open the command lines at the measured commit. Counts and seconds are totals across samples, memory is the highest peak. **Behind** marks a lower count or higher cost than a reference in the same comparison. Route totals overlap across tools. TCP connections to the targets are counted by the runner's packet filter, the same way for each tool; the requests inside TLS are not visible there. A dash means unreported.

[passive p0b](https://github.com/lilsadfoqs/azhaq/actions/runs/48217260332) · 2026-12-09 · v0.29.0-27-g694c55a0 · [694c55a0](bench/compete/p0b.json)

| Job | Command | Count | Seconds | Peak MB | TCP connections | Failed runs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Confirmed names | [azhaq-subs](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 6,392 | 368 **Behind** | 239 **Behind** | — | 0/12 |
| Confirmed names | [amass](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 717 | 6,814 | 418 | — | 0/12 |
| Confirmed names | [assetfinder](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 344 | 111 | 10 | — | 0/12 |
| Confirmed names | [bbot](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 2,578 | 2,188 | 341 | — | 0/12 |
| Confirmed names | [subfinder](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 5,733 | 491 | 59 | — | 0/12 |
| Reported URLs | [azhaq-urls](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 3,378,489 | 1,597 **Behind** | 1,398 **Behind** | — | 8/12 |
| Reported URLs | [gau](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 134,758 | 1,816 | 266 | — | 0/12 |
| Reported URLs | [waybackurls](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/passive.sh) | 0 | 121 | 4 | — | 0/12 |

[sites s0](https://github.com/lilsadfoqs/azhaq/actions/runs/48138623353) · 2026-12-08 · v0.29.0-27-g694c55a0 · [694c55a0](bench/compete/s0.json)

| Job | Command | Count | Seconds | Peak MB | TCP connections | Failed runs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Confirmed routes | [azhaq-run](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 445 **Behind** | 2,356 **Behind** | 219.7 | 1,677 **Behind** | — |
| Confirmed routes | [zap](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 492 | 459.6 | — | 116 | — |
| Confirmed routes | [nuclei](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 23 | 6,323.6 | 522.2 | 27,958 | — |
| Confirmed routes | [azhaq-crawl](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 395 | 120.6 | 179.3 **Behind** | 87 | — |
| Confirmed routes | [katana](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 300 | 282.9 | 73.5 | 100 | — |
| Confirmed routes | [azhaq-dirs](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 113 **Behind** | 5,199.3 | 44.2 **Behind** | 448 | — |
| Confirmed routes | [ffuf](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 118 | 5,756.1 | 10.9 | 1,701 | — |
| Parameters | [azhaq-params](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 14 | 454.8 | 31.4 | 115 | — |
| Parameters | [arjun](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/sites.sh) | 7 | 6,289.2 | 35.4 | 6,525 | — |

[estate e0b](https://github.com/lilsadfoqs/azhaq/actions/runs/48138611753) · 2026-12-08 · v0.29.0-27-g694c55a0 · [694c55a0](bench/compete/e0b.json)

| Job | Command | Count | Seconds | Peak MB | TCP connections | Failed runs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Planted issues named | [azhaq](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/estate.sh) | 28/48 **Behind** | 368.7 | 1,082.4 | 3,640,973 | — |
| Planted issues named | [stack](https://github.com/lilsadfoqs/azhaq/blob/694c55a02b4b69543a544c04cf8db212b3ce96b2/.github/ci/compete/estate.sh) | 31/48 | 18,889.7 | 5,725.4 | 11,230,662 | — |

<!-- compete:end -->

## Documentation

`azhaq docs TOPIC` prints each page offline.

- [Commands](#commands): one page for each command, with examples, fields, edge cases and flags.
- [Recipes](docs/RECIPES.md): task by task, from mapping an app to proving what was sent.
- [Migrating](docs/MIGRATING.md): from subfinder, dnsx, httpx, katana, ffuf, gau, arjun, naabu, nmap, gowitness, asnmap or notify, flags side by side.
- [Concepts](docs/CONCEPTS.md): a row, coverage, evidence, kinds, scope, budget, the ledger, roles verdicts, what azhaq sends.
- [Troubleshooting](docs/TROUBLESHOOTING.md): a URL that is `hint`, a thin map, exit 3, exit 4, the kill file, Chrome.
- [Output](docs/OUTPUT.md): stdout and stderr, the summary, exit codes, the ledger format.
- [Architecture](docs/ARCHITECTURE.md): every collector, how the engine works, limitations. The run options are in the [`run` flags](docs/commands/run.md#flags).
- [MCP](docs/MCP.md) and the [connector protocol](docs/CONNECTOR.md).

## License

[MIT](LICENSE). Dependencies are MIT, BSD, Apache or Unlicense licensed, and CI checks it. The `common.txt` that `dirs` carries is SecLists' (MIT, 4,747 words: three that ask a target to fetch or resolve an outside address are left out). Most subdomain sources are [subfinder](https://github.com/projectdiscovery/subfinder)'s (MIT, ProjectDiscovery), run in-process. Technology fingerprints come from [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), whose passive matcher is included in `internal/wappalyzer`, and CDN ranges from [cdncheck](https://github.com/projectdiscovery/cdncheck). Both are MIT, ProjectDiscovery. The product detection templates are [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)' technology and panel templates (MIT, ProjectDiscovery), compiled into `internal/detect`; `internal/detect/SOURCE.md` names the release.
