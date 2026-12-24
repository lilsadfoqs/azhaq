# azhaq report

Write each finding `azhaq roles` listed up as a report to submit: title, steps with curl, evidence, impact.

Each report is ready to paste into HackerOne or Bugcrowd, or into a red team's client report. `report` reads the evidence the roles run kept in `DIR/roles.db` and sends nothing.

## Synopsis

```
azhaq report -dir DIR [-url URL [-method M] [-owner NAME]] [-format md|json] [-o FILE|DIR] [-redact]
azhaq report -findings -db WORKSPACE.db [-run ID] [-format jsonl|md] [-o FILE]
```

## Examples

```
# one Markdown report per finding, in azhaq-roles-20261028-101500/reports
azhaq report -dir azhaq-roles-20261028-101500

# one row's report on standard output, with hosts and identifiers masked
azhaq report -dir azhaq-roles-20261028-101500 -url https://app/rest/basket/6 -redact

# the findings records of a run's workspace, one JSON object per record
azhaq report -findings -db app.db -format jsonl
```

## What it does

1. Opens `DIR/roles.db`, the evidence store of an `azhaq roles` run. `-dir` is that run's `-dir`.
2. Picks the rows to write up. Without `-url`, a row gets a report when its verdict is one of these eight:
   - `reads another role's object`
   - `writes another role's object`
   - `writes another role's object: accepted; the change cannot be read back to confirm`
   - `anyone writes another role's object`
   - `creates in another role's collection`
   - `create accepted: nothing shows it crosses roles`
   - `anyone reads sensitive fields`
   - `roles read the same sensitive fields`: the same values of sensitive fields come back to several signed-in roles, written up as excessive data exposure to those roles
3. Orders the reports by confidence: `proved`, `likely`, `guess`, then rows that carry none.
4. Writes one Markdown report per row. Every piece of a report comes from the evidence; what the evidence does not hold is named in the report.

With `-url URL`, `report` writes that row's report to standard output (a report for each owner when several owners' requests share the URL and method: see below). A write or create row also needs `-method M`. A row whose verdict is not one of the eight is refused, with exit 1, and a `-url` that matches no row is exit 1 too.

When no row qualifies, `report` prints a note on stderr, writes no report and exits 0.

When `report` leaves rows out of the reports (without `-url`), it says how many on stderr, grouped by verdict, after the note when there is one: `unverifiable` (`create accepted: the created object could not be located to check who reads it`), `sender` (`the replayed write changed the sender's own object, not the owner's`) and `no change` (`answered 2xx but changed nothing of the owner's`) are writes the server accepted that get no report, and every other row (a write refused, failed, redirected, not allowed or not sent, a write only its owner makes, a read no role crosses) is one more number, `where no write was accepted`. The counts add up to the rows left out; with the rows that got a report they are the rows read. With `-format json` the counts are one JSON object on one line of stderr in place of the text line, never both: `{"type":"left-out","command":"report","rows_read":2,"rows_left_out":1,"unverifiable":1,"sender":0,"no_change":0,"no_write_accepted":0}` (two rows read, one left out). When nothing is left out neither line is printed, and when no row qualifies the note comes first and the counts after it. `report` writes no file other than the reports.

### Findings records (`-findings`)

With `-findings -db WORKSPACE.db`, `report` writes the findings records of a run's workspace instead of roles reports, and sends nothing. Every record is in one of three tiers, which are counted and listed apart:

- **findings** are the rows whose own answer shows what was measured. The answer azhaq received shows the thing the row names: a file's own signature (`/.env` is `NAME=value` lines, `/.git/HEAD` is `ref: refs/…`, a `.zip` starts with `PK`), a panel's own title, a data store's answer to a read with no credential, a stack trace, SQL error text or a framework's debug page in a 5xx body, a directory listing, an API description a route of which answered the run's GET with data and no credential, a `-roles` verdict of `proved` confidence, a key of a known format, a service's own page for a name nobody claimed, and a certificate that is expired, self-signed or not for the name asked, as the TLS handshake of a port scan or of an `https` answer presented it (`tls-certificate`, label `observed-certificate`, severity low: the facts, the host and port, the certificate's subject, issuer, dates and names as the excerpt, with `excerpt_part` `certificate`, and an `openssl s_client … | openssl x509 -noout -subject -issuer -dates` line in `reproduce`; no request is sent for it, and it says nothing of whether the service is weak, so it is never labelled `proved`). A finding or lead of one service that answered the same at several names (same address, port, path, status and body hash) is one record: `also_at` lists the other URLs, and `hunt` folds the same answers the same way.
- **identifications** are a product and version a service stated (a banner, a `Server` header, a technology a page names with its version), with the advisory match where there is one; the application a name's root page names about itself is one too (and one another page of the name names, by the same rules, with its proof on that page), for each name and port (`name:port`) and product, with its `source` (`page title`, `generator`, `header X-Powered-By`, `header Server`, `header WWW-Authenticate realm` or `technology`) and a version only where one was stated; a product a stage named with no version is one too, with `no version seen` and no advisory. The advisories of one service are the records of that service, each with its own advisory id and the service lead it belongs to (`lead`, as `app.example.com:80 nginx`); the label (`version-read`, `version-only` or `conditional`; `observed` only for a read that answered with no credential or a sign-in with a published default) stays on them. `version-read` is a version a service stated inside the advisory's range, with no other precondition named: the read re-stated the version and showed nothing of the flaw, at severity `info`. The counts are of issues, not records: the `version-only` and `conditional` records of one lead that no read settled (a range match, a precondition named and never checked) are one identification, and an advisory a read answered for counts once for each listener. In the Markdown, the unsettled advisories of one service are one bullet, in the section of the strongest label among them: it names the top three (each with its label, `KEV` and score) and counts the rest by label (`and 47 more: 27 version-only, 20 conditional (50 advisories)`). A `conditional` record may say `needs local access` or `needs physical access`: the record's own CVSS attack vector is local or physical. It may also say `needs HTTP/2` or `needs mod_rewrite` (a protocol, a module, a configuration, a feature the record's own description states as a precondition), with its quote in `precondition` and the names in `needs`: it ranks below the `version-only` records with nothing open, and every record is still listed. A record whose condition the run saw settled (a probe's `http2` field) is `version-only` with `settled: HTTP/2 offered (ALPN h2)`. The JSONL holds a record for each advisory.
- **leads** are inferred from a name, a path or a guess: a hint the map lists, a path whose answer does not show what its name says, a credential found by the name it was assigned to, and a CNAME chain that ends at a name that answered `NXDOMAIN` (`dangling-dns`, label `candidate`, the word `candidate` in its text row and in the summary's count of leads): NXDOMAIN does not show the name is free, so the record is a lead until the service's own documented answer shows it unclaimed (a verified `takeover`), and only then a finding, labelled `observed-dangling`, never `proved`. The record keeps the chain, the answer, the resolver that gave it and a `dig` command that shows it again, with `excerpt_part` `dns`. A lead names the check that would prove it.

A row with no proof is never a finding. A `-verify` read stored by an earlier azhaq, without the request and the answer, is a lead for that reason.

The records come from every run of the workspace, so a follow-up run into the same `-db` adds to the list, and each record names the run that found it in `run`. A record two runs both made is one row, under the first run that found it. An advisory of a service that one run only matched by version and a later run read is one row, under the run whose label is stronger. `-run ID` writes one run's records alone. Without it, stderr says how many runs were read.

#### What a finding carries

A finding, and an identification that has the answer it was read from, carries its proof in fixed fields, added to the fields every record has:

| Field | Meaning |
| --- | --- |
| `observed_at` | When the answer was received, in UTC. |
| `method`, `target` | The request sent: `GET` and the URL, `connect` and `host:port`, or the protocol's request. |
| `request_bytes` | For a probe that is not HTTP, the bytes sent, with every byte that is not printable written `\xNN`. |
| `status`, `content_type` | For a web answer, its status and content type. |
| `excerpt` | The part of the answer that proves it, cut to 240 characters: what was received, never fetched again. |
| `excerpt_part`, `excerpt_offset` | Where it is from (`body`, `header`, `banner`, `response`, `dns`, `certificate`, or `verdict` for a roles verdict whose answers were not at hand) and its byte offset in the body where the bytes were at hand to count it. |
| `how` | The stage that found it (`azhaq-paths`, `azhaq-dirs`, `azhaq-http`, `azhaq-js`, `azhaq-ports`, `azhaq-verify`, `azhaq-graphql-schema`, `azhaq-roles`). |
| `reproduce` | One shell command, `curl …`, `printf … \| nc …` or `openssl s_client …`, that shows the same thing with no azhaq. |
| `control` | On a row a comparison proved: what it was compared with, as `request`, `answer` and `difference`. A web default login is compared with a request with no credential and one with a random wrong pair; a path check or an exposed file, with a path that cannot exist; a role's read of another role's object, with a made-up identifier on the same route (when the roles run kept it), or else with the owner's or another role's answer to the same request; a role's write, with the object read before it. A record with none is never `proved`. |

A record never carries a severity above the ceiling of its label and kind: `version-only` and `conditional` at most `medium`, `named` always `info`, a read with no credential at most `medium`, a default login at most `critical`; `observed` has the ceiling `proved` has for the same kind, and at most `low` for a kind `proved` has none for. `hunt` and the run's `verify` lines take theirs from the same table. A record whose proof is one read (a `handshake`, or an `observed`, `version-read`, `version-only` or `conditional` label) has `not_tested`, what that read left untested (for an `observed` record that shows the thing itself, such as an error text or a secret: any comparison); a `proved` record has none.

Each record also carries the `tier`, the kind (`unauthenticated-read` and `advisory-precondition` as stored, `unauthenticated-handshake`, `software-version`, `error-disclosure`, `sql-error`, `debug-page`, `directory-listing`, `graphql-schema`, `graphql-ide`, `cross-role-access`, `exposed-file`, `exposed-panel`, `secret`, `takeover`, `dangling-dns`, `tls-certificate`, `favicon-match`, `hint`), the severity, the host, port and URL, the `template` (the id of the published template that read an exposed file, see [Exposure checks](run.md#exposure-checks)), the product and version where confirmed, the `source` of a product a page named, `detected_by` (the detection templates that named the same product under another name, as evidence on its record: see [hunt](hunt.md#listeners)), the advisory id and URL where matched, the precondition where one is open, the request, an excerpt of the evidence, the command that produced it and the collector of the stored row it is read from. A secret's value is never in its record: the excerpt holds the text before it and the value redacted.

#### Findings from an answer

Beside the path checks, a route's own answer is a finding when it shows one of these, each with the answer's status, an excerpt and a `curl` command that shows the same:

- `sql-error` (severity medium): the body of a 5xx holds SQL error text (a MySQL, PostgreSQL, Oracle, SQLite or Microsoft SQL Server error, a PDO exception). The excerpt is the text that says so.
- `debug-page` (medium): the body of a 5xx is a framework's debug page (Werkzeug, Django with `DEBUG`, Laravel, Symfony, ASP.NET, Rails).
- `directory-listing` (low): a 2xx page whose title is a directory listing (`Index of /…`). The excerpt is `title: …`.
- `api-description` (low): a route an API description lists (`openapi.json`, `swagger.json`, `/v3/api-docs`) answered the run's own GET, asked with no credential, with 2xx and JSON that holds a field or an item. The record is of the description's URL; its request, proof and `reproduce` are the route's, and its excerpt is the answer's shape (item count and field names). A description none of whose routes answered so is a lead of the same kind, with the check that would prove it.
- `graphql-schema` (a lead): `-graphql` read the endpoint's schema. A schema names fields and shows no data, so its check is a query for a root field with no credential. The excerpt names the root fields and the number of object types the answer listed, the request is the introspection POST, and `reproduce` sends `{__schema{queryType{name}}}` with `curl`. When introspection is off and the fields were recovered from the server's validation errors, the evidence says so, and `reproduce` asks for a root field that was recovered.
- `graphql-ide` (a lead): a GraphiQL or Playground page answers, where no path check already records it as a panel. A page shows no data.
- `cross-role-access` (high; medium for a write that could not be read back): a `-roles` verdict of `proved` confidence, or with none, from the JSONL `azhaq roles -json` printed. It is one record for each route and method, from the strongest row, with how many rows of the route say so. `hunt -roles` and `report -findings -roles` read the same file and the same rows, so they count the same. The proof is the answer the reader got, from the `roles.db` of the row's `dir` (its status, its body as `roles` kept it, and its `curl` line with the session as a variable such as `$BOB_TOKEN`); without that directory it is the verdict's own line and `azhaq roles show` to see it. `-roles` is not part of a run, so the run's `tiers` do not count a verdict.

A route that answered the same at several names of one address and port is one record, as for the other findings.

#### Path checks

A path that names a file or a panel (`/.env`, `/.git/HEAD`, `/config`, `/backup`, `/admin`, `/actuator`, `/swagger-ui.html`, …) is a finding only when its answer shows what the path names and is not one of the host's own baselines:

- it is **dropped**, neither finding nor lead, when its answer equals a baseline: the answer a path that does not exist gets (the soft 404, a 200 page titled "not found"), the host's index page, one body that answers three or more paths, the host's login page, or the redirect to the login that other paths get;
- it is a **finding** when its status is 2xx and the bytes it holds are the file's own (a signature or a content type, such as `NAME=value` lines for `.env`, `PK` for a zip, `-----BEGIN` for a key) or the panel's own title (the admin page titled "Admin", `phpMyAdmin`), not a login form;
- it is a **lead** when its title is Swagger UI or a GraphQL IDE: the page views an API's description and holds no data of the service. Its check is a GET of a route the description lists, with no credential (see `api-description`);
- it is a **lead** otherwise: a redirect, a 401 or 403, a login form of its own, a page that is not the file, a path whose name no answer can show (`/config`), or an answer whose body azhaq did not keep. Its record names the check: for example `GET it: the body is NAME=value lines, not a page`.

The judged answers are the ones azhaq already received: the web stage keeps the first 1024 bytes of the body of an answer to such a path, and nothing is asked again.

#### Formats

The labels are kept distinct, never merged: `proved` and `observed` identifications come first, then `handshake` (a service that opened its protocol with no credential, which read no data: kind `unauthenticated-handshake`, never `observed`), then `version-read`, then `version-only`, then `conditional`, then `named` (a product named with its version when one was read, which no advisory was matched with). In JSONL (`-format jsonl`, the same as `json`) each finding is one `{"type":"finding", …}` line, each identification one `{"type":"identification", …}` line and each lead one `{"type":"lead", …}` line, in that order; in Markdown (`-format md`) the records are grouped under `## Findings (n)`, `## Identifications (n)` (with `### Proved`, `### Observed`, `### Handshake`, `### Version-read`, `### Version-only`, `### Conditional` and `### Named` under it) and `## Leads (n)`, and under every finding and identification are its request, its excerpt and its `reproduce` command. The counts in those headings are the numbers of records under them, read from the stored rows, and `report` says them on stderr as `N findings, N identifications, N leads`. A workspace with no qualifying rows writes an explicit empty record set — `{"type":"findings","findings":0,"identifications":0,"leads":0}` in JSONL, a sentence saying no qualifying rows in Markdown — and exits 0. The same records are in `azhaq export -format findings` and `-format findings-md`. The labels and the fence behind them are in [Read-only verification](../CONCEPTS.md#read-only-verification--verify).

Before this version the JSONL held only the `-verify` results, the advisory leads and the stack traces as `finding`, and had no time or proof fields; the advisory and version rows are now `identification` lines, and `finding` lines are the proven rows only. The Markdown headings changed with them.

The counts come from the function `hunt` counts its rows with, so the findings are the same rows in both and a row both list has the same tier. `hunt` ranks the records of the findings themselves, one row for each, so the findings count is the same in `report -findings`, `export -format findings`, `hunt` and the run's `tiers` for one workspace of one run (in a workspace of several runs the first three read every run, the run's `tiers` count that run alone, and its first `next` line counts every run), each with the same severity, label, excerpt, `reproduce` command and tier. The identifications and leads are counted from different rows, and the text says which (`counted:`, and `identifications_of` and `leads_of` in the JSON summary of `run`): `report -findings` counts issues and the hints and checks it lists, `hunt` counts listeners and the routes and hosts with a signal, so its lead count is not this one: see [hunt](hunt.md#output).

The headline of the Markdown report and the line on stderr give the issues first, and, for a tier that lists more records than it has issues, the records in brackets: `1 finding, 2 identifications (17 records), 0 leads`. The JSONL holds one row for each record, so that run's file has 17 rows of tier `identification`; the advisory records of one service lead that no read settled are one identification. The records are listed rows, not a count of stored rows.

A hint the map's default view folds is not a lead: an image, font or media file no request asked for (`beyond-depth`), a string only scripts name that nothing requested (`unrequested`), or a route only scripts name whose GET answered 404 or 410 (`not-found`), as in [Folded rows](run.md#folded-rows). The report counts them by class, one line each: `{"type":"folded","class":…,"count":N,"line":…}` in JSONL, a `## Folded hints (N)` section in Markdown, and `N hints folded (class N, …)` after the counts on stderr.

Leads plus the folded counts of the hints are the URL rows of `azhaq query -type URL -coverage hint`, a templated row counting for its `count` URLs. A workspace whose hints all fold writes the explicit line with `"folded":N` first, then the fold lines.

#### Stack traces in answers

A web row (`probe`, `run` or `dirs`) whose answer body holds a runtime's stack trace carries a `stack_trace` object (`runtime`, `exception`, `frames`), and `-findings` writes it as a finding of kind `error-disclosure`, label `observed`, severity `low`: the answer itself shows the trace, and no more than an error shows. The record has the URL, the status and the first exception line in its evidence, with the frame count and the runtime, and the bytes that name the exception as its excerpt, with their offset in the body; one record per URL and exception. The record is read from the answer azhaq already received: nothing more is sent for it.

A trace is three or more consecutive lines of the first 256 KiB of the body, each line wholly shaped like a frame of the same runtime (HTML tags and entities, and the `\n` of a JSON string, are read as the text they stand for):

| Runtime | A frame line |
| --- | --- |
| `java` | `at pkg.Class.method(File.java:N)`, also `.kt`, `.scala`, `.groovy`, `(Native Method)` and `(Unknown Source)` |
| `python` | `File "x.py", line N, in f`; the source line and the caret line under a frame belong to the trace |
| `node` | `at fn (file.js:L:C)` and `at file.js:L:C`, with `async` and `new` |
| `php` | `#N file.php(M): call`, `#N [internal function]: call` and `#N {main}` |
| `dotnet` | `at Ns.Class.Method(args) in C:\\path\\File.cs:line N` |
| `ruby` | `file.rb:N:in 'method'`, with `from` |

The exception line is the line before the frames (for Python, the line after them). A frame named inside a sentence is not a line of its own, and fewer than three frames, or frames of different runtimes, are not a trace; a page that merely describes a trace in prose gives none. `frames` counts the frame lines of the runs of three or more.

## Output

`report` writes files. Without `-url` the reports go to `DIR/reports`, one file each, and stdout lists them. `-o` picks another place. With `-url`, one report goes to standard output instead.

```
$ azhaq report -dir azhaq-roles-20261028-101500
azhaq report: 3 reports in azhaq-roles-20261028-101500/reports
  …/01-proved-get-books-v1-book-title.md  [proved] Broken object level authorization: bob reads alice's book via GET /books/v1/{book_title}
  …/02-proved-get-books-v1-book-title.md  [proved] Broken object level authorization: alice reads bob's book via GET /books/v1/{book_title}
  …/03-unrated-get-users-v1-debug.md  [unrated] Excessive data exposure: anyone reads password via GET /users/v1/_debug
```

### The parts of a report

1. **Title.** It names the bug class. A read is broken object level authorization, and a write adds "(write)", or "(write accepted, not read back)" when the change could not be read back. A create is "Missing authorization on create" only when something shows it: the anonymous role was let to create, or the object it made belongs to the role whose request was replayed. Any other create another role sent is "Create accepted: bob's POST to /books/v1 was accepted", which says what was observed and names no vulnerability. Sensitive fields anyone reads are excessive data exposure, and the same sensitive values several signed-in roles read are excessive data exposure to those roles.
2. **Summary.** Two sentences.
3. **Severity.** A level labelled a guess, with the reason. Sensitive fields and a write raise it. A create starts low (an accepted create stays a guess at low), and a create rises to medium when a request that carries no credential was let to create.
4. **Steps.** Numbered, with the curl commands from the evidence. The sessions are shell variables: `$ALICE_TOKEN`, `$BOB_TOKEN`.
5. **Evidence.** For the owner's answer, the reader's and the control: status, length and the relevant JSON fields. The control is what a made-up identifier returned.
6. **Reason.** The row's `owner_by`, quoted as why the object is the owner's.
7. **Impact and remediation.** Written by class.
8. **Notes.** Confidence, both ways, and "found by azhaq roles, run DATE".
9. **Missing from the evidence store.** What the evidence does not hold; see Details.

### `-format json`

`-format json` gives the same content as structured fields, one object per report.

| Field | Meaning |
| --- | --- |
| `title` | The report title. |
| `class` | `bola_read`, `bola_write`, `unchecked_create`, `create_accepted` or `excessive_data_exposure`. |
| `method`, `url`, `route` | The row the report is about. |
| `verdict` | The row's roles verdict. |
| `confidence` | `proved`, `likely` or `guess`; `unrated` when roles gave none. |
| `summary` | The two-sentence summary. |
| `severity_guess` | `level` and `reason`. The guess never goes above what the table of [`report -findings`](#findings-records--findings) gives a roles verdict (`high`); a lowered guess says so in its `reason`. |
| `variables` | The shell variables the curl steps use. |
| `steps` | Each step: `n`, `text`, `curl`, `expect`. |
| `evidence` | One entry per answer; the keys are listed below. |
| `owner_reason` | The row's `owner_by`. |
| `impact`, `remediation` | The text for the class. |
| `notes` | `confidence`, `both_ways`, `found_by`, `run`. |
| `missing` | What the evidence store does not hold. |

Each `evidence` entry has `role`, `kind`, `request`, `status`, `length`, `content_type`, `body_kept` and `fields`. `kind` is `owner`, `reader`, `other` or `control`.

## Summary and exit codes

The summary and the exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes).

## Details

### Where the reports go

- Default: `DIR/reports`, one Markdown file per report.
- `-o PATH` is a directory when it ends in a slash, already exists as a directory, or when several reports go to it: one file per report. Without a slash, `-o out` and `-o out/` act the same for several reports. If `PATH` is an existing file and several reports go to it, `report` refuses and says so.
- `-o PATH` for exactly one report, when `PATH` is not a directory: that report is written to the file `PATH`.
- With `-url`, the default is standard output; `-o` sends the report to a file or directory instead.

### What a report never claims

A report never says what the evidence does not hold. It says so under "Missing from the evidence store" when:

- the row has no control;
- a body was not kept;
- the row has no `owner_by`;
- the evidence file comes from an older azhaq, so it has no run date.

A write's before-and-after reads of the owner's object are not kept, and the report says so. A create that was not read back says so too, and a create's report gives no confidence (`unrated`).

`roles.db` keeps one row per method, URL and owner. When two roles both created in the same collection (`POST /books/v1` in each HAR), each owner's row is kept and each gets a report. With `-url`, both are written (to standard output only when one row matches; else to `DIR/reports` or `-o`); `-owner NAME` picks one. A `roles.db` an older azhaq wrote keeps one row per method and URL, and is read as it is.

### Redaction

`-redact` is for a report that leaves the engagement.

- The host becomes `<host>`, where it is a host: a word or a path segment that holds its name (`app` in `application` or `/app/`) stays.
- The identifier in the route and the values of identifier fields in the kept bodies become `<id-1>`, `<id-2>` and so on. Identifier fields are `id`, `*Id`, `username`, `owner`, `email` and similar.
- The values that fill the route's path parameters (`{username}`) are identifiers too: a write from a history file names the route the runs found, so its URL, title, file name and curl lines show `{username}` or `<id-1>`, not the user.
- Any token is removed.
- Role names stay: they are the tester's own labels.

Read a redacted report once before sharing it. An identifier that no kept body names in an identifier field is not masked.

## Flags

<!-- flags:begin report -->
| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-findings` | bool |  | write the findings records of a workspace instead of roles reports, in three tiers counted apart: findings (rows whose own answer shows the thing named, each with its request, the excerpt of the answer, the stage that found it and a command that reproduces it), identifications (a product and version, with the advisory match where there is one) and leads (inferred from a name, a path or a guess, each with the check that would prove it); a workspace with no qualifying rows writes an explicit empty record set and exits 0 |
| `-db` | string |  | with -findings: the workspace database the records are read from |
| `-run` | string |  | with -findings: the one run to read, by the run_id of its summary (default: every run of the workspace, each row naming the run that found it) |
| `-roles` | string, repeatable |  | with -findings: the JSONL azhaq roles -json printed, so that a proved verdict is a record, as hunt -roles counts it |
| `-dir` | string |  | the -dir of the roles run (it holds roles.db) |
| `-url` | string |  | write up this one row (its URL as roles lists it); every cross-role finding by default |
| `-method` | string |  | the method of a write row (roles -replay-writes); a read's row by default |
| `-owner` | string |  | with -url: only the row of this owner, when several owners' requests share the URL and method (two roles creating in one collection); a report for each owner by default |
| `-format` | string | `md` | md or json |
| `-o` | string |  | FILE or DIR for the reports: a directory (it exists, ends in a slash, or several reports go to it) gets a file per report, any other path is the file of a single report; without -url, DIR/reports; with -url, standard output |
| `-redact` | bool |  | also mask hosts and identifiers (a report to share outside the engagement) |
<!-- flags:end -->
