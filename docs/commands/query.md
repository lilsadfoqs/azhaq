# azhaq query

Ask a database a precise question instead of reading the whole map.

## Synopsis

```
azhaq query -db FILE [-type T] [-role R] [-coverage C] [-status N] [-method M] [-host H] [-match TEXT] [-new] [-fields A,B] [-limit N] [-json]
```

## Examples

```
# Rows with the role auth
azhaq query -db app.db -role auth

# API routes that take POST, with only the fields you need, as JSON
azhaq query -db app.db -role api -method POST -fields key,methods,body -json

# URLs that answered with a server error
azhaq query -db app.db -type URL -status 5xx

# Hostnames the last run saw and the run before it did not
azhaq query -db h1.db -type Hostname -new

# Every target whose work failed: the list to retry
azhaq query -db app.db -failed

# The response headers and the start of the body a row kept
azhaq query -db app.db -match /login -fields key,status,headers,body_excerpt -json
```

## What it does

`azhaq query` reads the map of a workspace (`-db`, default the last run's) and prints the rows that match the flags you give. The best rows come first.

The filters are `-type`, `-role`, `-coverage`, `-evidence`, `-status`, `-method`, `-host`, `-scope`, `-since`, `-new` and `-match`. Each takes the values listed in Flags. `-match` is a case-insensitive text match on the key, or a regular expression with `-re`.

`-coverage` refuses a value no row can have (`-coverage visitd`) with a usage error that names the values it takes, as `export -coverage` does.

A port row (`-type Port`) has a `state` field: `open`, or `open|filtered` for a UDP port that neither answered nor was refused. The summary counts `open ports` and `open|filtered ports` apart, as nmap does, and a port is one row for each host, port and protocol.

## Output

Plain output is the matching rows of the map. `-json` prints one JSON object per row.

| Form | What it prints |
| --- | --- |
| `-json` | Map rows as `run -json` prints them, with `found_in`. |
| `-json -fields A,B` | Only the fields you ask for. |
| `-fields headers,body_excerpt` | The answer a web row kept: see [the answer a row kept](#the-answer-a-row-kept). |
| `-failed` | Every failed target instead of map rows. See the table below. |
| `-run ID` | The run to read, by the `run_id` of its summary (or the start of it, at least 4 characters): its rows, or with `-failed` its failed targets. The default is the newest run of the workspace. |
| `-runs` | List the runs the workspace holds, newest first: the `run_id`, when it started, how many entities it saw and the requests it sent. With `-json`, one object for each. |

`query -failed` reads the newest run of the workspace unless `-run ID` names another, and says which run it read in a note. A workspace is shared by every command that writes to it, so a later `probe` or `ports` is the newest run and leaves the earlier run's failures out of this list: when the run read has none and earlier runs of the workspace have, the note names them (`run ID has 1 failed target: azhaq query -db FILE -failed -run ID`). It prints one line for each failed target, sorted by target, once for each collector, source and error. A line is tab separated: the target, the collector (`COLLECTOR source NAME` for a source), the error, and the word `retryable` when a later try may work. With `-json` each row has these fields:

| Field | Meaning |
| --- | --- |
| `target` | The target whose work failed. |
| `collector` | The collector that did the work. |
| `source` | The third-party source, when a source failed. |
| `error` | What went wrong. |
| `retryable` | True for timeouts, resets, dropped connections, work cut short by `-timeout`, 429 and 5xx. |
| `repeatable` | Present and true for a failure that came the same way again (a read cut at the same length twice): not `retryable`, not asked by `-retry-failed`. The plain output ends the line with `repeatable`. |

The fields mean what they mean in the `failed` list of the summary: see [OUTPUT.md](../OUTPUT.md).

### The answer a row kept

A web row that a request answered keeps its response headers, the first 1024 bytes of its body and the time it was asked (see [What a row keeps](run.md#what-a-row-keeps-of-its-answer)). They are not in the default rows. `-fields` takes them, in text and with `-json`:

| Field | Meaning |
| --- | --- |
| `headers` | The response headers, each name with the list of its values. |
| `body_excerpt` | The first 1024 bytes of the body. In text it is one escaped line; in `-json` it is a string, and a byte that is not UTF-8 shows as U+FFFD (`-sr` keeps the exact bytes). |
| `body_length` | The size of the whole body. |
| `body_cut` | `true` when the body is longer than the excerpt. |
| `body_url` | Only in a workspace made before 0.28: after a redirect, the URL the body was of. A row holds the answer of its own URL now, so a redirect's body is its own and its target is a row of its own. |
| `asked_at` | When the request was sent, in UTC. |

A row that stands for several URLs (a template with a `count`) has none of them.

## Summary and exit codes

`query` prints every row that matches, unless `-limit` says otherwise. The summary then says how many matched.

`results` is the rows printed. `stored` is the stored rows the filters match: the same number as `results` unless URL templates fold several rows into one (a template row has a `count`) or `-limit` cuts the list. It is the number a command's summary gives for the same rows, so `run`'s `catchall` of 30 is `azhaq query -db FILE -type URL -coverage catchall` with `results` 1 and `stored` 30. The text summary says it when they differ: `16 rows (46 stored rows match, before templates fold and -limit cuts)`.

The summary and the exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes).

## Flags

<!-- flags:begin query -->
**Which rows**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-coverage` | string |  | coverage, comma-separated: visited, catchall, error, gone, hint, skipped, capped (a templated row holding a capped URL matches capped) |
| `-evidence` | string |  | how the route is known, comma-separated: answered, browser, described, called, linked, archived, guessed, given |
| `-failed` | bool |  | list every target whose work failed (timeouts, refusals, a source's errors): the list to retry |
| `-host` | string |  | entities on this host or under this domain |
| `-match` | string |  | keys that contain this text (case-insensitive), or match it as a regular expression with -re |
| `-method` | string |  | routes with this method: GET, POST, … |
| `-new` | bool |  | only what the last run saw that the run before it did not (a workspace) |
| `-re` | bool |  | -match is a regular expression |
| `-role` | string |  | roles, comma-separated: app, auth, forbidden, api, page, client-route, websocket, live, sibling, unresolved, dead, … |
| `-run` | string |  | the run to read, by the run_id of its summary (default: the newest run of the workspace) |
| `-runs` | bool |  | list the runs the workspace holds, newest first, with the run_id each is read by |
| `-scope` | string |  | target (what was asked about) or fanout (found on the way) |
| `-since` | duration |  | only what was first seen within this long |
| `-status` | string |  | statuses, comma-separated: 200, 401, 4xx, 5xx |
| `-type` | string |  | entity types, comma-separated: URL, Hostname, Domain, IPAddress, … |

**Output**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-db` | string |  | the database (default: the last run's) |
| `-fields` | string |  | print only these fields, comma-separated: key, type, role, coverage, status, answer, evidence, evidence_from, response_file, title, state, names, service, product, version, methods, params, body, scope, first_seen, found_in, watch, guard, protocol, namespace; headers, body_excerpt, body_length, body_cut, body_url, asked_at are the answer a web row kept |
| `-json` | bool |  | one JSON object per row, and the summary as JSON on stderr |
| `-limit` | int |  | rows at most, best first (default 0: all) |
<!-- flags:end -->
