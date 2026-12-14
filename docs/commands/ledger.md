# azhaq ledger

Check, count or export the record of every request, connection and query a run sent: to targets, to third-party sources and to resolvers.

## Synopsis

```
azhaq ledger -verify FILE | -summary FILE [-json] | -csv FILE
```

## Examples

```
# Is the chain intact, and does the run end with a seal?
azhaq ledger -verify app.db.ledger.jsonl

# Check it against a seal kept somewhere else
azhaq ledger -verify app.db.ledger.jsonl -seal HASH

# Count the requests by class, kind, method, host and scope rule
azhaq ledger -summary app.db.ledger.jsonl

# One row per request, for a spreadsheet
azhaq ledger -csv app.db.ledger.jsonl > sent.csv
```

## What it does

1. `-verify` recomputes the chain of hashes. It prints the number of entries and runs, whether the chain is intact, and the hash of the last seal. It checks the chain's integrity and nothing else: that a line names a request that was sent is how the run writes it ([what a line means](../OUTPUT.md#what-a-line-means)), not something `-verify` can see.
2. `-summary` counts the lines by class, kind, method, host and scope rule, with the first and last time.
3. `-csv` prints one row per line.

`-summary` and `-csv` leave the seals out. The ledger file itself is described in [OUTPUT.md](../OUTPUT.md).

## Output

### -verify

It prints the number of entries and runs, whether the chain is intact, and the hash of the last seal. When something is wrong it says what, in one line. The messages are listed under Summary and exit codes.

### -summary

The text lists the counts by `class`, `kind`, `method`, `host` and `rule`, with the first and last time. A line without a class, from a ledger written before classes, counts as a `target`. With `-json` it is one object:

| Field | Meaning |
| --- | --- |
| `entries` | How many lines the ledger holds. |
| `file` | The ledger file. |
| `first`, `last` | The first and last time. |
| `classes`, `kinds`, `methods`, `hosts`, `rules` | The counts by each. `classes.target` holds the `probe` lines too, which `requests` of a run's summary leaves out: the next two fields split them. |
| `requests` | The lines of class `target` and `proxy` that are not probes: the `requests` of the summary of the run that wrote them (a ledger that holds several runs gives their sum). The text says it on the line `the summary's requests`. |
| `probes` | The `probe` lines of class `target`: the writes `ports` made on a connection it had opened, which are the summary's `probes`. A total that is 0 is still there. |

### -csv

One row per line, with the columns `seq`, `time`, `class`, `kind`, `method`, `target`, `host`, `rule`, `collector`, `hash`, `proto`, `not_sent`, `purpose`, `vhost`, `body`, `attempt` and `conn`. The last five are for comparing a run with a proxy's log; they follow the others, which keep their places.

| Column | Meaning |
| --- | --- |
| `purpose` | What the request was for: `pages`, `scripts`, `controls`, `description checks`, and the like. |
| `vhost` | The `Host` header sent, when it is not the URL's. |
| `body` | The start of the sha256 of the request body, when it has one. |
| `attempt` | On an `http` line that was sent: 1 for the first try, 2, 3, … for a request sent again, by the run or by the HTTP client on a new connection. Empty on the other kinds and on a `not_sent` line. A ledger written before the field read 1 on every `http` line, since it did not mark retries. |
| `conn` | On an `http` line: `new` or `reused`, see [connections](#connections-and-requests-sent-again). Empty when a line does not say, and in a ledger written before the field. |

To compare a run with the log of the proxy it went through, join the two on method and URL. The proxy's log here is one `METHOD URL`, a tab and the status per line:

```
azhaq ledger -csv app.db.ledger.jsonl > sent.csv
python3 -c '
import csv
for r in csv.DictReader(open("sent.csv")):
    if r["class"] == "target" and r["kind"] == "http":
        print(r["method"] + " " + r["target"], r["seq"], r["attempt"], sep="\t")
' | sort > azhaq.tsv
sort proxy.tsv > proxy.sorted      # "GET http://example.com/a<TAB>200"
join -t "$(printf '\t')" azhaq.tsv proxy.sorted        # method and URL, seq, attempt, the proxy's status
join -t "$(printf '\t')" -v1 azhaq.tsv proxy.sorted    # sent by the run, never seen by the proxy
```

The `csv` module reads a target that holds a comma, as a query often does.

The `-proxy`'s own ask for its identity is a line of class `proxy`, left out by `r["class"] == "target"`; a proxy that logs it logs it as a request to itself. A request sent again is two lines with the same method and URL, told apart by `attempt`: the proxy's log has both when the first try reached it, and `join` pairs each with each (2 lines and 2 lines make 4 rows for that URL).

## Summary and exit codes

`ledger -verify` exits 3 when the chain is broken or lines follow the last seal:

| Result of `-verify` | Exit |
| --- | --- |
| The chain is intact and ends with a seal. | 0 |
| A line is not intact. The output names the first one: `line 3: hash does not match the content: the line was edited`. | 3 |
| Lines follow the last seal. The output says how many: `NOT SEALED: the last 9 were written after the last seal`. | 3 |
| With `-seal`: the chain is intact, but none of its seals is the one given. | 3 |

Lines follow the last seal when a run was killed, crashed or is still running, or when lines were cut from the end.

The summary and the other exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes).

## Details

### Classes

Each line has a class: `target` (a host the run was pointed at), `source` (a third party asked about the targets) or `dns` (a resolver). `-summary` counts by class, and `-csv` has a `class` column. A ledger written before classes has none on its lines: they read as targets and verify as before. The other way does not hold: an older azhaq cannot verify a ledger whose lines have a `class`.

### What a line means

A line says the request or connection left. One cancelled before it did (by `-timeout`, the kill file or Ctrl-C) has no line and is not in the summary's `requests`. [OUTPUT](../OUTPUT.md#what-a-line-means) says what leaving means for each kind.

Every request Chrome sends to a target is a `chrome` line, and Chrome sends none to a host outside the scope: a request it is not let send has no line and is counted as `blocked` in the summary's `browser_requests`. A command that a role runs with `-role-cmd` is in the ledger the same way (see [roles](roles.md)), unless it runs with `-role-cmd-direct` or makes a request without honouring the proxy variables.

### Connections and requests sent again

- Each `http` line says in `conn` whether its request opened a connection (`new`) or went on one an earlier request opened (`reused`). The line count stays the number of requests, and the `new` lines are the connections the HTTP transport opened for them: 20 requests on one kept-alive connection and 5 that each open their own are 25 lines, 6 of them `new`. The count is exact except at these edges:
  - A request that went on a kept-alive connection the server had dropped, and that the HTTP client wrote again on a new connection, has a line for each write: the first says `reused`, the second `new`.
  - A connection the transport dials and no request ends up using (it does so when a request waits for a pooled connection that frees up first) is on no line.
  - A request that went through the fallback client for an old TLS server is one line, and the fallback's connection is not marked.
  - A connect that is refused opened no connection: the line, which says the request was tried, has no `conn`. A connect that got through but whose TLS handshake failed says `new`.
- Through a `-proxy` the connection is the one to the proxy: `new` when the request opened a connection to the proxy, `reused` when it went on one already open, whatever the target is. For an `https` target through a proxy, a `new` line is a new tunnel.
- A `CONNECT` a forward proxy of the run was asked for is its own line with no `conn`: it is not counted a second time.
- `attempt` is 2, 3, … on the line of a request that the run sent again (`-retry`, `-retries`, after a `429` or `503` with `-backoff`, and the retries of a subdomain, URL-archive or parameter-search source, a crt.sh query or a notification); a first try has none in the file. A request the HTTP client writes again on its own, on a new connection, after the pooled one it was written on turned out closed, is a line of its own with the next `attempt`: the first write is `attempt` 1 (no `attempt` in the file) and the write again is 2. A connection found closed before anything was written to it is no write and has no line.
- A request written again is charged as a request: it counts in `-max-requests`, in the summary's `requests` and in the counts of its stage and purpose, and in `http_connections` when its connection is `new`. It is on the wire before it is counted, so it is never refused: when it spends the last of the budget its answer is kept and the next request is the one refused.
- A listener that keeps closing the connections it leaves open is asked on a new connection each time. The rule is this choice: after the second request to one origin (scheme, host and port) that the HTTP client had to write again, the run sends every later request to that origin on a connection of its own, until the run ends. One request written again alone, after an idle timeout for example, changes nothing. The choice costs a connection for each request to that origin and puts each request on the wire once.
- `conn` and `attempt` are fields on the line, inside the hash like the others: `-verify` still checks the chain and the seal. A ledger written before them has neither and verifies; an azhaq from before them cannot verify a ledger that has them.

### Sending a probe again

- A `probe` line holds the bytes the identification wrote to a connection, in hex, in `sent`. `body` is the start of their sha256, so the two agree: `echo SENT | xxd -r -p | sha256sum` starts with `body`.
- A line is the probe again: `echo SENT | xxd -r -p | nc -w 3 HOST PORT` sends the same bytes to the port in `target`, and `openssl s_client -quiet -connect HOST:PORT` in place of `nc` does it inside TLS (`proto` is `https`, or the bytes were written inside TLS).
- A write over 1024 bytes has no `sent`, only its `body`. No request azhaq's own probes send is that long.
- `sent` is one more field on the line, inside the hash like the others: `-verify` still checks the chain and the seal. A ledger written before it has none, and an azhaq from before it cannot verify a ledger that does.

### What -verify proves

- It proves only that no recorded line was edited, removed or reordered.
- It cannot see a run of lines cut from the middle, with the rest re-chained from there.
  - The re-chained lines have a new `seq`, `prev` and `hash`, written exactly as the ledger writes them.
  - The file is internally consistent, so recomputing the chain alone calls it intact and sealed.
  - It has a smaller entry count and a different last seal.
- Only a seal kept apart from the ledger's own file proves that this did not happen.

### Checking against a kept seal

- `-verify FILE -seal HASH` also requires that HASH be the hash of one of the chain's own seals.
- `-seal` also takes a file of one hash a line, or the JSON lines that `-seal-to` writes. They are matched by their `seal` field.
- It fails with exit 3 when no seal matches: `the chain is intact, but none of its seals is the one given`.

### Keeping the seal elsewhere

- `-seal-to FILE` is a flag of the run commands. When the run ends it appends one line, `{"time","ledger","seal","entries"}`.
- It appends to a file, or POSTs the JSON to an `http(s)://` URL.
- The seal then lives where the ledger's own files, and whoever could edit them, do not reach.

### The note in a run's summary

The summary of a run that wrote a ledger has this note:

```
ledger: N recorded in FILE: T to targets (R web requests, C connections, U UDP datagrams), S to third-party sources, D DNS queries, sealed HASH (azhaq ledger -verify FILE -seal HASH; the seal alone proves no line was later removed and the rest re-chained)
```

- `N` counts this run's lines, by what each was sent to. A class with no line is left out.
- `T` is what the summary's `requests` counts: the web requests (`http` and `chrome` lines), the connects (port scans, raw probes; the `tcp` lines) and the UDP datagrams (the `udp` lines) sent to targets, which `R`, `C` and `U` add up to. `U` is left out when no datagram was sent. The two numbers are one. `R` says `web requests` because `requests` alone is `T` in the summary's `requests`, its head line and `-max-requests`; only in `cost` (`cost.actual.requests`, the cost line) does it mean `R`.
- If they differ, the run ends with exit 1 and an internal error that names both numbers: `requests to targets and the -proxy, against the ledger's lines to them (azhaq ledger -summary FILE lists them by kind): the summary says 213, the rows say 214`.
- A run that continues a workspace adds a note that the file holds the lines of the runs before it too.

### Two runs on one file

- Runs that name the same `-ledger` file, at the same time or one after the other, append to one chain: each takes a lock on the file for every write, reads the file's last line again if another run wrote since, and continues from it. `-verify` accepts the result, and the lines of the runs are interleaved in the order they were written. This holds where the platform has a file lock: Linux, macOS, Windows and the BSDs. Elsewhere a writer that finds another run's lines in the file stops writing and says so when it ends.
- The `run`, `fuzz` and `roles` commands stop before they send a request when their `-ledger` file cannot be opened for appending (its folder is a file, or a read-only folder, say): exit 3 and a message that names the file.
- A file that cannot be locked (a path on a network or FUSE mount that refuses locks) is refused the same way when the ledger is opened, with the advice to use a path on a local disk. So is a file whose last line is cut.
- A ledger that fails in the middle of a `run`, `fuzz`, `roles` or `dns` command (a lock refused, a last line cut by a run that was killed, a write that failed) stops the run from sending, as the kill file does. Before a request, a connect (one by one or in a batch), a UDP datagram, a DNS query or the bytes of a probe go, the ledger is asked whether it can take the line, and one it cannot take is refused. The summary lists the failure with the file and the error, and the exit is 3, also when a kill file or a budget stopped the run first.
- What can still go out after that: at most one request per request already in flight at the moment the file failed, and Chrome's own requests.
- A run's note counts that run's lines only; the file's own line count includes the others'.
- `resume` reads the file as one run's: it takes the lines after the last seal for the run that was killed. Resume a run whose ledger no other run was writing at the same time, or the lines of the other run are taken for the killed one's.

## Flags

<!-- flags:begin ledger -->
| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-verify` | string |  | check the ledger's chain of hashes and its seal: exit 0 when intact and sealed, 3 naming the first line that is not intact, or the lines after the last seal |
| `-seal` | string |  | with -verify: a seal hash kept where the run's own files are not (or a file of one per line, or the JSON lines run's -seal-to writes) that must be one of the chain's seals; without it, -verify cannot tell the file from one with lines removed and the rest re-chained to look intact |
| `-summary` | string |  | count the ledger's requests, connections and queries by class, kind, host and method, with the first and last time |
| `-json` | bool |  | with -summary: one JSON object |
| `-csv` | string |  | print the ledger as CSV |
<!-- flags:end -->
