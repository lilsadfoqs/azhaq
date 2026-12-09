# azhaq fuzz

Puts words from wordlists into a request, anywhere in it: the path, a query value, a header (virtual hosts), the method, a JSON or form body. Filters, auto-calibration and recursion are ffuf's. Replaces ffuf (see [Migrating](../MIGRATING.md#ffuf-azhaq-fuzz-and-azhaq-dirs)).

## Synopsis

```
azhaq fuzz -u URL | -request FILE  -w FILE[:KEYWORD] [-w …] [-mode clusterbomb|pitchfork|sniper] [-X METHOD] [-d DATA] [-H 'Name: value'] [-mc/-ms/-mw/-ml/-mr/-mt] [-fc/-fs/-fw/-fl/-fr/-ft] [-ac] [-recursion] [-e .php,.bak] [-enc 'FUZZ:urlencode'] [-x PROXY] [-replay-proxy PROXY] [-t N] [-rate N] [-p SECONDS] [-o FILE -of json|ejson|csv|ecsv|html|md|all] [-od DIR] [-json] [-db FILE]
```

## Examples

```
# paths and extensions, two directory levels, auto-calibrated
azhaq fuzz -u https://app.example.com/FUZZ -w common.txt -e .php,.bak -recursion -recursion-depth 2 -ac

# a JSON login: two wordlists read in step, match answers that say "welcome"
azhaq fuzz -u https://app.example.com/login -X POST -H 'Content-Type: application/json' -d '{"user":"USER","password":"PASS"}' -w users.txt:USER -w pass.txt:PASS -mode pitchfork -mr 'welcome'

# virtual hosts of an address, hiding one answer size, matches kept in a workspace
azhaq fuzz -u https://10.0.0.5/ -H 'Host: FUZZ.example.com' -w subdomains.txt -fs 4242 -json -db vhosts.db

# a request saved from Burp, sent through Burp again, with a report file
azhaq fuzz -request login.req -request-proto https -w pass.txt:PASS -mc all -fc 401 -o report.json -x http://127.0.0.1:8080

# one wordlist in each marked place in turn
azhaq fuzz -u 'https://app.example.com/api/§v1§/users/§1§' -w ids.txt -mode sniper
```

## What it does

1. Takes the request from `-u` or from a raw request file (`-request FILE`), with a keyword in it. `-u` takes one URL and is not repeatable: a value that holds a second `http://` or `https://` after a comma is a usage error (exit 2), so run `fuzz` once for each URL. The keyword is `FUZZ`, or the one you give in `-w FILE:KEYWORD`.
2. Reads the wordlists and combines them by `-mode`.
3. Sends one request for each combination. The scope, the budget, the pace and the ledger apply to each.
4. Counts each answer as ffuf does and applies the matchers, filters and calibration.
5. Prints one line for each match. `-o FILE` also writes ffuf's report.

A GET or HEAD input that declares a state change is held back, not sent, and listed under `skipped`: see [State-changing requests](../CONCEPTS.md#state-changing-requests) and [State-changing words](#state-changing-words) below. `-deny-path REGEX` keeps an input whose URL it matches from being sent, and lists it under `skipped`. A request to a host outside the scope is not sent.

## Output

A match is one line: the input and `[Status, Size, Words, Lines, Duration]`, then which matchers held: `Matched: -mc 302; -mr Location: index.php found in the headers: "…"`. `-v` adds the URL, `-s` prints the inputs only, and several keywords print one block each. With `-input-cmd` the position is shown, not the command's output. With `-json` you get one object per match, with ffuf's fields. `-o FILE` writes a report: see [Reports](#reports).

| Field | Meaning |
| --- | --- |
| `input` | An object keyed by keyword, the values in base64 as ffuf prints them. `FFUFHASH` is ffuf's name for the request. |
| `position` | The number of the input in the run. |
| `status`, `length`, `words`, `lines` | The answer's status, size, words and lines, counted as ffuf counts them. |
| `content-type`, `redirectlocation`, `url` | The answer's content type, its redirect target and the URL asked. |
| `duration` | Nanoseconds to the first byte. |
| `scraper` | Always `{}`. |
| `resultfile` | The `-od` file of the match. |
| `host` | The host and port asked. |
| `truncated` | `true` when the answer streams for ever (server-sent events, `multipart/x-mixed-replace`): it is read for 64 KiB or 2 seconds and then closed, and the size, words and lines are of what was read. A text line says `Body: cut`. |
| `matched` | The matchers that held and what each held on, in the order `-mc -ms -mw -ml -mr -mt`. Each has `matcher` (the flag), `value` (as given) and, for `-mc -ms -mw -ml -mt`, `got`: the answer's status, size, words, lines or milliseconds. For `-mr` it has `in` (`headers` or `body`), `text` (what matched) and `context` (the text with up to 24 bytes of the answer on either side). |
| `control` | Only with `-ac`, and only when the answer is the same as a calibration answer: its `url`, `status` and `size`. |

One line looks like this:

```
{"input":{"FFUFHASH":"YzdjOGEz","FUZZ":"YWRtaW4="},"position":12,"status":200,"length":483,"words":51,"lines":7,"content-type":"text/plain","redirectlocation":"","url":"…","duration":7596361,"scraper":{},"resultfile":"","host":"127.0.0.1:3001","matched":[{"matcher":"-mc","value":"200-299,301,302,307,308,401,403,405,500","got":"200"}]}
```

With the default `-mmode or` an answer is listed when any matcher holds, and `matched` names the ones that did: `-mc 302 -mr 'Location: index.php'` lists every 302 answer, as ffuf does, and only the one with that header has an `-mr` entry. `-mmode and` lists the answers every matcher holds for. A match that has no `control` was not compared with one: without `-ac` the run asks for no name that cannot exist. With `-ac`, an answer that has a calibration answer's status and the same bytes (the same once each one's own input is taken out, when the body was read) says which one; a filter set by calibration usually removes such an answer, so it shows when the filters you chose let it through (`-fmode and`).

## Summary and exit codes

The summary and the exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes). With `-json` the summary is one JSON line on stderr. These cases are specific to `fuzz`:

- Five unanswered requests in a row stop the run, because the target is down. The exit code is 3 and the origin is listed under "did not answer".
- With `-se` the run stops after twice `-t` failures of any kind in a row, as in ffuf. `-se-after N` names that number.
- `-sf`, `-sa` and `-maxtime-job` say what they did in the summary. The first two end with exit 4, the last adds a note.
  - `-sf` stops when over 95% of the first 50 or more answers are 403: `over 95% of the first N answers were 403 (-sf/-sa): the target is refusing, or the run is blocked`, where N is the number of inputs asked when the check ran: 51 or more.
  - `-sa` adds a stop at over 20% 429, which says the target is rate limiting: lower `-rate` or `-t`.
  - The summary gives the command that goes on, with `-start N`.
- A report that cannot be written is a `failed` entry, not a silent loss. The exit code is 3. The place is tested before the first request.
- A note counts the preflight and postflight requests sent: they are in the request total. One that failed is a `failed` entry, `preflight/postflight failed: …`, and the exit code is 3.
- A request that failed after its one retry is a `failed` entry for its class of error (`connection refused`, `timeout`, `connection reset`, `connection closed (EOF)`, `no such host`, `TLS error: …`), with `count`, the hosts it went to and `retryable`: true for a timeout, a reset, a closed connection or a 5xx, false for a refusal, a name that does not exist or a TLS fault. A note gives the first error text of each class, with the URL left out: `4 requests failed with connection refused; the first: Get "…": dial tcp 127.0.0.1:5999: connect: connection refused`.
- With `-db`, each failed target and class is stored as a failure row, so `azhaq query -db DB -failed` lists it (`http://127.0.0.1:5999/	azhaq-fuzz	connection refused`). `azhaq resume -retry-failed` does not apply to a fuzz run and says so; the failed requests are asked again by running the fuzz command again.
- With calibration on, a note says what it filtered: `auto-calibration filtered out answers with size 1234`.
- Calibration that could filter nothing is exit 3, not 0: see [A catch-all page that changes each time](#a-catch-all-page-that-changes-each-time).
- The summary also counts the requests the scope held back and the copies `-replay-proxy` sent: see [Scope, budget and pace](#scope-budget-and-pace).

## Details

### Reports
`-o FILE -of FORMAT` writes ffuf's report files, in the order the inputs were asked. They are written when the run ends, also when it is stopped by `-maxtime`, the budget or Ctrl-C.

| `-of` | File |
| --- | --- |
| `json` (the default for any name but the suffixes below) | `{"commandline","time","results":[…],"config":{…}}` |
| `ejson` | the same without `config`, `input` values in base64 |
| `csv`, `ecsv` | a header of the keywords, then the columns below; `ecsv` has the input values in base64 |
| `html`, `md` | ffuf's page and table |
| `all` | one file of each of the six, named FILE.json, FILE.ejson, FILE.html, FILE.md, FILE.csv, FILE.ecsv |

- In `json`, `results` are the `-json` lines above, with `input` values as plain text.
- `config` holds ffuf's keys for the run: `url`, `method`, `headers`, `matchers` with the filters calibration added, `inputproviders`, …
- The columns of `csv` and `ecsv` are `url,redirectlocation,position,status_code,content_length,content_words,content_lines,content_type,duration,resultfile,Ffufhash`. `duration` is as Go prints it (`1.2ms`).
- A name ending `.csv`, `.ecsv`, `.html`, `.md` or `.ejson` takes that format without `-of`.
- A name ending `.txt` and no `-of` gets the text of stdout, as before.
- `-or` writes no file for a run with no matches, and the summary says so.
- `-od DIR` writes each match's request and answer as one file, named by the md5 of its text. It is shown as `| RES |` in the text output and as `resultfile` in the reports.
- `-db FILE` keeps the matches in a workspace as ffuf results are, for `query`, `show` and `export`.

### ffuf's flags, by job
`fuzz` takes ffuf's flags and counts as ffuf does. Words are spaces plus one, lines newlines plus one, with the same match and filter rules and the same calibration. A command line moved from ffuf gives the same results.

- **Input**
  - `-w FILE[:KEYWORD]` is repeatable. `-w a.txt,b.txt` takes two lists, and `-` reads stdin.
  - Two lists on one keyword (`-w a.txt -w b.txt` or `-w a.txt,b.txt`, both `FUZZ`) are one list, a then b, whatever the `-mode`: 8 and 3 words are 11 requests. ffuf combines them in `-mode clusterbomb`: 24 requests. The summary says so (`2 wordlists share the keyword FUZZ (8 and 3 words): joined into one list of 11 words …`). Give each list its own keyword (`-w a.txt:FUZZ -w b.txt:W2`) to combine them.
  - A word that is in a list twice is asked twice: no request is left out because it was sent before.
  - `-mode clusterbomb|pitchfork|sniper` combines the lists. `§…§` marks the places.
  - `-e` adds extensions, `-ic` ignores comments, and `-D` reads dirsearch lists, where `%EXT%` stands for each extension.
  - `-enc 'FUZZ:urlencode b64encode'` encodes a keyword. The encoders are `b64decode`, `b64encode`, `hexdecode`, `hexencode`, `jsonescape`, `jsonunescape`, `lower`, `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `unicodedecode`, `unicodeencodeall`, `upper`, `urldecode`, `urlencode`, `urlencodeall`, `utf16`, `utf16be`, `xmlescape` and `xmlunescape`, run in process, and a `.tmpl` file with `#PAYLOAD#` is one too. ffuf's `htmlescape` and `htmlunescape` are not available: they are refused.
  - `-input-cmd`, `-input-num` and `-input-shell` take the words from a command.
  - `-request FILE` reads a raw request as Burp saves it, and `-request-proto` gives its protocol. `-u`, `-X`, `-d`, `-H` and `-b` replace parts of it.
- **Request**
  - `-u`, `-X`, `-d` (also `-data`, `-data-ascii`, `-data-binary`), `-H`, `-b` (also `-cookie`), `-r` and `-timeout`.
  - A word goes into the URL as written, as in ffuf, so where `FUZZ` stands decides what it is: in the path, a `#` starts a fragment that is never sent (`#note` asks `/`, `x#y` asks `/x`), a `?` starts the query, a space is sent as `%20` and a `%` that is not an escape (`50%`) makes a request that cannot be built, counted as a failure. After `?q=` the word is the value and is sent as written. `-raw` sends the path and query as written, `#` included. `dirs` is different: its word is always a path ([dirs](dirs.md#words-are-paths)).
  - A `-d` body goes out with `Content-Type: application/x-www-form-urlencoded`, as ffuf sends it, unless `-H` (or the `-request` file) gives a Content-Type.
  - `-timeout` is seconds per request, as in ffuf.
  - `-x` sends every request through an http, https, socks5 or socks5h proxy.
  - `-replay-proxy` sends each match once more through a proxy such as Burp.
  - `-ignore-body`, `-raw`, `-sni`, `-http2`, `-cc` and `-ck`.
  - Servers back to TLS 1.0 are reached.
  - A body compressed with gzip, deflate or brotli is decoded. So `-fs` counts the decoded bytes, even when `-H 'Accept-Encoding: gzip, deflate, br'` is given.
- **Matchers and filters**
  - `-mc -ms -mw -ml -mr -mt` match, and `-fc -fs -fw -fl -fr -ft` filter.
  - `-mt '>1000'` and `-ft '<100'` compare the milliseconds to the first byte.
  - `-mmode` and `-fmode` combine them.
- **Calibration**: `-ac`, `-ack`, `-acs basic|advanced|NAME`, `-acc STRING` and `-ach`. See [Calibration](#calibration).
- **Recursion**: `-recursion`, `-recursion-depth`, `-recursion-strategy default|greedy` and `-maxtime-job`.
- **Pace and stops**: `-t`, `-rate`, `-p 0.1` or `-p 0.1-2.0`, `-maxtime`, `-sf`, `-sa` and `-se` with `-se-after N`.
- **Reports**: `-o FILE` with `-of json|ejson|csv|ecsv|html|md|all`, `-od DIR` and `-or`. `-json` prints ffuf's fields on stdout.
- **Settings**: `-config FILE`, else `~/.config/ffuf/ffufrc` or `~/.ffufrc`. They are ffuf's TOML settings, read as flags in front of the command line's own.

### Preflight and postflight
- `-preflight FILE` and `-postflight FILE` name raw request files, sent before and after each request.
- `-preflight-var 'TOKEN:name="csrf" value="([^"]+)"'` or `-preflight-var-auto 'TOKEN:csrf'` reads a value from the answer. `TOKEN` in the request stands for it.
  - `-preflight-var-auto` reads a form field, meta tag, cookie or header by name, whatever its quotes or attribute order. `TOKEN:form:user_token` names the source (`form`, `meta`, `cookie`, `header`; the older `TOKEN:[form]user_token` works too). Without a source, azhaq looks in all four and says so when the name is in two with different values.
  - Every occurrence of the name is replaced, in the URL, the body and the header values. A variable named like a field (`-d 'user_token=user_token'` with `-preflight-var-auto user_token:form:user_token`) loses the field's own name: the server sees no `user_token`, and every answer is a miss. Before it sends, the run says so on stderr (and in the summary's notes, under `-s` too), names the places (a query parameter or form field, a JSON key, a cookie, a path segment that is more than the name) and suggests a name that is not in the request, such as `TOKEN` or `TOKEN2`. It is a note, not an error: a field named by its own token (`-d 'TOKEN=1'`) is meant, and the run goes on. The name as a value, as a whole path segment or as a header's name is not a clash: a header's name is never replaced. A `-postflight-var` is checked against the later postflight files only.
- `-preflight-mode` and `-preflight-error` set when they run and what a failed one does.
- A cookie a flight's answer sets (`Set-Cookie`) goes with the requests after it to the same host, as a Burp macro's session does: the next flight, the fuzz request and the postflight. With `per-request` the cookies are those of that request's flights; with `per-thread` each thread keeps its own, and what its postflight sets goes on. They are merged with `-b` and a `Cookie` header: the flight's newer value wins for the same name, other names stay. A cookie the answer expires is dropped.
- They carry your `-H` and `-b`. Each goes through the scope, the budget, the pace and the ledger.
- With `-preflight` or `-postflight` the inputs run one at a time, whatever `-t` says: each input's preflight, request and postflight are one sequence, and the next starts when it ends. The flights are the session's state (a GET of the login page rotates its CSRF token), so sequences that overlapped would send a token already replaced. A note in the summary says so.
- A value read from an answer can never change the scheme, host or port of a request. ffuf's `-preflight-anyhost` does not exist here.
  - Values come from the target, and the request carries your cookies and headers. A `Host: TOKEN` line or a `TOKEN/path` is refused: `preflight/postflight failed … cannot choose where requests go`. The failure makes exit 3.
  - Put the host in the request file. `… is outside the scope` means the file names a host the run may not touch: `-allow HOST` adds it, next to the host of `-u`, which `-allow` no longer adds for you.

### Steering a run
- `-control FILE` steers a run that goes, in place of ffuf's console. A line added to the file is a command: `echo 'rate 2' >> FILE`.
- The commands are `rate 2`, `pause`, `resume`, `fs 4242`, `afs 100`, `fs none`, `show`, `savejson out.json`, `queueshow`, `queuedel N`, `queueskip` and `stop`.
- With stderr on a terminal and no `-s`, `-silent` or `-json`, a status line is printed over itself each second.

### Calibration
- Calibration is off unless `-ac` is given. `-acs`, `-acc` and `-ach` imply it, as in ffuf, so the matches are ffuf's for the same flags.
- It needs the keyword `FUZZ`, or the one `-ack` names, in the request. Without it a note says nothing was calibrated.
- `-rate` paces its guesses like any request, and `-max-requests` counts them. ffuf's are unpaced and not counted.
- The default strategy asks 6 guesses: `admin…`, `.htaccess…` and a random name, each at two lengths. At `-rate 5` they take about a second.
- At `-rate 5` a sweep takes about (guesses ÷ 5) seconds longer than ffuf's, and stays within your rate.

### A catch-all page that changes each time
- ffuf's calibration filters one exact size, word count or line count that all its answers share. When the page changes on every request (a nonce, a counter, a build stamp) they share none, and ffuf lists every word, a virtual host or a path alike.
- `fuzz` then reads what the page is from the answers of one status: the title they all have, the tag names they use and the words they all show. A match of that status with the same title, only those tags and at least 80% of those words is held back, and the summary counts them: `7 answers looked like the page that names that cannot exist get … and were held back, not listed (-ac=false lists them)`. A host or path that answers a page of its own is listed.
- The page needs a title all answers share or at least 3 shared words. Without them calibration filters nothing: the summary says `auto-calibration: … set no filter and the wildcard answers are listed with the matches` and the exit is 3, because the list may hold wildcard answers.
- With `-ac`, a match that answers with an error or a redirect (status 300 and above) and names its own path (in the body or the Location) and, once that is taken out, is the answer of a name asked under it (`api/<random>` for `api`), is listed with that control as its `control` and the text line says `the answer of /api/<random> too: this prefix's catch-all`; the summary counts them (`2 matches answered like their prefix's catch-all; listed, ranked last`). No match is dropped for it. It applies when the keyword ends the URL's path (`http://app/FUZZ`); the control is one request for each prefix, counted in `requests` and the ledger, and a match that answers differently has none. See [dirs](dirs.md#an-error-page-that-names-its-path).
- With `-ac` on, answers are read into memory until calibration is done (and for the whole run with `-ach`, or when a page shape was learned), where ffuf only counts them. When the keyword ends the URL's path, an answer after calibration is also read when its status is 300 or above, and only then.

### Matching and wordlists
- `-mr` and `-fr` read the response headers, one `Name: value` line each, followed by the body, as ffuf does: `-mr 'Location: index.php'` matches a header.
- Several matchers join with `-mmode or` (the default: any one holds) or `-mmode and` (every one holds), and several filters with `-fmode or` (any one drops the answer) or `-fmode and` (every one must), as ffuf does.
- The default matcher is `-mc 200-299,301,302,307,401,403,405,500`, unless `-ms`, `-mw`, `-ml`, `-mr` or `-mt` is given alone, as in ffuf: it is ffuf's own list, so a ported ffuf line gives ffuf's report. A moved route answered `308` is not in it; `-mc` with 308 added matches it, and `dirs` matches it by default.
- An empty line of a wordlist is a word: `FUZZ` is replaced by nothing, so a wordlist that starts with a blank line asks the base URL (as in ffuf).
- With several wordlists, `-mode pitchfork` runs as long as the longest list. The shorter ones start over. 4 users and 3 passwords make 4 requests, as in ffuf 2.3.

### Stopping and resuming
- A run stopped by `-max-requests`, `-maxtime`, the kill file or Ctrl-C keeps in its `-db` the exact inputs it asked. `azhaq resume -db FILE` asks only the others, so no input goes out twice, and its summary counts only what it newly did. Workers answer out of order, so the inputs asked are not always the first N.
- `-quiet` prints no matches and no progress, only the summary; the matches are still counted and kept by `-db` and `-o`.
- The command is stored without its secrets (`-b`, a credential `-H`, a proxy's password), with its files by full path: see [resume](resume.md#which-flags-come-back). Give the secrets again after `-db`.
- With `-db`, the workspace holds the command from the first request on, and the inputs asked and the matches so far are kept every second. A run killed with SIGKILL, a crash or a power cut is continued by `azhaq resume -db FILE` from the last second kept: the inputs it asked since then are asked again (the summary counts them), and a write (`-X POST`, `-d`) the ledger lists is never sent again, whatever it was for. A run with `-recursion` or `-control` goes on from its first input, since the directories found and the filters changed are not in what is kept; it too holds back the writes already sent. With `-ledger off` nothing says what was sent after the last second, so a write may go out twice.
- The `-start N` in the summary's command is the first input not asked in a row. Run by hand, it may repeat inputs past it; `azhaq resume` does not.

### What goes out
- The request carries the headers ffuf sends: no `Accept`, `Accept-Encoding: gzip`, and yours from `-H`. So a size matches ffuf's for the same server.
- The `User-Agent` is a Chrome's unless `-H` gives one.
- A header that names a host, such as `Host`, is held to the scope too: see [Hosts named in headers](../CONCEPTS.md#hosts-named-in-headers).
  - `-u https://10.0.0.5/ -H 'Host: app.example.com'` and `-H 'Host: FUZZ.example.com'` run as in ffuf. With `-allow 10.0.0.5`, a word that names another host is counted and not sent.
  - A `Host` from a `-request` file is not typed by you. One that differs from `-u` is refused unless `-allow` names it.

### State-changing words
- One difference from ffuf: a GET or HEAD that declares a state change because of a word of a wordlist is held back, not sent ([State-changing requests](../CONCEPTS.md#state-changing-requests)). A note before the first request says how many words of each list are held, each held input is listed under `skipped` and as a row of `state_changing` with the status `held back`, and the summary counts them in `state_changing_held`.
- The URL you type is yours, a target you gave ([State-changing requests](../CONCEPTS.md#state-changing-requests)): when it names a state change by itself (`-u https://h/logout?x=FUZZ`), no word is held. A write (`-X POST`, `-d`) is not held: it is a request you asked for by its method.
- With several lists the note counts the words of each list tried alone in the URL; the summary counts every input held. A line that starts with `#` is a word, unless `-ic` is given.
- A held input is not asked, so with `-db` the workspace keeps the run open for it: `azhaq resume -db FILE -send-state-changing` asks the inputs held back and nothing else, and the summary's `next` names that command. A plain `resume` holds them again.
- `-e` adds each extension after the whole word, its query included (`console?action=stop` is also asked as `console?action=stop.php`), and an input made so is held as its word is; the note counts both.

### Scope, budget and pace
- The host in `-u` is the scope unless `-allow`, `-deny` or `-scope` say otherwise. When the keyword starts the host, as in `FUZZ.example.com`, the scope is its domain.
- A request to a host outside the scope is not sent, and the summary counts it.
- Every request goes through the run's budget and pace (`-max-requests`, `-rate`) and the ledger, and stops at the kill file.
- A request that failed is a failure of the run, the last one before `-max-requests` included: a request that failed and whose retry the cap refused is listed under `failed` with its cause, and the run stops with exit 4 (the limit takes the exit code; the failure is in the summary and in `azhaq query -failed`).
- With `-resolvers` a name in the request is looked up at those resolvers only, as in every command that takes the flag: the system's resolver is never asked, and a name they do not answer fails.
- `-x` (also `-proxy`, as on the other commands) and `-replay-proxy` need their scheme, as in `http://127.0.0.1:8080`. `-x` sends everything, loopback included. Without it, `HTTP_PROXY` and `HTTPS_PROXY` apply by Go's rule, as in ffuf: a loopback target stays direct: [Proxies](../CONCEPTS.md#proxies). `-replay-proxy` is not read from the environment.
- The copies `-replay-proxy` sends go to the proxy you named. They are not requests to the target, so they are not in the ledger, the budget or the pace. The summary says how many were sent.

### Not in `fuzz`
- ffuf's scrapers: `-scraperfile` and `-scrapers`.
- `-search` and its history files. `-db` and `azhaq show` keep the matches.
- `-audit-log`. The hash-chained `-ledger` is the record of requests.

## Flags

<!-- flags:begin fuzz -->
**Targets and input**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-u` | string |  | target URL; the keyword (FUZZ) may stand anywhere in it, in the host too |
| `-w` | string, repeatable |  | wordlist FILE[:KEYWORD] (- for stdin; repeatable; a comma list is several; the keyword is FUZZ without one) |
| `-start` | int |  | skip the first N inputs: where a stopped run left off (its summary gives the command) |
| `-scope` | string |  | a program's scope: a file or hackerone, bugcrowd, intigriti, yeswehack |
| `-program` | string |  | the program to take from a -scope list |

**What to ask**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-mode` | string | `clusterbomb` | how several wordlists combine: clusterbomb (every combination), pitchfork (line by line) or sniper (one wordlist in each §marked§ place of the request in turn) |
| `-e` | string |  | extensions added to each FUZZ word, comma-separated: .php,.bak |
| `-recursion` | bool |  | descend into directories found (the URL must end with FUZZ) |
| `-recursion-depth` | int |  | levels of recursion (0: no limit) |

**Matchers and filters**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-mc` | string |  | match these statuses, comma-separated values and ranges, or all (default 200-299,301,302,307,401,403,405,500, ffuf's, unless another matcher is given) |
| `-mr` | string |  | match answers (headers and body) with this regexp; the keyword stands for its input |
| `-fc` | string |  | filter out these statuses |
| `-fs` | string |  | filter out these response sizes |
| `-fl` | string |  | filter out these line counts |
| `-fw` | string |  | filter out these word counts |
| `-ac` | bool |  | calibrate the filters on names that cannot exist, as ffuf does (off by default, as in ffuf; -acs, -acc and -ach turn it on too) |

**The request**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-X` | string |  | HTTP method (default GET, POST with -d); the keyword may stand in it |
| `-d` | string |  | request body; the keyword may stand in it. Sent as a form (application/x-www-form-urlencoded) unless -H gives a Content-Type |
| `-H` | string, repeatable |  | header "Name: value"; the keyword may stand in name and value, Host included (repeatable). A header that names a host (Host, X-Forwarded-Host, X-Host, X-Original-Host) joins the target when no -allow, -deny or -scope is given; with one, the host must be in the scope |
| `-r` | bool |  | follow redirects |
| `-request` | string |  | read the request from this file (a raw HTTP request, as Burp saves it); -u, -X, -d, -H and -b replace what it holds |
| `-request-proto` | string | `https` | the protocol for the URL a -request file's Host header gives |

**Before and after each request**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-preflight` | string |  | a raw request file sent before each fuzzing request (repeatable, in order); it carries -H and -b of the command, and is held to the scope, budget and pace |
| `-preflight-mode` | string | `per-request` | per-request: the preflights run before each request; per-thread: once for each thread, its values kept |
| `-preflight-error` | string | `abort` | abort: a failed flight fails the request; ignore: it is noted and the request goes on without the flight's values |
| `-preflight-var` | value, repeatable |  | a value read from the answer of the -preflight before it: NAME:regexp (the first group; the body, then the headers); NAME in later requests stands for it |
| `-preflight-var-auto` | value, repeatable |  | a value read from that answer by name: NAME:key tries a form field, meta tag, cookie and header, NAME:form:key (or meta, cookie, header) names one |
| `-postflight` | value, repeatable |  | a raw request file sent after each fuzzing request that was answered |
| `-postflight-var` | string |  | like -preflight-var, for the -postflight before it |
| `-postflight-var-auto` | string |  | like -preflight-var-auto, for the -postflight before it |

**Scope and safety**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-allow` | string, repeatable |  | a domain, host or address range the run may touch; HOST:PORT allows that host on that port only (repeatable); default: the host of -u |
| `-deny` | string, repeatable |  | a domain, host or address range the run must not touch |
| `-deny-path` | string, repeatable |  | a regular expression on a URL's path and query: an input whose URL it matches is never sent, and is listed as not requested |
| `-send-state-changing` | bool |  | send the GETs and HEADs that are held back because a word of a wordlist makes their own name declare a state change; azhaq docs concepts says which (State-changing requests) |
| `-kill-file` | string |  | stop all sending when this file exists, so that no request starts after it, and exit 4; azhaq resume works once it is removed (default DB.stop) |
| `-ledger` | string |  | write every request, connection and DNS query the run sends (to targets, third-party sources and resolvers) to this file, a chain of hashes that azhaq ledger -verify checks (default DB.ledger.jsonl next to the workspace; off: none; with a temporary database, only when given) |
| `-seal-to` | string |  | when the run ends, append the ledger's seal as one JSON line ({"time","ledger","seal","entries"}) to this file, or POST it to this URL: kept where the run's own files are not, so azhaq ledger -verify -seal can tell the ledger from one with lines removed and the rest re-chained to look intact |

**Pace and limits**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-rate` | float |  | requests per second, over all (0: no pace) |
| `-t` | int | `40` | requests in flight |
| `-p` | string |  | seconds each thread waits after a request: 0.1, or a random time in a range 0.1-2.0 |
| `-timeout` | seconds | `10` | each request's timeout, in seconds |
| `-maxtime` | seconds |  | stop after this many seconds and say so (0: no limit) |
| `-max-requests` | int |  | requests this run may send (0: no cap) |
| `-se-after` | int |  | stop after this many requests in a row failing, in place of -se's twice -t |
| `-control` | string |  | steer the run from this file: lines added to it are commands (rate N, pause, resume, stop, fc\|fs\|fw\|fl\|fr\|ft VALUE, afc… to add, none to remove, show, savejson FILE, queueshow, queuedel N, queueskip) |

**Session and network**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-x` | string |  | send every request through this proxy: an http, https, socks5 or socks5h URL |
| `-proxy` | string |  | the same as -x, as on every other command |
| `-replay-proxy` | string |  | send each match once more through this proxy (Burp, for the history); the copy is the proxy's own, not counted by -max-requests or -rate and not in the ledger |
| `-resolvers` | string |  | DNS resolvers: a file with one per line, or a comma list; each is ADDR, ADDR:PORT or udp:, tcp:, dot:, doh:URL[:get] and then the address (default: public resolvers). Named resolvers answer every name, special-use ones (.test, .local, localhost) included; the system resolver is never asked |

**Output**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-db` | string |  | keep the matches in this database for query, show, export and diff (default: workspace.db in the run's folder under ./.azhaq/runs; with AZHAQ_HOME=none none) |
| `-json` | bool |  | JSONL output, and the summary as one JSON object on stderr |
| `-o` | string |  | write the report to this file, in the format -of says (json by default; a name ending .txt gets what stdout shows, as before) |
| `-of` | string |  | the format of -o: json, ejson, html, md, csv, ecsv, all (all writes one file for each, with the suffixes) |
| `-silent` | bool |  | print the input values only, no progress; the summary only when something failed |
| `-quiet` | bool |  | print no matches and no progress, only the summary (on stderr); the matches are still kept by -db and -o |
| `-v` | bool |  | print the full URL and redirect location with each result |
| `-c` | bool |  | colour the status of each result in the text output |
| `-strict-exit` | bool |  | exit 3 for any failure, a target among many included (azhaq docs output: Exit codes says what exits 3 without it) |

<details>
<summary>Flags familiar from ffuf, other names and flags accepted with no effect (42)</summary>

| Flag | Type | Default | Meaning | Kind |
| --- | --- | --- | --- | --- |
| `-D` | bool |  | dirsearch wordlists: %EXT% in a line stands for each -e extension | ffuf's name |
| `-V` | bool |  | print the version | ffuf's name |
| `-acc` | string, repeatable |  | a name to calibrate with instead of the random ones | ffuf's name |
| `-ach` | bool |  | calibrate for each host and directory of the path (with a Host header or a keyword in the host) | ffuf's name |
| `-ack` | string | `FUZZ` | the keyword calibration replaces | ffuf's name |
| `-acs` | string, repeatable |  | calibration strategy: basic, advanced (adds the names as directories), or a file ~/.config/ffuf/autocalibration/NAME.json (repeatable or comma list) | ffuf's name |
| `-b` | string, repeatable |  | cookie data "NAME=VALUE; NAME2=VALUE2" | ffuf's name |
| `-cc` | string |  | client certificate file for TLS; -ck names its key | ffuf's name |
| `-ck` | string |  | client key file for TLS | ffuf's name |
| `-config` | string |  | read these settings from an ffuf configuration file (default: ~/.config/ffuf/ffufrc, else ~/.ffufrc); flags override it | ffuf's name |
| `-data-binary` | string |  | ffuf's alias of -d | ffuf's name |
| `-debug-log` | string |  | write each failed request and its error to this file | ffuf's name |
| `-enc` | string, repeatable |  | encoders for a keyword: 'FUZZ:urlencode b64encode' (repeatable); one of b64decode, b64encode, hexdecode, hexencode, jsonescape, jsonunescape, lower, md5, sha1, sha224, sha256, sha384, sha512, unicodedecode, unicodeencodeall, upper, urldecode, urlencode, urlencodeall, utf16, utf16be, xmlescape, xmlunescape or a .tmpl file with #PAYLOAD# | ffuf's name |
| `-fmode` | string | `or` | filters: an answer is dropped by any (or) or by all (and) of them | ffuf's name |
| `-fr` | string |  | filter out answers matching this regexp | ffuf's name |
| `-ft` | string |  | filter out answers by milliseconds to the first byte: >MS or <MS | ffuf's name |
| `-http2` | bool |  | use HTTP/2 where the server offers it | ffuf's name |
| `-ic` | bool |  | ignore comments in wordlists | ffuf's name |
| `-ignore-body` | bool |  | do not read the answer's body: size is the Content-Length, words and lines 0 | ffuf's name |
| `-input-cmd` | string, repeatable |  | a command whose output is the input, COMMAND[:KEYWORD], run for each number up to -input-num with FFUF_NUM set | ffuf's name |
| `-input-num` | int | `100` | how many inputs an -input-cmd gives | ffuf's name |
| `-input-shell` | string | `/bin/sh` | the shell that runs an -input-cmd | ffuf's name |
| `-maxtime-job` | seconds |  | give up a job (the first one, or a directory found by -recursion) after this many seconds and go on with the next (0: no limit) | ffuf's name |
| `-ml` | string |  | match these line counts (values and ranges) | ffuf's name |
| `-mmode` | string | `or` | matchers: an answer must match any (or) or all (and) of them | ffuf's name |
| `-ms` | string |  | match these response sizes (values and ranges) | ffuf's name |
| `-mt` | string |  | match answers by milliseconds to the first byte: >MS or <MS | ffuf's name |
| `-mw` | string |  | match these word counts (values and ranges) | ffuf's name |
| `-od` | string |  | keep the request and answer of each match as a file in this directory (its name is shown with the match) | ffuf's name |
| `-or` | bool |  | write no -o file when there are no matches | ffuf's name |
| `-raw` | bool |  | send the path and query as written, not encoded | ffuf's name |
| `-recursion-strategy` | string | `default` | default: directories that redirect to themselves; greedy: every match | ffuf's name |
| `-sa` | bool |  | stop on all of these: -sf, over 20% of answers 429, and -se | ffuf's name |
| `-se` | bool |  | stop on spurious errors: twice -t requests in a row failing (without it, five requests in a row that got no answer stop the run) | ffuf's name |
| `-sf` | bool |  | stop when more than 95% of the first 50 or more answers are 403 | ffuf's name |
| `-sni` | string |  | the server name for TLS (the keyword does not work here) | ffuf's name |
| `-cookie` | string, repeatable |  | ffuf's alias of -b | other name |
| `-data` | string |  | ffuf's alias of -d | other name |
| `-data-ascii` | string |  | ffuf's alias of -d | other name |
| `-header` | string, repeatable |  | same as -H | other name |
| `-s` | bool |  | ffuf's name for -silent | other name |
| `-noninteractive` | bool |  | accepted for ffuf's command lines: no effect (there is no console; see -control) | accepted, no effect |

</details>
<!-- flags:end -->
