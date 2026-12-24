# azhaq roles

Map the same target once per session and show where the answers differ (access control).

`azhaq roles` maps the target once for each role. It then asks every endpoint any role reached with every other role's session, and compares the answers. You see endpoints that answer differently by session, objects one role reads or writes that belong to another, and sensitive fields that anyone reads.

## Synopsis

```
azhaq roles -role NAME[=Header: value] -role … [-role-login NAME=USER:PASS -login URL] [-id [ROLE:]NAME=VALUE] [-jsonl] -- RUN FLAGS; roles show -dir DIR URL [-method M] [-owner NAME]
```

## Examples

```
# an anonymous role and one signed-in role
azhaq roles -role anon -role 'user=Authorization: Bearer eyJ…' -- -url https://api.example.com/

# two users, with an identifier you know is alice's
azhaq roles -role anon -role 'alice=Authorization: Bearer eyJ…' -role 'bob=Authorization: Bearer eyJ…' -id 'alice:book_title=Alice book' -- -url https://api.example.com/

# an app that reads its session from a cookie: send the cookie as a header too
azhaq roles -role anon -role 'alice=Authorization: Bearer eyJ…' -role 'alice=Cookie: token=eyJ…' -- -url https://app/

# sign in with Chrome instead of copying tokens
azhaq roles -login https://app/login -role anon -role-login 'alice=a@x.test:pw' -role-login 'bob=b@x.test:pw' -- -url https://app/

# also ask alice's recorded writes with bob's session (this changes data on the target)
azhaq roles -role anon -role 'alice=Authorization: Bearer eyJ…' -role 'bob=Authorization: Bearer eyJ…' -har alice=alice.har -replay-writes post,put,patch -- -url https://api.example.com/

# one row's answers side by side, with a curl per role
azhaq roles show -dir azhaq-roles-20261028-101500 https://app/rest/basket/6
```

## What it does

1. Runs the map once for each role. The run options after `--` say what to map. A role sends only the headers it is given.

`-max-requests` in the run options is the budget of the whole command, as it is for every other command: the runs, the Chrome sign-ins, the history reads, the replay, the controls and the writes together send no more. Each role's run gets what the runs before it left, a history read, the replay, the controls and the writes stop at what is left, and a run that has no budget left does not start. When it is spent the command exits 4 and `stopped` names `-max-requests` and the stage it ended in. The summary says `request budget N for the whole command ... M sent`. `-replay-max` is one count for the history reads over all roles and the replay together: the replay gets what the history reads left. The Chrome sign-in that renews a session in the replay is held to what is left too.
2. Reads the requests an account sent, if you give a history file with `-har` or `-burp`. See [History files](#history-files).
3. Asks every endpoint any role reached with every other role's session. This is the replay. Each of its requests is a GET, and a GET is sent whatever its path is called: a page found as `/logout` is asked like any other. `-deny-path` keeps a path out. A role's own run holds back a GET found on the way whose own name declares a state change (see [State-changing requests](../CONCEPTS.md#state-changing-requests)); the history reads and the replay do not. When a run held such a GET or did not request it and a later stage sent it, the summary's note names the stages that sent it, with their request counts: `a role's run found it and did not request it, but the command sent it: the history reads (1 request), the replay (1 request)`. The replay, the history reads, the controls and the writes go through the run options' `-proxy` and to the addresses their `-resolvers` give, as the runs' own requests do.
4. Fills `{id}` routes with each role's own objects. The identifiers come from the sessions and the answers, or from `-id`.
5. Compares the answers and gives each endpoint a verdict. A cross-role read or write also gets a `confidence` and the evidence for it.
6. Asks each cross-role read again with a made-up identifier, to catch a route that answers any identifier. See [Negative controls](#negative-controls).
7. Checks each session during the replay and renews one that died. See [Canaries](#canaries).
8. With `-replay-writes`, also asks each role's writes with every other role's session. See [Writes](#writes).
9. Keeps the answers behind the rows in `roles.db`, in `-dir`. `roles show`, `report` and `hunt` read it. See [Evidence and roles show](#evidence-and-roles-show).

A role is one of four things:

- anonymous, with no headers
- headers you give it with `-role`
- headers a command prints, with `-role-cmd`, for tokens that live minutes
- a Chrome sign-in, with `-role-login`. Chrome is not run without its sandbox: where the system gives it none, `roles` stops with exit 2 before its first request (tried first, when a role signs in), and names `-chrome-no-sandbox`. Give it among the run options after `--` to allow it: it is a run option, not an option of `roles`, so before `--` `roles` says to put it after. `roles -h` says it under `-role-login`.

## Output

One row per endpoint whose answer depends on the session. Each row has the status, length and body per role, and a verdict. With `-all`, every endpoint compared is a row. With `-replay-writes`, there is one more row per write asked, with `method` set.

The text table names the roles and fields in brackets after the verdict. With `-json` or `-jsonl`, stdout holds one JSON object per row.

```json
{"url":"http://localhost:5000/books/v1/aliceBook","verdict":"reads another role's object",
 "template":"http://localhost:5000/books/v1/{book_title}","found_by":["alice"],"owner":"alice",
 "owner_by":"item of /books/v1: user alice names alice (sub claim of alice's token); the answer's owner alice names alice (sub claim of alice's token)",
 "readers":["bob"],"sensitive":["secret"],"status":{"anon":401,"alice":200,"bob":200},
 "confidence":"proved",
 "evidence":"bob got alice's answer (the same body, 79 bytes); item of /books/v1: user alice names alice; the answer's owner alice names alice; a made-up qmxreHtgf got bob 404; both ways: alice reads bob's too",
 "control":{"url":"http://localhost:5000/books/v1/qmxreHtgf","value":"qmxreHtgf","answers":{"bob":{"status":404,…}}},"both_ways":true,
 "answers":{"anon":{"status":401,"length":95,"hash":"…","error":true},
            "alice":{"status":200,"length":79,"hash":"9f…","keys":["book_title","owner","secret"],"sensitive":["secret"]},"bob":{…}}}
```

### Fields

| Field | Meaning |
| --- | --- |
| `url` | The endpoint's URL. |
| `verdict` | What the answers show. See [Verdicts](#verdicts). |
| `status` | Each role's status. `0` for a role that was never asked. |
| `dir` | The run's `-dir`, as an absolute path. `roles show`, `report` and `hunt` find the answers behind the row there. |
| `answers` | Each role's answer. See [Answers](#answers). |
| `found_by` | The roles whose own runs reached the URL, or, for an object URL, whose answers held its identifier. |
| `template` | For an object URL, the route it fills, such as `/books/v1/{book_title}`. |
| `owner` | The role whose own object it is. See [Who owns an object](#who-owns-an-object). |
| `owner_by` | What says the object is the owner's, to check in one look. See [owner_by](#owner_by). |
| `confidence` | `proved`, `likely` or `guess`: how surely the object is the owner's. See [Confidence](#confidence). |
| `evidence` | Why, in one line. See [evidence and control](#evidence-and-control). |
| `control` | What its readers got for a made-up identifier on the same route. |
| `compared_with` | What the verdict was compared with, as `request`, `answer` and `difference`: the owner's or another role's answer to the same request, or for a write the object read before it. |
| `failed` | On a write row: the requests that got no answer, and why. See [Summary and exit codes](#summary-and-exit-codes). |
| `truncated` | The roles whose answer body was cut: a route that streams for ever (server-sent events, `multipart/x-mixed-replace`) is read for 64 KiB or 2 seconds and then closed, as `probe` does, and a body past the read limit is cut there. The answer has `truncated` too, and its size and hash are of what was read. The text table marks the answer `:cut` and the row `· body cut: bob`. |
| `both_ways` | The owner reads one of its reader's objects on the same route too. |
| `session_suspect` | An answer was asked after its role's session last proved alive. See [Canaries](#canaries). |
| `write_verification` | On a write row: `proved`, `accepted-not-verified`, `refuted` or `unverifiable` (a create whose object could not be located). See [Verifying a write](#verifying-a-write). |
| `readers` | For verdicts that say who reads it: those roles. |
| `sensitive` | For verdicts about sensitive fields, and on object rows: the fields. |

`template` holds the path parameters filled with identifiers the roles' answers held, or given with `-id`. On a write from a history file it is the route the runs found that its URL fills (`/users/v1/{username}/password`), when one does; `report -redact` masks the values that filled its parameters. `owner`, `owner_by`, `confidence`, `evidence` and `control` appear on rows where a role reads or writes another role's object.

The text table prints `confidence` and `evidence` after the route. It marks a `session_suspect` answer with `?`, and the row with `· session suspect: bob`. A 2xx answer that counts as refused shows as `200:refused`.

### Verdicts

Verdicts are listed worst first, as `-json` gives them. A role reads an endpoint when it gets a 2xx answer that is not an error. [Reads and refusals](#reads-and-refusals) says what counts as a refusal.

| Verdict | Meaning |
| --- | --- |
| `anyone reads sensitive fields` | The anonymous role reads passwords, secrets, keys or card numbers, at any depth of the JSON, or a token another session reads too. |
| `reads another role's object` | A role reads the owner's object as the owner does, and a made-up identifier on the same route is not answered alike. |
| `answers any identifier` | As above, but the route answered a made-up identifier as a real object too. `confidence` is `guess`. |
| `every signed-in role reads the same object` | An object URL every signed-in role reads alike, owner unknown. |
| `roles read the same sensitive fields` | Several roles read the same values of sensitive fields: no session's own. |
| `same answer for a session that did not find it` | A role that never reached the URL gets the answer the role that found it got. |
| `signed-in only` | The anonymous role is refused, and every signed-in role reads it. |
| `only one role reads it` | Every other role is refused. |
| `some roles refused` | Some signed-in roles read it, and others are refused. |
| `different fields per role` | Every role reads it with the same status, with different nested fields. |
| `anyone reads the same object, signed in or not` | An object URL the anonymous role reads as the others do. Listed once per route. |
| `status differs` | Anything else, such as other redirects and 5xx. |

With `-all`, four more verdicts appear: `different data per role`, `same for every role`, `no role reads it` and `not answered`.

The text table writes the roles and fields in brackets:

- `[anyone reads sensitive fields: password]`
- `[bob, admin read alice's object]`
- `[answers any identifier: bob read alice's object and a made-up 1000014 alike]`
- `[alice, bob read the same sensitive fields: deluxeToken]`
- `[only admin reads it]`
- `[bob writes alice's object]`

The summary counts the verdicts of the rows listed. A note counts the endpoints compared and not listed:

```
58 more endpoints compared and not listed (34 same for every role, 23 no role reads it, 1 different data per role); -all lists them
```

#### Write verdicts

With `-replay-writes`, these verdicts join the list. Proved cross writes keep the top, above the reads. The "Listed" column says whether a row shows by default or only with `-all`.

| Verdict | Listed | Meaning |
| --- | --- | --- |
| `anyone writes another role's object` | yes | The anonymous role's write changed the owner's object. Proven. |
| `writes another role's object` | yes | A signed-in role's write changed the owner's object. Proven. The row has `readers`. |
| `writes another role's object: accepted; the change cannot be read back to confirm` | yes | Another role's write was answered 2xx, and nothing shows whether the owner's object changed. See Details. |
| `canary rejected: the server did not accept the value, so the write path was not exercised` | yes | With `-replay-writes-canary`: the server answered 400 or 422 to the canary value, so the write path was not tested. The row names the role, the field, the status and the start of the answer. |
| `the replayed write changed the sender's own object, not the owner's` | yes | A 2xx write whose owner's object is as it was, and whose sender's own object, read before and after, changed the way the write asks: the route writes the caller's record whatever the path names. The row has `readers` (the senders) and `effects`: whose object changed, where it was read, and the field before and after. Not a cross write, and not restored. See Details. |
| `would be sent (-dry-writes)` | yes | `-dry-writes`: nothing was sent. |
| `answered 2xx but changed nothing of the owner's` | `-all` | A 2xx answer, but the owner's object did not change as the write asked, or could not be read. Not a finding. A write that changed the sender's own object is the row above, not this one. |
| `creates in another role's collection` | yes | A POST another role was let to send, and something shows it crosses roles: the anonymous role was let to send it, or the object the create made (read from the answer to the create and from the read-back) belongs to the role whose request was replayed, by what that role's session says. A create, never another role's object written. |
| `create accepted: nothing shows it crosses roles` | yes | A POST another role was let to send, and neither of those is shown: the object may be its sender's own, as in a collection every signed-in user may post to. `created_owner` (sender, owner) and `owner_by` say whose object the create made when the answers say. Ranks as the row above. When the read-back works and the object is the sender's, every other role reads it once too: a role that reads it makes its own row, `reads another role's object`, with the create in `owner_by` and a made-up identifier as its control. A create that reuses an identifier that belonged to another role before and changes it is `creates in another role's collection`, told apart from a fresh create in `owner_by`. |
| `create accepted: the created object could not be located to check who reads it` | yes | A POST another role was let to send, but the object it made could not be located: no `Location`, no identifier in the create answer or the write that reads back, and no new or changed object in the collection as the creator read it before and after. The row is `unverifiable` in `write_verification`, says why and the manual step in `owner_by`, and claims no negative: nobody read the object back, so nothing shows whether it crosses roles. |
| `only its owner writes it` | `-all` | The others were refused: every other role's answer was a refusal. A 405 or 501 is not one. |
| `the owner's own write was refused` | `-all` | The owner was not let, or its empty write changed its object: nothing to compare. |
| `the other roles were refused` | `-all` | A DELETE, never asked of its owner, that no other role was let to send. |
| `the method is not allowed on this route (405 or 501): nothing is said about who may write` | yes | Every other role's write was answered 405 or 501: the route does not take the method. That is not a refusal of the role, so nothing is said about who may write. The row shows each role's status in `status` and `evidence`, and says when the owner's status is the one the history recorded because the owner's write was not replayed. The summary has a note for these rows. |
| `the method is not allowed for some roles (405 or 501) and the other answers were refusals, redirects or server errors: neither accepted` | yes | 405 or 501 among other answers, and no role was let. Only the refused are known to be kept out. |
| `the other roles' writes failed with a server error (5xx): neither refused nor accepted` | `-all` | Every other role's write was answered 5xx: nothing is said about who may write. |
| `the other roles' writes were refused or failed with a server error (5xx): neither accepted` | `-all` | No other role was let, some were refused (401, 403 and the like) and some got a 5xx. Only the refused are known to be kept out. |
| `the other roles' writes were redirected (3xx, not followed): neither refused nor accepted` | `-all` | Every other role's write was answered with a redirect, which no write follows: nothing is said about who may write. |
| `the other roles' writes were redirected (3xx, not followed) and refused or failed with a server error (5xx): neither accepted` | `-all` | No other role was let, some were redirected and some were refused or got a 5xx. Only the refused are known to be kept out. |

## Summary and exit codes

The summary and the exit codes are the shared ones: see [the summary](../OUTPUT.md#the-summary) and [exit codes](../OUTPUT.md#exit-codes). What is specific to `roles`:

- **Exit 3:** a signed-in role was refused wherever a session matters. The summary names it in a note. See [Dead sessions](#dead-sessions).
- **Exit 3:** a token has expired and nothing more can be said of it. A note says so. See [Expired tokens](#expired-tokens).
- **Exit 3:** a control request got no answer. See [Negative controls](#negative-controls).
- **Exit 3:** a replay read, a page of a role's history, a write, or the read of the owner's object after a write got no answer (a refused connect, a timeout, an answer cut short). The role is then missing from that row, and a note says how many requests and why; a write row says it in `failed` and `evidence`. A request a `-deny-path` rule keeps out is not one.
- **Exit 3:** a role's session failed its check during the replay and did not come back (`session_suspect` answers), or its `-role-cmd` failed when the replay asked for a new token.
- **Exit 3:** the `-ledger` file cannot be opened for appending: `roles` sends nothing, its sign-ins included, and the message names the file. A ledger that fails while `roles` is sending stops every send and ends it with exit 3, the file named in `failed`, also when `roles` stops before its replay.
- **Exit 4:** a role's run was stopped by a limit, or the replay was interrupted (Ctrl-C) with requests left. The summary marks it `stopped`.
- **Exit 2:** a header names a host outside the scope rule. Nothing is sent. See [Headers that name a host](#headers-that-name-a-host).
- A role whose run could not be done, such as a failed sign-in, ends `roles` with a summary whose `notes` say why.
- `requests` in the summary is every request `roles` sent to the targets: the roles' runs, the Chrome sign-ins (the first and each renewal), the requests of the `-role-cmd` commands that went through their proxy, the replays and every redirect hop they followed. It equals the target lines of `roles.ledger.jsonl`, or of the file `-ledger` names in the run options (`-- -ledger FILE`): one ledger for the whole command, written by the runs and by everything `roles` sends between them, sealed at the end. `-ledger off` writes none. A role's own summary line counts that role's run only, so they add up to less.
- `cost` sets the estimate of each stage beside what it sent, as for [run](run.md#summary-and-exit-codes): see [Cost by stage](#cost-by-stage).
- A run that replayed no write, whose `-har` or `-burp` histories hold POST, PUT or PATCH requests, ends its `next` with `azhaq roles … -replay-writes post,put,patch   (next pass, not run: N writes in the histories were not replayed with the other roles' sessions: at least R requests more (one for each write and other role, a floor: the reads that check them come on top), and each changes data on the target)`. `R` is each write sent once with every other role's session; the reads of the owner's object around it depend on the answers and are not in it. It is a line: nothing is replayed for it.
- With `-json`, stderr holds the summary only. The roles' runs print nothing. The summary says what they did not finish: `failed`, `unreachable`, `skipped` and `notes`.

## Details

### Cost by stage

`azhaq roles -plan …` (or `azhaq plan roles …`) prints what the command would send, by stage, and sends nothing. The summary of a run gives the same stages, each with its estimate and what it sent (`cost`, and a `cost:` line for each stage in the text summary). The stages are:

| Stage | What it sends | Estimate |
| --- | --- | --- |
| `sign-in` | Chrome's sign-ins, the first of each `-role-login` and each renewal, and the requests of each `-role-cmd` command through its proxy | 3 requests a sign-in (the page, the form's POST, the page it ends on), not counting its scripts, styles and images; a command's own are not known before it runs |
| `role maps` | each role's run | the run's own estimate for each role ([plan](plan.md#the-estimate)) |
| `history reads` | the pages of each role's `-har` and `-burp` files, read as the role | exact: one request for each page |
| `replay` | every endpoint asked with every role that did not reach it, and the checks of the sessions | each page the histories reached, asked of the roles that did not; the objects the answers name and the checks come on top. With the run options, the pages the runs reach are not known before |
| `controls` | one request with a made-up identifier for each cross read; with and without the session for each page a `-role-login` sign-in loaded, until a role has a session check | not counted before |
| `write replay`, `verification` | with `-replay-writes`, each write of the histories sent with every other role's session, and the owner's object read before and after | the history's writes for each other role; the PUT, PATCH and DELETE of the runs' routes come on top |

Stages that cannot be counted before say `not_counted`. The estimate has a ceiling beside its floor where the flags bound a stage, as [plan](plan.md#the-estimate) has: the history reads are at most one request for each page. The `verification` ceiling counts the reads the write replay can send to check a write: the owner's object before it (the write's URL, then each parent the replay asks), a read-back the maps know, the object read again after each other role's write, and each `-replay-writes-verify` read step for each role let. A POST's created object is looked for where the create's answer and the collection name it, which the answers decide, so the verification of a POST says `no_ceiling`, as do a sign-in, the replay, the controls and a run with the run options, whose maps find writes too (`-max-requests` of the run options sets one). `-replay-max` caps the replay and the stages after it. With `-max-requests` in the run options, the plan names the stage whose estimate passes the budget, and the budget's stop in the summary names the stage that sent its last request and what each stage had sent: a run that dies while Chrome signs in says `the budget was reached in the sign-in stage; by stage: sign-in 4, role maps 5`.

### Verdict details

- `anyone reads sensitive fields` holds even when every role gets the same answer.
- `reads another role's object`: the owner's object counts as read alike when the body is the same, or the fields are the same around the same identifier.
- An owner inferred from the answers whose object the anonymous role reads alike is public instead, so it is not `reads another role's object`.
- `answers any identifier`: the route's 2xx says nothing about who may read what.
- `roles read the same sensitive fields`: a token only its own session gets is not listed.
- `different fields per role`: fields under a list one role has empty are data, not fields. So is a field of a list's items that only holds true or false (`data[].liked`) and only one role gets.
- `anyone reads the same object, signed in or not`: `-all` lists every object, not one per route.

### Reads and refusals

A role reads an endpoint when it gets a 2xx answer that is not an error. A refusal is any of these:

- any 4xx status
- an error answered with a 2xx status
- a 2xx page that is its origin's refusal, such as `200 Access denied` (see [Refusal pages](#refusal-pages))
- a redirect to a sign-in page: a path such as `/login`, `/users/sign_in` or `/auth/…`, another site's sign-in service, or the `-login` page
- a redirect to the site's front page while another role reads the endpoint

On a cookie-session app, the visitor sent to `/login` makes a page `signed-in only`.

### Roles and sessions

- A role given with `-role` sends those headers and nothing else. Behaviour an app ties to a cookie is not reached with a header alone.
- Juice Shop's `/rest/user/whoami` reads the `token` cookie. It answers `{"user":{}}` to an `Authorization` header.
- Give the cookie as one of the role's headers, as in `-role 'alice=Cookie: token=eyJ…'`. This is what `-cookie` sends in a run.
- Or use `-role-login`. It carries the cookies and the token the login stored.
- `-role-cmd 'alice=./token.sh alice'` gives a role whose headers a shell command prints: one `Header: value` per line, or a bare token sent as `Authorization: Bearer`.
- The `-role-cmd` command runs before the role's run and again before the replay. It suits tokens that live minutes.
- A `-role-cmd` command runs with `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and their lower-case names pointing at a loopback proxy that azhaq starts for the command's lifetime. Its `NO_PROXY` and `no_proxy` are set empty, so no exemption of the environment sends a request round it.
- The proxy sends each request through the same chokepoint as azhaq's own: the scope, `-deny-path`, `-max-requests` and `-rate` hold it, and `-proxy` carries it on.
- A plain HTTP request goes in the ledger like azhaq's own, with its method and URL and the collector `role-cmd:NAME`; an HTTPS request is a `CONNECT host:port` line, held to the scope by host and port, and what goes through the tunnel is not read.
- The scope a command is held to is the run's. With no `-allow`, `-deny` or `-scope`, the `-url` targets' hosts are held to the ports the targets give them and no other host is held back (a sign-in may go to an identity provider); with a rule, the rule.
- A request outside the scope is refused with `403` and a body that names the rule, one past `-max-requests` with `429`, and one after the kill file exists with `503`. A refused request is not in the ledger, because it was not sent.
- A refused request fails the role's sign-in with that reason, whatever the command then did, and a budget refusal ends the command with exit 4.
- Requests are counted in `requests`: the ledger, the summary and what the target saw agree.
- A request the command makes without honouring the proxy variables, with a raw socket or a tool that ignores them, is not azhaq's: it stays outside the ledger and the scope. A command that makes such requests leaves the ledger incomplete by that much.
- `-role-cmd-direct` runs the commands with no proxy, as `roles` did before: for a command that cannot use one. Its own requests are then neither held to the scope nor in the ledger, and `plan` and the summary say so.
- The summary has one line for each role command that ran, naming whether it ran through the proxy and how many requests it sent, as `role bob: its -role-cmd ran through azhaq's loopback proxy (HTTP_PROXY, HTTPS_PROXY): 2 requests in 2 runs`. `plan` names the commands that would run through it. It runs none, so it cannot count their requests.
- What the command prints is still held to the scope (see below).
- `-role-cmd` is not offered over MCP.

### Headers that name a host

A role's headers are held to the scope like any header that names a host. [What Azhaq sends](../CONCEPTS.md#what-azhaq-sends) has the rule.

- `-role 'bob=Host: secret.lab'` with `-deny secret.lab` stops the command with exit 2 before the first request. `X-Forwarded-Host`, `X-Host` and `X-Original-Host` behave the same.
- What a `-role-cmd` prints was not typed by you. It is held to the `-url` targets and the histories' origins, or to the rule.
- A command that prints a host outside them stops the command as soon as it has run, before that role is sent.

### Expired tokens

`roles` reads the `exp` of a JSON Web Token a role sends as its credential, before anything is sent. It looks in `Authorization`, and in a header or cookie named for one: `X-Auth-Token`, `token`, `jwt`, `session` and similar. An analytics cookie is not read.

- An expired token is said at once on stderr.
- A token that expires within 15 minutes is noted too.
- The end of the run says what came of an expired token. It is one of three things.

The three outcomes:

- A dead session: `its token expired at …`.
- A site that still took the token, when it was the role's only credential. This is a finding. The note reads as below.
- With nothing to tell, a note and exit 3.

```
role alice's token expired at …, yet the site still let it read 3 endpoints the anonymous role is refused: check that it verifies token expiry
```

### Dead sessions

A signed-in role whose session looks expired or wrong is named in a note, and `roles` exits 3. The note quotes what the site says when that role asks one such endpoint again:

```
role x was refused wherever a session matters (the site said "Signature expired. Please log in again."): its session looks expired or wrong; its rows show what a visitor gets
```

A role is judged dead when both of these hold:

1. It was refused on every endpoint the anonymous role is refused and another signed-in role reads, or on every endpoint another role reads.
2. It read no `/me`-like endpoint unlike the anonymous role.

When no signed-in role reads anything the anonymous role is refused, each role is judged alone. This happens when tokens copied at the same time expire together. A role is then dead when it was refused on every endpoint the anonymous role is refused, and given nothing more than the anonymous role anywhere.

When roles are judged alone, a role that read an endpoint the anonymous role did not is known to the site and alive. So is a role that was forbidden (403) where the anonymous role was asked to sign in (401). So is a role that was told the object is missing (404 or 410) where the anonymous role was asked to sign in: the site knew who it was, and that answer is not counted as a refusal of its session. A role is dead only for the refusal the anonymous role got.

That read, and the sign-in a renewal makes, go through the same `-proxy`, `-resolvers`, `-rate` and `-max-requests` as every other request of `roles`: a proxy in front of it sees the same requests as the ledger lists. Every value the role sent is taken out of the quoted reason: its headers, its cookie values and the credential after `Bearer` or `Basic`. So is anything shaped like a credential.

### Canaries

A session can die during the replay: a token that lives minutes, or a server that logs a session out. `roles` checks each signed-in role's session on an endpoint only a live session reads.

- `-canary [ROLE:]URL[=REGEX]` names the endpoint. Without ROLE it applies to every signed-in role not given one of its own. With REGEX, a live session's body must match it.
- The `-canary` URL is the check page of the role's own run too. The run asks it with the session and without it before any other page, and the check follows the rules of [Sessions](../CONCEPTS.md#sessions): new requests are held at the first answer that looks like the end of the session, and the run is checked every `-canary-every` requests (`-session-every` in the run options says otherwise). The first check that finds the session gone stops that role's run, and the command exits 3 with a `session_lost` note that names the role. The role's `-role-cmd`, when it has one, runs again first and the run goes on with the new token; with `-role` headers there is nothing to renew.
- Without `-canary`, `roles` picks the role's own `/me`-like answer, one of its own objects, or an endpoint the anonymous role was refused. It never picks one the anonymous role reads alike. It prefers JSON, then the shortest URL.
- When a `-role-login` role still has no check, `roles` looks at what Chrome asked for with GET after the sign-in form was submitted (the pages and calls of the signed-in app, not its images or scripts). It asks each candidate once with the session, unless the role's run already did, and once without it, as the anonymous role is asked. This control is a request, counted in the `controls` stage and in the ledger. A candidate whose control answers the same is not chosen. One is chosen when the control was refused or redirected, or when the URL is `/me`-like and the answers differ. Candidates are asked in the order `/me`-like first, then the shortest URL, and the first that qualifies ends the search. The summary's `notes` names the URL chosen and what the control answered.
- The check runs before each role's replay, every `-canary-every` requests, and after the replay. The default is 50. `0` means no checks in the replay, and a role's run keeps its own 50.
- A role whose own run ended with `session_lost` is not asked in the replay either, whatever `-canary-every` says: the loss is known, so no check is needed. Nothing is sent as it, its replay answers stay not-attempted (status `0`), and a note names the role and how many requests were not replayed. The command exits 3.
- The check also runs at the start of the controls and at the start of the write replay, for every signed-in role, whatever the number `-canary-every` holds. `-canary-every 0` is no checks at all: it turns these off as well. A session found gone is renewed as above; one that does not come back sends nothing in that stage: its writes, and its reads of its own objects, are not sent, the writes on its objects are not replayed, and no control is asked as it. A note names the role and the stage, with how many writes or controls were left out, and the command exits 3. A role whose own run lost its session and that has no check to ask again is paused for these two stages too. Each of the two costs one request for each signed-in role, so 4 more with two signed-in roles (the controls' check is asked only when a cross read is to be checked, the writes' only when there is a write to send).
- The check must answer as the role's run got it: the same body, the same JSON fields, or the same page title.
- When a check fails, the session is renewed. `-role-cmd` runs again, or `-role-login` signs in again with Chrome.
- A role's session is renewed at most 5 times. It is not renewed again once a new session fails its first check.
- What was asked since the last good check is asked again.
- A session that cannot be renewed (`-role` headers) or does not come back leaves the answers asked after its last good check `session_suspect`, with a note, and pauses that role: the rest of its replay is not attempted (status `0` for that role), so the budget is not spent on near-anonymous answers. A note names what is unproven for it and separates its `proved`, `suspect` and `not-attempted` answers; give a renewed session (a `-role-cmd` that prints a fresh one, a `-role-login` sign-in, or new `-role` headers on a rerun) and run `roles` again to prove them.
- A note names a renewal only when one ran and gave a session that passed its check (`its -role-cmd gave a new one`, `it signed in again`). A role with no `-role-cmd` or `-role-login` says it could not be renewed; a command that failed says its renewal failed; a new session that failed its check says so (`was not renewed: the new session failed its check too`).
- A signed-in role with nothing to check it by is named in a note. After a Chrome sign-in the note says how many of its pages were asked without the session and none told it apart.
- The checks and the requests asked again count against `-replay-max`.

The notes read:

```
role alice's session failed its check (/api/Cards → 401) during the replay; its -role-cmd gave a new one, and the 50 requests asked since the last good check were asked again
role bob's session failed its check (/me → 401) during the replay and did not come back: 31 answers asked after it was last seen alive (session_suspect)
role bob's session failed its check (/me → 401) at the start of the replay and was not renewed: it has no -role-cmd or -role-login to renew it
role bob's session failed its check (/me → 401) at the start of the write replay and was not renewed: its renewal failed; nothing was sent as bob in that stage and the writes on its objects were not replayed (3)
```

### Negative controls

Each row where a role reads another role's object is asked again by each of its readers. The request uses a made-up identifier of the same shape on the same route:

- a number: 1000003 past the real one, so `/rest/basket/1000022` for `/rest/basket/19`
- a UUID: a random UUID
- anything else: a random string of the same length and the same kinds of characters

A route that answers the made-up identifier as a real object answers any identifier. The row becomes `answers any identifier`. A made-up identifier counts as answered as a real object when all of these hold:

- the status is 2xx, and the answer is not an error and not a refusal
- the body is the same, or the same nested fields hold data besides the made-up identifier and what echoes it

Also:

- A reader the route answers so, beside one it refuses, is dropped from the row's readers.
- Each reader is asked once per route and shape of identifier.
- The controls count against what `-replay-max` leaves after the replay.
- No control is asked as a role whose session is gone: the check at the start of the controls finds it, or an earlier stage paused it. A note counts the controls not asked (`role bob's session was lost and did not come back: nothing was sent as bob in the controls, and 3 controls were not asked`). See [Canaries](#canaries).
- A control request that gets no answer (a refused connect, a timeout, an answer cut short, a scope refusal) is a failure. The row keeps its verdict, holds the reason in `control.failed`, and says in `evidence` that its control could not be asked. A note counts them: `2 cross reads not checked with a made-up identifier: the request failed: connect: connection refused`. The run exits 3. A request a `-deny-path` rule keeps out is the rule's, not a failure: the row and a note say it, and the exit is not changed.

### Refusal pages

Some sites refuse with a 2xx page. `roles` learns each origin's refusal page from what the anonymous role got on endpoints a signed-in role reads otherwise. A page is a refusal when:

- its title and first heading, or its JSON message, says so, such as `Access denied`, `Forbidden` or `Please sign in`. One endpoint is enough.
- or it asks to sign in, on two endpoints or more.

`roles` tells the page by its status, what it says and its JSON fields. When the page does not change, it also uses the body's hash.

- Every role's 2xx answer that matches the page counts as refused. The text table shows `200:refused`.
- A note names the page.
- `-refusal REGEX` says what a refusal body looks like when the page does not say it in words. Every 2xx answer whose body matches is refused, for every role.

```
http://app refuses with a 200 page saying "Access denied" (the anonymous role got it on 3 endpoints a signed-in role reads otherwise): such an answer counts as refused for every role
```

### History files

`-har NAME=FILE` and `-burp NAME=FILE` give the requests account NAME sent. Both are repeatable, and the same NAME adds files. A HAR comes from browser devtools, Caido or Burp. Burp's file is the "Save items" XML. NAME is a `-role` of that name, or a new role.

- **Session.** A role with no `-role` headers, no `-role-cmd` and no `-role-login` takes the `Authorization` and `Cookie` header of its most recent request to the target. `Bearer null` and `Bearer undefined` are no session. A role whose history carries none is anonymous.
- **Target origins.** For each account, the origin most of its requests go to, and any other with a quarter of them. `-allow HOST` adds one. Requests to other origins, such as analytics and CDNs, are neither sent nor read from. A note names them.
- **Pages.** Each GET on the target a history reached is asked once, as the account. Its answer is the account's own, as if its run had found it. `/rest/basket/6` and `/rest/basket/7` in two histories are the route `/rest/basket/{id}`.
- **After the read.** Replay, identity, controls, evidence and `roles show` work as after a crawl.
- **Without run options.** Without `--` run options nothing is crawled, and the target is the history's origins. With them, the crawl's pages are added.
- **Flags.** `-no-anon` leaves the anonymous role out. `-rate N` paces the history reads and the replay. The history reads count against `-replay-max`.
- **Writes.** With `-replay-writes`, the history's writes of the methods named are replayed. They go to the target's origins only, and DELETE only when named. A name decides nothing: a logout the history sent is replayed like any write you asked for, with each other role's session.
- **Proof.** A write is proved in the field it sets, against the object as the owner's last write left it. A short 2xx answer that says no, such as `Only Admins may delete users!` or `forbidden`, is a refusal.

### Identifiers you give

`-id [ROLE:]NAME=VALUE` is repeatable. It fills routes with an identifier of your own. NAME is one of three things:

- a path parameter, such as `book_title`
- a JSON field that holds such values: `basket_id` and `BasketId` fill `/rest/basket/{id}`
- a route, such as `/rest/basket/{id}`

With ROLE, VALUE names that role's own object, so another role reading it is `reads another role's object`. Without ROLE, VALUE is tried like an identifier the answers held. An object given with `-id ROLE:…` stays that role's.

Each route is also filled with up to 5 of each role's own identifiers and 6 others. Among the role's own, those named by who the role is come first. Numbers are taken in order of value.

The replay asks objects in this order:

1. objects given with `-id`
2. the roles' own objects
3. what the runs reached
4. other objects

It takes a URL only while `-replay-max` holds every role's request for it. Every request counts, each hop of a redirect included, as the summary's `requests` does: a URL that redirects costs two or more. A URL's answer may follow redirects the plan could not know of, so the replay stops when the budget is spent, exits 4 and names how many URLs the role was not asked.

### Who owns an object

`owner` is the role whose own object the row is about. It comes from one of three places:

- `-id ROLE:…`
- who the role is
- an identifier only that role's answers held

The last is an identifier in the route's own list, such as `/api/Addresss` for `/api/Addresss/{id}`, while the same list read by another role did not hold it. Or it is in a field named after the parameter, and nowhere in the other roles' answers.

What the object's own answer says of its owner confirms, names or undoes it, as far as what filled the route allows.

#### Who each role is

Who a signed-in role is tells its own objects apart without `-id`. `roles` uses:

- the claims of a JSON Web Token its headers or cookies carry: `sub`, `id`, `email`, `username`, `data.id` and identifiers such as Juice Shop's `bid`
- its own answer to a `/me`-like endpoint (`/me`, `/whoami`, `/userinfo`), when the anonymous role gets another
- for `-role-login`, what the login answered and left in `localStorage` and `sessionStorage`

Each role's own objects are asked of every other role.

#### Which identifier fills a route

An identifier is a role's own only for objects of its kind. The route's noun tells the kind: the path segment before the parameter, singular or plural, in any case.

- An identifier the session holds fills a route when its name is that noun's. `basketId` and `basket_id` fill `/rest/basket/{id}`. `userId`, `uid` and the `id` of the user object in a token or a `/me` answer fill `/api/Users/{id}`.
- A short name is the initials of the noun's words, such as `bid`. It fills a route only when no other noun has those initials.
- A short name is not used when another route has the initials. With `/api/books/{id}` beside `/rest/basket/{id}`, `bid` is neither's. The session's value is tried on both, as no one's object.
- A short name is not used when a reference field the answers hold has the initials, such as `BrandId`.
- `bid` does not fill `/api/BasketItems/{id}`, whose initials are `biid`. It does not fill `/api/basketitems/{id}` beside a `basket` route either.
- A short name alone is a guess. The object is the role's only if its own answer says so.

#### Owners from list items

- A list item whose own fields name a role is that role's object. Two kinds of field do it: an owner field that names the role, or a reference field that points at an object the role's session names. Owner fields are `owner`, `user`, `username`, `userId`, `email`, `createdBy` and similar.
- A reference field names its kind in full. `BasketId` 8 is alice's basket when her session holds basket 8 as `basketId`, or as `bid` while `bid` stands for the basket route alone. `BookId` 8 is not.
- An account, a customer or a member is not the user. `accountId`, `customerId` and `memberId` are reference fields. They are matched against the session's own `accountId`, `customerId` or `memberId`, never against its user id.
- The item's identifier is the field the route's parameter maps to, such as `book_title` for `/books/v1/{book_title}`. In the route's own list, or a list of the same noun, it is the item's `id`.
- An item of another kind lends its owner only to the object its owner or reference field points at. The `UserId` of an address fills `/api/Users/{id}`. The `ProductId` of alice's basket item is not alice's product.

#### What the object's own answer says

Once every role has asked an object, its own answer has its say on whose it is. `roles` reads the answer, or the object its envelope carries, such as `data`. The answers of every role that reads it must agree.

- An owner or reference field that names the owner confirms it. One that names a role makes an object no one owned that role's.
- Past that, it depends on what filled the route.
- **A short name alone** (`bid`): the owner goes unless the answer names that role. It goes to the role the answer names instead.
- **A list item, or a field in the role's answers alone:** the owner goes to the role the answer names. It goes altogether in one case: a field's value is not that role's, while its session holds one of the same kind and shape. Kinds include a user id, an email and a basket id. `/api/BasketItems/8` with `BasketId` 5 is not alice's, though her `bid` is 8.
- **An identifier the session holds under the route's full name** (`basketId`, a user id), **or the role's own list:** the owner stays, whatever another field says. `/api/transactions` holds alice's transaction alone. Alice's project in her other organisation is still hers. An `accountId` equal to bob's user id does not make it bob's.
- Only a field that names another role by an identifier that role's session holds under the same name hands the object to that role. Examples are its `email`, and its user id as `UserId`.
- A name is spelled too many ways to say an object is not the role's.

### `owner_by`

`owner_by` says in one line what makes the object the owner's. It takes these forms:

- `bid claim of alice's token → /rest/basket/{id}`: an identifier the role's session holds, where it was read, and the route it fills.
- `authentication.bid in alice's login answer → /rest/basket/{id}`: the same, read from a login answer.
- `item of /books/v1: user alice names alice (sub claim of alice's token)`: a list item whose own fields name the role.
- `in alice's /api/Addresss and not the other roles'`
- `in alice's answers alone`
- `given with -id alice:book_title=My book`

After `; `, it says what the object's answer says:

- `the answer's UserId 27 names alice (data.id claim of alice's token)`
- `the answer's BasketId 8 is alice's basket (bid claim of alice's token)`

For a write, `owner_by` says where the write came from, such as `alice.har` or `PUT /api/BasketItems/{id} with an empty body`. See [Writes](#writes).

### Confidence

`confidence` is on rows where a role reads or writes another role's object. It says how surely the object is the owner's.

- `proved`: what filled the route named the owner from its session, or from the role's own list, or from `-id`. The object's own answer confirms it. Naming from the session means an identifier the session holds by its full name, or a list item that names the role by it.
- `likely`: one of those two is missing. For example a short name such as `bid` that the answer bears out, an owner the answer alone names, or an `-id` the answer does not speak to.
- `guess`: an identifier only the owner's answers held and nothing more, or a route that answers any identifier.
- A proven cross write is always `proved`: the owner's object is shown to have changed.

### Answers

Each role's entry in `answers` has these keys:

| Key | Meaning |
| --- | --- |
| `status` | The HTTP status. |
| `length` | The body's length. |
| `hash` | A hash of the body. |
| `keys` | A JSON answer's field paths, nested: `data.user.email`, `data[].id`. |
| `error` | A JSON answer shaped like an error, such as `{"status":"error"}`. |
| `refusal` | A 2xx answer that is its origin's refusal page, or that `-refusal` matches. |
| `sensitive` | Its fields that hold passwords, secrets, keys, tokens or card numbers. |
| `location` | Where a redirect sends the role. |
| `session_suspect` | See [Canaries](#canaries). |

Every answer is compared by its body. A URL the `-paths` list found keeps its status only, so it is asked again with the role's session.

### `evidence` and `control`

`evidence` says why in one line, on the rows where a role reads or writes another role's object. It holds:

- who got what the owner got: `bob got alice's answer (the same body, 155 bytes)`, or `the same fields around 8`
- `owner_by` without the routes and where each value was read
- what a made-up identifier got: `a made-up 1000022 got bob 404`
- `both ways: alice reads bob's too`

For a write, `evidence` says who was let, as the owner was, and where the write came from:

```
bob got 200:80, as alice did (200:80); PUT /api/BasketItems/{id} with an empty body
```

- `control` is on a row where a role reads another role's object. It holds what its readers got for a made-up identifier on the same route. Its keys are `url`, `value`, each reader's `answers`, `alike`: the readers it answered as a real object, and `failed`: the readers whose request got no answer, each with the reason.
- `both_ways` is said in a note once per route and pair: `alice and bob read each other's objects on /rest/basket/{id}`.

### Writes

`-replay-writes METHODS` also asks each role's writes with every other role's session, after the reads. METHODS is `post`, `put`, `patch` or `delete`, comma-separated.

Writes change data on the target. They go only to the hosts of the run options' `-url` values, or to the scope `-allow` or `-scope` names. [What Azhaq sends](../CONCEPTS.md#what-azhaq-sends) lists them with the other requests.

#### Which writes are sent

- **Writes a role sent, from a HAR** (`-har NAME=FILE`, as a browser's developer tools or Burp save it). They are its requests with those methods on the run's hosts, one each. Each goes with its body and `Content-Type`, `Accept` and `X-Requested-With`. It never carries the session that sent it: cookies, `Authorization` or a CSRF token. It is replayed whatever its URL is called: only the method decides.
- **Writes the map finds.** These are the PUT, PATCH and DELETE that the routes the runs found take, from API descriptions and scripts. They go on each role's own objects, filled with each role's own identifiers. That is the identity the read replay uses: JWT claims, `/me` answers, list items and `-id`.
- This includes routes that only take a write and have no GET, such as `PUT /users/v1/{username}/email`.

A map write has an empty body:

- PATCH with an empty JSON object asks for the write and changes nothing.
- PUT with an empty JSON object changes nothing on a server that updates the fields sent. It may clear the owner's own object on a server that replaces it on PUT.
- DELETE has no body.

A route whose write takes a form, and a POST, which creates in a collection, are left to the HAR.

#### Proving a cross-role write

A cross-role write is claimed only when it is proven. Before and after another role's write, `roles` reads the owner's object again, as the owner. It reads:

1. the write's own URL, for a PUT, PATCH or DELETE on an object
2. a readable ancestor, when the write's own URL is not readable: `/users/v1/alice/email` becomes `/users/v1/alice`
3. when neither shows the field the write sets, another GET the map already has an answer for, whose body holds the object's identifier or that field

The third case covers a debug or admin endpoint that lists everyone's fields, such as `/users/v1/_debug`. It was found and flagged while reading. It is now read again as the owner, to confirm a write it could not otherwise show.

For a POST that creates in a collection, `roles` locates the created object without guessing a mapped member URL, in this order: the create answer's `Location`, a link or identifier in the create answer, an identifier the write itself set, then the collection as the creator read it before and after (a new or changed item in it). Before the create it records the identifier's pre-state (the collection as the creator reads it, and that member as its recorded owner reads it, checked against a made-up identifier), so an identifier that already belonged to another role and changes is told apart from a fresh create. This is evidence the create is more than a 2xx. When the route the maps found for the create's URL ends in a parameter that a field of the request or of the answer names (`POST /users/v1/register` fills `/users/v1/{username}`, and the body holds `username`), that route filled with the field's value is tried after the answer's own pointers. A `-replay-writes-verify read:URL` step says where the object is, and is tried first: `{name}` in its URL is the value of the body field `name` (else the answer's) and `{writer}` is the sender, as the sender reads it. `{owner}` names no created object and a `login:` step shows none, so a POST does not use them, and neither does it use `;field=`: the row says in `owner_by` which step was not applied and why. When none of that locates the object, the row is `create accepted: the created object could not be located to check who reads it` (`write_verification: unverifiable`), `owner_by` says why and the manual step, and the row claims no negative.

- `writes another role's object` is reported only when the owner's object changed the way the write asks, or was deleted. Changed means one of the body's values is now in it.
- The row names the URL the change was read back at when it is not the write's own.
- A write answered 2xx that left the owner's object unchanged is `answered 2xx but changed nothing of the owner's`. It is not a finding. An app that writes the caller's own object whatever the path says does this.
- A write answered 2xx that did not prove a cross write may have landed on the sender's own object. The sender's own object is read before the write and after it: the object of that route the runs found as the sender's, a `-replay-writes-verify` read step filled with the sender, or the URL the owner's object was read at when each session answers it with its own body (`/me`). The reads are logged in the `verification` stage. When the object changed the way the write asks, the row is `the replayed write changed the sender's own object, not the owner's`, with `landed_on: "sender"`, `landed_by` and `effects` (`of`, `url`, `field`, `before`, `after`; the values of a secret field are not kept), and an `evidence` line such as `the write changed bob's own object, read at /users/v1/bob, email: "bob@x.test" -> "alice.old@x.test"; it is not restored`. The sender's field is not restored: that data was changed. When nothing can be read, `owner_by` says `effect on bob's own object not measured` and why, and the write stays `answered 2xx but changed nothing of the owner's`.
- With `-replay-writes-canary`, the sender's own object is read once after the write, for the canary value, and `effects` holds that value with no `before`.
- When the sender's own object cannot be read (no object of its own is known on that route, the role has no session, an answer that is not 2xx, no answer), `owner_by` says `bob's own object was not read to see where the write landed` and why. Nothing is said about where the write landed.
- A row never says `proved` from a step alone when the owner's object was read before and after the write and did not change: see [Verifying a write](#verifying-a-write).
- A write whose body sets a password says in `owner_by` that the account it landed on now has that password and that azhaq does not restore it. A replay of a recorded credential change by another role may have changed the sender's own account: the owner's is read back only through a step, and a sign-in that worked before the write shows nothing.
- A POST to a collection is never a cross write. A role let to send it makes a `create accepted`, or a `creates in another role's collection` when the anonymous role was let, or the object the create made belongs to the replayed request's role, or the identifier it reused belonged to another role before and is changed after it.
- The object a create made is read by every role but its creator, once, when it is located. A role that reads it as the creator's makes the row `reads another role's object` for the object's URL, with `owner_by` `created by bob's replayed POST /api/books`, the made-up identifier control, and `confidence` `proved` when the read-back says it is the creator's or `guess` when it does not say whose it is. An object only its creator reads adds no row. The reads and the control count against `-replay-max` and the budget like every replay request.
- Whose object a create made is read from the owner fields of the answer to the create and of the read-back (`user`, `owner`, `createdBy`, `email`, …), matched with who each role is (its token's claims, its login answer, its `/me`). A name that only equals a role's name is a lead, said in `owner_by`, never the proof: "may belong to alice". A sender-owned new object is informational (`create accepted` with `write_verification: proved`), never a finding on its own.

#### Verifying a write

A write can be answered 2xx and still not show that it took: a password change (204) whose field no GET returns. `-replay-writes-verify SPEC` (repeatable, with `-replay-writes`) attaches a step the user names, asked as more replay requests, before and after the write, inside the same budget, rate and scope:

- `login:URL[;user=NAME]`: sign in at URL as the owner, with the password the write set, in a JSON `{"username":…, "password":…}` body sent with no session. This sign-in is sent only because the user asked for it by flag.
- `read:URL[;field=NAME[=VALUE]][;user=NAME]`: GET URL as the writer, with `{owner}` and `{writer}` in the URL replaced. With `field`, that JSON field must hold VALUE, or the value the write set in it when VALUE is left out.

A step decides only where the owner's object cannot show the change: no GET of it answers, or the object it shows holds none of the fields the write sets (a password). When the owner's object was read before and after the write and shows no change in what the write sets, a step is not applied and cannot overrule that: the row is `answered 2xx but changed nothing of the owner's` and `owner_by` says the step was not applied. A POST is located with a step, not verified by one: see above.

A step proves only a change it measured. Each is asked before the write as well, as the sender, and after it:

- `read:` with `;field=`: proved when the field now holds the value the write set (the canary when one was sent, else VALUE, else the recorded body's) and did not hold it before. When the field already held it before the write, nothing changed that shows the write; when it was not read before and no canary was sent, the row says `answered 2xx; effect not measured`; neither is proved. A value that is not there after refutes it.
- `read:` without `;field=` shows the object is readable, not that it changed. It proves nothing, and `owner_by` says so. With a canary, it is also where the sender's own object is read when no route of the maps gives it (see `landed_on` above).
- `login:`: the sign-in is also tried before the write, with the same credentials. Proved when it was refused before and works after. A sign-in that already worked before the write shows nothing of it, and one that was not tried before cannot be told from one that worked all along: neither is proved, and `owner_by` says which. With a canary in the password field, the credentials cannot have worked before and are not asked before.

A step proves the write on the owner's object only when the account it reads is known to be the owner's: a user the run learned for the owner's role (its session or `/me` answer), or a `;user=NAME` that the written URL's own path holds (a `;user=` is one name for every write, so it names the owner only where the write addresses it). A name only read off the URL, or a `;user=` the written URL does not hold, is not known to be the owner's: when the step measures a change there, the row says `the account "alice" changed`, and `whose account that is was not established`, and is not proved.

A step whose user is the sender's own application user, as the run learned it, is not sent: signing in or reading there shows where the sender's write landed, not that it changed the owner's account, and `owner_by` says so.

The write row then reports `write_verification` as one of three distinct words, and `report` keeps that word in its notes: `proved` (the step, or the owner's object read back, showed the write took on the owner's object: the verdict is the proved cross write), `accepted-not-verified` (the write was let and nothing proved it) or `refuted` (the step answered and showed it did not take as the owner's, such as a failed sign-in). A proved step makes the row a proved cross write only for the role the step proved. When the canary landed on the sender's own object the row says `landed_on: "sender"`; a write that changed the sender's own object is never called a write on the owner.

The sign-in name and `{owner}` are the owner's application user, never the role's name: a role is a label (`ra`), the user is `alice`. The user is, in this order, the one `;user=NAME` gives on the step; a username or email the run learned for the role (its token's claims, its `/me` answer) that the written URL's path holds, or the only username it learned; or, with nothing learned, the value of the route's `{username}` (or `{user}`, `{login}`) parameter when the runs found the route, else the segment after `user`, `users`, `account`, `member` or `profile` in the written URL's path, a version segment skipped (`/users/v1/alice/password`). A name read off the path is not known to be the owner's, so a sign-in or read that fails with it decides nothing: the row is `accepted-not-verified` and a note in `owner_by` names the user that was tried. When no user is known the step is not sent and the note says which name was not tried (the role's name). Only a user the step or the run named can make a row `refuted`. A `refuted` row is "write not applied" in `report`: its title says so, it has no severity and it is not written up as a finding.

#### Canary values

Replaying the owner's own recorded body is idempotent when the value it sets is already there. Nothing changes, so nothing can be proven either way.

`-replay-writes-canary` fixes that. Before a PUT or PATCH body is sent, it changes one short string field to a value unique to each role it is sent with. The read-back then has something only that role's write could have put there.

- It never changes an identifier, an owner or reference field (`email`, `username`, `owner`, `createdBy`, a name ending in `id`), a credential, or a timestamp: changing whose an object is, or how its owner signs in, is not what the canary proves. It takes the first string field by name that none of these rules leaves out.
- Before anything is sent, `roles` says on stderr and in the summary's `notes` which field each PUT or PATCH write will set and which fields it leaves alone, with the rule: `canary: PUT /users/v1/name1/email has no field a canary may set, so it is replayed as recorded, with no canary; left alone: email (it says whose the object is)`. A body with no eligible field is sent as recorded: nothing is claimed that a canary would have proved.
- `-replay-writes-field NAME` (repeatable) names a field the canary may set although those rules leave it out, such as `email`. You accept that the write changes whose the object is, or what it holds. A named field is taken before any other.
- `-replay-writes-canary` needs `-replay-writes`, and `-replay-writes-field` needs `-replay-writes-canary`: either alone is a usage error.
- It is never on by default, since it changes data on the target.
- The field is not restored afterward.
- The row's evidence says which field changed and that it was a canary.
- The value keeps the shape of the recorded one, so a server that checks the field's format still takes it. A value with one `@` and a domain gets a unique local part and keeps its domain (`azhaq-<16 hex>@x.test`). A value of digits only gets unique digits of the same length. Any other value gets `azhaq-<16 hex>`.
- A write with a canary that is answered 400 or 422 is listed as `canary rejected`, with the role, the field, the status and the start of what the server said. It is not a refusal and not a negative: the server did not accept the value, so the write path was not exercised and nothing is said about who may write. The summary's `notes` says so, and names the writes. `-replay-writes-field NAME` takes another field; leaving `-replay-writes-canary` off replays the recorded value.

#### Order and limits

1. A map write (empty body) is first sent with its owner's session.
2. When the owner is let, its object is read again. If a value it held changed, timestamps aside, nobody else is asked: `the owner's own write was refused`.
3. Then the anonymous roles are asked, then the other signed-in roles.
4. A DELETE goes to the others alone, the anonymous role first. It stops at the first proven.

- A write is let when it is answered 2xx and not with an error shaped as data. It is proven by the owner's object changing.
- Proved cross writes keep the top of the list, above the reads. The rows that prove nothing about another role's object rank below the proved reads: `creates in another role's collection` and `create accepted`, which are listed, and `answered 2xx but changed nothing`, which is not.
- Every request counts against `-replay-max` (what the read replay left) and the command's `-max-requests`, at the run's `-rate`. That includes each write and each read of the owner's object to verify it.
- Every request is sent without following a redirect.

#### What the write verdicts mean

- `writes another role's object: accepted; the change cannot be read back to confirm`: another role's write on the owner's object was answered 2xx. The row says which, such as `accepted (204)`. No GET the map knows shows the field the write sets, or the object cannot be read at all. The GETs the map knows are the object's own, an ancestor, or another endpoint that holds its identifier or the field written.
- That verdict is neither proved nor disproved. Check it by hand, or give `-replay-writes-canary` if the write would otherwise replay a value already there. It is never reported as "changed nothing".
- `answered 2xx but changed nothing of the owner's`: the owner's object did not change the way the write asked, or could not be read to verify it, and the sender's own object was not seen to change. Not a finding; check by hand.
- `the replayed write changed the sender's own object, not the owner's`: the owner's object is as it was and the sender's own changed. The write is not a cross write. It did overwrite data on the target; the row says which and what it held before.
- `the method is not allowed on this route (405 or 501)`: every other role's write was answered 405 or 501, such as a DELETE on a route with no DELETE handler. The route does not take the method, so the answer says nothing about who may write, and the row is listed without `-all`. The owner's own write is not replayed: the status shown for the owner is the one recorded in its history file, and `evidence` says so.
- `the other roles' writes failed with a server error (5xx)`: every other role's write was answered 5xx. Examples are a unique key the server already held, and a crash.
- `the other roles' writes were refused or failed with a server error (5xx)`: no other role was let, and the answers are a mix: the anonymous role gets a 401 and another role a 500. `the other roles were refused` and `only its owner writes it` are used only when every other role's answer is a refusal. A 405 or 501 is never counted as one.
- `the other roles' writes were redirected (3xx, not followed)`: every other role's write was answered with a redirect, such as one to a sign-in page. A redirect is not a refusal: the write is not followed, so nothing shows whether it would have been let.
- A write row's `owner_by` says what proved it. Examples: `after bob's PUT the owner's object changed to match it` and `after bob's DELETE the owner's object is gone (404)`.
- `confidence` is `proved` on a proven cross write, and `evidence` says who was let.
- `azhaq roles show -dir DIR -method PUT URL` prints each role's curl line with the write's body.

### Evidence and roles show

The answers behind the rows listed are kept in `roles.db` in `-dir`. It holds each role's answer to each row, and to its control. A body is gzipped and cut at 256 KB.

Kept bodies have these replaced by `[redacted 1a2b3c4d]`:

- the values of sensitive fields: passwords, tokens, keys and secrets
- JSON Web Tokens
- every value a role sent: its headers, its cookie values and the credential after `Bearer` (the word `Bearer` itself stays)

The same value shows the same tag within a run. The tag tells nothing of the value. A role may not be named `roles`.

`azhaq roles show -dir DIR URL` prints the answers side by side for one row. Add `-method M` for a write's row. When two roles' requests share the URL and method (both created in one collection), each owner's row is kept and `show` prints both, the owner named; `-owner NAME` prints one. It prints:

- the row's verdict, `confidence`, `evidence` and `owner_by`
- per role, its status, length and type
- per role, a curl line that asks it again with the role's session as a shell variable, never its value
- how the role's body differs from the owner's, or from the first role's that reads it, field by field, at most 20 lines

```
-H "Authorization: Bearer $ALICE_TOKEN"
-b "$BOB_COOKIE"
-H "X-Api-Key: $BOB_X_API_KEY"
```

The diff lines look like this:

```
- data.id  19
+ detail  "No authorization token provided"
~ user.name  "alice" → "bob"
```

`-` is the owner's only, `+` is this role's only, and `~` is a changed value.

- `-method PUT` picks a write's row.
- `-body ROLE` prints the body ROLE got, as kept, and nothing else.
- `-json` gives the row and each answer with its `curl` and `diff`.
- The curl lines need the variables set to the sessions the roles sent. `roles` keeps none of them.

## Flags

<!-- flags:begin roles -->
**Sessions**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-role` | string, repeatable |  | NAME, or NAME=Header: value (repeat a name to add headers; a role with none is anonymous). Only these headers are sent: a session the app reads from a cookie needs NAME=Cookie: … |
| `-role-cmd` | string, repeatable |  | NAME=COMMAND: a role whose headers a shell command prints, one Header: value per line (a bare token is sent as Authorization: Bearer); run before the role's run and again before the replay, for tokens that live minutes; its own requests go through a loopback proxy of azhaq's (HTTP_PROXY, HTTPS_PROXY), held to the scope, the budget and the pace and listed in the ledger, unless it ignores the variables or -role-cmd-direct is given |
| `-role-cmd-direct` | bool |  | run the -role-cmd commands with no proxy, as before: for a command that cannot use one; its own requests are then not in the ledger and not held to the scope, the budget or the pace |
| `-role-login` | string, repeatable |  | NAME=USER:PASSWORD: a role that signs in on the -login page with Chrome, and sends the cookies and the token the login left. Chrome runs with its sandbox: where the system gives none, allow it with run's -chrome-no-sandbox among the run options, after -- |
| `-login` | string |  | the login page for -role-login |
| `-har` | string, repeatable |  | NAME=FILE: the requests account NAME sent, as a browser or proxy saved them (HAR). Every GET is a page the role reached, its Authorization and Cookie headers of the latest request are its session (unless -role gives headers), its writes are replayed with -replay-writes. Without -- run options this is the whole input: no crawl |
| `-burp` | string, repeatable |  | NAME=FILE: the same from a Burp "Save items" XML file (repeat a name to add files) |
| `-no-anon` | bool |  | with -har or -burp: do not add the anonymous role |
| `-canary` | string, repeatable |  | [ROLE:]URL[=REGEX]: what checks a session during the replay: a URL only a live session reads, and what its body holds (default: the role's own /me-like answer, or a page the anonymous role is refused) |
| `-canary-every` | int | `50` | requests between two checks of a role's session, in its own run and in the replay, which also asks at the start of the controls and of the write replay (0: no checks in the replay, none at those starts; the run keeps its own 50) |

**What to replay**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-replay` | bool | `true` | ask every endpoint one session reached with every other session, and each role's objects with the others (reads only, by method: GET; a write is replayed only with -replay-writes) |
| `-replay-max` | int | `2000` | requests the history reads and the replay may send, over all roles (run's -max-requests caps the whole command) |
| `-replay-writes` | string |  | also replay writes with every other role's session: post,put,patch (add delete to delete objects). They change data on the target and go only to the hosts of run's -url, or run's -allow/-scope given in the run options. The writes are each role's own from -har or -burp (sent only to the history's origins), and the PUT and PATCH (an empty object, the owner's first: a server that replaces on PUT may clear the owner's own object) and DELETE the runs' routes take, on each role's objects. A cross-role write is claimed only when the owner's object, read as the owner before and after, changed the way the write asks |
| `-replay-writes-canary` | bool |  | with -replay-writes: change one short string field of a PUT or PATCH body to a unique value for each role it is replayed with, before it is sent, so a write that would otherwise replay the owner's own value back (no change to read back) can still be proved; never on by default, since it changes data, and restoring the field afterward is not done |
| `-replay-writes-field` | string, repeatable |  | NAME: with -replay-writes-canary, a field the canary may set although the rules leave it alone (an email or other owner field, an identifier, a credential, a timestamp): you accept that it changes whose the object is or what it holds |
| `-replay-writes-verify` | string, repeatable |  | SPEC: with -replay-writes, a step that proves an accepted write took (repeatable): login:URL[;user=NAME] signs in as the owner (the application user the run learned for the role, or the user the written URL names, or NAME; never the role's own name) with the password the write set; read:URL[;field=NAME[=VALUE]][;user=NAME] reads URL as the writer ({owner} and {writer} are replaced) and, with field, checks that field holds VALUE or the value the write set. A step is asked before the write and after it and proves only a change it measured; it never overrules an owner readback that shows no change. A read without field proves nothing. A row then reports write_verification proved, accepted-not-verified or refuted. For a POST, a read step says where the created object is: {FIELD} is the body's value |
| `-dry-writes` | bool |  | with -replay-writes: list the writes it would send, with whose and why, and send none |
| `-id` | string, repeatable |  | [ROLE:]NAME=VALUE: also fill routes with this identifier. NAME is a path parameter (book_title), a JSON field holding such values (basket_id) or a route (/rest/basket/{id}); with ROLE, VALUE names ROLE's own object, and another role that reads it is listed |
| `-refusal` | string |  | REGEX: a 2xx answer whose body matches is a refusal, for every role (a 200 "Access denied" page); each origin's own refusal page is learned besides |
| `-allow` | string, repeatable |  | HOST: an origin of the history that is the target besides the ones most of a role's requests go to (the others, analytics and CDNs, are left out) |
| `-all` | bool |  | also list endpoints that answer every role the same, or with each role's own data |

**Scope and safety**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-deny` | string, repeatable |  | a domain, host or address range the run must not touch, even when given as a target |
| `-deny-path` | string, repeatable |  | a regular expression on a URL's path and query: a URL it matches is never requested, by any collector or Chrome, and is listed as not requested (repeatable; azhaq decides nothing by itself) |
| `-seal-to` | string |  | when the run ends, append the ledger's seal as one JSON line ({"time","ledger","seal","entries"}) to this file, or POST it to this URL: kept where the run's own files are not, so azhaq ledger -verify -seal can tell the ledger from one with lines removed and the rest re-chained to look intact |

**Pace and network**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-rate` | float |  | requests per second for the history reads and the replay, when the run options give none |
| `-proxy` | string |  | send every request through this proxy (http, https or socks5 URL): the runs, the history reads and the replay |
| `-resolvers` | string |  | DNS resolvers: a file with one per line, or a comma list; each is ADDR, ADDR:PORT or udp:, tcp:, dot:, doh:URL[:get] and then the address (default: public resolvers). Named resolvers answer every name, special-use ones (.test, .local, localhost) included; the system resolver is never asked |

**Output**

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-dir` | string |  | directory for one database per role (default: roles/ in the run's folder under ./.azhaq/runs; with AZHAQ_HOME=none azhaq-roles-<time>) |
| `-json` | bool |  | one JSON object per endpoint, and only the summary, as JSON, on stderr |
| `-plan` | bool |  | print what roles would send, by stage (sign-ins, each role's map, the history reads, the replay, the controls, the write replay and its verification) and send nothing; azhaq plan roles is the same |

<details>
<summary>Other names (1)</summary>

| Flag | Type | Default | Meaning | Kind |
| --- | --- | --- | --- | --- |
| `-jsonl` | bool |  | one JSON object per endpoint (same as -json) | other name |

</details>
<!-- flags:end -->

### roles show

<!-- flags:begin roles show -->
| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `-body` | string |  | print the answer ROLE got, as kept (secrets taken out), and nothing else |
| `-dir` | string |  | the -dir of the roles run (it holds roles.db) |
| `-json` | bool |  | one JSON object: the row, and each answer with its curl line and its differences |
| `-method` | string |  | the method of a write row (-replay-writes); a read's row by default |
| `-owner` | string |  | the owner of the row, when several owners' requests share the URL and method (two roles creating in one collection): every owner's row is shown by default |
<!-- flags:end -->
