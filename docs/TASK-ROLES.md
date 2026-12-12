# Task: compare what two accounts can read

## The job

Map one app once for each session, ask each page with every other session, and list the pages whose answer depends on who asks. Use two accounts of your own, or accounts you were given to test with.

## The safest command

```
azhaq roles -dir roles1 -role anon -role "alice=Authorization: Bearer $TA" -role "bob=Authorization: Bearer $TB" -- -url https://app.example.com/ -allow app.example.com -sources none -no-paths -max-requests 300 -rate 5
```

`$TA` and `$TB` stand for the tokens of the two accounts, and `anon` is the visitor with no session. Everything before `--` is for `roles`. Everything after it is the options of one map run, which each role gets. This command reads only: it sends GET requests and no write. `-max-requests 300` is the budget of the whole command, not of each role.

## The requests it sends

Ask for the plan. It sends nothing:

```
azhaq roles -plan -role anon -role "alice=Authorization: Bearer $TA" -role "bob=Authorization: Bearer $TB" -- -url https://app.example.com/ -allow app.example.com -sources none -no-paths -max-requests 300 -rate 5
```

`azhaq plan roles` takes the same flags. For three roles it prints `roles (3): anon alice bob; 0 sign-ins with Chrome`, then one line for each stage. The role maps are at least 3 requests, 3 connects and 6 DNS queries. The replay and the controls say `at least nothing`: how many requests they send depends on the pages the maps reach. The replay asks each page with each role that did not reach it. The budget `-max-requests 300` stops all of them together.

## What to look at

- The table. Each row is a page whose answer depends on the session: `status:size` for each role in order, then the verdict in brackets, such as `[signed-in only]`. A `-` is a role that was never asked.
- The summary line `azhaq roles: N endpoints listed`.
- The `cost:` lines: what each stage sent next to its estimate.
- With `-json`, each row has `verdict` and `status`. The [command page](commands/roles.md#fields) lists the other fields.

`azhaq roles show -dir roles1 URL` prints one row's answers side by side, with a curl line for each role.

## When it fails

| Exit | When | What to do |
| --- | --- | --- |
| 2 | Fewer than two roles, a header that names a host outside the scope, or a wrong flag. Nothing was sent. | Give two roles at least. |
| 3 | A role was refused wherever a session matters: its token looks expired or wrong. A note names the role. | Get a new token and run again. |
| 4 | The 300 requests were spent with work left. | Raise `-max-requests`, or run again. |

The shared meaning of each code is in [Output](OUTPUT.md#exit-codes). The full command page is [roles](commands/roles.md).
