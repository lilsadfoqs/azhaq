# Task: map one app

## The job

Find the pages, scripts and API routes of one web app or API that you may test, and keep them in one workspace you can query. The app's own pages lead the map: each page found is asked for in its turn.

## The safest command

```
azhaq run -url https://app.example.com/ -allow app.example.com -sources none -no-paths -max-requests 300 -rate 5 -db app.db
```

`-allow` holds the run to `app.example.com` and the names under it. `-sources none` asks no third-party source about the name. `-no-paths` leaves out the built-in guesses at paths such as `/admin` and `/.git/HEAD`, so the run asks for the page, the favicon and what the pages lead to. `-max-requests 300` stops it at 300 requests and `-rate 5` paces it at five a second. Every request it sends is a line of `app.db.ledger.jsonl`.

## The requests it sends

Run the plan first. It sends nothing:

```
azhaq plan -url https://app.example.com/ -allow app.example.com -sources none -no-paths -max-requests 300 -rate 5
```

For that command `plan` prints `source queries: none`, and an estimate of at least 1 request, 1 connect and 2 DNS queries. The two DNS queries ask the resolvers for the address of `app.example.com`. The requests to the app are at most 300 (`-max-requests`). What the pages and scripts lead to is not known until they are read, so `plan` says it leaves that out.

Leave `-no-paths` and `-sources none` off, and `plan` prints a much larger estimate. Read it before you do.

## What to look at

- The first line of the summary on stderr: `azhaq run: N map rows (…) · N requests · … · db app.db`. It counts the rows, the requests and names the workspace.
- The `cost:` line: the requests sent next to the estimate `plan` made.
- The `note: ledger:` line: how many requests, connections and queries were recorded, and the seal that `azhaq ledger -verify` checks.
- The `next:` lines: the commands that read the map, such as `azhaq hunt -db app.db`.

On stdout each map row is a line: the kind (`URL`, `IPAddress`), the role (`target`), whether it was visited, what it is (`app`, `auth`, `api`) and the status.

## When it fails

| Exit | When | What to do |
| --- | --- | --- |
| 0 | The run did its job. | Read the `failures` count, and the `failed` list when it is above 0. |
| 2 | A target is outside `-allow`, or a flag is wrong. Nothing was sent. | Fix the flag. `azhaq help run` lists them. |
| 3 | Nothing the run was given answered. | Check the URL and the network, then run again. |
| 4 | The 300 requests were spent with work left. | `azhaq resume -db app.db` sends up to 300 more. |

The shared meaning of each code is in [Output](OUTPUT.md#exit-codes). The full command page is [run](commands/run.md).
