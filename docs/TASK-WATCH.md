# Task: watch a target and see what changed

## The job

Run the same map again into one workspace, and print what appeared, changed or went away since the run before. The schedule is yours: `watch` runs once, and cron or a timer calls it again. Use it on a target you may test.

## The safest command

```
azhaq watch -db acme.db -- -url https://app.example.com/ -allow app.example.com -sources none -no-paths -max-requests 300 -rate 5
```

Everything after `--` is the options of one `run`. `watch` runs them into `acme.db` once, compares the last two runs of the workspace and prints the change set. With `-notify` and `-every` off, it prints the change set and stops.

`-every 24h` makes `watch` run again after that time, and again, until a signal stops it. Use it for a loop in one terminal.

## The requests it sends

Each run sends what the same `run` sends. `azhaq plan` with the options after `--` prints it, and sends nothing:

```
azhaq plan -url https://app.example.com/ -allow app.example.com -sources none -no-paths -max-requests 300 -rate 5
```

For that command `plan` prints `source queries: none`, an estimate of at least 1 request, 1 connect and 2 DNS queries, and requests to the app of at most 300 (`-max-requests`). `watch` adds none of its own.

## What to look at

- The first line: `azhaq watch acme.db: first run TIME` for the first run, and `TIME against TIME` after it. The first run has nothing to compare with: all it finds is new.
- The sections. A line that starts with `+` is new, such as `+ URLs`. One with `~` changed, such as `~ pages that answer differently`. One with `-` went away, such as `- URLs gone`.
- `no change`, when the two runs agree.
- With `-json`, one object with the fields of the text sections, such as `services`, `urls` and `gone_urls`. A field with nothing in it is left out.

## When it fails

| Exit | When | What to do |
| --- | --- | --- |
| 2 | `-db` or the options after `--` are missing. Nothing was sent. | Give both. |
| 3 | The run's own job failed: nothing it was given answered. | Check the URL and the network. |
| 4 | The run was stopped by a limit, or a signal cut it. | Read the `stopped` line of the summary. |

Without `-every`, `watch` exits with the code of its run. The shared meaning of each code is in [Output](OUTPUT.md#exit-codes). The full command page is [watch](commands/watch.md).
