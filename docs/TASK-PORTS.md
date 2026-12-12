# Task: find the open ports of a range

## The job

Find which TCP ports are open on the addresses of a range, and name the service on each open port from what it says. Use it on a range you may test.

## The safest command

```
azhaq ports 127.0.0.0/30 -p 22,80,443 -detect banner -rate 100 -allow 127.0.0.0/30
```

Put your own range in place of `127.0.0.0/30`. The scan is a connect scan: it needs no root. `-p` lists the ports, so the scan asks three ports and the default list is far longer. `-detect banner` reads what a port says on the connection that found it open, and sends it no bytes. `-rate 100` paces the connects at 100 a second. `-allow` holds the scan to the range.

## The requests it sends

`ports` has no plan form of its own. `plan` has the same scan under other flag names: `-cidr` for the range, `-ports` for the list and `-port-detect` for `-detect`. It sends nothing:

```
azhaq plan -cidr 127.0.0.0/30 -ports 22,80,443 -port-detect banner -allow 127.0.0.0/30
```

For the scan `plan` prints `at least 12 connects; at most 24`. That is 4 addresses and 3 ports: 12 connects. The most is 24 because a port that neither accepted nor refused a connect is asked once more. A real run of the scan records 12 connects in its ledger. Without `-detect banner` an open port is also asked what it is, with more connects of its own, and `plan` prints a higher most.

## What to look at

- The lines. Each open port is `host:port`, printed as it is found. `-json` rows have `host`, `ip`, `port`, `service`, `product`, `version` and `banner`.
- The first line of the summary: `azhaq ports: N open ports (M addresses, …) · N requests (N connects)`.
- The notes: on how many addresses no port answered, and which ports of the usual set the list left out.
- The `next:` lines: the same scan with the ports the list left out. They are lines, and nothing is run for them.

## When it fails

| Exit | When | What to do |
| --- | --- | --- |
| 2 | Every target is outside `-allow`. Nothing was sent. | Fix `-allow` or the range. |
| 3 | Any failure, such as a proxy that cannot be reached. | Read the failures in the summary. |
| 4 | A limit such as `-max-requests` stopped the scan with ports left. | `azhaq resume -db FILE` asks them. The summary names the workspace. |

The shared meaning of each code is in [Output](OUTPUT.md#exit-codes). The full command page is [ports](commands/ports.md).
