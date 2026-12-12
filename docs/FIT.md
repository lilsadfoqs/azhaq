# Where azhaq fits

For application owners and authorized reviewers who need an inventory of their own services, a record of what was observed and a way to compare releases. A map is a starting point for review. A product version alone cannot establish that a system is vulnerable.

## Which jobs can it replace?

These comparisons cover the named job in the default benchmark profile. They say nothing about parity on every flag, cost or input. See the [head-to-head results](../README.md#head-to-head) for differences in coverage and resource use.

<!-- fit:begin -->
Source: [bench e03124cc](https://github.com/lilsadfoqs/azhaq/blob/next/bench/history/2026-12-09T134934-e03124cc.json). Row numbers start at one in the checks array.

| Tool | Job | Passing check |
| --- | --- | --- |
| subfinder | Live names accounted for, including source failures | 47 |
| dnsx | DNS record values | 73 |
| httpx | Status, title and technology on shared hosts | 94 |
| katana | Known routes across the lab apps | 20 |
| ffuf | JSON results excluding duration | 30 |
| gau | Archive URLs accounted for, including explained drops | 67 |
| arjun | Parameter names checked against the lab server | 42 |
| naabu | Listening TCP ports on the lab host | 79 |
| gowitness | Decodable, nonblank screenshots | 39 |
| notify | Message bodies and content types at the stub | 100 |
<!-- fit:end -->

The ASN check uses a registry as its reference. It gives no direct comparison with asnmap.

## Where to hand over

Agree the scope with the owner before passing data to a separate assessment. These [export formats](commands/export.md) carry inventory data. The receiving tool has its own permissions and limits.

| Work for another tool | Export | Contents |
| --- | --- | --- |
| Payload-based checks | `openapi` | An API description for review |
| SYN scans | `hosts` | Names and addresses in the inventory |
| Scripted protocol tests | `jsonl` | Structured observations, including service records |

Sign-in, default credential attempts and write replay can affect accounts or data. Review the [exceptions to read-only mapping](ARCHITECTURE.md) and [account behavior](CONCEPTS.md) with the owner first.
