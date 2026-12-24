#!/usr/bin/env python3
"""edges.py OUT: the address ranges that content networks publish as their own.
A name that points there is answered by a machine of the network, not of the
target. Sources: cloudflare.com/ips-v4 and ips-v6, api.fastly.com/public-ip-list,
ip-ranges.amazonaws.com (service CLOUDFRONT)."""
import json
import sys
import urllib.request


def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"}), timeout=30) as r:
        return r.read().decode()


def main(out):
    lines = [("cloudflare", x) for v in ("4", "6") for x in get("https://www.cloudflare.com/ips-v" + v).split()]
    f = json.loads(get("https://api.fastly.com/public-ip-list"))
    lines += [("fastly", x) for x in f["addresses"] + f["ipv6_addresses"]]
    a = json.loads(get("https://ip-ranges.amazonaws.com/ip-ranges.json"))
    lines += [("cloudfront", p.get("ip_prefix") or p["ipv6_prefix"]) for p in a["prefixes"] + a["ipv6_prefixes"] if p["service"] == "CLOUDFRONT"]
    with open(out, "w") as h:
        h.writelines("%s %s\n" % x for x in sorted(set(lines)))
    print(len(set(lines)))


if __name__ == "__main__":
    main(*sys.argv[1:])
