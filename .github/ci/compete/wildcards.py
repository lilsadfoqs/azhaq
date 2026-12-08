#!/usr/bin/env python3
"""wildcards.py: the ground truth's own wildcard filter, so that it does not
lean on any tool under comparison.

  wildcards.py probes RESOLVED.jsonl DOMAIN
      prints two made-up names under the parent zone of every resolved name
      (dnsx JSON lines) inside DOMAIN, to be resolved through other resolvers
  wildcards.py keep RESOLVED.jsonl PROBES.jsonl
      prints the resolved names that are not a wildcard's answer: a name is
      left out when its parent zone answers a made-up name and every address
      or CNAME the name has is among those the made-up names got

A name with an answer of its own under a wildcard zone (another address) is
kept.
"""
import json
import random
import string
import sys


def records(path):
    """{name: set of answers} from dnsx JSON lines (a, aaaa, cname)."""
    out = {}
    try:
        f = open(path, errors="replace")
    except OSError:
        return out
    with f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            host = (d.get("host") or "").lower().rstrip(".")
            ans = set()
            for k in ("a", "aaaa", "cname"):
                for v in d.get(k) or []:
                    ans.add(str(v).lower().rstrip("."))
            if host and ans:
                out.setdefault(host, set()).update(ans)
    return out


def parent(name):
    return name.split(".", 1)[1] if "." in name else ""


def label():
    return "azq" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(12))


def cmd_probes(resolved, domain):
    domain = domain.lower().rstrip(".")
    zones = set()
    for name in records(resolved):
        p = parent(name)
        if p == domain or p.endswith("." + domain):
            zones.add(p)
    for z in sorted(zones):
        print("%s.%s" % (label(), z))
        print("%s.%s" % (label(), z))


def cmd_keep(resolved, probes):
    wild = {}
    for name, ans in records(probes).items():
        wild.setdefault(parent(name), set()).update(ans)
    for name, ans in sorted(records(resolved).items()):
        w = wild.get(parent(name))
        if w and ans <= w:
            continue
        print(name)


def main(argv):
    if len(argv) != 3 or argv[0] not in ("probes", "keep"):
        sys.exit(__doc__)
    {"probes": cmd_probes, "keep": cmd_keep}[argv[0]](argv[1], argv[2])


if __name__ == "__main__":
    main(sys.argv[1:])
