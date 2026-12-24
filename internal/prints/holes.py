#!/usr/bin/env python3
"""holes.py PRINTS FEEDS OUT: writes holes.json.gz, the known holes of
applications and of plugins of WordPress, by version, from the yearly feeds of the
National Vulnerability Database (nvdcve-2.0-*.json.gz in FEEDS), which are in
the public domain. Run it again to take in newer holes.
"""
import collections
import glob
import gzip
import json
import os
import re
import sys


# What an application is made for. Modules of others (Jenkins, Node.js, Drupal)
# are left out: nothing in an answer tells their versions.
OF = {"*", "-", "wordpress", "windows", "linux", "unix", "macos", "x64", "x86", "docker", "kubernetes"}


def entries(path):
    """One entry at a time: a year does not fit in memory."""
    dec, buf, begun = json.JSONDecoder(), "", False
    with gzip.open(path, "rt", encoding="utf-8") as f:
        while c := f.read(1 << 20):
            buf += c
            if not begun:
                i = buf.find('"vulnerabilities"')
                if i < 0:
                    continue
                buf, begun = buf[buf.index("[", i) + 1:], True
            while True:
                buf = buf.lstrip(" \r\n\t,")
                if not buf or buf[0] == "]":
                    break
                try:
                    x, n = dec.raw_decode(buf)
                except ValueError:
                    break
                yield x["cve"]
                buf = buf[n:]


def main(prints, feeds, out):
    with gzip.open(prints) as f:
        have = {c for cs in json.load(f)["cpes"].values() for c in cs}
    made = collections.defaultdict(set)  # product: its makers, as azhaq's data name them
    for c in have:
        made[c.split(":")[1]].add(c)
    bare = lambda s: re.sub(r"[^a-z0-9]", "", s)  # noqa: E731
    table, n = collections.defaultdict(list), 0
    for path in sorted(glob.glob(os.path.join(feeds, "*.json.gz"))):
        for c in entries(path):
            if c.get("vulnStatus") == "Rejected":
                continue
            score = max([x["cvssData"].get("baseScore") or 0 for v in (c.get("metrics") or {}).values() for x in v if "cvssData" in x] or [0])
            hit = collections.defaultdict(lambda: ([], set()))
            for q in (q for conf in c.get("configurations") or [] for node in conf.get("nodes") or [] for q in node.get("cpeMatch") or []):
                p = q["criteria"].split(":")
                k = p[3] + ":" + p[4]
                if not q.get("vulnerable") or p[2] != "a" or p[10] not in OF:
                    continue
                if p[10] == "wordpress" and k not in have:
                    k = "wordpress plugin:" + p[4].replace("_", "-")
                # A maker named after its product is the same product: redis:redis and redislabs:redis.
                for own in [k] if k in have else made[p[4]] if p[4] in made and bare(p[4]) in bare(p[3]) else [k]:
                    lo, hi = q.get("versionStartIncluding") or q.get("versionStartExcluding"), q.get("versionEndIncluding") or q.get("versionEndExcluding")
                    if lo or hi:
                        hit[own][0].append([lo or "", int("versionStartIncluding" in q), hi or "", int("versionEndIncluding" in q)])
                    elif p[5] not in ("*", "-"):
                        hit[own][1].add(p[5] + (p[6] if p[6] not in ("*", "-") else ""))
            for k, (ranges, exact) in hit.items():
                if not ranges and not exact:
                    continue
                table[k].append([c["id"][4:], score, int(bool(c.get("cisaExploitAdd"))), ranges, sorted(exact)])
                n += 1
    with gzip.GzipFile(out, "wb", 9, mtime=0) as f:
        f.write(json.dumps(table, separators=(",", ":"), sort_keys=True).encode())
    print(n, "holes of", len(table), "products,", os.path.getsize(out), "bytes")


if __name__ == "__main__":
    main(*sys.argv[1:])
