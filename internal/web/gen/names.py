"""Makes the lists of parameter names that follow the common ones.

  names.py count CRAWL MB OUT       counts names in the first MB of each part of
                                    the index of a Common Crawl, by how many
                                    sites use them
  names.py lists COUNTS TEMPLATES   writes ../params.txt and ../more.txt: a name
                                    of 5 sites or of 2 templates joins the common
                                    ones, one of 2 sites or of 1 template those
                                    that are tried last. The bounds are choices.
                                    Both stand by how many sites use a name: some
                                    pages can be asked for one at a time only.
"""
import collections
import concurrent.futures
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = re.compile(r"^[A-Za-z_$][\w.\-$]{0,40}$")
SENT = re.compile(r"[?&]([A-Za-z_][\w.\-]{0,40})(?:\[\w*\])*=|Content-Disposition: form-data; name=\"([A-Za-z_][\w.\-]{0,40})|(?m:^\s*([A-Za-z_][\w.\-]{0,40})(?:\[\w*\])*=[^=\s])")


def part(crawl, mb, i):
    url = "https://data.commoncrawl.org/cc-index/collections/%s/indexes/cdx-%05d.gz" % (crawl, i)
    for t in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Range": "bytes=0-%d" % (mb * (1 << 20) - 1)}), timeout=120) as r:
                raw = r.read()
            break
        except OSError:
            if t == 3:
                raise
    text = bytearray()
    while raw:
        d = zlib.decompressobj(31)
        text += d.decompress(raw)
        if not d.eof:
            break  # the last block is cut
        raw = d.unused_data
    got, addresses, sites = collections.defaultdict(set), 0, set()
    for line in bytes(text).split(b"\n"):
        k = line.find(b'"url": "')
        if k < 0:
            continue
        addresses += 1
        h, _, q = line[k + 8:line.find(b'"', k + 8)].decode("latin-1").partition("?")
        if not q or h.count("/") < 2:
            continue
        labels = h.split("/")[2].split(":")[0].split(".")
        site = ".".join(labels[-2:] if len(labels) < 4 else labels[-3:])
        sites.add(site)
        for p in re.split(r"[&;]", q.split("#")[0]):
            n = urllib.parse.unquote_plus(p.partition("=")[0]).partition("[")[0]
            if "=" in p and NAME.match(n):
                got[n].add(site)
    return {n: len(s) for n, s in got.items()}, addresses, len(sites)


def count(crawl, mb, out):
    total, addresses, sites = collections.Counter(), 0, 0
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for got, a, s in ex.map(lambda i: part(crawl, mb, i), range(300)):
            total.update(got)
            addresses, sites = addresses + a, sites + s
    with open(out, "w") as f:
        json.dump({"crawl": crawl, "addresses": addresses, "sites": sites, "names": dict(total.most_common())}, f)
    print(addresses, "addresses of", sites, "sites,", len(total), "names")


def lists(counts, templates):
    with open(counts) as f:
        seen = collections.Counter()
        for n, k in json.load(f)["names"].items():
            n = n.partition("[")[0]
            seen[n] = max(seen[n], k)
    told = collections.Counter()
    for d, _, files in os.walk(templates):
        for x in files:
            if x.endswith(".yaml"):
                with open(os.path.join(d, x), errors="replace") as f:
                    _, found, asks = f.read().partition("\nhttp:")
                told.update({n for m in SENT.finditer(asks) for n in m.groups() if n} if found else ())
    path = os.path.join(HERE, "..", "params.txt")
    with open(path) as f:
        common = f.read().split()
    have = set(common)
    first = sorted((n for n in seen.keys() | told.keys() if n not in have and (seen[n] >= 5 or told[n] >= 2)), key=lambda n: (-seen[n], -told[n], n))
    have |= set(first)
    more = sorted((n for n in seen.keys() | told.keys() if n not in have and (seen[n] >= 2 or told[n])), key=lambda n: (-seen[n], -told[n], n))
    with open(path, "w") as f:
        f.write("\n".join(sorted(common + first, key=lambda n: (-seen[n], -told[n]))) + "\n")
    with open(os.path.join(HERE, "..", "more.txt"), "w") as f:
        f.write("\n".join(more) + "\n")
    print("common %d + %d, more %d" % (len(common), len(first), len(more)))


if __name__ == "__main__":
    if sys.argv[1:2] == ["count"]:
        count(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    elif sys.argv[1:2] == ["lists"]:
        lists(*sys.argv[2:4])
    else:
        sys.exit(__doc__)
