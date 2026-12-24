#!/usr/bin/env python3
"""holes.py: the ruler for what stands open and for known holes.

  holes.py cves ENVIRONMENTS        puts the hole of each machine into hosts.json (done once)
  holes.py panel OUT TRUTH PANEL    what the usual tools said (holetools.sh)
  holes.py count PANEL FACTS TRUTH [NAME]   the counts of azhaq against the others

A hole counts when it is the one the machine was built with; what else a tool
names is counted, not judged. An address that stands open counts when it
answers the same twice, a made-up name beside it does not, and the answer is
one of the kinds below, told by its own bytes and by no tool.
"""
import collections
import glob
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web  # noqa: E402

CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
KINDS = [(k, re.compile(p, re.S)) for k, p in (
    ("git", rb"\A(?:ref: refs/|\[core\]|[0-9a-f]{40}\s|DIRC)"),
    ("svn", rb"\A(?:SQLite format 3.*svn|\d+\n\ndir\n)"),
    ("settings", rb"(?m)^(?:export )?[A-Z][A-Z0-9_]{2,}=[^\n<]*\n(?:[^\n<]*\n)*?(?:export )?[A-Z][A-Z0-9_]{2,}="),
    ("private key", rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("phpinfo", rb"(?i)<title>[^<]*phpinfo\(\)|<h1 class=\"p\">PHP Version"),
    ("listing", rb"(?i)<title>(?:Index of|Directory listing for|Directory: ) ?/"),
    ("dump", rb"(?i)\A.{0,400}(?:-- (?:MySQL|MariaDB|PostgreSQL|phpMyAdmin)[^\n]*dump|CREATE TABLE )"),
    ("archive", rb"\A(?:PK\x03\x04|\x1f\x8b\x08|7z\xbc\xaf|Rar!)"),
    ("heap", rb"\AJAVA PROFILE 1\.0"),
    ("api", rb"\A\s*\{.{0,2000}\"(?:swagger|openapi)\"\s*:\s*\"|\A(?:swagger|openapi): ?[\"']?\d|(?i:swagger-ui(?:-bundle)?\.js)"),
    ("graphql", rb"\"__schema\"\s*:|(?i:<title>[^<]*graphi?ql)"),
    ("server status", rb"(?i)<title>(?:Apache Status|Server Information)|\AActive connections: \d+|<h1>Tomcat (?:Web Application Manager|Status)"),
    ("actuator", rb"\A\s*\{\s*\"(?:_links\"\s*:\s*\{\s*\"self|activeProfiles|contexts|propertySources|status\"\s*:\s*\"(?:UP|DOWN))"),
    ("metrics", rb"(?m)^# (?:HELP|TYPE) \w+"),
    ("debug page", rb"(?i)Werkzeug Debugger|You're seeing this error because you have <code>DEBUG = True|<title>[^<]*(?:Whoops|Ignition|Laravel Debugbar|Symfony Profiler)|Action Controller: Exception"),
    ("trace", rb"(?i)Traceback \(most recent call last\)|\bat [\w$.]+\([\w$]+\.java:\d+\)|Fatal error</b>:.{0,300} on line <b>\d+|(?:SQLSTATE\[|ORA-\d{5}:)"),
    ("log", rb"(?m)(?:^.{0,80}\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[^\n]*\n){3}|(?:^\S+ \S+ \S+ \[\d\d/\w{3}/\d{4}:[^\n]*\n){3}"),
    ("config", rb"(?i)\A.{0,3000}(?:password|passwd|secret|api_?key)[\"']?\s*(?:=>|[:=])\s*[\"']?[^\s\"'<>]{3,}"),
    ("wsdl", rb"<(?:wsdl:)?definitions[^>]+schemas\.xmlsoap\.org/wsdl"),
    ("database", rb"\A\{.{0,400}\"(?:cluster_name|couchdb|lucene_version|db_name|indices)\"|\A\s*\[?\"?_users"),
)]


def kind(body, ctype):
    """What an open answer is, by its bytes; a page for people is no file."""
    page = re.match(rb"\s*(?:<!--.*?-->\s*)*<(?:!doctype html|html)", body, re.I | re.S)
    for k, x in KINDS:
        if page and k in ("settings", "config", "log", "dump", "archive"):
            continue
        if x.search(body[:1 << 20]):
            return k
    return None


def look(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": web.UA}), timeout=15) as r:
            return kind(r.read(1 << 20), r.headers.get("Content-Type") or "")
    except urllib.error.HTTPError as e:
        return kind(e.read(1 << 20), e.headers.get("Content-Type") or "")
    except Exception:  # noqa: BLE001 - no answer
        return None


def spot(url):
    """host:port/path, or None."""
    try:
        return web.of_url(url)
    except ValueError:
        return None


def cves(environments):
    import tomllib
    with open(environments, "rb") as f:
        by = {e["path"]: e.get("cve") or [] for e in tomllib.load(f)["environment"]}
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosts.json")
    with open(here) as f:
        doc = json.load(f)
    for m in doc["machines"]:
        m["cve"] = by[m["path"]]
    with open(here, "w") as f:
        json.dump(doc, f, indent=0)
    print(sum(bool(m["cve"]) for m in doc["machines"]), "of", len(doc["machines"]), "machines have a numbered hole")


def panel(out, truth, dst):
    import xml.etree.ElementTree as ET
    tools = {}
    for d in sorted(glob.glob(os.path.join(out, "*", ""))):
        holes, opens = set(), {}
        for f in glob.glob(d + "*.xml"):
            for h in ET.parse(f).getroot().iter("host"):
                ip = next(a.get("addr") for a in h.iter("address") if a.get("addrtype") == "ipv4")
                for p in h.iter("port"):
                    s = p.find("service")
                    base = "%s://%s:%s" % ("https" if s is not None and s.get("tunnel") == "ssl" else "http", ip, p.get("portid"))
                    for x in p.iter("script"):
                        holes |= {(ip, c.upper()) for c in CVE.findall(x.get("output") or "")}
                        if x.get("id", "").startswith("http-"):
                            for path in re.findall(r"(?m)^\s*(/\S*)", x.get("output") or ""):
                                opens[base + path.rstrip(":")] = x.get("id")
        for f in glob.glob(d + "*.jsonl"):
            with open(f) as h:
                for line in h:
                    try:
                        j = json.loads(line)
                    except ValueError:
                        continue
                    ip = j.get("ip") or urllib.parse.urlsplit("//" + (j.get("host") or "").split("://")[-1]).hostname
                    i = j.get("info") or {}
                    named = {c.upper() for c in ((i.get("classification") or {}).get("cve-id") or []) + CVE.findall(j.get("template-id") or "")}
                    holes |= {(ip, c) for c in named}
                    where = j.get("template") or j.get("template-path") or ""
                    if not named and (i.get("severity") not in ("info", "unknown", None) or "/exposures/" in "/" + where) and "://" in (j.get("matched-at") or ""):
                        opens[j["matched-at"]] = j.get("template-id")
        for f in glob.glob(d + "n*.json"):
            try:
                with open(f) as h:
                    doc = json.load(h)
            except ValueError:
                continue
            for site in doc if isinstance(doc, list) else [doc]:
                base = "http://%s:%s" % (site.get("ip") or site.get("host"), site.get("port"))
                for v in site.get("vulnerabilities") or []:
                    holes |= {(site.get("ip"), c.upper()) for c in CVE.findall(json.dumps(v))}
                    if (v.get("url") or "").startswith("/"):
                        opens[base + v["url"]] = str(v.get("id"))
        with open(d + "took.json") as f:
            tools[os.path.basename(d[:-1])] = {"holes": sorted(holes), "open": opens, "seconds": json.load(f)["seconds"]}
    with open(dst, "w") as f:
        json.dump(tools, f)
    with open(truth) as f:
        real = {(ip, c) for ip, x in json.load(f).items() for c in x.get("cve") or []}
    seen = {}
    for t, j in tools.items():
        good = {spot(u) for u in j["open"] if spot(u) and stands(u, seen)}
        print("%-8s %4ds holes %d of %d (%d more named), open %d of %d addresses named" % (t, j["seconds"], len(real & set(map(tuple, j["holes"]))), len(real), len(set(map(tuple, j["holes"])) - real), len(good), len(j["open"])))


ASK = None


def stands(url, seen):
    """The kind of what stands open at an address, or None."""
    global ASK
    ASK = ASK or web.Asker(100)
    s = spot(url)
    if s not in seen:
        plain = url.split("#")[0]
        k = look(plain)
        seen[s] = k if k and (urllib.parse.urlsplit(url).path in ("", "/") or web.judge(ASK, plain)["confirmed"]) else None
    return seen[s]


def probes():
    """What azhaq can send for each numbered hole, and which it can tell by a
    version."""
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "left.json")) as f:
        out = {c: "no probe: " + why for c, why in json.load(f).items()}
    with gzip.open(os.path.join(here, "..", "internal", "prints", "holes.json.gz")) as f:
        numbered = collections.defaultdict(set)
        for product, hs in json.load(f).items():
            for h in hs:
                numbered["CVE-" + h[0]].add(product)
    with gzip.open(os.path.join(here, "..", "internal", "prints", "probes.json.gz")) as f:
        for p in json.load(f):
            asks = all(r["m"] in ("GET", "HEAD", "OPTIONS") for b in p["b"] for r in b["r"])
            for c in p.get("cve") or []:
                out[c] = "a probe that asks" if asks or out.get(c) == "a probe that asks" else "a probe that writes"
        return out, numbered


def goes_by(product, cpes):
    """The identifiers a product told by azhaq may have in the version data."""
    bare = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
    return set(cpes.get(product.lower()) or ()), bare(product)


def its(hole, told, numbered, cpes):
    """Whether the product that has a hole was told, and its version: this
    names neither."""
    best = 0
    for product, version in told:
        ids, name = goes_by(product, cpes)
        for i in numbered.get(hole, ()):
            maker, _, p = i.partition(":")
            p, m = (re.sub(r"[^a-z0-9]", "", x) for x in (p, maker))
            if i in ids or name in (p, m + p):
                best = max(best, 2 if version else 1)
    return ["its product is not told", "its product is told without a version", "its product is told with a version"][best]


def count(src, facts, truth, name=""):
    with open(src) as f:
        tools = json.load(f)
    with open(truth) as f:
        t = json.load(f)
    real = {(ip, c) for ip, x in t.items() for c in x.get("cve") or []}
    holes, opens, secs, shown, versions = set(), {}, None, collections.Counter(), collections.defaultdict(set)
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j["kind"] == "hole":
                ip = j.get("host") or urllib.parse.urlsplit(j["url"]).hostname
                holes |= {(ip, c) for c in j.get("cve") or []}
                if j["rule"] != "version":
                    shown["anywhere" if j.get("anywhere") else "without a number" if not j.get("cve") else "the machine's" if any((ip, c) in real for c in j["cve"]) else "another"] += 1
            elif j["kind"] == "product":
                versions[j.get("host") or urllib.parse.urlsplit(j["url"]).hostname].add((j["product"], j.get("version") or ""))
            elif j["kind"] == "open":
                opens[j["url"]] = j.get("name")
            elif j["kind"] == "run":
                secs = j["seconds"]
    seen = {}
    mine = {spot(u) for u in opens if stands(u, seen)}
    by_h = {n: real & set(map(tuple, j["holes"])) for n, j in tools.items()}
    by_o = {n: {spot(u) for u in j["open"] if spot(u) and stands(u, seen)} for n, j in tools.items()}
    ref_h, ref_o = set().union(*by_h.values()), set().union(*by_o.values())
    kinds = collections.Counter(seen[s] for s in ref_o - mine)
    can, numbered = probes()
    with gzip.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "internal", "prints", "prints.json.gz")) as f:
        cpes = json.load(f)["cpes"]
    signs = collections.Counter("%s; %s; %s version data; %s" % (" and ".join(sorted(n for n, x in by_h.items() if k in x)) or "no tool names it", can.get(k[1], "no template"), "in the" if k[1] in numbered else "not in the",
                                                "nothing is told there" if not versions[k[0]] else its(k[1], versions[k[0]], numbered, cpes) if k[1] in numbered else "something is told there") for k in real - holes)
    print(json.dumps({"name": name, "signs": dict(signs), "shown": dict(shown), "holes": len(real), "holes_others": len(ref_h), "holes_has": len(real & holes), "holes_missing": len(ref_h - holes), "holes_more": len(holes - real),
                      "holes_more_others": {n: len(set(map(tuple, j["holes"])) - real) for n, j in tools.items()},
                      "open_others": len(ref_o), "open_has": len(ref_o & mine), "open_adds": len(mine - ref_o), "open_not_judged": len({spot(u) for u in opens} - mine),
                      "open_not_judged_others": {n: len({spot(u) for u in j["open"]} - by_o[n]) for n, j in tools.items()}, "open_missing_kinds": dict(kinds),
                      "missing_by_tool": {n: [len(by_h[n] - holes), len(by_o[n] - mine)] for n in tools}, "seconds": secs, "others_seconds": sum(j["seconds"] for j in tools.values())}))


if __name__ == "__main__":
    jobs = {"cves": cves, "panel": panel, "count": count}
    if sys.argv[1:2] and sys.argv[1] in jobs:
        jobs[sys.argv[1]](*sys.argv[2:])
    else:
        sys.exit(__doc__)
