#!/usr/bin/env python3
"""sites_pool.py: pools what the web tools found on one scanner-test site and
grades each tool against what a plain GET confirms.

  sites_pool.py pool OUT URL      OUT/pool.json: per tool, the site's routes and parameters it reported
  sites_pool.py verify OUT URL    asks each pooled route once (GET, no redirects followed, 5 a second,
                                  at most 3000, for at most 40 minutes, in a fixed random order so that
                                  a cut is a fair sample), and a made-up path in each directory, so an
                                  answer the site gives for any path (a catch-all) does not count:
                                  OUT/verified.json
  sites_pool.py grade OUT URL     OUT/summary.json; prints counts only

A route is the URL without its query (scheme left out, host and port kept),
static files (styles, scripts, images, fonts) left out. A route is confirmed
when its answer is not 404 or 410, not a connection failure, and not the
directory's catch-all answer for a path of the same shape (with or without a
trailing slash): same status and a length within 2%.
"""
import glob
import hashlib
import json
import os
import random
import ssl
import string
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rows  # noqa: E402

STATIC = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf")
SKIP_FILES = ("step.measure.json", "step.err", "ws.db")
# What each tool reports, where the tool keeps more (azhaq's ledger lists every
# request it made, its export every observation): only these files are read.
OUTPUTS = {"azhaq-run": ("urls.txt",), "azhaq-crawl": ("crawl.jsonl",), "azhaq-dirs": ("dirs.jsonl",),
           "azhaq-params": ("params.json",), "katana": ("crawl.jsonl",), "ffuf": ("ffuf.json",),
           "arjun": ("params.json",), "nuclei": ("nuclei.jsonl",), "zap": ("zap.json", "urls.txt")}


def origin(url):
    s = urlsplit(url)
    port = s.port or (443 if s.scheme == "https" else 80)
    return s.scheme, (s.hostname or "").lower(), port


def route(u, site):
    try:
        s = urlsplit(u)
        port = s.port or (443 if s.scheme == "https" else 80)
    except ValueError:
        return None
    _, host, sport = site
    if (s.hostname or "").lower() != host or port != sport or "FUZZ" in u:
        return None
    path = s.path or "/"
    if path.lower().endswith(STATIC):
        return None
    return "%s:%d%s" % (host, port, path)


def tool_files(d):
    only = OUTPUTS.get(os.path.basename(d))
    if only:
        for name in only:
            p = os.path.join(d, name)
            if os.path.isfile(p):
                yield p
        return
    for p in glob.glob(os.path.join(d, "**", "*"), recursive=True):
        if os.path.isfile(p) and os.path.basename(p) not in SKIP_FILES and ".ledger" not in p and os.path.getsize(p) < 200 * 1024 * 1024:
            yield p


def params_of(tool, d, site):
    """(route, name) pairs from arjun-style JSON ({url: {params: [...]}}) and from query strings seen."""
    out = set()
    for p in glob.glob(os.path.join(d, "params.json")):
        try:
            with open(p) as f:
                doc = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict):
            for u, v in doc.items():
                r = route(u, site)
                names = v.get("params") if isinstance(v, dict) else v if isinstance(v, list) else []
                for n in names or []:
                    if r and isinstance(n, str):
                        out.add((r, n))
    return out


def cmd_pool(out, url):
    site = origin(url)
    pool = {"site": "%s:%d" % site[1:], "tools": {}}
    for d in sorted(glob.glob(os.path.join(out, "*"))):
        if not os.path.isdir(d) or not os.path.exists(os.path.join(d, "step.measure.json")):
            continue
        tool = os.path.basename(d)
        routes, full, qparams = set(), {}, set()
        for p in tool_files(d):
            with open(p, errors="replace") as f:
                text = f.read()
            for m in rows.URL_RE.finditer(text):
                u = m.group(0).rstrip(".,);]}")
                r = route(u, site)
                if r:
                    routes.add(r)
                    full.setdefault(r, u.split("#")[0])
                    try:
                        qparams.update((r, k) for k, _ in parse_qsl(urlsplit(u).query, keep_blank_values=True))
                    except ValueError:
                        pass
        with open(os.path.join(d, "step.measure.json")) as f:
            m = json.load(f)
        pool["tools"][tool] = {"routes": sorted(routes), "full": full, "params": sorted(params_of(tool, d, site) | qparams),
                               "measure": {k: m.get(k) for k in ("exit", "timed_out", "seconds", "peak_mb", "tcp_connections", "bytes_sent")}}
    with open(os.path.join(out, "pool.json"), "w") as f:
        json.dump(pool, f)


def fetch(u, ctx):
    req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0 (compatible; recon-comparison)"})

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=15) as r:
            body = r.read(2 * 1024 * 1024)
            return r.status, len(body), hashlib.sha256(body).hexdigest()[:16]
    except urllib.error.HTTPError as e:
        body = e.read(2 * 1024 * 1024) if hasattr(e, "read") else b""
        return e.code, len(body), hashlib.sha256(body).hexdigest()[:16]
    except Exception:  # noqa: BLE001 - a failure is an answer of its own here
        return 0, 0, ""


def cmd_verify(out, url, rate=5.0, limit=3000, deadline=2400):
    with open(os.path.join(out, "pool.json")) as f:
        pool = json.load(f)
    scheme = urlsplit(url).scheme
    full = {}
    for t in pool["tools"].values():
        for r in t["routes"]:
            full.setdefault(r, t["full"].get(r) or "%s://%s" % (scheme, r))
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    gap, last = 1.0 / rate, 0.0

    def get(u):
        nonlocal last
        wait = last + gap - time.time()
        if wait > 0:
            time.sleep(wait)
        last = time.time()
        return fetch(u, ctx)
    catch, res = {}, {}
    order = sorted(full)
    random.Random(len(order)).shuffle(order)
    t0, cut = time.time(), False
    for r in order[:limit]:
        if time.time() - t0 > deadline:
            cut = True
            break
        u = full[r].split("?")[0]
        base = u[: u.rstrip("/").rfind("/") + 1] if u.count("/") > 3 else u.rstrip("/") + "/"
        # The made-up path has the route's shape: some sites answer every "dir/" alike (400, 403).
        slash = "/" if u.endswith("/") and u.count("/") > 3 else ""
        if (base, slash) not in catch:
            catch[(base, slash)] = get(base + "azq" + "".join(random.choice(string.ascii_lowercase) for _ in range(10)) + slash)
        st, ln, h = get(u)
        cst, cln, ch = catch[(base, slash)]
        is_catch = st == cst and st != 0 and (h == ch or abs(ln - cln) <= max(16, 0.02 * max(ln, cln)))
        res[r] = {"status": st, "length": ln, "catchall": is_catch, "confirmed": st not in (0, 404, 410) and not is_catch}
    with open(os.path.join(out, "verified.json"), "w") as f:
        json.dump({"asked": len(res), "pooled": len(full), "deadline_hit": cut, "routes": res}, f)


def ratio(a, b):
    return round(a / b, 3) if b else None


def cmd_grade(out, url):
    with open(os.path.join(out, "pool.json")) as f:
        pool = json.load(f)
    with open(os.path.join(out, "verified.json")) as f:
        ver = json.load(f)
    pooled = set()
    for t in pool["tools"].values():
        pooled.update(t["routes"])
    asked = set(ver["routes"]) & pooled  # verified.json may hold more (a pool made before)
    ok = {r for r in asked if ver["routes"][r]["confirmed"]}
    all_params = set()
    for t in pool["tools"].values():
        all_params.update(map(tuple, t["params"]))
    reference = set()
    for name, tool in pool["tools"].items():
        if not name.startswith("azhaq-"):
            reference.update(ok.intersection(tool["routes"]))
    ours = pool["tools"].get("azhaq-run", {}).get("routes", [])
    summary = {"reference_routes": len(reference), "matched_routes": len(reference.intersection(ours)),
               "site_routes_confirmed": len(ok), "pooled": len(pooled), "asked": len(asked), "tools": {}}
    for tool, t in pool["tools"].items():
        mine = set(t["routes"]) & asked
        others = set()
        for o, t2 in pool["tools"].items():
            if o != tool:
                others.update(t2["routes"])
        conf = mine & ok
        ps = set(map(tuple, t["params"]))
        summary["tools"][tool] = {"reported": len(t["routes"]), "confirmed": len(conf), "recall": ratio(len(conf), len(ok)),
                                  "precision": ratio(len(conf), len(mine)), "unique_confirmed": len(conf - others),
                                  "params": len(ps), "params_share": ratio(len(ps), len(all_params)), "measure": t["measure"]}
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("routes confirmed %d of %d pooled (%d asked); tool, reported, confirmed, recall, precision, unique, params, params share, seconds, MB, conns"
          % (len(ok), len(pooled), len(asked)))
    for tool, t in sorted(summary["tools"].items(), key=lambda kv: -(kv[1]["recall"] or 0)):
        m = t["measure"]
        print("  %-13s %6d %6d %6s %6s %5d %5d %6s %6s %6s %6s%s" % (tool, t["reported"], t["confirmed"], t["recall"], t["precision"],
              t["unique_confirmed"], t["params"], t["params_share"], m.get("seconds"), m.get("peak_mb"), m.get("tcp_connections"),
              "" if m.get("exit") == 0 and not m.get("timed_out") else " (exit %s%s)" % (m.get("exit"), ", capped" if m.get("timed_out") else "")))


def main(argv=None):
    a = argv or sys.argv[1:]
    {"pool": cmd_pool, "verify": cmd_verify, "grade": cmd_grade}[a[0]](a[1], a[2])


if __name__ == "__main__":
    main()
