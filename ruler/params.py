#!/usr/bin/env python3
"""params.py: the ruler for the names a web application listens to.

  params.py pages PANEL URL OUT    one address for each page of the panel
  params.py panel DIR PAGES OUT    what the usual tools said (paramtools.sh)
  params.py verify URL FACTS PANEL OUT   asks both sides again
  params.py count VERIFIED FACTS PANEL NAME   counts, no names

A name counts when the server answers differently to it than to a made-up name
of the same length with the same value, twice over; or when a form of the
application declares it. The page is part of the fact, not its address: two
addresses with one answer are one page.
"""
import collections
import concurrent.futures
import glob
import hashlib
import html
import json
import os
import random
import re
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alive  # noqa: E402
import web  # noqa: E402

PAGES = 40  # a choice: the tools need up to a minute for each
VALUES = ("zqkwvtrb", "1", "'")
STEADY = 12  # the same on a page that changes by itself, told by its words, a choice
TURNS = 6  # of a name among made-up ones, a choice: by chance one page of two kinds passes once in 2,000


class Asker(web.Asker):
    def send(self, method, url, pairs):
        with self.lock:
            at = max(self.next, time.monotonic())
            self.next = at + self.gap
        time.sleep(max(0, at - time.monotonic()))
        q, data = urllib.parse.urlencode(pairs), None
        if method == "GET":
            url += ("&" if "?" in url else "?") + q if q else ""
        else:
            data = q.encode()
        try:
            with self.opener.open(urllib.request.Request(url, data=data, method=method, headers={"User-Agent": web.UA}), timeout=15) as r:
                return r.status, r.headers.get("Location") or "", r.read(1 << 21)
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location") or "", e.read(1 << 21)
        except Exception:  # noqa: BLE001 - no answer
            return None


def look(got, *names):
    """An answer without the name asked for, as it is or escaped, and without
    the one it is compared with: that may be a word of the page itself."""
    status, loc, body = got
    for n in sorted({f(n) for n in names for f in (str, urllib.parse.quote, urllib.parse.quote_plus, html.escape)}, key=lambda n: (-len(n), n)):
        loc, body = loc.replace(n, ""), body.replace(n.encode(), b"")
    return status, loc, hashlib.sha256(body).hexdigest(), frozenset(re.findall(rb"[A-Za-z]{2,}", body[:1 << 18]))


def near(a, b):
    return 1.0 if a[2] == b[2] else len(a[3] & b[3]) / max(1, len(a[3] | b[3]))


def like_name(name):
    """A made-up name with the odd characters of this one: some servers write
    a.b as a_b and send on to that address, whatever the name."""
    some = lambda k: "".join(random.choices(string.ascii_lowercase, k=k))  # noqa: E731
    if not re.search(r"[^A-Za-z0-9_-]", name):
        return some(max(4, len(name)))
    return some(3) + re.sub(r"[A-Za-z0-9_-]", lambda m: some(1), name)


def differs(a, b, still, usual):
    """still: this page is the same to the byte when nothing changes. One that
    is not is told by its words: any that is new, or one in twenty."""
    if a[:2] != b[:2]:
        return True
    return a[2] != b[2] if still else near(a, b) < (usual if usual == 1.0 else usual - 0.05)


def listens(ask, method, url, name, how=None):
    """Of hundreds of names asked, some fit by chance where a page changes by
    itself. So the value that told is sent again among made-up names, in any
    order, and has to tell the two apart each time."""
    how = [] if how is None else how
    first = hears(ask, method, url, name, how)
    if first is False and any(x.startswith("changes by itself") for x in how):
        first = steadily(ask, method, url, name, how)
        return first
    if not first:
        return first
    value, got = how.pop(), {True: [], False: []}
    for real in random.sample([True] * TURNS + [False] * TURNS, 2 * TURNS):
        n = name if real else like_name(name)
        r = ask.send(method, url, [(n, value)])
        if r is None:
            return None
        got[real].append((look(r, n, name), value.encode() in r[2] or value in r[1]))
    if how[-1] == "shows the value":
        ok = all(x[1] for x in got[True]) and not any(x[1] for x in got[False])
    else:
        mine, theirs = [x[0] for x in got[True]], [x[0] for x in got[False]]
        still = len({x[2] for x in mine}) == 1 == len({x[2] for x in theirs})
        usual = min(near(l[0], x) for l in (mine, theirs) for x in l)
        ok = all(len({x[:2] for x in l}) == 1 for l in (mine, theirs)) and all(differs(x, y, still, usual) for x in mine for y in theirs)
    if not ok:
        how.append("by chance, " + how[-1])
    return ok


def steadily(ask, method, url, name, how):
    """Where a page changes by itself, a small difference is lost in that. Asked
    again and again, in any order, a word that the name brings is there each
    time and never without it; or one that it takes away. By chance one of 300
    words that come and go does so once in 14,000 names."""
    for value in VALUES[:2]:
        got = {True: [], False: []}
        for real in random.sample([True] * STEADY + [False] * STEADY, 2 * STEADY):
            n = name if real else like_name(name)
            r = ask.send(method, url, [(n, value)])
            if r is None:
                return None
            got[real].append(look(r, n, name))
            if len(got[True]) > 2 < len(got[False]) and not sets_apart(got):
                break
        else:
            how.append("%s: steady words" % ("a word" if len(value) > 4 else "a number"))
            return True
    return False


def sets_apart(got):
    a, b = ([frozenset([x[:2]]) | x[3] for x in got[k]] for k in (True, False))
    return bool(frozenset.intersection(*a) - frozenset.union(*b) or frozenset.intersection(*b) - frozenset.union(*a))


def hears(ask, method, url, name, how=None):
    """True, False, or None when the server did not answer. HOW takes what
    told, or why nothing did."""
    how = [] if how is None else how
    for value in VALUES:
        got, shown = [], []
        for _ in range(2):
            fake = like_name(name)
            for n in (name, fake):
                r = ask.send(method, url, [(n, value)])
                if r is None:
                    return None
                got.append(look(r, n, name))
                shown.append(value.encode() in r[2] or value in r[1])
        a, x, b, y = got
        kind = "a word" if len(value) > 4 else "a number" if value.isdigit() else "a quote"
        if len(value) > 4 and shown[0] and shown[2] and not shown[1] and not shown[3]:
            how += ["shows the value", value]  # what was given under this name only
            return True
        if a[:2] != b[:2] or x[:2] != y[:2]:
            how.append("status or place changes by itself")
            continue
        still, usual = a[2] == b[2] and x[2] == y[2], min(near(a, b), near(x, y))
        if differs(a, x, still, usual) and differs(b, y, still, usual):
            how += ["%s: %s" % (kind, "status %d to %d" % (x[0], a[0]) if a[0] != x[0] else "place" if a[1] != x[1] else "bytes" if still else "words"), value]
            return True
        how.append("still" if still else "changes by itself, %d%% alike" % (usual * 10 // 1 * 10))
    return False


STATIC = re.compile(r"(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|pdf|txt|xml)$")


def declared(url, body):
    """What the forms and links of a page send, and where."""
    text = body.decode("utf-8", "replace")
    for m in re.finditer(r"(?is)<form\b([^>]*)>(.*?)(?=</form|<form\b|\Z)", text):
        at = {k.lower(): html.unescape(v.strip("\"'")) for k, v in re.findall(r"([\w-]+)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", m[1])}
        to = urllib.parse.urljoin(url, at.get("action", "")).split("#")[0].split("?")[0]
        for x in re.findall(r"(?is)<(?:input|select|textarea|button)\b[^>]*?\sname\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", m[2]):
            if x.strip("\"'"):
                yield at.get("method", "get").upper(), to, html.unescape(x.strip("\"'"))
    # A link of the page sends its names too. A file that is only served minds none.
    for m in re.finditer(r"(?is)\b(?:href|src)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>\"']+))", text):
        to, _, q = urllib.parse.urljoin(url, html.unescape(m[1] or m[2] or m[3] or "").strip()).split("#")[0].partition("?")
        if q and not STATIC.search(to):
            for n in urllib.parse.parse_qs(q, keep_blank_values=True):
                yield "GET", to, n
    # So does an address in a script, relative to it or to the site.
    for m in re.finditer(r"[\"'`]([\w./:~-]*)\?([\w.\[\]-]+=[^\"'`\s<>]*)[\"'`]", text):
        for base in (url, urllib.parse.urljoin(url, "/")):
            for n in urllib.parse.parse_qs(m[2], keep_blank_values=True):
                yield "GET", urllib.parse.urljoin(base, m[1]), n


def described(url, body):
    """What an API description tells: a method, the path as a pattern, and the
    names that go in the query, a form or a JSON object."""
    try:
        doc = json.loads(body)
        paths = doc["paths"].items() if doc.get("swagger") or doc.get("openapi") else ()
    except (ValueError, TypeError, KeyError, AttributeError):
        return

    def at(x):
        for _ in range(8):
            if not (isinstance(x, dict) and isinstance(x.get("$ref"), str)):
                break
            y = doc
            for k in x["$ref"].lstrip("#/").split("/"):
                y = y.get(k.replace("~1", "/").replace("~0", "~"), {}) if isinstance(y, dict) else {}
            x = y
        return x if isinstance(x, dict) else {}

    def fields(x, deep=0):
        x = at(x)
        out = set(x.get("properties") or {})
        for y in [x.get("items")] + [z for k in ("allOf", "oneOf", "anyOf") for z in x.get(k) or []] if deep < 5 else []:
            out |= fields(y, deep + 1)
        return out
    for path, ops in paths:
        ops = at(ops)
        end = re.compile(r"/?".join(re.escape(p) if not p.startswith("{") else r"[^/]+" for p in re.split(r"(\{[^}]*\})", path.rstrip("/"))) + r"/?$")
        for method, op in ops.items():
            if method.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE") and isinstance(op, dict):
                names = set()
                for x in map(at, (ops.get("parameters") or []) + (op.get("parameters") or [])):
                    names |= fields(x.get("schema")) if x.get("in") == "body" else {x.get("name")} if x.get("in") in ("query", "formData") else set()
                for x in (at(op.get("requestBody")).get("content") or {}).values():
                    names |= fields(at(x).get("schema"))
                yield "GET" if method.upper() == "GET" else "POST", end, names


def key(method, url, name):
    r = web.of_url(url)
    return "%s %s %s" % ("GET" if method.upper() == "GET" else "POST", r, name) if r else None


def pages(panel, url, out):
    with open(panel) as f:
        p = next(iter(json.load(f).values()))
    urls = [p.get("urls", {}).get(r) or url.split("://")[0] + "://" + r for r in sorted(p["routes"])]
    ask = web.Asker(float(os.environ.get("RULER_RATE", "5")))
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        res = list(zip(urls, ex.map(lambda u: web.judge(ask, u), urls)))
    seen, keep = collections.Counter(), [url]
    for u, x in sorted(res, key=lambda t: (t[1]["status"] != 200, len(t[0]), t[0])):
        if x["confirmed"] and x["status"] not in (301, 302, 303, 307, 308) and seen[x["page"]] < 5:  # one error may hide what is behind it
            seen[x["page"]] += 1
            keep.append(u)
    keep = list(dict.fromkeys(keep))[:PAGES]
    with open(out, "w") as f:
        f.write("\n".join(keep) + "\n")
    print("%d routes, %d pages" % (len(urls), len(keep)))


def panel(src, pages_file, out):
    tools, secs = collections.defaultdict(set), {}
    with open(pages_file) as f:
        listed = f.read().split()
    home = web.of_url(listed[0]).partition("/")[0]

    def add(tool, method, url, names):
        for n in names:
            if (key(method, url, n) or "").split(" ")[1:2] and key(method, url, n).split(" ")[1].partition("/")[0] == home:
                tools[tool].add(key(method, url, n))

    def urls(tool, lines):
        for u in lines:
            u = u.strip()
            if u.startswith("http"):
                add(tool, "GET", u, urllib.parse.parse_qs(urllib.parse.urlsplit(u).query, keep_blank_values=True))
    for f in glob.glob(os.path.join(src, "arjun*", "*.json")):
        if os.path.basename(f) != "took.json":
            with open(f) as h:
                for u, x in json.load(h).items():
                    add("arjun", x.get("method", "GET"), u, x.get("params") or [])
    for f in glob.glob(os.path.join(src, "x8*", "*.json")):
        if os.path.basename(f) != "took.json":
            with open(f) as h:
                text = h.read()
            for x in json.loads(text) if text.strip() else []:
                add("x8", x.get("method", "GET"), x["url"], [q["name"] for q in x.get("found_params") or []])
    f = os.path.join(src, "katana", "katana.jsonl")
    if os.path.exists(f):
        with open(f) as h:
            for line in h:
                j = json.loads(line)
                urls("katana", [(j.get("request") or {}).get("endpoint") or ""])
                for x in (j.get("response") or {}).get("forms") or []:
                    add("katana", x.get("method") or "GET", x.get("action") or "", x.get("parameters") or [])
    f = os.path.join(src, "zap", "urls.txt")
    if os.path.exists(f):
        with open(f) as h:
            urls("zap", h)
    for t in ("arjun", "x8", "katana", "zap"):
        took = [json.load(open(f)) for f in glob.glob(os.path.join(src, t + "*", "took.json"))]
        secs[t] = sum(x["seconds"] for x in took)
        tools[t] = sorted(tools[t])
    with open(out, "w") as f:
        json.dump({"tools": tools, "seconds": secs, "pages": listed}, f)
    print(", ".join("%s %d names in %ds" % (t, len(tools[t]), secs[t]) for t in secs), "| pages", len(listed))


def takes_post(ask, url):
    """Why no POST is taken there; "" where one gets something else than one to
    made-up addresses beside it."""
    got, a, b, again = (ask.send("POST", u, []) for u in (url, web.made_up(url), web.made_up(url), url))
    acts = "; its name says that it takes something away" if re.search(r"(?i)delete|remove|destroy|reset|disable|revoke|clear|logout", url) else ""
    if None in (got, a, b, again) or got[0] in (404, 410) or got[0] != again[0]:
        return "POST gets %s, then %s, beside it %s" % (got and got[0], again and again[0], a and a[0]) + acts
    x, y, z = (look(g, urllib.parse.urlsplit(u).path.rstrip("/").rpartition("/")[2] or "/") for g, u in ((got, url), (a, url), (b, url)))
    if all(x[:2] != w[:2] or near(x, w) < min(0.9, near(y, z)) for w in (y, z)):
        return ""
    return "POST gets %s as beside it" % got[0] + acts


def ask_rate():
    return float(os.environ.get("RULER_RATE", "5"))


def again(p):
    """A panel with its routes spelled as web.norm does now."""
    def key(k):
        method, route, name = k.split(" ", 2)
        return "%s %s %s" % (method, web.norm(route) or route, name)
    p["tools"] = {t: sorted({key(k) for k in x}) for t, x in p["tools"].items()}
    return p


def verify(url, facts, panel_file, out):
    with open(panel_file) as f:
        p = again(json.load(f))
    mine, real, rule, was, source = set(), {}, {}, {}, set()
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j["kind"] == "param":
                for n in j["params"]:
                    k = key(j.get("method") or "GET", j["url"], n)
                    if k:
                        mine.add(k)
                        # Heard beside the names the address had: asked there.
                        if j["rule"] == "listen" or k not in real:
                            real[k] = j["url"] if j["rule"] == "listen" else j["url"].split("?")[0]
                        rule.setdefault(k, j["rule"])
                        if j.get("from"):
                            source.add(j["from"])
            elif j["kind"] == "route" and web.of_url(j["url"]):
                was[web.of_url(j["url"])] = (j["rule"], j.get("length") or 0, "?" in j["url"], j["url"].split("?")[0], j["status"])
    theirs = {k for x in p["tools"].values() for k in x}
    base = url.split("://")[0] + "://"
    names = {k.split(" ", 2)[2] for k in theirs}
    skip, sampled = web.some(mine - theirs, lambda k: k.split(" ", 2)[2] in names)
    mine -= skip
    at = {k: real.get(k) or base + k.split(" ", 2)[1] for k in mine | theirs}
    ask = Asker(ask_rate())
    docs, wrote, told, page, status, home = [], set(), set(), {}, {}, web.of_url(url).partition("/")[0]

    def read(u):
        got = ask.send("GET", u, [])
        return u, got
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        for u, got in ex.map(read, sorted(set(p["pages"]) | set(at.values()) | {u for u in source if web.of_url(u) and web.of_url(u).partition("/")[0] == home})):
            status[u] = got[0] if got else 0
            if got:
                n = urllib.parse.urlsplit(u).path.rstrip("/").rpartition("/")[2] or "/"
                page[u] = hashlib.sha256(repr((got[0], sorted(look(got, n)[3]))).encode()).hexdigest()[:12]
                told |= {k for m, to, x in declared(u, got[2]) for k in [key(m, to, x)] if k}
                docs += described(u, got[2])
        for k in at:
            method, route, name = k.split(" ", 2)
            if any(method == m and name in names and end.search("/" + route.partition("/")[2]) for m, end, names in docs):
                told.add(k)
                wrote.add(k)  # an object of that number may not be there, the address is
        todo, how = sorted(at), {k: [] for k in at}
        # A name counts on a page that is there by the rules for routes. One may
        # answer to POST only.
        plain = web.Asker(ask_rate())
        spots = sorted({(k.split(" ")[0], at[k]) for k in at})

        def stands(x):
            j = web.judge(plain, x[1])
            post = takes_post(ask, x[1]) if x[0] == "POST" and not j["confirmed"] else None
            return "" if j["confirmed"] or post == "" else "%s %s%s" % (j["status"], j["not"], "; " + post if post else "")
        there = dict(zip(spots, ex.map(stands, spots)))

        def one(k):
            method, _, name = k.split(" ", 2)
            if there[method, at[k]] and k not in wrote:
                how[k].append("the page is not there: " + there[method, at[k]])
                return False
            return "declared" if k in told else listens(ask, method, at[k], name, how[k])
        res = dict(zip(todo, ex.map(one, todo)))
        fake = [(random.choice("GP"), random.choice(p["pages"]), "".join(random.choices(string.ascii_lowercase, k=random.randint(3, 12)))) for _ in range(30)]
        lies = sum(x is True for x in ex.map(lambda t: listens(ask, "GET" if t[0] == "G" else "POST", t[1], t[2]), fake))
    who = {k: "%s %s %s" % (k.split(" ")[0], page.get(at[k], at[k]), k.split(" ", 2)[2]) for k in at}
    # Pages azhaq does not have, though names were found there: what leads to them.
    has = {who[k] for k in mine if res[k]}
    left = {k.split(" ")[1]: at[k] for k in theirs if res[k] and who[k] not in has and k.split(" ")[1] not in was}
    led = web.written(web.Asker(ask_rate()), set(left), [x[3] for x in was.values() if x[4] == 200][:300], left, {}, {r: x[:3] for r, x in was.items()}) if left else {}
    with open(out, "w") as f:
        json.dump({"sampled": sampled, "led": led, "names": {k: res[k] for k in mine}, "panel": {k: res[k] for k in theirs}, "is": who, "rule": rule, "how": {k: "declared" if res[k] == "declared" else (x or ["no answer"])[-1] for k, x in how.items()}, "status": {k: status.get(at[k], 0) for k in at}, "declared": len(told), "made_up_asked": len(fake), "made_up_confirmed": lies}, f)


def count(verified, facts, panel_file, name):
    with open(verified) as f:
        v = json.load(f)
    with open(panel_file) as f:
        p = again(json.load(f))
    with open(facts) as f:
        lines = [json.loads(x) for x in f]
    run, routes = lines[-1], {web.of_url(j["url"]) for j in lines if j["kind"] == "route"}
    mine = {v["is"][k] for k, x in v["names"].items() if x}
    by = {t: {v["is"][k] for k in x if v["panel"][k]} for t, x in p["tools"].items()}
    ref = set().union(*by.values())
    wrong = sum(x is False for x in v["names"].values())
    told = {v["is"][k] for k, x in {**v["panel"], **v["names"]}.items() if x == "declared"}
    # Why a name is missing, without the name: a page azhaq does not have, or one it does.
    lists = {}
    for n in ("more", "params"):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "internal", "web", n + ".txt")) as f:
            lists.update(dict.fromkeys(f.read().split(), n))
    heard = {x.split(" ")[0] + " " + str(web.of_url("http://" + x.split(" ", 1)[1].split("://")[-1])) for x in run.get("listened") or []}
    saw = {web.of_url(j["url"]): j["status"] for j in lines if j["kind"] == "route"}
    lost = collections.Counter("name in %s; status %s, %s when azhaq read it; %s" % (lists.get(k.split(" ", 2)[2], "no list"), v["status"][k], saw.get(k.split(" ")[1]), (("azhaq has the page and listened" if k.split(" ")[0] + " " + k.split(" ")[1] in heard else "azhaq has the page") if k.split(" ")[1] in routes else "azhaq does not have the page") + "; " + v["how"][k]) for k, x in v["panel"].items() if x and v["is"][k] in ref - mine)
    first = {}
    for j in lines:
        for n in j["params"] if j["kind"] == "param" else []:
            k = key(j.get("method") or "GET", j["url"], n)
            if k in v["names"] and v["names"][k]:
                first.setdefault(v["is"][k], j.get("at", 0))
    print(json.dumps({"name": name, "sampled": v.get("sampled"), "when": web.when(first, ref), "died": alive.died(facts), "missing_pages": dict(lost), "led": v.get("led"), "wrong_how": dict(collections.Counter(v["rule"][k] + ": " + v["how"][k] for k, x in v["names"].items() if x is False).most_common(6)), "wrong_on": len({v["is"][k].rsplit(" ", 1)[0] for k, x in v["names"].items() if x is False}), "missing_on": len({v["is"][k].rsplit(" ", 1)[0] for k, x in v["panel"].items() if x and v["is"][k] in ref - mine}),
                      "memory_mb": run.get("memory_mb"), "names_unheard": run.get("names_unheard"), "listened": (run.get("rules") or {}).get("listen"), "listened_to": len(run.get("listened") or []), "others": len(ref), "has": len(ref & mine), "missing": len(ref - mine), "adds": len(mine - ref),
                      "wrong": wrong, "wrong_others": {t: sum(v["panel"][k] is False for k in x) for t, x in p["tools"].items()},
                      "silent": sum(x is None for x in list(v["names"].values()) + list(v["panel"].values())),
                      "missing_declared": len((ref - mine) & told), "missing_methods": dict(collections.Counter(k.split(" ")[0] for k in ref - mine)),
                      "by_tool": {t: len(x - mine) for t, x in by.items()}, "tool_has": {t: len(x) for t, x in by.items()},
                      "lies": v["made_up_confirmed"], "pages": len(p["pages"]), "seconds": run.get("seconds"), "spent": web.spent(run), "listening": run.get("listening"), "no_answer": run.get("no_answer"), "at_once": run.get("at_once"), "others_seconds": sum(p["seconds"].values())}))


if __name__ == "__main__":
    jobs = {"pages": pages, "panel": panel, "verify": verify, "count": count}
    if sys.argv[1:2] and sys.argv[1] in jobs:
        jobs[sys.argv[1]](*sys.argv[2:])
    else:
        sys.exit(__doc__)
