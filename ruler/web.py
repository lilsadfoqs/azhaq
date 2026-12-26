#!/usr/bin/env python3
"""web.py: the ruler for web routes.

It answers one question: after azhaq ran once, which confirmed routes do the
other tools still have that azhaq does not?

  web.py raw SITES DIR             pool.json of each site -> DIR/web-SITE.json, all its tools reported, not yet asked
  web.py pool DIR URL PANEL        what the tools of tools.sh found under DIR, asked again -> PANEL
  web.py whole PANEL               exit 1 when it cannot be used (a blind tool, a made-up route, under 5 routes)
  web.py count PANEL FACTS VERIFIED NAME   counts of one application, and nothing else, as JSON
  web.py verify URL FACTS OUT [PANEL]   asks every route azhaq reported, made-up ones, and those of PANEL
  web.py score PANELS RUNS [TOOL]  RUNS/<site>/verified.json against PANELS/web-*.json; TOOL reads one of the panel

A route is host:port/path without its query. "/a", "/a/" and "//a" are one
route; static files are not routes. A route is confirmed when it answers twice
the same way, and not the way two made-up names beside it are answered.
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
import ssl
import string
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, unquote, urlsplit, urljoin

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alive  # noqa: E402

STATIC = re.compile(r"\.(css|m?js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3)$", re.I)
UA = "Mozilla/5.0 (compatible; recon-comparison)"
RATE = float(os.environ.get("RULER_RATE", "5"))  # requests a second for one site: a choice


def spent(run):
    """Where the time went: for each rule the seconds of all threads together,
    requests, asks, what they gave and what is left. No names."""
    r = run.get("rules") or {}
    return {k: [round(x.get("seconds", 0)), x.get("requests", 0), x.get("asked", 0), x.get("paid", 0), x.get("left", 0)] for k, x in sorted(r.items(), key=lambda x: -x[1].get("seconds", 0))[:12]}


def norm(route):
    """One spelling per route; None for a static file."""
    host, _, path = route.partition("/")
    path = re.sub(r"(?i);[\w-]*(?:sess|sid)[\w-]*=[^/;]*", "", path)  # a session is no place
    path = quote(unquote(re.sub(r"/{2,}", "/", "/" + path)), safe="/:@!$&'()*+,;=~-._")
    if STATIC.search(path):
        return None
    return host.lower() + (path.rstrip("/") or "/")


def again(p):
    """A panel with its routes spelled as norm does now."""
    to = {r: norm(r) for r in p["routes"]}
    p["routes"] = {to[r]: x for r, x in p["routes"].items() if to[r]}
    p["urls"] = {to[r]: u for r, u in p.get("urls", {}).items() if to.get(r)}
    p["tools"] = {t: sorted({to[r] for r in x if to.get(r)}) for t, x in p["tools"].items()}
    return p


def when(first, ref):
    """How many of what azhaq has it had after so many minutes: what the others
    have as well, and the rest."""
    c = [collections.Counter(), collections.Counter()]
    for k, at in first.items():
        c[k not in ref][at // 60] += 1
    return [dict(sorted(x.items())) for x in c]


def handler(route, seen=None):
    """What answers a route: addresses that differ only in a number between
    slashes are one. So is a name that the server completes (/sam sends on to
    /sample-page/, and so does /s): that is the page it leads to."""
    to = ((seen or {}).get(route) or {}).get("to")
    if to and of_url(to) and of_url(to).partition("/")[0] == route.partition("/")[0]:
        name = re.sub(r"[^\w.-]", "", unquote(route.rstrip("/").rpartition("/")[2])).lower()
        full = unquote(of_url(to).rstrip("/").rpartition("/")[2]).lower() if "/" in of_url(to).rstrip("/") else ""
        if full and full.startswith(name) and of_url(to).rstrip("/") != route.rstrip("/"):
            route = of_url(to)
    return re.sub(r"(?<=/)\d+(?=/|$)", "N", route)


def handlers(ref, mine, seen=None):
    """One route of ref for each handler, those of them mine lacks, and how many
    handlers only mine has."""
    has, one = {handler(r, seen) for r in mine}, {}
    for r in sorted(ref):
        one.setdefault(handler(r, seen), r)
    return set(one.values()), {r for h, r in one.items() if h not in has}, len(has - set(one))


def of_url(url):
    """The route of an address, None when it is none."""
    try:
        s = urlsplit(url)
        return norm("%s:%d%s" % (s.hostname, s.port or (443 if s.scheme == "https" else 80), s.path or "/"))
    except ValueError:
        return None


def raw(src, dst):
    for f in sorted(glob.glob(os.path.join(src, "*", "out", "pool.json"))):
        with open(f) as h:
            j = json.load(h)
        urls, tools = {}, {}
        for t, x in j["tools"].items():
            tools[t] = sorted({norm(r) for r in x["routes"] if norm(r)})
            for r, u in x["full"].items():
                if norm(r):
                    urls.setdefault(norm(r), u.split("?")[0])
        with open(os.path.join(dst, "web-%s.json" % j["site"].replace(":", "_")), "w") as h:
            json.dump({j["site"]: {"routes": urls, "urls": urls, "tools": tools, "seconds": {t: x["measure"].get("seconds") or 0 for t, x in j["tools"].items()}}}, h)
        print(j["site"], len(urls))


class Asker:
    def __init__(self, rate):
        self.gap, self.next, self.lock = 1.0 / rate, 0.0, threading.Lock()
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        self.opener = urllib.request.build_opener(Stay, urllib.request.HTTPSHandler(context=ctx))

    def __call__(self, url, read=None):
        with self.lock:
            at = max(self.next, time.monotonic())
            self.next = at + self.gap
        time.sleep(max(0, at - time.monotonic()))
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with self.opener.open(req, timeout=15) as r:
                body = r.read(1 << 21)
                if read:
                    read(body)
                return self.shape(url, r.status, r.headers, body)
        except urllib.error.HTTPError as e:
            return self.shape(url, e.code, e.headers, e.read(1 << 21))
        except Exception:  # noqa: BLE001 - no answer is an answer here
            return (0, "", "", frozenset(), frozenset(), "")

    @staticmethod
    def shape(url, status, headers, body):
        name = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
        loc, own = unquote(unquote(headers.get("Location") or "")), {w.lower() for w in re.findall(r"[A-Za-z]+", unquote(urlsplit(url).path))}
        above = unquote(urlsplit(url).path).rstrip("/").rpartition("/")[0] + "/"
        loc = loc.replace(above, "/") if above != "/" else loc
        # Some servers leave odd characters at the end of a name out: /a! sends to /a.
        # A short name counts where it stands by itself: a "t" or an "80" is in any address.
        at = urlsplit(url)
        loc = loc.replace(at.scheme + "://" + at.netloc, "")
        for n in sorted({name, unquote(name), re.sub(r"[^\w.~-]+$", "", unquote(name))} - {""}, key=lambda n: -len(n)):
            loc = loc.replace(n, "") if len(n) >= 6 else re.sub(r"(?<![A-Za-z0-9])" + re.escape(n) + r"(?![A-Za-z0-9])", "", loc)
        words = {w.lower() for w in re.findall(r"[A-Za-z]+", body[:1 << 18].decode("latin-1"))}
        return (status, loc, hashlib.sha256(body).hexdigest(), frozenset(words), frozenset(own), urljoin(url, headers.get("Location") or "") if status // 100 == 3 else "")


def near(a, b):
    """How much of their words two answers share, 0 to 1; the words of either
    name asked for count in neither."""
    x, y = a[3] - a[4] - b[4], b[3] - a[4] - b[4]
    if a[2] == b[2] or not x and not y:
        return 1.0
    return len(x & y) / len(x | y)


def same(a, b, usual=1.0):
    """One page: they share about as much as two answers that are one page do
    (a tenth less is allowed, a choice)."""
    return a[:2] == b[:2] and near(a, b) >= usual - 0.1


def made_up(url, size=12):
    u = url.split("?")[0]
    slash = "/" if u.endswith("/") and urlsplit(u).path != "/" else ""
    base = u.rstrip("/").rsplit("/", 1)[0] if urlsplit(u).path not in ("", "/") else u.rstrip("/")
    was = urlsplit(u).path.rstrip("/").rsplit("/", 1)[-1]
    ext = re.search(r"\.[A-Za-z0-9]{1,5}$", was[1:])
    # Many servers refuse every name that starts with ".ht", there or not.
    dot = was[:3] if was.startswith(".") else ""
    # The odd characters stay: a server may refuse any name that has them.
    odd = "".join(re.findall(r"%[0-9A-Fa-f]{2}|[^\w.~%-]", urlsplit(u).path.rstrip("/").rsplit("/", 1)[-1]))
    name = dot + "".join(random.choice(string.ascii_lowercase) for _ in range(size)) + odd
    return base + "/" + name + (ext.group(0) if ext else "") + slash


def alike(url):
    """A made-up address with a letter for each letter of the name, a digit for
    each digit and all else as it is; None for a number alone."""
    s = urlsplit(url.split("?")[0])
    slash = "/" if s.path.endswith("/") else ""
    base, _, was = s.path.rstrip("/").rpartition("/")
    ext = re.search(r"\.[A-Za-z0-9]{1,5}$", was[1:])
    stem = was[:len(was) - len(ext[0])] if ext else was
    if not re.search(r"[A-Za-z]", stem) or stem.startswith("."):
        return None
    name = re.sub(r"%[0-9A-Fa-f]{2}|[a-z]|[A-Z]|[0-9]", lambda m: m[0] if len(m[0]) > 1 else random.choice(string.ascii_lowercase if m[0].islower() else string.ascii_uppercase if m[0].isupper() else string.digits), stem)
    return "%s://%s%s/%s" % (s.scheme, s.netloc, base, name + "".join(random.choices(string.ascii_lowercase, k=max(0, 4 - len(name)))) + (ext[0] if ext else "") + slash)


def fakes(ask, url, urls, each):
    """Addresses that are not there: random names, and names put together from
    words the front page holds, which is what a page may well repeat."""
    dirs = sorted({u.rstrip("/").rsplit("/", 1)[0] + "/" for u in urls if urlsplit(u).path not in ("", "/")}) or [url]
    words = sorted(w for w in ask(url)[3] if 2 < len(w) < 12) or ["page"]
    out = [made_up(random.choice(dirs) + "x", size) for size in (3, 4, 6, 12) for _ in range(each)]
    for _ in range(each):
        out.append(random.choice(dirs) + "-".join(random.choices(words, k=3) + ["".join(random.choices(string.ascii_lowercase, k=6))]) + ".php")
    return out


def many(facts):
    """Where a tool has more than 200 finds in one directory, without a name:
    a directory that takes any name is one find."""
    at = collections.defaultdict(list)
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j.get("kind") == "route" and j.get("url"):
                p = urlsplit(j["url"]).path
                at[p.rstrip("/").rpartition("/")[0], j.get("rule")].append((j.get("status"), j.get("length"), str(j.get("type")).split(";")[0], len(p.rstrip("/").rpartition("/")[2])))
    top = sorted(at.items(), key=lambda x: -len(x[1]))[:3]
    return ["%d by %s, %d deep, status %s, %s, %d lengths, names of %d to %d letters" % (len(x), rule, d.count("/") + 1, collections.Counter(y[0] for y in x).most_common(2), collections.Counter(y[2] for y in x).most_common(1)[0][0], len({y[1] for y in x}), min(y[3] for y in x), max(y[3] for y in x)) for (d, rule), x in top if len(x) > 200]


def judge(ask, url):
    """Whether an address is there. Where the page, or that of a made-up name,
    is not the same twice, it may stand apart by chance: there it has to hold
    three times (a choice). Made-up addresses are judged in the same way."""
    out = once(ask, url)
    for _ in range(2):
        if not out["confirmed"] or not out.pop("changes"):
            break
        out = once(ask, url)
    out.pop("changes", None)
    return out


def once(ask, url):
    first, a, b, second = ask(url), ask(made_up(url)), ask(made_up(url)), ask(url)
    root = urlsplit(url).path in ("", "/")
    if not root and urlsplit(url).path.strip("/").count("/"):
        # The same name in a directory that is not there: some servers look at the end of the path only.
        s = urlsplit(url.split("?")[0])
        c = ask("%s://%s/%s/%s" % (s.scheme, s.netloc, "".join(random.choices(string.ascii_lowercase, k=12)), re.search(r"[^/]+/*$", s.path).group(0)))
        if same(first, c, near(a, b)):
            return {"status": first[0], "confirmed": False, "location": first[1], "not": "as in a directory that is not there"}
    usual = near(a, b)
    ok = first[0] not in (0, 404, 410) and same(first, second, min(usual, 0.9)) and (root or not same(first, a, usual) and not same(first, b, usual))
    if ok and not root and alike(url) and same(first, ask(alike(url))):  # a server may fail for any name with a number in it
        return {"status": first[0], "confirmed": False, "location": first[1], "not": "as any name of its form"}
    # Which answer this is: many routes with one answer are one handler.
    page = hashlib.sha256(repr((first[0], first[1], sorted(first[3] - first[4]))).encode()).hexdigest()[:12]
    out = {"status": first[0], "confirmed": ok, "location": first[1], "to": first[5], "page": page, "changes": min(usual, near(first, second)) < 0.9}
    if not ok:
        # Told without a name or an address: this may be read of a check slot.
        out["not"] = ("not there" if first[0] in (0, 404, 410) else "not the same twice" if not same(first, second, min(usual, 0.9))
                      else "as a made-up name" + ("" if same(first, a, usual) and same(first, b, usual) else ", one of two")
                      + (", made-up names differ" if usual < 0.9 else "") + (", few words" if len(first[3]) < 5 else ""))
        if out["not"] == "not the same twice":
            tenth = lambda x, y: "%s %d tenths" % ("another status or place," if x[:2] != y[:2] else "", int(10 * near(x, y)))  # noqa: E731
            out["twice"] = "%s, then %s: %s; made-up %s and %s: %s; it and one: %s" % (first[0], second[0], tenth(first, second), a[0], b[0], tenth(a, b), tenth(first, a))
        own = (first[3] & second[3]) - a[3] - b[3] - first[4]
        lost = (a[3] & b[3]) - first[3] - second[3]
        out["not"] += "".join("; %s %s" % (n, "1-2" if k < 3 else "3-9" if k < 10 else "10+") for n, k in (("words of its own", len(own)), ("words it lacks", len(lost))) if k)
    return out


LONG = 2400  # seconds that judging them may take, a choice
ENOUGH = 1500  # facts of one tool alone that are judged, a choice: 6,000 took over an hour


def some(alone, alike):
    """Of what one tool alone tells, a part drawn by lot where there is much of
    it; all that is alike something the others tell stays, or that would seem
    missing. Gives what to leave out, and (how many were drawn, of how many)."""
    rest = sorted(x for x in alone if not alike(x))
    if len(rest) <= ENOUGH:
        return set(), None
    drawn = set(random.sample(rest, ENOUGH))
    return set(rest) - drawn, [ENOUGH, len(rest)]


def verify(url, facts, out, panel=None, rate=RATE):
    urls = {}
    if panel:  # what the others found is asked on the same day by the same rules
        with open(panel) as h:
            p = again(next(iter(json.load(h).values())))
        for r in p["routes"]:
            urls[r] = p.get("urls", {}).get(r) or url.split("://")[0] + "://" + r
        theirs = set(urls)
    mine, else_, was = set(), {}, {}
    with open(facts) as h:
        for line in h:
            j = json.loads(line)
            if "url" in j and j.get("kind") not in ("route", "file") and of_url(j["url"]):
                else_[of_url(j["url"])] = j["kind"]
            if j.get("kind") in ("route", "file") and of_url(j["url"]):
                urls[of_url(j["url"])] = j["url"].split("?")[0]
                was[of_url(j["url"])] = (j["rule"], j.get("length") or 0, "?" in j["url"])
                mine.add(of_url(j["url"]))
    near_ = {handler(r) for r in theirs} if panel else set()
    skip, sampled = some(mine - theirs, lambda r: handler(r) in near_) if panel else (set(), None)
    mine -= skip
    urls = {r: u for r, u in urls.items() if r not in skip}
    ask = Asker(rate)
    # The ruler is checked too: made-up routes go through the same judge, and
    # any that is confirmed means that this site cannot be read this way.
    fake = fakes(ask, url, urls.values(), 4)
    begin, done = time.monotonic(), collections.Counter()

    def one(r):
        """None when the time for what one tool alone tells is over."""
        if panel and r not in theirs and time.monotonic() - begin > LONG:
            return None
        x = judge(ask, urls[r])
        done["asked"] += 1
        done["no answer"] += x["status"] == 0
        if done["asked"] % 500 == 0:
            print("judged %d of %d in %d s, %d gave no answer" % (done["asked"], len(urls), time.monotonic() - begin, done["no answer"]), file=sys.stderr, flush=True)
        return x
    order = sorted(theirs) + random.sample(sorted(mine - theirs), len(mine - theirs)) if panel else list(urls)
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        res = dict(zip(order, ex.map(one, order)))
        lies = sum(x["confirmed"] for x in ex.map(lambda u: judge(ask, u), fake))
    late = {r for r, x in res.items() if x is None}
    if late:
        sampled = [len(mine - theirs - late), len(mine - theirs) + len(skip)]
        mine -= late
    left = {r for r in theirs if res[r]["confirmed"]} - {r for r in mine if res[r]["confirmed"]} if panel else set()
    pages = [urls[r] for r in sorted(mine) if res[r]["confirmed"] and res[r]["status"] == 200][:300]
    with open(out, "w") as h:
        json.dump({"written": written(ask, left, pages, urls, else_, was) if left else {}, "routes": {r: res[r] for r in mine}, "panel": {r: res[r] for r in theirs} if panel else None, "sampled": sampled, "made_up_asked": len(fake), "made_up_confirmed": lies}, h, indent=1)
    print("reported %d, confirmed %d, made-up routes confirmed %d of %d" % (len(mine), sum(res[r]["confirmed"] for r in mine), lies, len(fake)))


def pool(src, url, dst):
    """The panel of one application: every address its tools wrote down, asked again."""
    site, urls, tools, took = of_url(url).partition("/")[0], {}, {}, {}
    for d in sorted(glob.glob(os.path.join(src, "*", "took.json"))):
        name = os.path.basename(os.path.dirname(d))
        with open(d) as h:
            took[name] = json.load(h)["seconds"]
        found = set()
        for f in glob.glob(os.path.join(os.path.dirname(d), "*")):
            if f.endswith((".yaml", "took.json")) or not os.path.isfile(f):
                continue
            with open(f, errors="replace") as h:
                for m in re.finditer(r"https?://[^\s\"'<>\\]+", h.read()):
                    try:
                        r = of_url(m.group(0))
                    except ValueError:
                        continue
                    if r and "FUZZ" not in r and r.partition("/")[0] == site:
                        found.add(r)
                        urls.setdefault(r, m.group(0).split("?")[0].split("#")[0])
        tools[name] = found
    ask = Asker(RATE)
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        res = dict(zip(urls, ex.map(lambda u: judge(ask, u), urls.values())))
        lies = sum(x["confirmed"] for x in ex.map(lambda u: judge(ask, u), fakes(ask, url, urls.values(), 8)))
    ok = {r: x["status"] for r, x in res.items() if x["confirmed"]}
    with open(dst, "w") as h:
        json.dump({site: {"routes": ok, "urls": {r: urls[r] for r in ok}, "tools": {t: sorted(x & set(ok)) for t, x in tools.items()}, "seconds": took, "made_up_confirmed": lies}}, h, indent=1, sort_keys=True)
    print("confirmed %d of %d; made-up routes confirmed %d of 40; by tool %s; seconds %s" % (len(ok), len(res), lies, {t: len(x & set(ok)) for t, x in tools.items()}, took))


def whole(panel):
    """Whether every tool that starts from the front page at least saw it, and
    the application holds enough routes (5, a choice) to tell anything."""
    with open(panel) as h:
        (_, p), = json.load(h).items()
    blind = [t for t in ("katana", "feroxbuster", "zap") if not p["tools"].get(t)]
    print("routes: %d; tools that saw nothing: %s; made-up routes confirmed: %d" % (len(p["routes"]), ", ".join(blind) or "none", p["made_up_confirmed"]))
    return not blind and not p["made_up_confirmed"] and len(p["routes"]) >= 5


def form(route):
    """What the end of an address looks like, without a word of it."""
    last = unquote(route.rstrip("/").rpartition("/")[2])
    stem, dot, ext = last.rpartition(".") if re.search(r"\.\w{1,5}$", last) else (last, "", "")
    what = ("a number" if stem.isdigit() else "a uuid" if re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", stem) else "hex" if re.fullmatch(r"[0-9a-fA-F]{8,}", stem)
            else "long, with digits" if len(stem) > 15 and re.search(r"\d", stem) else "with digits" if re.search(r"\d", stem) else "words" if re.search(r"[-_ ]", stem) else "a word")
    return "%d deep, %s%s" % (route.rstrip("/").count("/"), what, ", ending" if dot else "")


def fell(run):
    """What was being asked each time the target went away, without a name."""
    out = []
    for asks in run.get("asked_when_it_went_away") or []:
        c = collections.Counter()
        for a in asks:
            method, url, *body = a.split(" ", 2)
            s = urlsplit(url)
            odd = "".join(sorted(set(re.findall(r"[^\w./~-]", unquote(s.path)))))
            c["%s %s%s%s%s" % (method, form(s.netloc + s.path), ", query of %s" % ("1" if s.query.count("&") == 0 else "many") if s.query else "", ", a body" if body else "", ", odd " + odd if odd else "")] += 1
        out.append(dict(c.most_common(8)))
    return out


def count(panel, facts, verified, name):
    with open(panel) as h:
        (site, p), = json.load(h).items()
    p = again(p)
    with open(verified) as h:
        v = json.load(h)
    with open(facts) as h:
        lines = [json.loads(x) for x in h]
    run, wrong = lines[-1], collections.Counter()
    for j in lines:
        r = of_url(j["url"]) if j.get("kind") in ("route", "file") else None
        if r in v["routes"] and not v["routes"][r]["confirmed"]:
            size = v["routes"][r]["status"]
            wrong["%s; %s, asked again %s; %s; %s" % (j["rule"], j["status"], "the same" if size == j["status"] else size, v["routes"][r].get("not", ""), form(r))] += 1
    twice = collections.Counter(x["twice"] for x in v["routes"].values() if x.get("twice"))
    ref = {r for x in p["tools"].values() for r in x if v["panel"][r]["confirmed"]}
    mine = {r for r, x in v["routes"].items() if x["confirmed"]}
    first, seen = {}, {**v["panel"], **v["routes"]}
    for j in lines:
        r = of_url(j["url"]) if j.get("kind") in ("route", "file") else None
        if r in mine:
            first.setdefault(handler(r, seen), j.get("at", 0))
    ref, left, more = handlers(ref, mine, seen)
    print(json.dumps({"name": name, "sampled": v.get("sampled"), "died": alive.died(facts), "others": len(ref), "has": len(ref) - len(left), "missing": len(left), "adds": more,
                      "why": why(left, mine, v["panel"]), "written": v.get("written", {}), "by_tool": {t: len(left & set(x)) for t, x in p["tools"].items()},
                      "others_answers": len({v["panel"][r].get("page") for r in ref}), "adds_answers": len({v["routes"][r].get("page") for r in mine - ref}),
                      "when": when(first, {handler(r, seen) for r in ref}), "wrong": len(v["routes"]) - len(mine), "wrong_why": dict(wrong.most_common(8)), "twice": dict(twice.most_common(12)), "listening": run.get("listening"), "lies": v["made_up_confirmed"] + p.get("made_up_confirmed", 0),
                      "seconds": run.get("seconds"), "spent": spent(run), "no_answer": run.get("no_answer"), "fell": fell(run), "at_once": run.get("at_once"), "requests": run.get("requests"), "not_asked": run.get("not_asked"), "others_seconds": sum(p["seconds"].values())}))


def points(page, text):
    """The routes the links of a page lead to, as a browser reads them."""
    base = re.search(r"(?is)<base\b[^>]*?\bhref\s*=\s*[\"']?([^\"'\s>]+)", text)
    at = urljoin(page, base[1]) if base else page
    out = set()
    for m in re.finditer(r"(?is)\b(?:href|src|action)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>\"']+))", text):
        try:
            out.add(of_url(urljoin(at, html.unescape(m[1] or m[2] or m[3] or "").strip())))
        except ValueError:
            pass
    return out


def written(ask, left, pages, urls, said, was=None):
    """Where the pages azhaq did read write the routes it did not report, and
    where the other pages that are missing do, in counts that name none."""
    c, texts, leads = collections.Counter(), {"azhaq's pages": [], "missing pages": []}, {}
    for k, us in (("azhaq's pages", pages), ("missing pages", [urls[r] for r in sorted(left)][:100])):
        for u in us:
            def keep(body, k=k, u=u):
                texts[k].append(body[:1 << 20].decode("latin-1"))
                rule, size, query = (was or {}).get(of_url(u), ("", 0, False))
                how = "one that is missing too" if k == "missing pages" else "one met by %s%s, %s" % (
                    rule, " with a query" if query else "", "as azhaq saw it" if abs(size - len(body)) <= max(50, size // 20) else "of another size than azhaq saw")
                for r in points(u, texts[k][-1]):
                    if r not in leads or k == "azhaq's pages" and "missing" in leads[r]:
                        leads[r] = how
            ask(u, keep)
    for r in left:
        path = "/" + r.partition("/")[2]
        last = path.rstrip("/").rpartition("/")[2]
        found = "nowhere"
        for k, ts in texts.items():
            for how, x in (("whole", path.strip("/")), ("end", last)):
                # Looked for as it is first: a pattern alone takes seconds for a large page.
                p = re.compile(r"(?<![\w.-])" + re.escape(x) + r"(?![\w-])")
                b = next((t[max(0, m.start() - 200):m.start()] for t in ts if x in t for m in [p.search(t)] if m), None) if len(x) > 1 else None
                if b is not None and found == "nowhere":
                    q = re.search(r"([\w:-]+)\s*=\s*[\"']?[^\"'<>]*$", b)
                    place = "a comment" if b.rfind("<!--") > b.rfind("-->") else "attribute " + q[1].lower() if q and b.rfind("<") > b.rfind(">") else "a quoted string" if re.search(r"[\"'`][^\"'`\s<>]*$", b) else "text"
                    found = "%s, %s, in %s" % (k, how, place) + ("" if b.rstrip()[-1:] in "\"'=" else ", after more")
        shape = "%d deep%s%s" % (path.strip("/").count("/") + 1, ", digits" if re.search(r"\d", last) else "", ", with an ending" if "." in last else "")
        found += "; the link of " + leads[r] if r in leads else "; no link leads there"
        c[found + "; " + shape + ("; azhaq calls it " + said[r] if r in said else "")] += 1
    return dict(c.most_common(12))


def why(left, have, seen):
    """What kinds of routes are missing, in counts that name none of them."""
    lists = {}
    for n in ("known", "words", "rare", "long"):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "internal", "web", n + ".txt"), encoding="utf-8", errors="replace") as f:
            for w in f:
                lists.setdefault(w.strip().strip("/"), n)
    c = collections.Counter()
    for r in left:
        up, _, last = r.rstrip("/").rpartition("/")
        host, _, path = r.partition("/")
        where = "at the root" if "/" not in path.strip("/") else "in a known directory" if any(h.startswith(up + "/") for h in have) or up in have else "in a directory azhaq does not have"
        word = lists.get(path.strip("/")) or lists.get(last)
        c["%s; %s; status %dxx" % (where, "name in " + word if word else "name in no list", (seen[r].get("status") or 0) // 100)] += 1
    return dict(c.most_common())


def cause(route, have):
    path = "/" + route.partition("/")[2]
    if any(h.startswith(route.rstrip("/") + "/") for h in have):
        return "parent of a known route"
    if re.search(r"/\.|\.(bak|old|sql|zip|gz|log|conf|ini|db|env)$|phpinfo|swagger|api-docs|actuator", path):
        return "exposed file"
    return "other"


def score(panels, runs, tool=None):
    """Reads a run against what the other tools had, both asked by the ruler
    in that run. With TOOL, reads that tool of the panel instead of azhaq."""
    rows, left, by_tool, wrong, bad = [], collections.Counter(), collections.Counter(), 0, []
    for f in sorted(glob.glob(os.path.join(panels, "web-*.json"))):
        with open(f) as h:
            (site, p), = json.load(h).items()
        p = again(p)
        f = os.path.join(runs, site.replace(":", "_"), "verified.json")
        if not os.path.exists(f):
            bad.append(site + " (no run)")
            continue
        with open(f) as h:
            v = json.load(h)
        if v["made_up_confirmed"]:
            bad.append("%s (%d made-up routes confirmed)" % (site, v["made_up_confirmed"]))
            continue
        ok = {r for r, x in v["panel"].items() if x["confirmed"]}
        others = {t: set(r) & ok for t, r in p["tools"].items() if not t.startswith("azhaq")}
        ref = set().union(*others.values())
        if not ref:
            continue
        said = set(p["tools"][tool]) if tool else set(v["routes"])
        mine = said & ok if tool else {r for r, x in v["routes"].items() if x["confirmed"]}
        wrong += len(said - mine)
        ref, lacks, more = handlers(ref, mine, {**v["panel"], **v["routes"]})
        for r in lacks:
            left[cause(r, mine)] += 1
            for t, x in others.items():
                by_tool[t] += r in x
        rows.append((site, len(ref), len(ref) - len(lacks), len(lacks), more))
        print("%-38s others have %4d  %s has %4d (%3d%%)  still missing %3d  adds %4d" % (site[:38], len(ref), tool or "azhaq", rows[-1][2], 100 * rows[-1][2] // len(ref), len(lacks), more))
    ref, hit = sum(r[1] for r in rows), sum(r[2] for r in rows)
    print("ALL    missing %d of %d; has %.1f%%; mean over sites %.1f%%; sites with nothing missing %d of %d; adds %d; reported but not confirmed %d" % (
        ref - hit, ref, 100 * hit / max(1, ref), sum(100 * r[2] / r[1] for r in rows) / max(1, len(rows)), sum(r[3] == 0 for r in rows), len(rows), sum(r[4] for r in rows), wrong))
    print("missing, by cause", dict(left.most_common()), "| by tool that has it", dict(by_tool.most_common()))
    if bad:
        print("NOT READ:", "; ".join(bad))


if __name__ == "__main__":
    a = sys.argv[1:]
    jobs = {"raw": raw, "pool": pool, "verify": verify, "count": count, "score": score}
    if a[:1] == ["whole"]:
        sys.exit(0 if whole(a[1]) else 1)
    if a[:1] and a[0] in jobs:
        jobs[a[0]](*a[1:])
    else:
        sys.exit(__doc__)
