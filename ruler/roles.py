"""roles.py: who is given what (the sixth job).

  roles.py list                         the applications, as JSON
  roles.py open APP                     exit 0 when its results may be read
  roles.py up APP                       starts it, makes two accounts, prints its address
  roles.py sign APP OUT                 signs both in anew: headers for each, high first
  roles.py args ROLES azhaq|tool [N]    those headers as arguments, one a line
  roles.py panel APP URL DIR OUT        what the tools under DIR found, replayed by Autorize's rule
  roles.py verify APP URL FACTS PANEL OUT
  roles.py count PANEL FACTS VERIFIED NAME

A fact is: at this address, somebody else (the low account, or nobody) gets the
same page as the high account, a page of their own, or is kept out. Addresses
that differ only in numbers are one, unless they differ in this. The ruler made
the accounts, so it knows their names, and each application has a page that all
who sign in get alike: what differs there is the frame of a page, not its
content.
"""
import base64
import collections
import concurrent.futures
import glob
import hashlib
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alive  # noqa: E402
import web  # noqa: E402

HIGH, LOW, NOBODY = "high", "low", "nobody"
USERS = {HIGH: ("rootsy", "Quartz-7-lamp-high"), LOW: ("mallory", "Quartz-7-lamp-lowly")}
MAIL = {HIGH: "rootsy@example.com", LOW: "mallory@example.com"}


def call(url, data=None, headers=(), method=None, opener=None):
    """One request of the set-up, tried for a while: an application that says
    it is ready may not be."""
    body = json.dumps(data).encode() if isinstance(data, (dict, list)) else data.encode() if isinstance(data, str) else data
    h = {"User-Agent": web.UA, **dict(headers)}
    if isinstance(data, (dict, list)):
        h.setdefault("Content-Type", "application/json")
    for left in range(8, -1, -1):
        try:
            req = urllib.request.Request(url, data=body, headers=h, method=method)
            with (opener or urllib.request.build_opener()).open(req, timeout=30) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code < 500 or not left:
                raise RuntimeError("%s %s: %d %s" % (method or "", urllib.parse.urlsplit(url).path, e.code, e.read()[:200])) from None
        except OSError:
            if not left:
                raise
        time.sleep(5)


def docker(*cmd):
    return subprocess.run(["docker", "exec", *cmd], check=True, capture_output=True, text=True).stdout


def basic(who):
    return {"Authorization": "Basic " + base64.b64encode(":".join(USERS[who]).encode()).decode()}


def both_basic(url):
    return {HIGH: basic(HIGH), LOW: basic(LOW)}


def form(url, user, password, who):
    """Signs in as a browser does: the form with all it holds, and its cookies."""
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    page = call(url, opener=op)
    fields = {}
    for tag in re.findall(r"<input[^>]*>", page):
        n, v = re.search(r'name="([^"]*)"', tag), re.search(r'value="([^"]*)"', tag)
        if n:
            fields[n[1]] = v[1] if v else ""
    to = [t for t in re.findall(r"<form[^>]*>", page) if "search" not in t]
    action = re.search(r'action="([^"]*)"', to[0]) if to else None
    fields.update({user: USERS[who][0], password: USERS[who][1]})
    call(urllib.parse.urljoin(url, action[1].replace("&amp;", "&") if action else ""), urllib.parse.urlencode(fields), opener=op)
    return {"Cookie": "; ".join("%s=%s" % (c.name, c.value) for c in jar)}


def juice_make(url):
    call(url + "api/Users", {"email": MAIL[LOW], "password": USERS[LOW][1], "passwordRepeat": USERS[LOW][1], "role": "customer"})
    call(url + "api/Users", {"email": MAIL[HIGH], "password": USERS[HIGH][1], "passwordRepeat": USERS[HIGH][1], "role": "admin"})


def juice_sign(url):
    out = {}
    for w in (HIGH, LOW):
        t = json.loads(call(url + "rest/user/login", {"email": MAIL[w], "password": USERS[w][1]}))["authentication"]["token"]
        out[w] = {"Authorization": "Bearer " + t, "Cookie": "token=" + t}
    return out


def vampi_sign(url):
    out = {}
    for w, u, p in ((HIGH, "admin", "pass1"), (LOW, "name1", "pass1")):
        out[w] = {"Authorization": "Bearer " + json.loads(call(url + "users/v1/login", {"username": u, "password": p}))["auth_token"]}
    return out


def couch_make(url):
    for db in ("_users", "_replicator", "notes"):
        try:
            call(url + db, b"", basic(HIGH), "PUT")
        except RuntimeError as e:
            if " 412 " not in str(e):
                raise
    call(url + "_users/org.couchdb.user:" + USERS[LOW][0], {"name": USERS[LOW][0], "password": USERS[LOW][1], "roles": [], "type": "user"}, basic(HIGH), "PUT")
    call(url + "notes/first", {"text": "for the owner"}, basic(HIGH), "PUT")


def nextcloud_make(url):
    docker("-e", "OC_PASS=" + USERS[LOW][1], "-u", "www-data", "roles", "php", "occ", "user:add", "--password-from-env", USERS[LOW][0])


def grafana_make(url):
    call(url + "api/admin/users", {"name": USERS[LOW][0], "login": USERS[LOW][0], "email": MAIL[LOW], "password": USERS[LOW][1]}, basic(HIGH))
    call(url + "api/dashboards/db", {"dashboard": {"title": "Sales", "panels": []}, "overwrite": True}, basic(HIGH))


def rabbit_make(url):
    docker("roles", "rabbitmqctl", "add_user", *USERS[LOW])
    docker("roles", "rabbitmqctl", "set_user_tags", USERS[LOW][0], "management")
    docker("roles", "rabbitmqctl", "set_permissions", "-p", "/", USERS[LOW][0], ".*", ".*", ".*")


def gitea_make(url):
    for w in (HIGH, LOW):
        docker("-u", "git", "roles", "gitea", "admin", "user", "create", "--username", USERS[w][0], "--password", USERS[w][1],
               "--email", MAIL[w], "--must-change-password=false", *(["--admin"] if w == HIGH else []))
    for name, private in (("open-notes", False), ("own-notes", True)):
        call(url + "api/v1/user/repos", {"name": name, "private": private, "auto_init": True}, basic(HIGH))


def kanboard_make(url):
    auth = {"Authorization": "Basic " + base64.b64encode(b"jsonrpc:ruler-token").decode()}
    for w in (HIGH, LOW):
        call(url + "jsonrpc.php", {"jsonrpc": "2.0", "id": 1, "method": "createUser",
             "params": {"username": USERS[w][0], "password": USERS[w][1], "email": MAIL[w], "role": "app-admin" if w == HIGH else "app-user"}}, auth)
    call(url + "jsonrpc.php", {"jsonrpc": "2.0", "id": 1, "method": "createProject", "params": {"name": "Plans"}}, auth)


def metabase_make(url):
    token = json.loads(call(url + "api/session/properties"))["setup-token"]
    call(url + "api/setup", {"token": token, "user": {"first_name": "Root", "last_name": "Sy", "email": MAIL[HIGH], "password": USERS[HIGH][1], "site_name": "Numbers"},
                             "prefs": {"site_name": "Numbers", "allow_tracking": False}})
    s = {"X-Metabase-Session": json.loads(call(url + "api/session", {"username": MAIL[HIGH], "password": USERS[HIGH][1]}))["id"]}
    call(url + "api/user", {"first_name": "Mal", "last_name": "Lory", "email": MAIL[LOW], "password": USERS[LOW][1]}, s)


def metabase_sign(url):
    return {w: {"X-Metabase-Session": json.loads(call(url + "api/session", {"username": MAIL[w], "password": USERS[w][1]}))["id"]} for w in (HIGH, LOW)}


# me: where a session shows. frame: a page whose content is the same for both
# accounts, so what differs there is who they are and their menus.
APPS = {
    "juice-shop": {"image": "bkimminich/juice-shop:v20.5.0", "port": 3000, "ready": "rest/admin/application-version",
                   # It keeps some 0.5 MB for each address that is not there: any tool that guesses fills the usual 4 GB.
                   "env": {"NODE_OPTIONS": "--max-old-space-size=12000"}, "make": juice_make, "sign": juice_sign, "me": "rest/user/whoami"},
    "vampi": {"image": "erev0s/vampi:latest", "port": 5000, "ready": "", "env": {"vulnerable": "1", "tokentimetolive": "86400"}, "make": lambda u: call(u + "createdb"), "sign": vampi_sign, "me": "me", "spec": "openapi.json"},
    "couchdb": {"image": "couchdb:3.5.4", "port": 5984, "ready": "_up", "env": {"COUCHDB_USER": USERS[HIGH][0], "COUCHDB_PASSWORD": USERS[HIGH][1]}, "make": couch_make, "sign": both_basic, "me": "_session"},
    "nextcloud": {"image": "nextcloud:35.0.4", "port": 80, "ready": "status.php", "env": {"SQLITE_DATABASE": "nc", "NEXTCLOUD_ADMIN_USER": USERS[HIGH][0], "NEXTCLOUD_ADMIN_PASSWORD": USERS[HIGH][1]},
                  "says": '"installed":true', "make": nextcloud_make, "sign": both_basic, "me": "index.php/settings/user", "frame": "index.php/settings/user/sharing"},
    "grafana": {"image": "grafana/grafana:13.2.9", "port": 3000, "ready": "api/health", "env": {"GF_SECURITY_ADMIN_USER": USERS[HIGH][0], "GF_SECURITY_ADMIN_PASSWORD": USERS[HIGH][1]},
                "make": grafana_make, "sign": both_basic, "me": "api/user", "frame": "playlists", "spec": "public/openapi3.json"},
    "rabbitmq": {"image": "rabbitmq:4.4.2-management", "port": 15672, "ready": "", "env": {"RABBITMQ_DEFAULT_USER": USERS[HIGH][0], "RABBITMQ_DEFAULT_PASS": USERS[HIGH][1]},
                 "make": rabbit_make, "sign": both_basic, "me": "api/whoami"},
    "gitea": {"image": "gitea/gitea:28.5.0", "port": 3000, "ready": "api/healthz", "env": {"GITEA__security__INSTALL_LOCK": "true"}, "make": gitea_make,
              "sign": lambda u: {w: form(u + "user/login", "user_name", "password", w) for w in (HIGH, LOW)}, "me": "user/settings", "frame": "explore/users", "spec": "swagger.v1.json"},
    "kanboard": {"image": "kanboard/kanboard:v1.2.60", "port": 80, "ready": "login", "env": {"API_AUTHENTICATION_TOKEN": "ruler-token"}, "make": kanboard_make,
                 "sign": lambda u: {w: form(u + "login", "username", "password", w) for w in (HIGH, LOW)}, "me": "", "frame": "?controller=SearchController&action=index"},
    "metabase": {"image": "metabase/metabase:v0.65.12.3", "port": 3000, "ready": "api/health", "says": "ok", "make": metabase_make, "sign": metabase_sign, "me": "api/user/current", "spec": "api/docs/openapi.json"},
}


def is_open(app):
    return hashlib.sha256(("roles " + app).encode()).digest()[0] % 2 == 0


def up(app):
    a = APPS[app]
    env = [x for k, v in a.get("env", {}).items() for x in ("-e", "%s=%s" % (k, v))]
    for left in range(3, -1, -1):
        if subprocess.run(["docker", "pull", "-q", a["image"]], stdout=subprocess.DEVNULL, stderr=sys.stderr if not left else subprocess.DEVNULL).returncode == 0:
            break
        time.sleep(20)
    subprocess.run(["docker", "run", "-d", "--name", "roles", "-p", "127.0.0.1:8080:%d" % a["port"], *env, a["image"]], check=True, stdout=subprocess.DEVNULL)
    url, end = "http://127.0.0.1:8080/", time.time() + 400
    while True:
        try:
            with urllib.request.urlopen(url + a["ready"], timeout=5) as r:
                if a.get("says", "") in r.read().decode("utf-8", "replace"):
                    break
        except OSError:
            pass
        if time.time() > end:
            sys.exit("%s did not start" % app)
        time.sleep(3)
    a["make"](url)
    print(url)


ENDS = r"(?i)(log|sign)[_-]?(out|off)|delete|remove|destroy|disable|revoke|reset"


def args(roles, style, who=None):
    with open(roles) as f:
        r = json.load(f)
    for w in ([who] if who else [HIGH, LOW]):
        for k, v in r[w].items():
            print("-as" if style == "azhaq" else "-H")
            print("%s=%s: %s" % (w, k, v) if style == "azhaq" else "%s: %s" % (k, v))


class Asker:
    """Asks as somebody. An answer is its status, where it sends, its length,
    its sum and its words."""

    def __init__(self, roles, rate=100):
        self.roles, self.gap, self.next, self.lock = {**roles, NOBODY: {}}, 1.0 / rate, 0.0, threading.Lock()
        # What is the same person's and of no meaning: names, and what they sign in with.
        self.secret = {x for h in roles.values() for v in h.values() for x in re.split(r"[;,=\s]+", v) if len(x) > 7}
        self.own = {x.lower() for w in USERS for x in (*USERS[w], *MAIL[w].split("@"), "name1", "admin")} - {"example.com"}

        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        self.op = urllib.request.build_opener(Stay)

    def __call__(self, who, url):
        with self.lock:
            at = max(self.next, time.monotonic())
            self.next = at + self.gap
        time.sleep(max(0, at - time.monotonic()))
        try:
            req = urllib.request.Request(url, headers={"User-Agent": web.UA, **self.roles[who]})
            try:
                r = self.op.open(req, timeout=20)
            except urllib.error.HTTPError as e:
                r = e
            with r:
                body = r.read(1 << 21)
                loc = r.headers.get("Location") or ""
                status = r.status if hasattr(r, "status") else r.code
        except Exception:  # noqa: BLE001 - no answer is an answer here
            return (0, "", 0, "", frozenset())
        s = urllib.parse.urlsplit(loc)
        return (status, s.path, len(body), hashlib.sha256(body).hexdigest(), self.words(body))

    def words(self, body):
        t = body.decode("utf-8", "replace")
        for x in self.secret:
            t = t.replace(x, " ")
        # A long word of letters and digits is a key, not content.
        return frozenset(w for w in re.findall(r"\w{2,}", t.lower())
                         if w not in self.own and not (len(w) >= 16 and re.search(r"\d", w)))


def verdict(high, other, frame):
    """What another gets, from two answers to each: same, own, kept, or None
    when an answer does not come twice, or the high account is kept out too."""
    h, x = high[0], other[0]
    if 0 in (h[0], x[0]) or h[0] != high[1][0] or x[0] != other[1][0] or h[0] >= 400 or h[0] // 100 == 3 and x[0] >= 300 and h[:2] != x[:2]:
        return None
    if h[0] != x[0]:
        return "kept" if x[0] >= 300 else "own"
    if h[1] != x[1]:
        return "own"
    if h[3] == x[3]:
        return "same"
    mine = (h[4] & high[1][4]) - x[4] - other[1][4] - frame
    theirs = (x[4] & other[1][4]) - h[4] - high[1][4] - frame
    return "own" if mine or theirs else "same"


def sign(high, other, frame):
    """How two pages differ, without a word of them."""
    h, x = high[0], other[0]
    if h[0] != x[0] or h[1] != x[1]:
        return "status or location"
    apart = ((h[4] & high[1][4]) - x[4] - other[1][4] - frame) | ((x[4] & other[1][4]) - h[4] - high[1][4] - frame)
    if not apart:
        return "nothing but the frame"
    n = len(apart)
    return "%s%s of %s words" % ("1-2" if n < 3 else "3-9" if n < 10 else "10-49" if n < 50 else "50 or more", ", all numbers" if all(re.fullmatch(r"[\d_]+", w) for w in apart) else "", "< 100" if len(h[4]) < 100 else "< 1000" if len(h[4]) < 1000 else "more")


def as_made_up(high, fake, path, name):
    """Whether the high account gets there what any made-up name gets: then
    nothing is there, whoever asks. The words of either name do not count."""
    if 0 in (high[0][0], fake[0][0]) or high[0][0] != fake[0][0] or high[0][0] >= 400:
        return False
    if high[0][0] // 100 == 3:
        return high[0][1] == fake[0][1]
    if high[0][3] == fake[0][3]:
        return True
    own = set(re.findall(r"\w{2,}", urllib.parse.unquote(path + " " + name).lower()))
    return not ((high[0][4] & high[1][4]) - fake[0][4] - fake[1][4] - own or (fake[0][4] & fake[1][4]) - high[0][4] - high[1][4] - own)


def looks(at, known):
    """What an address is like, and what azhaq said of it."""
    path, _, query = at.partition("?")
    end = re.search(r"\.(\w{1,5})$", path)
    return "%s; %s; %s, %d deep" % (known.get(path, "azhaq does not have it"), "query" if query else "no query", end[1].lower() if end and end[1].lower() in ("json", "html", "xml", "txt", "php", "js", "css", "svg", "atom", "rss", "git", "zip", "gz", "yaml", "md") else "other ending" if end else "no ending", min(path.rstrip("/").count("/"), 5))


def by_names(at):
    """An address without its numbers and without the values of its query."""
    path, _, query = at.partition("?")
    return kind(path), "&".join(sorted({x.partition("=")[0] for x in query.split("&")}))


def beside(fact, at, near):
    """What azhaq told of the address with other values, or without a query."""
    path, names = by_names(at)
    for k, said in ((names, "with other values"), ("", "without the query")):
        if (path, k) in near:
            x = near[path, k].get(fact[1], set())
            return "compared " + said + ": " + ("the same" if fact[2] in x else "something else" if x else "not told")
    return "not compared in any way"


def frame_of(ask, app, url):
    """The words that set the high account apart from each of the others on a
    page that they get alike: its menus and who it is."""
    at, out = APPS[app].get("frame"), {LOW: frozenset(), NOBODY: frozenset()}
    if at is None:
        return out
    got = {w: [ask(w, url + at) for _ in range(2)] for w in (HIGH, LOW, NOBODY)}
    for w in out:
        print("frame of %s: high %s, %s %s" % (at, got[HIGH][0][0], w, got[w][0][0]))
        if got[HIGH][0][0] == got[w][0][0] == 200:
            out[w] = (got[HIGH][0][4] | got[HIGH][1][4]) ^ (got[w][0][4] | got[w][1][4])
    return {**out, NOBODY: out[NOBODY] or out[LOW]}


class Kinds:
    """Which addresses are one: those that differ in numbers only, and those
    that differ only in the values of a query and show the high account pages
    that share nine tenths of their words (a choice): an order or a filter is
    no address of its own, and ?page=users beside ?page=mail is."""
    def __init__(self):
        self.seen, self.of, self.lock = {}, {}, threading.Lock()

    def __call__(self, at, high):
        k, words = kind(at), high[0][4] & high[1][4]
        path, _, query = k.partition("?")
        if not query:
            return k
        names = path + "?" + "&".join(sorted(x.partition("=")[0] for x in query.split("&")))
        with self.lock:
            if k not in self.of:
                like = self.seen.setdefault(names, [])
                i = next((i for i, (s, w) in enumerate(like) if s == high[0][:2] and len(w & words) >= 0.9 * len(w | words)), len(like))
                if i == len(like):
                    like.append((high[0][:2], words))
                self.of[k] = "%s #%d" % (names, i)
            return self.of[k]


TOKEN = re.compile(r"(?i)csrf|xsrf|nonce|token|^_$")


def spot(url):
    """An address with its query, None for a static file or another host."""
    r = web.of_url(url)
    if not r or not r.startswith("127.0.0.1:8080/"):
        return None
    q = sorted((k, v) for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True) if not TOKEN.search(k))
    return r + ("?" + urllib.parse.urlencode(q) if q else "")


def kind(at):
    return re.sub(r"[0-9a-fA-F]{8,}|\d+", "N", at.partition("/")[2])


def found(where):
    """The addresses that each tool wrote under where/TOOL/."""
    out = collections.defaultdict(set)
    for p in glob.glob(where + "/*/*"):
        tool = os.path.basename(os.path.dirname(p)).split(".")[0]
        with open(p, errors="replace") as f:
            text = f.read()
        if p.endswith("ffuf.json"):
            out[tool] |= {r["url"] for r in json.loads(text or "{}").get("results", [])}
        elif p.endswith(".jsonl"):
            for line in text.splitlines():
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                for r in [j.get("request") or {}, *((j.get("response") or {}).get("xhr_requests") or [])]:
                    if r.get("endpoint") and r.get("method", "GET") == "GET":
                        out[tool].add(r["endpoint"])
        elif p.endswith("urls.txt"):
            out[tool] |= set(text.split())
    return out


def spec(app, url):
    """The addresses of the application's own description of its API, which a
    tester brings to the tools."""
    at, out = APPS[app].get("spec"), set()
    if not at:
        return out
    try:
        doc = json.loads(call(url + at, headers=APPS[app]["sign"](url)[HIGH]))
    except (RuntimeError, ValueError, OSError):
        return out
    base = doc.get("basePath") or urllib.parse.urlsplit(((doc.get("servers") or [{}])[0]).get("url") or "").path
    for path, ops in (doc.get("paths") or {}).items():
        if "get" in ops:
            path = re.sub(r"\{[^}]*(?:user|owner|login)[^}]*\}", lambda m: "1" if "id" in m[0].lower() else USERS[HIGH][0], path)
            out.add(url.rstrip("/") + (base or "").rstrip("/") + re.sub(r"\{[^}]*\}", "1", path))
    return out


def panel(app, url, where, dst):
    begin = time.time()
    with open(where + "/roles.json") as f:
        ask = Asker(json.load(f))
    tools, urls = {}, {}
    for t, us in {**found(where), "spec": spec(app, url)}.items():
        tools[t] = sorted({spot(u) for u in us if not re.search(ENDS, u)} - {None})
        for u in us:
            urls.setdefault(spot(u), u.split("#")[0])
    every = sorted({x for t in tools.values() for x in t})

    def replay(at):  # Autorize: status, then length
        got = {w: ask(w, urls[at]) for w in (HIGH, LOW, NOBODY)}
        h = got[HIGH]
        if h[0] == 0 or h[0] >= 400:
            return None
        return {w: "kept" if got[w][0] != h[0] else "same" if got[w][2] == h[2] else "own" for w in (LOW, NOBODY)}
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        said = {a: v for a, v in zip(every, ex.map(replay, every)) if v}
    secs = {}
    for p in glob.glob(where + "/*/took.json"):
        with open(p) as f:
            secs[os.path.basename(os.path.dirname(p))] = json.load(f)["seconds"]
    with open(dst, "w") as f:
        json.dump({"tools": tools, "urls": {a: urls[a] for a in every}, "said": said, "seconds": {**secs, "replay": int(time.time() - begin)}}, f)
    print("addresses by tool: %s; replayed %d" % ({t: len(x) for t, x in tools.items()}, len(said)))


def told(facts):
    """What azhaq says of each address: for low and for nobody."""
    out, run = {}, {}
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j.get("kind") == "run":
                run = j
            if j.get("kind") != "access" or not spot(j["url"]):
                continue
            who, same = j.get("as") or {}, j.get("same") or []
            v = {}
            for w in (LOW, NOBODY):
                if w not in who or j["rule"] == "not the same twice":  # it says so, and no more
                    continue
                if any(HIGH in g and w in g for g in same):
                    v[w] = "same"
                else:
                    v[w] = "kept" if who[w][:3] != who[HIGH][:3] and who[w][:3] >= "300" else "own"
            for u in [j["url"]] + [j["url"].split("?")[0] + q for q in j.get("also") or []]:
                out[spot(u)] = (u, v, j["rule"])
    return out, run


def panel_of(file):
    """What the tools found, by what counts as an address today: a panel may be
    older than the list of static files."""
    with open(file) as f:
        p = json.load(f)
    p["said"] = {a: t for a, t in p["said"].items() if spot("http://" + a)}
    p["tools"] = {t: [a for a in x if spot("http://" + a)] for t, x in p["tools"].items()}
    p["urls"] = {a: u for a, u in p["urls"].items() if spot("http://" + a)}
    return p


def verify(app, url, facts, panel_, out):
    p = panel_of(panel_)
    if (alive.died(facts) or {}).get("died") and "make" in APPS[app]:
        try:  # what it held may be gone with it
            APPS[app]["sign"](url)
        except (RuntimeError, OSError, ValueError, KeyError):
            APPS[app]["make"](url)
    mine, _ = told(facts)
    urls = {**p["urls"], **{a: u for a, (u, _, _) in mine.items()}}
    ask = Asker(APPS[app]["sign"](url))
    me = url + APPS[app]["me"]
    signed = lambda: verdict([ask(HIGH, me)] * 2, [ask(NOBODY, me)] * 2, frozenset()) in ("kept", "own")  # noqa: E731
    before, frame = signed(), frame_of(ask, app, url)

    def judge(at):
        got = {w: [ask(w, urls[at])] for w in (HIGH, LOW, NOBODY)}
        for w in got:
            got[w].append(ask(w, urls[at]))
        s = urllib.parse.urlsplit(urls[at])
        if s.path.strip("/"):  # one made-up name for each directory and ending
            fake = web.made_up(urls[at])
            k = re.sub(r"[a-z]{12}", "", fake)
            with lock:
                name, twice = fakes.setdefault(k, (fake, []))
                if not twice:
                    twice.extend(ask(HIGH, name) for _ in range(2))
            if as_made_up(got[HIGH], twice, s.path, name):
                nothing.append(at)
                return {w: None for w in (LOW, NOBODY)}
        by[at], one[at] = {w: sign(got[HIGH], got[w], frame[w]) for w in (LOW, NOBODY)}, kinds(at, got[HIGH])
        if s.path.strip("/"):  # told without a name: what the address gets, and a made-up one beside it
            by[at]["beside"] = "%s in %d words beside %s" % (got[HIGH][0][0], min(len(got[HIGH][0][4]), 3), twice[0][0])
        return {w: verdict(got[HIGH], got[w], frame[w]) for w in (LOW, NOBODY)}
    one, kinds = {}, Kinds()
    by, fakes, nothing, lock = {}, {}, [], threading.Lock()
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        is_ = dict(zip(urls, ex.map(judge, urls)))
    with open(out, "w") as f:
        json.dump({"is": is_, "by": by, "nothing": nothing, "one": one, "alive": [before, signed()], "frame": sorted(frame[LOW] | frame[NOBODY])}, f, indent=1)


def count(panel_, facts, verified, name):
    p = panel_of(panel_)
    with open(verified) as f:
        v = json.load(f)
    mine, run = told(facts)
    is_ = v["is"]
    kind = lambda a: v.get("one", {}).get(a) or globals()["kind"](a)  # noqa: E731
    # A fact: a kind of address, for whom, and what they get.
    have = {(kind(a), w, x) for a, (_, t, _) in mine.items() for w, x in t.items() if is_[a][w] == x}
    ref = {(kind(a), w, x): a for a, t in p["said"].items() for w, x in t.items() if is_[a][w] == x}
    led = {(kind(a), w, is_[a][w]) for t in p["tools"].values() for a in t for w in (LOW, NOBODY) if a in is_ and is_[a][w]}
    wrong, theirs = collections.Counter(), collections.Counter()
    for a, (_, t, rule) in mine.items():
        for w, x in t.items():
            if is_[a][w] and is_[a][w] != x:
                wrong["%s is %s, told %s (%s)" % (w, is_[a][w], x, rule)] += 1
    for a, t in p["said"].items():
        for w, x in t.items():
            if is_[a][w] and is_[a][w] != x:
                theirs["%s is %s, told %s" % (w, is_[a][w], x)] += 1
    missing = set(ref) - have
    known, taken, by_, compared = {}, {}, v.get("by") or {}, {kind(a) for a in mine}
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j.get("kind") in ("route", "file", "client-route") and j.get("url"):
                known.setdefault(web.of_url(j["url"]), "azhaq has it as a " + j["kind"])
            elif j.get("kind") == "param" and j.get("url"):
                taken.setdefault(web.of_url(j["url"]).partition("?")[0], "azhaq has only parameters of it, by " + str(j.get("rule")))
    known = {**taken, **{web.of_url("http://" + a): "azhaq left it, to keep the session" for a in run.get("not_asked_to_keep_the_session") or []}, **known}
    spec_ = [w for k, w in known.items() if k and k.partition("/")[2] == (APPS.get(name.removeprefix("roles-")) or {}).get("spec")]
    whose = lambda a: "+".join(sorted(t for t, x in p["tools"].items() if a in x))  # noqa: E731
    signs = collections.Counter("told %s, is %s: %s" % (x, is_[a][w], (by_.get(a) or {}).get(w)) for a, (_, t, _) in mine.items() for w, x in t.items() if is_[a][w] and is_[a][w] != x)
    near = {}  # what was told of an address by the names of its query
    for a, (_, t, _) in mine.items():
        for w, x in t.items():
            near.setdefault(by_names(a), {}).setdefault(w, set()).add(x)
    unseen = collections.Counter(looks(ref[f], known) + "; " + beside(f, ref[f], near) + "; from " + whose(ref[f]) + "; " + str((by_.get(ref[f]) or {}).get("beside")) for f in missing if f[0] not in compared)
    why = collections.Counter("%s %s; %s" % (w, x, "told otherwise" if any(kind(a) == k and w in t for a, (_, t, _) in mine.items()) else "address not compared") for k, w, x in missing)
    by = lambda s: dict(collections.Counter("%s %s" % (w, x) for _, w, x in s))  # noqa: E731
    print(json.dumps({"name": name, "died": alive.died(facts), "others": len(ref), "has": len(set(ref) & have), "missing": len(missing), "adds": len(have - set(ref)), "why": dict(why), "wrong_signs": dict(signs.most_common(12)), "unseen": dict(unseen.most_common(14)), "compared": len(mine), "many": web.many(facts), "description": (spec_ or ["azhaq does not have it"])[0], "as_made_up": {"others": len(set(p["said"]) & set(v.get("nothing") or [])), "azhaq": len(set(mine) & set(v.get("nothing") or []))},
                      "facts": by(ref), "azhaq": by(have), "led": len(led), "led_missing": len(led - have),
                      "wrong": sum(wrong.values()), "wrong_why": dict(wrong.most_common(8)), "others_wrong": sum(theirs.values()), "others_wrong_why": dict(theirs.most_common(8)),
                      "alive": v["alive"], "frame": len(v["frame"]), "sessions": run.get("sessions"), "seconds": run.get("seconds"), "others_seconds": sum(p["seconds"].values()), "requests": run.get("requests"), "rules": {k: [t.get("asked"), t.get("paid"), t.get("left", 0)] for k, t in (run.get("rules") or {}).items()}}))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["list"]:
        print(json.dumps(list(APPS)))
    elif a[:1] == ["open"]:
        sys.exit(0 if is_open(a[1]) else 1)
    elif a[:1] == ["up"]:
        up(a[1])
    elif a[:1] == ["sign"]:
        with open(a[2], "w") as fh:
            json.dump(APPS[a[1]]["sign"]("http://127.0.0.1:8080/"), fh)
    elif a[:1] == ["args"]:
        args(*a[1:])
    elif a[:1] in (["panel"], ["verify"], ["count"]):
        {"panel": panel, "verify": verify, "count": count}[a[0]](*a[1:])
    else:
        sys.exit(__doc__)
