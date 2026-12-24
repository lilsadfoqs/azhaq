#!/usr/bin/env python3
"""probes.py TEMPLATES OUT LEFT: writes probes.json.gz, the requests that show a
known hole and what the answer has to hold, from nuclei-templates (MIT):
http/cves, http/cnvd, http/vulnerabilities and http/default-logins.

Left out are the templates that nuclei does not run by itself (intrusive, dos,
fuzz, bruteforce), and those that need a browser or a broken request. Where the
target is made to call somebody, {{back}} is the address of who listens. LEFT, for the ruler, says of each
numbered hole left out why.
"""
import ast
import base64
import collections
import glob
import gzip
import hashlib
import itertools
import json
import os
import random
import re
import string
import sys
import urllib.parse

import yaml

from gen import FUNCS

LOAD = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
LATER = {"BaseURL", "RootURL", "Hostname", "Host", "Port", "Scheme", "Path", "back"}  # known when it is asked
MORE = FUNCS | {"compare_versions", "starts_with", "startswith", "ends_with", "to_number", "to_string", "concat", "base64_decode", "hex_encode", "hex_decode", "trim", "replace", "sha1", "sha256"}
PARTS = {"body", "header", "all_headers", "response", "all", "status_code", "content_type", "location", "server", "set_cookie", "title", "content_length", "x_powered_by", "duration", "interactsh_protocol", "interactsh_request"}
TEMPLATES = [""]
MOST = 400  # values of a list that are tried (a choice; one template has 325)
SECRET = re.compile(r"(?i)user|pass|pwd|login|mail|cred")
# How long a request is to take: SLEEP(6), pg_sleep%286%29, WAITFOR DELAY '0:0:6'.
DELAY = re.compile(r"(?i)((?:sleep|delay|benchmark)(?:%[0-9a-f]{2}|0+:|\W)*?)(\d+)(?![\d:])")


# Ours is an address and a port, not a name: nothing can stand before it, and a
# command that only looks a name up becomes one that calls.
LABEL = re.compile(r"[^\s/@\"'\\%+>=(,;|&]*\.(?=\{\{interactsh-url\}\})")
LOOKS = re.compile(r"\b(?:nslookup|dig|host|ping)((?:\s|%20|\+|%09|\$\{?IFS\}?)+)(?:-\w+(?:\s|%20|\+|%09|\$\{?IFS\}?)+(?:\d+(?:\s|%20|\+|%09|\$\{?IFS\}?)+)?)*(?=\{\{interactsh-url\}\})")
A_NAME = re.compile(r"\\\.\(\[a-z0-9\]\+\)\\\.|\[a-z0-9\]\+\)\\\.")  # what takes a name out of a question for it


class Not(Exception):
    pass


class Words:
    """Works out what stands in {{ }}, once: a made-up word is one for all runs."""

    def __init__(self, d):
        self.r, self.env, self.told = random.Random(d["id"]), {}, set()
        for k, v in (d.get("variables") or {}).items():
            self.env[k] = self.fill(str(v))
        for h in d.get("http") or []:
            for e in h.get("extractors") or []:
                if e.get("name"):
                    self.told.add(e["name"])

    def some(self, n, of=string.ascii_lowercase):
        return "".join(self.r.choice(of) for _ in range(int(n)))

    def call(self, f, a):
        s = [str(x) for x in a]
        if f in ("rand_base", "randbase"):
            return self.some(a[0], s[1] if len(s) > 1 and s[1] else string.ascii_letters + string.digits)
        if f in ("rand_text_alpha", "rand_char"):
            return self.some(a[0] if a else 1)
        if f in ("rand_text_alphanumeric", "rand_text_numeric"):
            return self.some(a[0], string.digits if f.endswith("numeric") and "alpha" not in f else string.ascii_lowercase + string.digits)
        if f == "rand_int":
            return self.r.randint(int(a[0]) if a else 1, int(a[1]) if len(a) > 1 else 99999)
        if f == "len":
            return len(s[0])
        one = {"to_lower": str.lower, "tolower": str.lower, "to_upper": str.upper, "toupper": str.upper, "to_string": str, "reverse": lambda x: x[::-1], "trim_space": str.strip,
               "base64": lambda x: base64.b64encode(x.encode()).decode(), "url_encode": lambda x: urllib.parse.quote(x, safe=""), "urlencode": lambda x: urllib.parse.quote(x, safe=""), "url_decode": urllib.parse.unquote,
               "hex_encode": lambda x: x.encode().hex(), "hex_decode": lambda x: bytes.fromhex(x).decode("latin-1"), "base64_decode": lambda x: base64.b64decode(x).decode("latin-1"),
               "md5": lambda x: hashlib.md5(x.encode()).hexdigest(), "sha1": lambda x: hashlib.sha1(x.encode()).hexdigest(), "sha256": lambda x: hashlib.sha256(x.encode()).hexdigest()}
        if f in one and len(s) == 1:
            return one[f](s[0])
        if f == "to_number":
            return int(float(s[0]))
        if f == "concat":
            return "".join(s)
        if f == "repeat":
            return s[0] * int(a[1])
        if f == "replace":
            return s[0].replace(s[1], s[2])
        raise Not("function " + f)

    def work(self, n):
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in self.env:
                return self.env[n.id]
            if re.fullmatch(r"randstr(_\w+)?", n.id):
                return self.env.setdefault(n.id, self.some(27))
            if n.id == "randnum":
                return self.env.setdefault(n.id, self.r.randint(10000, 99999))
            raise Not("name " + n.id)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and not n.keywords:
            return self.call(n.func.id, [self.work(a) for a in n.args])
        if isinstance(n, ast.BinOp):
            a, b = self.work(n.left), self.work(n.right)
            if isinstance(n.op, ast.Add):
                return a + b if type(a) is type(b) else str(a) + str(b)
            if isinstance(n.op, (ast.Mult, ast.Sub)):
                a, b = int(a), int(b)
                return a * b if isinstance(n.op, ast.Mult) else a - b
        raise Not("expression")

    def fill(self, s, later=True):
        def one(m):
            x = m[1].strip()
            if t := re.fullmatch(r"unix_?time\((\d*)\)(?:\s*\+\s*(\d+))?", x):
                x = "unix_time_%d" % (int(t[1] or 0) + int(t[2] or 0))
            if x in LATER or x in self.told or x.startswith("unix_time_"):
                if not later:
                    raise Not("known later")
                return "{{" + x + "}}"
            try:
                e = ast.parse(x, mode="eval").body
                if not any(isinstance(n, ast.Name) for n in ast.walk(e)) or any(isinstance(n, (ast.Attribute, ast.BitOr)) for n in ast.walk(e)):
                    return m[0]  # {{7*7}} and {{x.y|z}} are for the target to work out
                return str(self.work(e))
            except (SyntaxError, ValueError, TypeError, IndexError) as e:
                raise Not("expression") from e
        s = str(s)
        if "{{interactsh-url}}" in s:
            if not later:
                raise Not("the address in the answer")
            s = LABEL.sub("", s).replace("{{interactsh-url}}", "{{back}}")
            if re.search(r"\{\{(?:(?!\}\}).)*\{\{back\}\}", s):
                raise Not("the address in a function")
        return re.sub(r"\{\{((?:(?!\{\{).)*?)\}\}", one, s)


def parse(raw, w):
    lines = raw.replace("\r\n", "\n").lstrip("\n").split("\n")
    while lines and lines[0].startswith("@"):
        if not re.match(r"@(timeout|once)", lines[0]):
            raise Not("raw " + lines[0][:8])
        lines.pop(0)
    m = re.match(r"([A-Z]+)\s+(\S.*?)(?:\s+HTTP/[\d.]+)?\s*$", lines[0] if lines else "")
    if not m:
        raise Not("raw")
    head, i = {}, 1
    while i < len(lines) and lines[i].strip():
        k, colon, v = lines[i].partition(":")
        if not colon:
            raise Not("raw header")
        k, v = k.strip().title(), v.strip()
        if k == "Host" and v in ("{{Hostname}}", "{{Host}}", "{{Host}}:{{Port}}"):
            i += 1
            continue
        if k not in ("Content-Length", "Connection", "User-Agent", "Accept-Encoding", "Accept", "Accept-Language"):
            head[w.fill(k)] = w.fill(v)
        i += 1
    path = re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}", "", m[2])
    return {"m": m[1], "p": w.fill(path), **({"h": head} if head else {}), **({"b": w.fill("\n".join(lines[i + 1:]).rstrip("\n"))} if any(x.strip() for x in lines[i + 1:]) else {})}


def requests(h, w):
    if any(h.get(k) for k in ("fuzzing", "race", "pipeline", "digest-username", "self-contained", "signature")):
        raise Not("kind of request")
    if h.get("unsafe") and re.search(r"(?i)transfer-encoding|content-length", "".join(h.get("raw") or [])):
        raise Not("broken request")
    if h.get("raw"):
        return [parse(x, w) for x in h["raw"]]
    out = []
    for p in h.get("path") or []:
        m = re.match(r"\{\{(?:BaseURL|RootURL)\}\}", p)
        if not m:
            raise Not("other host")
        p = w.fill(p[m.end():]) or "/"
        r = {"m": h.get("method") or "GET", "p": p if p[0] in "/?:" else "/" + p}
        if r["p"][0] == "?":
            r["p"] = "/" + r["p"]
        elif r["p"][0] == ":":
            raise Not("other port")
        head = {k.title(): w.fill(v) for k, v in (h.get("headers") or {}).items() if k.title() not in ("User-Agent", "Accept", "Accept-Encoding", "Connection", "Content-Length")}
        out.append({**r, **({"h": head} if head else {}), **({"b": w.fill(h["body"])} if h.get("body") else {})})
    return out


def dsl(e, w):
    """An expression, its made-up words filled in."""
    out = []
    for t in re.findall(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[A-Za-z_]\w*|[^\"'A-Za-z_]+|.", e):
        if t[0] in "\"'":
            out.append(w.fill(t, later=False))
        elif re.match(r"[A-Za-z_]", t):
            if t in w.env:
                t = json.dumps(str(w.env[t]))
            elif t not in MORE and t not in w.told and re.sub(r"_\d+$", "", t) not in PARTS and ("_" not in t or re.search(r"\b%s\s*\(" % t, e)):  # else a header
                raise Not("dsl " + t)
            out.append(t)
        else:
            if re.search(r"=~|[/%]", t):
                raise Not("dsl operator")
            out.append(t)
    return "".join(out)


def matchers(h, w):
    ms, numbered = [], False
    for m in h.get("matchers") or []:
        t = m.get("type")
        v = {"word": m.get("words"), "regex": m.get("regex"), "status": m.get("status"), "dsl": m.get("dsl")}.get(t)
        if not v or m.get("encoding"):
            raise Not("matcher %s" % t)
        if m.get("part") == "interactsh_request" and t == "regex" and any(A_NAME.search(e) for e in v):
            t, m, v = "word", {"part": "interactsh_protocol"}, ["dns"]
        if m.get("part") == "interactsh_protocol":  # whatever it speaks, it called
            v = ["called"]
        if t == "dsl":
            v = [re.sub(r"contains(?:_any|_all)?\(\s*interactsh_protocol\s*(?:,\s*[\"']\w+[\"']\s*)+\)|interactsh_protocol\s*==\s*[\"']\w+[\"']", 'contains(interactsh_protocol, "called")', e) for e in v]
        x = {"t": t, "v": [dsl(e, w) for e in v] if t == "dsl" else v if t == "status" else [w.fill(e, later=False) for e in v]}
        if t == "word" and m.get("condition") != "and":  # //host is another site as much as https://host
            x["v"] += sorted({re.sub(r"^(Location: )https?:", r"\1", v) for v in x["v"] if re.match(r"Location: https?://", v)} - set(x["v"]))
        p = m.get("part", "body")
        if t not in ("dsl", "status"):
            base = re.sub(r"_\d+$", "", p)
            if base not in PARTS and p not in w.told:
                raise Not("part " + p)
            if p != "body":
                x["p"] = p
        numbered |= bool(re.search(r"_\d+$", p)) or t == "dsl" and any(re.search(r"\b(?:%s)_\d+\b" % "|".join(PARTS), re.sub(r"\"[^\"]*\"|'[^']*'", "", e)) for e in x["v"])
        for a, b in (("condition", "and"), ("negative", "not"), ("case-insensitive", "i")):
            if m.get(a) and (a != "condition" or m[a] == "and"):
                x[b] = True
        ms.append(x)
    return ms, numbered or bool(h.get("req-condition"))


def values(h, w):
    """The values each list gives to its names, one set for each turn."""
    lists = h.get("payloads") or {}
    if not lists:
        return [{}]
    for k, v in list(lists.items()):
        if isinstance(v, str):
            f = os.path.join(TEMPLATES[0], v)
            if not os.path.exists(f):
                raise Not("list in a file")
            with open(f, encoding="utf-8", errors="replace") as h:
                lists[k] = [x for x in h.read().split("\n") if x]
    lists = {k: [w.fill(str(x)) for x in v] for k, v in lists.items()}
    kind = h.get("attack") or "batteringram"
    if kind == "batteringram" and len(lists) > 1:
        raise Not("kind of list")
    turns = itertools.product(*lists.values()) if kind == "clusterbomb" else zip(*lists.values())
    out = [dict(zip(lists, t)) for t in itertools.islice(turns, MOST + 1)]
    if len(out) > MOST:
        raise Not("long list")
    return out


def extractors(h, w):
    for e in h.get("extractors") or []:
        n, t, p = e.get("name"), e.get("type"), e.get("part", "body")
        if not n:
            continue
        if t == "regex":
            rs = [w.fill(x, later=False) for x in e["regex"]]
        elif t == "kval" and len(e["kval"]) == 1:  # a header or a cookie
            k = re.escape(str(e["kval"][0])).replace("_", "[-_]")
            rs, p, e = [r"(?im)^(?:set-cookie:\s*)?%s[:=]\s*([^;\r\n]+)" % k], "header", {"group": 1}
        elif t == "json" and "select" not in (j := str(e["json"][0]).split("|")[-1].strip()) and re.fullmatch(r"[\w.\[\]\"-]+", j) and re.search(r"([A-Za-z_][\w-]*)[\"\]\[\d]*$", j):
            k = re.search(r"([A-Za-z_][\w-]*)[\"\]\[\d]*$", j)[1]
            rs, e = [r'"%s"\s*:\s*\[?\s*"?([^",}\]]+)' % re.escape(k)], {"group": 1}
        elif t == "xpath" and re.search(r"@(?:id|name)=['\"]([\w-]+)['\"]\]$", str(e["xpath"][0])) and e.get("attribute") == "value":
            k = re.escape(re.search(r"@(?:id|name)=['\"]([\w-]+)['\"]\]$", str(e["xpath"][0]))[1])
            rs, e = [r'(?is)<[^>]*\b(?:id|name)="%s"[^>]*\bvalue="([^"]*)"' % k], {"group": 1}
        elif e.get("internal"):
            raise Not("extractor")
        else:
            continue
        yield {"n": n, "re": rs, "g": e.get("group", 0), **({"p": p} if p != "body" else {})}


def block(h, w):
    ms, seq = matchers(h, w)
    if not ms:  # what is taken out is then what shows it
        ms = [{"t": "regex", "v": [w.fill(x, later=False) for x in e["regex"]], **({"p": e["part"]} if e.get("part", "body") != "body" else {})}
              for e in h.get("extractors") or [] if e.get("type") == "regex" and not e.get("internal") and not e.get("name")]
    b = {"r": requests(h, w), "m": ms}
    if seq:
        b["seq"] = True
    if h.get("matchers-condition") == "and":
        b["and"] = True
    if h.get("redirects") or h.get("host-redirects"):
        b["go"] = min(int(h.get("max-redirects") or 3), 5)
    if x := list(extractors(h, w)):
        b["x"] = x
    return b


def quick(b):
    """The same without the wait it asks for; None when none is seen."""
    if "duration" not in json.dumps(b["m"]):
        return None
    c = json.loads(json.dumps(b))
    for r in c["r"]:
        r["p"], r["b"] = DELAY.sub(r"\g<1>0", r["p"]), DELAY.sub(r"\g<1>0", r.get("b", ""))
        r["h"] = {k: DELAY.sub(r"\g<1>0", v) for k, v in r.get("h", {}).items()}
    if all(x["p"] == y["p"] and x.get("b", "") == y["b"] and x.get("h", {}) == y["h"] for x, y in zip(b["r"], c["r"])):
        raise Not("a delay without a number")
    return c


def turns(h, w):
    """The block with each value of its lists, and the same with nobody's name
    and password, or without the wait: what fits then as well shows nothing."""
    out, made, was = [], [], dict(w.env)
    nobody = {}
    for v in values(h, w):
        w.env = {**was, **v}
        out.append(block(h, w))
        if q := quick(out[-1]):
            made.append(q)
        elif any(SECRET.search(k) for k in v):
            w.env = {**was, **{k: nobody.setdefault(k, w.some(9)) if SECRET.search(k) else x for k, x in v.items()}}
            if (b := block(h, w)) not in made:
                made.append(b)
    w.env = was
    for x in (out, made):
        for b in x[1:]:
            b["or"] = True
    return out, made


def ways(flow, blocks):
    """The flow as ways to show the hole; each is a list of steps that all have
    to fit, each step a list of blocks of which one has to."""
    if not flow:
        if len(blocks) > 1 and any(e.get("name") for h in blocks[:-1] for e in h.get("extractors") or []):
            return [[[i] for i in range(len(blocks))]]
        return [[[i]] for i in range(len(blocks))]
    names = {str(h["id"]): i for i, h in enumerate(blocks) if h.get("id")}

    def number(n):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "http" and len(n.args) == 1 and isinstance(n.args[0], ast.Constant):
            x = n.args[0].value
            i = names.get(str(x), int(x) - 1 if str(x).isdigit() else -1)
            if 0 <= i < len(blocks):
                return i
        raise Not("flow")

    def all_of(n):
        out = []
        for x in n.values if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.And) else [n]:
            if isinstance(x, ast.BoolOp) and isinstance(x.op, ast.And):
                out += all_of(x)
            else:
                out.append([number(y) for y in x.values] if isinstance(x, ast.BoolOp) else [number(x)])
        return out
    try:
        e = ast.parse(re.sub(r"(?<!&)&(?!&)", " and ", flow.replace("&&", " and ")).replace("||", " or ").strip().rstrip(";").strip(), mode="eval").body
    except SyntaxError as x:
        raise Not("flow") from x
    return [all_of(x) for x in (e.values if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.Or) else [e])]


def probes(d):
    blocks = d.get("http") or []
    if any(d.get(k) for k in ("headless", "code", "javascript", "workflows", "tcp", "network", "dns", "ssl")) or not blocks:
        raise Not("other protocol")
    w = Words(d)
    each = [turns(h, w) for h in blocks]
    out, plain = [], []
    for way in ways(re.sub(r"\s+", "", d.get("flow") or ""), blocks):
        p = base(d)
        for side, key in ((0, "b"), (1, "made")):
            if side and not any(each[i][1] for step in way for i in step):
                continue
            p[key] = []
            for step in way:
                alike = [b for i in step for b in (each[i][side] or each[i][0])]
                p[key] += [{**{k: v for k, v in b.items() if k != "or"}, **({"or": True} if n else {})} for n, b in enumerate(alike)]
        if not any(b["m"] for i in way[-1] for b in each[i][0]):
            raise Not("no matcher")
        if len(way) > 1 or d.get("flow"):
            p["all"] = True
        if any(r["m"] not in ("GET", "HEAD", "OPTIONS") for b in p["b"] for r in b["r"]):
            p["post"] = True
        # Blocks that each show it by themselves are one probe.
        if not p.get("all") and not p.get("made"):
            plain.append(p)
        else:
            out.append(p)
    if plain:
        p = plain[0]
        p["b"] = [{k: v for k, v in b.items() if k != "or"} for q in plain for b in q["b"]]
        if any(q.get("post") for q in plain):
            p["post"] = True
        out.append(p)
    return out


def base(d):
    info = d.get("info") or {}
    cl = info.get("classification") or {}
    cve = cl.get("cve-id") or []
    cve = sorted({c.upper() for c in ([cve] if isinstance(cve, str) else cve) + [d["id"]] if re.fullmatch(r"(?i)CVE-\d{4}-\d+", c or "")})
    cpe = re.match(r"cpe:2\.3:[aoh]:([^:]+):([^:]+)", str(cl.get("cpe") or ""))
    p = {"id": d["id"], "name": str(info.get("name") or d["id"]), "sev": info.get("severity") or "unknown"}
    if cve:
        p["cve"] = cve
    if cpe:
        p["cpe"] = cpe[1] + ":" + cpe[2]
    return p


def kind(why, back):
    """A reason without what is in the template."""
    if re.match(r"name (?:username|password|email|user|pass|token|api_?key)", why):
        return "needs an account"
    return why if why in ("not run by itself", "flow") else "not converted, is called back" if back else "not converted"


def main(templates, dst, rest):
    TEMPLATES[0] = templates
    out, why, left = [], collections.Counter(), {}
    for k in ("cves", "cnvd", "vulnerabilities", "default-logins"):
        for f in sorted(glob.glob(os.path.join(templates, "http", k, "**", "*.yaml"), recursive=True)):
            with open(f, encoding="utf-8", errors="replace") as h:
                text = h.read()
            no = None
            if re.search(r"(?m)^\s+tags:.*\b(?:intrusive|dos|fuzz|bruteforce)\b", text):
                no = "not run by itself"
            else:
                try:
                    one = probes(yaml.load(LOOKS.sub(r"curl\1", text), LOAD))
                    out += one
                    if LOOKS.search(text):
                        out += [p for p in probes(yaml.load(LOOKS.sub(r"wget\1", text), LOAD)) if p not in one]
                except Not as e:
                    no = str(e)
                except (yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError) as e:
                    no = type(e).__name__
            if no:
                why[no] += 1
                for c in re.findall(r"CVE-\d{4}-\d+", os.path.basename(f)):
                    left[c] = kind(no, "interactsh" in text)
    with open(rest, "w") as f:
        json.dump(left, f, indent=0, sort_keys=True)
    with gzip.GzipFile(dst, "wb", 9, mtime=0) as f:
        f.write(json.dumps(out, separators=(",", ":"), sort_keys=True).encode())
    print("probes", len(out), "of them with POST", sum(bool(p.get("post")) for p in out), "bytes", os.path.getsize(dst))
    print("left out", why.most_common(30))


if __name__ == "__main__":
    main(*sys.argv[1:])
