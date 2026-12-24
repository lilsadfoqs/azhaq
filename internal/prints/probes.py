#!/usr/bin/env python3
"""probes.py TEMPLATES OUT: writes probes.json.gz, the requests that show a
known hole and what the answer has to hold, from nuclei-templates (MIT):
http/cves, http/cnvd, http/vulnerabilities and http/default-logins.

Left out are the templates that nuclei does not run by itself (intrusive, dos,
fuzz, bruteforce), and those that need a server of their own that is called
back, a browser, a measured delay or a broken request.
"""
import ast
import base64
import collections
import glob
import gzip
import hashlib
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
LATER = {"BaseURL", "RootURL", "Hostname", "Host", "Port", "Scheme", "Path"}  # known when it is asked
MORE = FUNCS | {"compare_versions", "starts_with", "startswith", "ends_with", "to_number", "to_string", "concat", "base64_decode", "hex_encode", "hex_decode", "trim", "replace", "sha1", "sha256"}
PARTS = {"body", "header", "all_headers", "response", "all", "status_code", "content_type", "location", "server", "set_cookie", "title", "content_length", "x_powered_by"}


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
        if f == "rand_base":
            return self.some(a[0], s[1] if len(s) > 1 and s[1] else string.ascii_letters + string.digits)
        if f in ("rand_text_alpha", "rand_char"):
            return self.some(a[0] if a else 1)
        if f in ("rand_text_alphanumeric", "rand_text_numeric"):
            return self.some(a[0], string.digits if f.endswith("numeric") and "alpha" not in f else string.ascii_lowercase + string.digits)
        if f == "rand_int":
            return self.r.randint(int(a[0]) if a else 1, int(a[1]) if len(a) > 1 else 99999)
        one = {"to_lower": str.lower, "tolower": str.lower, "to_upper": str.upper, "toupper": str.upper, "to_string": str, "reverse": lambda x: x[::-1], "trim_space": str.strip,
               "base64": lambda x: base64.b64encode(x.encode()).decode(), "url_encode": lambda x: urllib.parse.quote(x, safe=""), "url_decode": urllib.parse.unquote,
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
            if x in LATER or x in self.told:
                if not later:
                    raise Not("known later")
                return "{{" + x + "}}"
            try:
                e = ast.parse(x, mode="eval").body
                if not any(isinstance(n, ast.Name) for n in ast.walk(e)):
                    return m[0]  # {{7*7}} is for the target to work out
                return str(self.work(e))
            except (SyntaxError, ValueError, TypeError, IndexError) as e:
                raise Not("expression") from e
        return re.sub(r"\{\{((?:(?!\{\{).)*?)\}\}", one, str(s))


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
        if k == "Host" and v not in ("{{Hostname}}", "{{Host}}", "{{Host}}:{{Port}}"):
            raise Not("other host")
        if k not in ("Host", "Content-Length", "Connection", "User-Agent", "Accept-Encoding", "Accept", "Accept-Language"):
            head[w.fill(k)] = w.fill(v)
        i += 1
    path = re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}", "", m[2])
    return {"m": m[1], "p": w.fill(path), **({"h": head} if head else {}), **({"b": w.fill("\n".join(lines[i + 1:]).rstrip("\n"))} if any(x.strip() for x in lines[i + 1:]) else {})}


def requests(h, w):
    if any(h.get(k) for k in ("payloads", "fuzzing", "unsafe", "race", "pipeline", "attack", "threads", "digest-username", "self-contained", "signature")):
        raise Not("kind of request")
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
        if any(k == "Host" for k in head):
            raise Not("other host")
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
            elif t not in MORE and t not in w.told and re.sub(r"_\d+$", "", t) not in PARTS:
                raise Not("dsl " + t)
            out.append(t)
        else:
            if re.search(r"=~|[+*/%]", t):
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
        x = {"t": t, "v": [dsl(e, w) for e in v] if t == "dsl" else v if t == "status" else [w.fill(e, later=False) for e in v]}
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


def probe(d):
    flow, blocks = re.sub(r"\s+", "", d.get("flow") or ""), d.get("http") or []
    if any(d.get(k) for k in ("headless", "code", "javascript", "workflows", "tcp", "network", "dns", "ssl")) or not blocks:
        raise Not("other protocol")
    if flow and flow != "&&".join("http(%d)" % (i + 1) for i in range(len(blocks))):
        raise Not("flow")
    w, out = Words(d), []
    for h in blocks:
        ms, seq = matchers(h, w)
        b = {"r": requests(h, w), "m": ms}
        if seq:
            b["seq"] = True
        if h.get("matchers-condition") == "and":
            b["and"] = True
        if h.get("redirects") or h.get("host-redirects"):
            b["go"] = min(int(h.get("max-redirects") or 3), 5)
        for e in h.get("extractors") or []:
            if not e.get("name"):
                continue
            if e.get("type") != "regex":
                if e.get("internal"):
                    raise Not("extractor")
                continue
            b.setdefault("x", []).append({"n": e["name"], "re": [w.fill(x, later=False) for x in e["regex"]], "g": e.get("group", 0), **({"p": e["part"]} if e.get("part", "body") != "body" else {})})
        if not ms and not flow and not (b.get("x") and h is not blocks[-1]):
            raise Not("no matcher")
        out.append(b)
    if not out[-1]["m"]:
        raise Not("no matcher")
    info = d.get("info") or {}
    cl = info.get("classification") or {}
    cve = cl.get("cve-id") or []
    cve = sorted({c.upper() for c in ([cve] if isinstance(cve, str) else cve) + [d["id"]] if re.fullmatch(r"(?i)CVE-\d{4}-\d+", c or "")})
    cpe = re.match(r"cpe:2\.3:[aoh]:([^:]+):([^:]+)", str(cl.get("cpe") or ""))
    p = {"id": d["id"], "name": str(info.get("name") or d["id"]), "sev": info.get("severity") or "unknown", "b": out}
    if cve:
        p["cve"] = cve
    if cpe:
        p["cpe"] = cpe[1] + ":" + cpe[2]
    if flow or len(blocks) > 1 and any(b.get("x") for b in out[:-1]):
        p["all"] = True
    if any(r["m"] not in ("GET", "HEAD", "OPTIONS") for b in out for r in b["r"]):
        p["post"] = True
    return p


def main(templates, dst):
    out, why = [], collections.Counter()
    for k in ("cves", "cnvd", "vulnerabilities", "default-logins"):
        for f in sorted(glob.glob(os.path.join(templates, "http", k, "**", "*.yaml"), recursive=True)):
            with open(f, encoding="utf-8", errors="replace") as h:
                text = h.read()
            if re.search(r"(?m)^\s+tags:.*\b(?:intrusive|dos|fuzz|bruteforce)\b", text):
                why["not run by itself"] += 1
            elif "interactsh" in text or "{{oast" in text:
                why["is called back"] += 1
            elif re.search(r"\bduration\b", text):
                why["a delay"] += 1
            else:
                try:
                    out.append(probe(yaml.load(text, LOAD)))
                except Not as e:
                    why[str(e)] += 1
                except (yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError) as e:
                    why[type(e).__name__] += 1
    with gzip.GzipFile(dst, "wb", 9, mtime=0) as f:
        f.write(json.dumps(out, separators=(",", ":"), sort_keys=True).encode())
    print("probes", len(out), "of them with POST", sum(bool(p.get("post")) for p in out), "bytes", os.path.getsize(dst))
    print("left out", why.most_common(30))


if __name__ == "__main__":
    main(*sys.argv[1:])
