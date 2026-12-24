#!/usr/bin/env python3
"""gen.py TEMPLATES TECHNOLOGIES OUT: writes prints.json.gz, what tells a
product by its answers, from nuclei-templates (http/technologies and
http/exposed-panels) and the technology list of wappalyzergo, both MIT.

Kept are the templates that ask plain addresses and look at one answer.
"""
import collections
import glob
import gzip
import json
import os
import re
import sys

import yaml

LOAD = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
FUNCS = {"contains", "contains_all", "contains_any", "tolower", "to_lower", "toupper", "to_upper", "regex", "mmh3", "base64_py", "md5", "len", "status_code", "body", "header", "all_headers", "content_type", "server", "title", "true", "false", "response", "location", "set_cookie", "base64", "trim_space"}


def expr_ok(e):
    bare = re.sub(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'", '""', e)
    return "{{" not in e and not set(re.findall(r"[A-Za-z_]\w*", bare)) - FUNCS


def one(f):
    with open(f, encoding="utf-8", errors="replace") as h:
        d = yaml.load(h, LOAD)
    info, out = d.get("info") or {}, []
    if any(d.get(k) for k in ("flow", "headless", "code", "javascript", "workflows", "variables")) or len(d.get("http") or []) != 1:
        return []
    r = d["http"][0]
    if r.get("raw") or r.get("payloads") or r.get("fuzzing") or r.get("body") or r.get("method", "GET") != "GET" or r.get("req-condition"):
        return []
    paths = []
    for p in r.get("path") or []:
        m = re.fullmatch(r"\{\{(?:BaseURL|RootURL)\}\}(/?[^{}]*)", p)
        if m:
            paths.append(m[1] if m[1].startswith("/") else "/" + m[1])
        elif re.fullmatch(r"\{\{(?:BaseURL|RootURL)\}\}/\{\{.*\}\}", p):
            paths.append("*")  # a name that is not there
    if not paths:
        return []
    ms = []
    for m in r.get("matchers") or []:
        t = m.get("type")
        v = {"word": m.get("words"), "regex": m.get("regex"), "status": m.get("status"), "dsl": m.get("dsl")}.get(t)
        if not v or m.get("encoding") or m.get("internal"):
            return []
        if t == "dsl":
            v = [e for e in v if expr_ok(e)]
            if not v or len(v) != len(m["dsl"]) and m.get("condition") == "and":
                return []
        if t == "word" and any("{{" in w for w in v):
            return []
        x = {"t": t, "v": v}
        if m.get("condition") == "and":
            x["and"] = True
        if m.get("negative"):
            x["not"] = True
        if m.get("case-insensitive"):
            x["i"] = True
        if m.get("part", "body") != "body" and t != "dsl":
            x["p"] = m["part"]
        if m.get("name"):
            x["n"] = str(m["name"])
        ms.append(x)
    if not ms:
        return []
    ex = [{"re": e["regex"], "g": e.get("group", 0), **({"p": e["part"]} if e.get("part", "body") != "body" else {})}
          for e in r.get("extractors") or [] if e.get("type") == "regex" and not e.get("internal")]
    meta = info.get("metadata") or {}
    name = re.sub(r"(?i)[\s:-]*(?:-|\b)\s*(?:technology|web server|server|service|api|admin|administration|login|sign ?in|web|management|console|dashboard|default|installation|install)*\s*(?:page|panel|interface|portal|console)?\s*[-–]?\s*(?:detect(?:ion|ed|or)?|panel|exposed|exposure|finder|fingerprint)s?\s*$", "", str(info.get("name") or "")).strip(" -–")
    p = {"id": d["id"], "name": name or str(info.get("name")), "get": paths, "m": ms}
    if meta.get("product"):
        p["product"] = str(meta["product"])
    if r.get("matchers-condition") == "and":
        p["and"] = True
    if ex:
        p["x"] = ex
    return [p]


def main(templates, tech, out):
    prints, n = [], collections.Counter()
    for d in ("http/technologies", "http/exposed-panels"):
        for f in sorted(glob.glob(os.path.join(templates, d, "**", "*.yaml"), recursive=True)):
            n["read"] += 1
            try:
                prints += one(f)
            except (yaml.YAMLError, KeyError, TypeError) as e:
                n[type(e).__name__] += 1
    with open(tech) as f:
        apps = json.load(f)["apps"]
    techs = {k: {x: v[x] for x in ("headers", "cookies", "html", "scripts", "scriptSrc", "meta") if v.get(x)} for k, v in apps.items()}
    techs = {k: v for k, v in techs.items() if v}
    with gzip.GzipFile(out, "wb", 9, mtime=0) as f:
        f.write(json.dumps({"templates": prints, "techs": techs}, separators=(",", ":"), sort_keys=True).encode())
    print(dict(n), "templates kept", len(prints), "technologies", len(techs), "bytes", os.path.getsize(out))
    print("names", [p["name"] for p in prints[::97]])


main(*sys.argv[1:])
