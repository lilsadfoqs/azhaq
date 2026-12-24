#!/usr/bin/env python3
"""gen.py TEMPLATES TECHNOLOGIES RECOG OUT: writes prints.json.gz, what tells a
product by its answers, from nuclei-templates (http/technologies and
http/exposed-panels), what stands open, from the same (http/exposures and
http/misconfiguration), and the technology list of wappalyzergo, both MIT, and
the fingerprints of Recog, BSD-2-Clause.

Kept are the templates that ask plain addresses and look at one answer.
"""
import collections
import glob
import gzip
import itertools
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

import yaml

LOAD = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
FUNCS = {"contains", "contains_all", "contains_any", "tolower", "to_lower", "toupper", "to_upper", "regex", "mmh3", "base64_py", "md5", "len", "status_code", "body", "header", "all_headers", "content_type", "server", "title", "true", "false", "response", "location", "set_cookie", "base64", "trim_space"}


def expr_ok(e):
    bare = re.sub(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'", '""', e)
    return "{{" not in e and not set(re.findall(r"[A-Za-z_]\w*", bare)) - FUNCS


def tidy(name):
    """The product a template is about: "Detect Kong" is Kong."""
    name = re.sub(r"^Detect(?:ed)? (?:websites using )?", "", name)
    return re.sub(r"(?: Instance)? (?:Detect(?:or|ion)?(?: Template| via .*)?|Exposed(?: REST API documentation)?|Login Page and version|Test Page|Panel Page)$", "", name) or name


HOST = {"{{FQDN}}", "{{RDN}}", "{{DN}}", "{{SD}}", "{{Hostname}}"}
MANY = 100  # a longer list is one of names for copies: a choice


def spread(r):
    """The addresses of a request that lists parts of them apart, whole."""
    lists = r.get("payloads") or {}
    if not isinstance(lists, dict) or not all(isinstance(v, list) for v in lists.values()):
        return None
    out = []
    for p in r.get("path") or []:
        used = [k for k in lists if "{{%s}}" % k in p]
        for vs in itertools.product(*(lists[k] for k in used)):
            q = p
            for k, v in zip(used, vs):
                q = q.replace("{{%s}}" % k, str(v))
            out.append(q.replace("{{date_time('%Y')}}", "{{year}}"))
    return list(dict.fromkeys(out))


def one(f):
    with open(f, encoding="utf-8", errors="replace") as h:
        d = yaml.load(h, LOAD)
    info, out = d.get("info") or {}, []
    if any(d.get(k) for k in ("flow", "headless", "code", "javascript", "workflows", "variables")) or len(d.get("http") or []) != 1:
        return []
    r = d["http"][0]
    if r.get("payloads"):
        r = {**r, "path": spread(r) or []}
        if len(r["path"]) > MANY:
            return []
    if r.get("raw") or r.get("fuzzing") or r.get("body") or r.get("method", "GET") != "GET" or r.get("req-condition"):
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
    name = tidy(name)
    p = {"id": d["id"], "name": name or str(info.get("name")), "get": paths, "m": ms}
    if meta.get("product"):
        p["product"] = str(meta["product"])
    if r.get("matchers-condition") == "and":
        p["and"] = True
    if ex:
        p["x"] = ex
    return [p]


KINDS = {"ssh_banners": "ssh", "ftp_banners": "ftp", "smtp_banners": "smtp", "pop_banners": "pop3", "imap_banners": "imap", "nntp_banners": "nntp",
         "mysql_banners": "mysql", "dns_versionbind": "dns", "smb_native_lm": "smb", "telnet_banners": "telnet", "rtsp_servers": "rtsp",
         "http_servers": "server", "http_wwwauth": "www-authenticate", "http_cookies": "set-cookie", "http_xpoweredby": "x-powered-by",
         "html_title": "title", "favicons": "icon"}


def recog(where):
    out = {}
    for name, kind in KINDS.items():
        rows = []
        for x in ET.parse(os.path.join(where, "xml", name + ".xml")).getroot().iter("fingerprint"):
            p = {q.get("name"): (int(q.get("pos") or 0), q.get("value") or "") for q in x.findall("param")}
            row = {"re": x.get("pattern")}
            flags = x.get("flags") or ""
            if "ICASE" in flags or "IGNORECASE" in flags:
                row["i"] = True
            if "DOT_NEWLINE" in flags or "MULTILINE" in flags:
                row["s"] = True
            tells = []
            for a in ("service", "service.component"):
                if a + ".product" in p:
                    pos, value = p[a + ".product"]
                    maker = p.get(a + ".vendor", (0, ""))[1]
                    if re.fullmatch(r"(?i)(web|http|https|ftp|ssh|smtp|mail|telnet|pop3?|imap4?|dns|sql)[a-z ]{0,8}", value):
                        if not maker:
                            continue  # what it speaks, not what it is
                        value = maker + " " + value
                    vpos, version = p.get(a + ".version", (0, ""))
                    tells.append([value, pos, version, vpos])
            if not tells and "hw.product" in p:
                pos, value = p["hw.product"]
                tells.append([((p.get("hw.vendor") or (0, ""))[1] + " " + value).strip() if not pos else "", pos, "", 0])
            if tells:
                rows.append({**row, "t": tells})
        out[kind] = rows
    return out


def maker(cpe):
    """vendor:product of an identifier in either of its spellings."""
    p = re.split(r"(?<!\\):", cpe or "")
    p = p[2:] if p[1:2] == ["2.3"] else p[1:]
    return (p[1] + ":" + p[2]).lower() if len(p) > 2 and p[0] in ("a", "/a") and p[2] not in ("", "*") else None


def cpes(templates, apps, fingers):
    """The identifiers each product name goes by."""
    out = collections.defaultdict(set)
    for k, v in apps.items():
        out[k.lower()].add(maker(v.get("cpe")))
    for f in glob.glob(os.path.join(fingers, "xml", "*.xml")):
        for x in ET.parse(f).getroot().iter("fingerprint"):
            p = {q.get("name"): q.get("value") or "" for q in x.findall("param")}
            for a in ("service", "service.component"):
                out[p.get(a + ".product", "").lower()].add(maker(p.get(a + ".cpe23")))
    for d in ("http/technologies", "http/exposed-panels"):
        for f in glob.glob(os.path.join(templates, d, "**", "*.yaml"), recursive=True):
            with open(f, encoding="utf-8", errors="replace") as h:
                i = (yaml.load(h, LOAD) or {}).get("info") or {}
            m, c = i.get("metadata") or {}, maker((i.get("classification") or {}).get("cpe"))
            if not c and m.get("vendor") and m.get("product"):
                c = ("%s:%s" % (m["vendor"], m["product"])).lower()
            for p in one(f):
                out[p["name"].lower()].add(c)
    return {k: sorted(v - {None}) for k, v in out.items() if k and v - {None}}


def main(templates, tech, fingers, out):
    prints, n = [], collections.Counter()
    for d in ("http/technologies", "http/exposed-panels"):
        for f in sorted(glob.glob(os.path.join(templates, d, "**", "*.yaml"), recursive=True)):
            n["read"] += 1
            try:
                prints += one(f)
            except (yaml.YAMLError, KeyError, TypeError) as e:
                n[type(e).__name__] += 1
    opens, copies = [], []
    for d in ("http/exposures", "http/misconfiguration"):
        for f in sorted(glob.glob(os.path.join(templates, d, "**", "*.yaml"), recursive=True)):
            try:
                with open(f, encoding="utf-8", errors="replace") as h:
                    doc = yaml.load(h, LOAD)
                info = doc.get("info") or {}
                r = (doc.get("http") or [{}])[0]
                if d.endswith("exposures") and r.get("payloads") and not r.get("raw") and not one(f):
                    names = [re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}/?", "", p) for p in spread(r) or []]
                    copies += [p for p in names if p and not set(re.findall(r"\{\{.*?\}\}", p)) - HOST - {"{{year}}"}]
                sev = info.get("severity") or "unknown"
                # A header that is missing is no place that stands open.
                if d.endswith("exposures") or sev not in ("info", "unknown"):
                    opens += [{**p, "name": str(info.get("name")), "sev": sev} for p in one(f)]
            except (yaml.YAMLError, KeyError, TypeError, AttributeError) as e:
                n[type(e).__name__] += 1
    with open(tech) as f:
        apps = json.load(f)["apps"]
    techs = {k: {x: v[x] for x in ("headers", "cookies", "html", "scripts", "scriptSrc", "meta", "implies") if v.get(x)} for k, v in apps.items()}
    techs = {k: v for k, v in techs.items() if v}
    with gzip.GzipFile(out, "wb", 9, mtime=0) as f:
        f.write(json.dumps({"templates": prints, "opens": opens, "copies": list(dict.fromkeys(copies)), "techs": techs, "recog": recog(fingers), "cpes": cpes(templates, apps, fingers)}, separators=(",", ":"), sort_keys=True).encode())
    print(dict(n), "templates kept", len(prints), "of what stands open", len(opens), "names of copies", len(copies), "technologies", len(techs), "bytes", os.path.getsize(out))
    print("names", [p["name"] for p in prints[::97]])


if __name__ == "__main__":
    main(*sys.argv[1:])
