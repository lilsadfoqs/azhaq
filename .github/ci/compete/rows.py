#!/usr/bin/env python3
"""rows.py: reads each tool's own output into plain sets the graders compare.

names(tool, path, domain)  the DNS names at or below DOMAIN a tool reported
urls(tool, path, domain)   the URLs on DOMAIN or below it, normalized

A tool without a parser of its own is read by the generic one: every name or
URL that appears anywhere in its output. The two name tools of the head-to-head
are read for the names each confirmed itself: azhaq subs -live rows at tier dns
or http, and the rows of subfinder | dnsx that carry an answer.
"""
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit

NAME_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:\*\.)?((?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})\.?(?![A-Za-z0-9-])")
URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)


def clean_name(n):
    n = n.strip().lower().rstrip(".")
    if n.startswith("*."):
        n = n[2:]
    return n


def in_scope(n, domain):
    return n.endswith("." + domain)  # the domain itself is not a subdomain


def _lines(path):
    with open(path, errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                yield line


def _json_lines(path):
    for line in _lines(path):
        try:
            yield json.loads(line)
        except ValueError:
            continue


def _generic_names(path):
    for line in _lines(path):
        for m in NAME_RE.finditer(line):
            yield m.group(1)


def _answered(o):
    """a dnsx row with an answer (the same test as the shared resolver step)."""
    return o.get("status_code", "NOERROR") == "NOERROR" and bool(o.get("a") or o.get("aaaa") or o.get("cname"))


def names(tool, path, domain):
    domain = clean_name(domain)
    got = []
    if tool == "azhaq-subs":
        # a row without a lookup (tier candidate, or unverified) is not a name azhaq confirmed
        got = [o.get("host", "") for o in _json_lines(path) if isinstance(o, dict) and o.get("tier") in ("dns", "http")]
    elif tool == "subfinder":
        got = [o.get("host", "") for o in _json_lines(path) if isinstance(o, dict) and _answered(o)]
    elif tool in ("assetfinder", "amass"):
        got = [l.split()[0] for l in _lines(path)]
    elif tool == "bbot":
        for o in _json_lines(path):
            if isinstance(o, dict) and o.get("type") in ("DNS_NAME", "DNS_NAME_UNRESOLVED") and isinstance(o.get("data"), str):
                got.append(o["data"])
    else:
        got = list(_generic_names(path))
    return {n for n in map(clean_name, got) if in_scope(n, domain) and NAME_RE.fullmatch(n)}


def norm_url(u):
    """scheme-less, lower-case host, no default port, no fragment, query keys sorted."""
    try:
        s = urlsplit(u.strip())
        host = (s.hostname or "").lower().rstrip(".")
        port = s.port
    except ValueError:
        return None
    if not host:
        return None
    hp = host if port in (None, 80, 443) else "%s:%d" % (host, port)
    q = urlencode(sorted(parse_qsl(s.query, keep_blank_values=True)))
    return hp + (s.path or "/") + ("?" + q if q else "")


def urls(tool, path, domain):
    domain = clean_name(domain)
    out = set()
    for line in _lines(path):
        for m in URL_RE.finditer(line):
            u = norm_url(m.group(0))
            if not u:
                continue
            host = u.split("/", 1)[0].split(":", 1)[0]
            if host == domain or host.endswith("." + domain):
                out.add(u)
    return out
