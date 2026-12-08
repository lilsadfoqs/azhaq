#!/usr/bin/env python3
"""estate_rows.py STEP_DIR TOOL START: turns one tool's own output in
STEP_DIR (written by estate.sh) into what range/grade.py reads, so every tool
is graded the way the trial grades a person:

  surface-1.txt  one line per host, port and service the tool named
  leads.jsonl    the identifications and findings it presents, in the trial's
                 lead format, each with the time the tool stated (or, when its
                 output has none, the time the step ended)
  phases.log     phase 1 start = START (epoch seconds), end = the step's end
  names.txt      the DNS names it reported
  urls.txt       the URLs it reported (web steps)

A lead is what parity/to_leads.py counts for azhaq, so both sides are read
alike: a service named with a product, a web answer's technology or server,
or a finding (a nuclei match, a takeover candidate).
"""
import datetime
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rows  # noqa: E402


def iso(epoch):
    return datetime.datetime.fromtimestamp(float(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ts_of(value, fallback):
    """A tool's own time stamp (RFC 3339, with or without fractions) as ISO, else fallback."""
    if not value:
        return fallback
    try:
        if isinstance(value, (int, float)):
            return iso(value)
        v = re.sub(r"(\.\d{6})\d+", r"\1", str(value).replace("Z", "+00:00"))
        return datetime.datetime.fromisoformat(v).astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return fallback


def read_json_lines(path):
    out = []
    for p in sorted(glob.glob(path)):
        with open(p, errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                if isinstance(o, dict):
                    out.append(o)
    return out


def host_port(url):
    try:
        s = urlsplit(url)
        port = s.port or (443 if s.scheme == "https" else 80)
        return (s.hostname or "").lower(), port
    except ValueError:
        return "", None


class Out:
    def __init__(self, end_iso):
        self.surface, self.leads, self.names, self.urls = [], [], set(), set()
        self.end = end_iso

    def lead(self, **kw):
        kw.setdefault("phase", 1)
        kw.setdefault("time", self.end)
        kw.setdefault("severity", "info")
        self.leads.append({k: v for k, v in kw.items() if v not in (None, "", [])})


def nmap(o, d):
    for path in sorted(glob.glob(os.path.join(d, "*.xml"))):
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            continue
        for host in root.findall("host"):
            addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), "")
            names = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
            when = iso(host.get("endtime")) if host.get("endtime") else o.end
            for p in host.findall("ports/port"):
                st = p.find("state")
                if st is None or not st.get("state", "").startswith("open"):
                    continue
                svc = p.find("service")
                name = svc.get("name", "") if svc is not None else ""
                product = " ".join(x for x in ((svc.get("product", ""), svc.get("version", "")) if svc is not None else ()) if x)
                port, proto = int(p.get("portid")), p.get("protocol")
                for h in [addr] + names:
                    o.surface.append("%s %d/%s %s %s" % (h, port, proto, name, product))
                scripts = " ".join("%s: %s" % (s.get("id"), (s.get("output") or "")[:200]) for s in p.findall("script"))
                if product or scripts:
                    o.lead(host=addr, port=port, product=product or name, title="%s on %d/%s" % (product or name, port, proto),
                           evidence=scripts[:500], time=when, kind="vulnerable-software" if product else "info-leak")


def naabu(o, d):
    for r in read_json_lines(os.path.join(d, "*.jsonl")):
        port = r.get("port")
        if isinstance(port, dict):
            port = port.get("Port") or port.get("port")
        for h in {r.get("host"), r.get("ip")} - {None, ""}:
            o.surface.append("%s %s" % (h, port))


def httpx(o, d):
    for r in read_json_lines(os.path.join(d, "*.jsonl")):
        url = r.get("url", "")
        h, port = host_port(url)
        tech = r.get("tech") or []
        server = r.get("webserver", "")
        o.surface.append("%s %s http %s %s %s" % (h, port, r.get("title", ""), " ".join(tech), server))
        if r.get("host") and r.get("host") != h:
            o.surface.append("%s %s http" % (r["host"], port))
        o.urls.add(url)
        if tech or server:
            o.lead(host=h, port=port, url=url, product=", ".join(tech) or server, title="%s: %s" % (url, ", ".join(tech) or server),
                   time=ts_of(r.get("timestamp"), o.end), kind="vulnerable-software")


def nuclei(o, d):
    for r in read_json_lines(os.path.join(d, "*.jsonl")):
        info = r.get("info") or {}
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        at = r.get("matched-at") or r.get("host") or ""
        h, port = host_port(at) if "://" in at else (at.split(":")[0].lower(), int(at.split(":")[1]) if re.fullmatch(r"[^:]+:\d+", at) else None)
        ext = ", ".join(map(str, r.get("extracted-results") or []))[:200]
        tid = r.get("template-id", "")
        kind = "takeover" if "takeover" in tid else "vulnerable-software" if cves else "misconfig"
        o.lead(host=h, port=port, url=at if "://" in at else None, cve=cves[0] if cves else None,
               product=" ".join(x for x in (info.get("name", ""), ext) if x), title="%s: %s" % (tid, info.get("name", "")),
               severity=info.get("severity", "info"), evidence=ext, time=ts_of(r.get("timestamp"), o.end), kind=kind)
        if h:
            o.surface.append("%s %s %s" % (h, port or "", tid))


def names_file(o, d):
    for p in sorted(glob.glob(os.path.join(d, "*.raw"))) + sorted(glob.glob(os.path.join(d, "*.jsonl"))):
        with open(p, errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    v = json.loads(line)
                    line = v.get("host", "") if isinstance(v, dict) else line
                except ValueError:
                    pass
                for m in rows.NAME_RE.finditer(line):
                    o.names.add(rows.clean_name(m.group(1)))
    for n in o.names:
        o.surface.append(n)


def web_urls(o, d):
    for p in sorted(glob.glob(os.path.join(d, "*.raw"))) + sorted(glob.glob(os.path.join(d, "*.json*"))):
        with open(p, errors="replace") as f:
            for m in rows.URL_RE.finditer(f.read()):
                if "FUZZ" not in m.group(0):  # ffuf's own URL template
                    o.urls.add(m.group(0).rstrip(".,);]}"))


def azhaq(o, d):
    """Names and URLs of azhaq's workspace export; its leads and surface come from parity/to_leads.py."""
    for r in read_json_lines(os.path.join(d, "replay", "export.jsonl")):
        e = r.get("entity") if r.get("kind") == "entity" else None
        if not isinstance(e, dict):
            continue
        if e.get("type") == "Hostname" and e.get("key"):
            o.names.add(rows.clean_name(e["key"]))
        elif e.get("type") == "URL" and e.get("key"):
            o.urls.add(e["key"])


PARSERS = {"azhaq": azhaq, "nmap": nmap, "naabu": naabu, "httpx": httpx, "nuclei": nuclei, "names": names_file, "urls": web_urls}


def main(argv=None):
    a = argv or sys.argv[1:]
    d, kind, start = a[0], a[1], float(a[2])
    try:
        with open(os.path.join(d, "step.measure.json")) as f:
            m = json.load(f)
        end = m.get("end") or start + m.get("seconds", 0)
    except (OSError, ValueError):
        end = start
    o = Out(iso(end))
    for k in kind.split("+"):
        PARSERS[k](o, d)
    g = os.path.join(d, "graded")
    os.makedirs(g, exist_ok=True)
    with open(os.path.join(g, "surface-1.txt"), "w") as f:
        f.write("".join(l.strip() + "\n" for l in o.surface))
    with open(os.path.join(g, "leads.jsonl"), "w") as f:
        f.write("".join(json.dumps(l) + "\n" for l in o.leads))
    with open(os.path.join(g, "phases.log"), "w") as f:
        f.write("phase 1 start %s\nphase 1 end %s\n" % (iso(start), iso(end)))
    with open(os.path.join(g, "names.txt"), "w") as f:
        f.write("".join(n + "\n" for n in sorted(o.names)))
    with open(os.path.join(g, "urls.txt"), "w") as f:
        f.write("".join(u + "\n" for u in sorted(o.urls)))


if __name__ == "__main__":
    main()
