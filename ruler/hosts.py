#!/usr/bin/env python3
"""hosts.py: the ruler for machines, open ports, products and versions.

  hosts.py make CATALOG          writes hosts.json from the old catalog (done once)
  hosts.py up GROUP DIR TRUTH    starts the machines of GROUP in 10.77.0.0/24 and writes down what is there
  hosts.py open GROUP            exit 0 when what is missed in GROUP may be read
  hosts.py panel OUT TRUTH PANEL what each tool said (OUT/<tool>/) -> PANEL
  hosts.py count PANEL FACTS TRUTH [NAME]   the counts of azhaq against the others

What is there does not come from any tool: the open ports are read from inside
each machine, the product and its version are those the machine was built with.
Another version (of a web server, a language) counts when the bytes the port
sends hold it. Groups 0 to 7 are the check set: counts only.
"""
import collections
import glob
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import alive  # noqa: E402

SIZE, NET = 8, "10.77.0"  # machines a group: a choice
VERSION = re.compile(r"\d+(?:\.\d+)+(?:[-_.]?(?:p|rc|beta|alpha|b|m|r|sp)\.?\d+|[a-z](?![a-z]))?", re.I)


def is_open(group):
    return group >= 8


def make(catalog):
    with open(catalog) as f:
        c = json.load(f)
    out = [{"id": e["id"], "path": e["path"], "product": e["product"], "family": e["family"], "version": e["version"],
            "main": next((p["service"] for p in e["ports"] if p["primary"]), None), "ready": max(p["container_port"] for p in e["ports"] if p["primary"]) if any(p["primary"] for p in e["ports"]) else None,
            "wait": e["ready_s"]} for e in c["entries"] if e["smoke"].get("ok")]
    out.sort(key=lambda a: hashlib.sha256(("hosts:" + a["id"]).encode()).hexdigest())
    with open(os.path.join(HERE, "hosts.json"), "w") as f:
        json.dump({"commit": c["vulhub"]["commit"], "machines": out}, f, indent=0)
    print(len(out), "machines", (len(out) + SIZE - 1) // SIZE, "groups")


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, **kw).stdout


def listening(pid):
    """Ports open to others, as the kernel of the machine lists them."""
    got = set()
    for f, local in (("tcp", ("0100007F", "0B00007F")), ("tcp6", ("0" * 24 + "01000000", "0000000000000000FFFF00000100007F", "0000000000000000FFFF00000B00007F"))):
        for line in sh("sudo", "cat", "/proc/%s/net/%s" % (pid, f)).splitlines()[1:]:
            p = line.split()
            addr, port = p[1].split(":")
            if p[3] == "0A" and addr not in local:
                got.add(int(port, 16))
    return sorted(got)


def up(group, where, truth):
    with open(os.path.join(HERE, "hosts.json")) as f:
        doc = json.load(f)
    mine = doc["machines"][group * SIZE:(group + 1) * SIZE]
    sh("git", "init", "-q", where)
    sh("git", "-C", where, "remote", "add", "origin", "https://github.com/vulhub/vulhub.git")
    sh("git", "-C", where, "sparse-checkout", "set", *[m["path"] for m in mine])
    sh("git", "-C", where, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", doc["commit"])
    sh("git", "-C", where, "checkout", "-q", "FETCH_HEAD")
    sh("docker", "network", "create", "--subnet", NET + ".0/24", "range")
    there, at = {}, 10
    for i, m in enumerate(mine):
        d, project = os.path.join(where, m["path"]), "m%d" % i
        # Ports are reached at the machine itself, so none is taken on the host.
        conf = json.loads(sh("docker", "compose", "config", "--format", "json", cwd=d))
        with open(os.path.join(d, "none.yml"), "w") as f:
            f.write("services:\n" + "".join("  %s:\n    ports: !reset []\n" % s for s in conf["services"]))
        base = next(n for n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml") if os.path.exists(os.path.join(d, n)))
        for turn in range(3):
            try:
                sh("docker", "compose", "-p", project, "-f", base, "-f", "none.yml", "up", "-d", cwd=d)
                break
            except subprocess.CalledProcessError:
                time.sleep(15)
        # By name, so that a machine has the same address every time.
        for service, c in sorted((sh("docker", "inspect", "-f", '{{index .Config.Labels "com.docker.compose.service"}}', c).strip(), c)
                                 for c in sh("docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + project).split()):
            ip, at = "%s.%d" % (NET, at), at + 1
            sh("docker", "network", "connect", "--ip", ip, "range", c)
            there[ip] = {"id": m["id"], "container": c, "main": service == m["main"], "ready": m["ready"]}
            if service == m["main"]:
                there[ip].update(product=m["product"], family=m["family"], version=m["version"], cve=m["cve"])
    # Ready when the main port is open and no machine has opened a new one for a while.
    last, since, end = None, time.time(), time.time() + 420
    while time.time() < end:
        for x in there.values():
            pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", x["container"]).strip()
            x["ports"] = listening(pid) if pid != "0" else []
        now = {ip: x["ports"] for ip, x in there.items()}
        if now != last:
            last, since = now, time.time()
        if time.time() - since > 45 and all(x["ready"] in x["ports"] for x in there.values() if x["main"]):
            break
        time.sleep(5)
    for ip in [ip for ip, x in there.items() if not x["ports"]]:
        print("a machine has no open port:", there[ip]["id"] if is_open(group) else "(check set)")
    with open(truth, "w") as f:
        json.dump(there, f)
    print("%d machines, %d open ports" % (len(there), sum(len(x["ports"]) for x in there.values())))


def said(ip, port):
    """Bytes a port sends to anyone who asks a few plain questions."""
    got = b""
    for tls in (False, True):
        for ask in (b"", b"GET / HTTP/1.0\r\n\r\n", b"GET /nothing-here-zq HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n", b"\r\n\r\n", b"HELP\r\n", b"*1\r\n$4\r\nINFO\r\n"):
            try:
                s = socket.create_connection((ip, port), 3)
                if tls:
                    c = ssl._create_unverified_context()
                    s = c.wrap_socket(s)
                s.settimeout(3)
                if ask:
                    s.sendall(ask)
                n = 0
                while n < 1 << 20:
                    b = s.recv(65536)
                    if not b:
                        break
                    got, n = got + b, n + len(b)
            except (OSError, ValueError):
                pass
            finally:
                try:
                    s.close()
                except (OSError, UnboundLocalError):
                    pass
    # Where the front page sends to, one step.
    try:
        c = http.client.HTTPConnection(ip, port, timeout=5)
        c.request("GET", "/")
        r = c.getresponse()
        to = r.getheader("Location") or ""
        r.read()
        c.close()
        if to:
            to = "/" + to.split("://")[-1].split("/", 1)[-1] if "://" in to else to
            c = http.client.HTTPConnection(ip, port, timeout=5)
            c.request("GET", to if to.startswith("/") else "/" + to)
            got += c.getresponse().read(1 << 20)
    except (OSError, http.client.HTTPException, ValueError):
        pass
    return got.decode("latin-1")


def words(s):
    return set(re.findall(r"[a-z]+", s.lower())) - {"apache", "server", "the", "http", "httpd", "for", "software", "project"}


def names(text, m):
    """The text names the product the machine was built with."""
    flat = re.sub(r"[^a-z0-9]", "", text.lower())
    return any(re.sub(r"[^a-z0-9]", "", x.lower()) in flat for x in (m["family"], m["product"])) or bool(words(m["product"])) and words(m["product"]) <= words(text)


def same_version(v, true):
    v, true = v.lower().lstrip("v"), true.lower().lstrip("v")
    return v == true or v.startswith(true) and not v[len(true)].isdigit()


def judge(j, truth, heard):
    """What a tool said: ports that are open, machines it named, versions that hold."""
    ports = {(ip, p) for ip, p in map(tuple, j["ports"]) if ip != NET + ".1"}  # .1 is where the tools run
    real = {(ip, p) for ip, x in truth.items() for p in x["ports"]}
    named = {ip for ip, p, t in j["said"] if ip in truth and truth[ip]["main"] and names(t, truth[ip])}
    versions, false = set(), 0
    for ip, p, t in j["said"]:
        if (ip, p) not in real:
            continue
        for v in VERSION.findall(t):
            if truth[ip]["main"] and same_version(v, truth[ip]["version"]):
                versions.add((ip, "built with"))
            elif re.search(r"(?<![\d.])" + re.escape(v) + r"(?![\d]|\.\d)", heard[ip + ":" + str(p)], re.I):
                versions.add((ip, p, v.lower()))
            else:
                false += 1
    return {"ports": ports & real, "ports_false": len(ports - real), "named": named, "versions": versions, "versions_false": false}


def parse(out):
    """Each tool: its open ports, and all it says about a port."""
    tools = {}
    for d in sorted(glob.glob(os.path.join(out, "*", ""))):
        name, ports, text = os.path.basename(d[:-1]), set(), []
        for f in glob.glob(d + "*.xml"):
            for h in ET.parse(f).getroot().iter("host"):
                ip = next(a.get("addr") for a in h.iter("address") if a.get("addrtype") == "ipv4")
                for p in h.iter("port"):
                    if p.find("state").get("state") == "open":
                        ports.add((ip, int(p.get("portid"))))
                        text += [(ip, int(p.get("portid")), " ".join(filter(None, (s.get("product"), s.get("version"), s.get("extrainfo"))))) for s in p.iter("service")]
                        text += [(ip, int(p.get("portid")), s.get("output") or "") for s in p.iter("script") if s.get("id") in ("http-title", "http-server-header", "http-generator")]
        for f in glob.glob(d + "*.jsonl"):
            with open(f) as h:
                for line in h:
                    try:
                        j = json.loads(line)
                    except ValueError:
                        continue
                    ip, port = j.get("ip") or j.get("host_ip") or j.get("host"), int(j.get("port") or 0)
                    if not ip or not port:
                        continue
                    ports.add((ip, port))
                    text += [(ip, port, str(x)) for x in j.get("tech") or []] + [(ip, port, str(j[k])) for k in ("webserver", "title") if j.get(k)]
                    if j.get("info"):
                        text.append((ip, port, " ".join([j["info"].get("name", ""), j.get("matcher-name") or ""] + [str(x) for x in j.get("extracted-results") or []])))
        with open(d + "took.json") as f:
            tools[name] = {"ports": sorted(ports), "said": sorted(set(text)), "seconds": json.load(f)["seconds"]}
    return tools


def listen_all(truth):
    return {"%s:%d" % (ip, p): said(ip, p) for ip, x in truth.items() for p in x["ports"]}


def panel(out, truth, dst):
    with open(truth) as f:
        truth = json.load(f)
    with open(dst, "w") as f:
        json.dump(parse(out), f)
    heard = listen_all(truth)
    for t, j in parse(out).items():
        r = judge(j, truth, heard)
        print("%-10s %4ds ports %3d of %3d (false %d) products named %d of %d versions %d (not confirmed %d)" % (
            t, j["seconds"], len(r["ports"]), sum(len(x["ports"]) for x in truth.values()), r["ports_false"], len(r["named"]), sum(x["main"] for x in truth.values()), len(r["versions"]), r["versions_false"]))


def within(v, w):
    """9.4.28 is said by whoever says 9.4.28.v20200408."""
    return v == w or len(v) == 3 == len(w) and v[:2] == w[:2] and w[2].startswith(v[2]) and not w[2][len(v[2])].isdigit()


def longest(vs):
    return {v for v in vs if not any(v != w and within(v, w) for w in vs)}


def how_missing(left, truth, heard, said):
    """Signs of what is missing that name nothing: the kind of port, what azhaq
    told of it, and where the version stands in what the port sends."""
    c = collections.Counter()
    for v in left["versions"]:
        ports = [v[1]] if len(v) == 3 else truth[v[0]]["ports"]
        ver = v[2] if len(v) == 3 else truth[v[0]]["version"].lower()
        told = [t for ip, p, t in said if ip == v[0] and p in ports]
        where = "not in what it sends"
        for p in ports:
            text = heard["%s:%s" % (v[0], p)]
            m = re.search(r"(?<![\d.])" + re.escape(ver) + r"(?![\d]|\.\d)", text, re.I)
            if m:
                line = text[text.rfind("\n", 0, m.start()) + 1:m.end()]
                h = re.match(r"([\w-]+): ", line)
                where = "http, " + ("header " + (h[1].lower() if h[1].lower() in ("server", "x-powered-by", "www-authenticate", "set-cookie") else "of its own") if h and len(line) < 400 else
                                    "comment" if text.rfind("<!--", 0, m.start()) > text.rfind("-->", 0, m.start()) else
                                    "address of a file" if re.search(r"(?:href|src)\s*=\s*[\"']?[^\"'<>]*$", text[max(0, m.start() - 300):m.start()]) else
                                    "meta" if re.search(r"<meta[^>]*$", text[max(0, m.start() - 300):m.start()]) else "text") if "HTTP/1" in text else "banner"
                break
        c["version%s: %s; azhaq told %s" % (" of the machine" if len(v) == 2 else "", where, "nothing there" if not told else "a product and a version" if any(VERSION.search(t) for t in told) else "a product only")] += 1
    for ip in left["named"]:
        told = [t for i, p, t in said if i == ip]
        c["product: %s; azhaq told %s" % ("http" if any("HTTP/1" in heard["%s:%s" % (ip, p)] for p in truth[ip]["ports"]) else "no http", "others there" if told else "nothing there")] += 1
    for ip, p in left["ports"]:
        text = heard.get("%s:%s" % (ip, p), "")
        c["port: %s, %s" % ("the main one" if truth[ip]["main"] and p == truth[ip]["ready"] else "another", "http" if "HTTP/1" in text else "sends something" if text else "silent")] += 1
    return dict(c)


def slow(facts):
    """What the five slowest web servers took, without saying which: seconds,
    requests, and the rules that took most."""
    with open(facts) as f:
        run = json.loads(f.readlines()[-1])
    out = []
    for w in (run.get("webs") or [])[:5]:
        r = sorted(((x.get("requests", 0), k, x.get("asked", 0), x.get("left", 0)) for k, x in (w.get("rules") or {}).items()), reverse=True)
        out.append([w["seconds"], sum(x[0] for x in r), ["%s: %d requests, %d left" % (k, n, left) for n, k, _, left in r[:3]]])
    return out


def count(src, facts, truth, name=""):
    with open(src) as f:
        tools = json.load(f)
    with open(truth) as f:
        truth = json.load(f)
    mine, secs = {"ports": set(), "said": []}, None
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j["kind"] == "port":
                mine["ports"].add((j["host"], j["port"]))
            elif j["kind"] == "product":
                if "url" in j:
                    u = urllib.parse.urlsplit(j["url"])
                    j["host"], j["port"] = u.hostname, u.port or {"http": 80, "https": 443}[u.scheme]
                mine["said"].append((j["host"], j["port"], j["product"] + " " + j.get("version", "")))
            elif j["kind"] == "run":
                secs = j["seconds"]
            elif j.get("title") and j.get("rule") in ("start", "redirect"):  # of the front page, as those of the other tools
                u = urllib.parse.urlsplit(j["url"])
                mine["said"].append((u.hostname, u.port or {"http": 80, "https": 443}[u.scheme], j["title"]))
    heard = listen_all(truth)
    us, others = judge(mine, truth, heard), {t: judge(j, truth, heard) for t, j in tools.items()}
    real = {(ip, p) for ip, x in truth.items() for p in x["ports"]}
    ref = {k: set().union(*[o[k] for o in others.values()]) for k in ("named", "versions")}
    ref["versions"] = longest(ref["versions"])
    has = {v for v in ref["versions"] if any(within(v, w) for w in us["versions"])}
    more = {w for w in longest(us["versions"]) if not any(within(w, v) or within(v, w) for v in ref["versions"])}
    left = {"ports": real - us["ports"], "named": ref["named"] - us["named"], "versions": ref["versions"] - has}
    print(json.dumps({"name": name, "died": alive.died(facts), "seconds": secs, "others_seconds": sum(j["seconds"] for j in tools.values()),
                      "ports": [len(us["ports"]), len(real)], "ports_others": len(set().union(*[o["ports"] for o in others.values()])),
                      "named": [len(us["named"] & ref["named"]), len(ref["named"])], "machines": sum(x["main"] for x in truth.values()), "named_adds": len(us["named"] - ref["named"]),
                      "versions": [len(has), len(ref["versions"])], "versions_adds": len(more),
                      "false": [us["ports_false"], us["versions_false"]], "false_others": [max(o[k] for o in others.values()) for k in ("ports_false", "versions_false")],
                      "slow": slow(facts),
                      "missing_how": how_missing(left, truth, heard, mine["said"]),
                      "missing_by_tool": {t: sum(len(left[k] & o[k]) for k in left) for t, o in others.items()}}))
    return left


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["up"]:
        up(int(a[1]), a[2], a[3])
    elif a[:1] == ["open"]:
        sys.exit(0 if is_open(int(a[1])) else 1)
    elif a[:1] and a[0] in ("make", "panel", "count"):
        {"make": make, "panel": panel, "count": count}[a[0]](*a[1:])
    else:
        sys.exit(__doc__)
