#!/usr/bin/env python3
"""names.py: the ruler for the names under a domain.

  names.py panel RAW DOMAINS DIR        what each tool reported (RAW/<tool>/<domain>.raw) -> DIR/names-DOMAIN.json
  names.py verify DOMAIN FACTS OUT [PANEL]   asks every name azhaq reported, made-up ones, and those of PANEL
  names.py score PANELS RUNS [TOOL]     RUNS/<domain>/verified.json against PANELS; TOOL reads one of the panel

A name is confirmed when two sets of public resolvers both know it and, where
the zone answers any name, when it has an address that made-up names beside it
do not get. A CNAME of its own to the same addresses is not enough: a zone may
hand its made-up names one of several. A name the resolvers stay silent about
is neither there nor not there: it is asked again, then left out and counted.
"""
import asyncio
import collections
import glob
import ipaddress
import json
import os
import random
import re
import string
import struct
import sys

FIRST, SECOND = ("1.1.1.1", "1.0.0.1"), ("8.8.8.8", "8.8.4.4", "9.9.9.9")
RATE = float(os.environ.get("RULER_RATE", "300"))  # questions a second over all resolvers: a choice
BESIDE = 4  # made-up names asked of each set for one zone: a choice
NAME = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]")


def clean(n, domain):
    n = n.strip().lower().rstrip(".")
    n = n[2:] if n.startswith("*.") else n
    return n if n != domain and n.endswith("." + domain) and NAME.fullmatch(n) else None


def question(qid, name, kind):
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", kind, 1)


def read_name(b, i, depth=0):
    out, end = [], None
    while True:
        n = b[i]
        if n >= 0xC0:
            end = end or i + 2
            i = ((n & 0x3F) << 8) | b[i + 1]
            depth += 1
            if depth > 20:
                raise ValueError("loop")
            continue
        if n == 0:
            return ".".join(out), end or i + 1
        out.append(b[i + 1:i + 1 + n].decode("latin-1").lower())
        i += 1 + n


def answers(b):
    """(status, addresses, aliases) of one reply."""
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", b[:12])
    i, addr, alias = 12, set(), set()
    for _ in range(qd):
        _, i = read_name(b, i)
        i += 4
    for _ in range(an):
        _, i = read_name(b, i)
        kind, _, _, n = struct.unpack(">HHIH", b[i:i + 10])
        i += 10
        if kind in (1, 28):
            addr.add(str(ipaddress.ip_address(b[i:i + n])))
        elif kind == 5:
            alias.add(read_name(b, i)[0])
        i += n
    return flags & 15, frozenset(addr), frozenset(alias)


class Resolver(asyncio.DatagramProtocol):
    def __init__(self):
        self.waiting, self.next = {}, 0.0

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, b, addr):
        f = self.waiting.pop((addr[0], b[:2]), None)
        if f and not f.done():
            f.set_result(b)

    async def ask(self, name, kind, servers):
        """The reply, or None when no server gave one."""
        loop = asyncio.get_running_loop()
        for turn in range(7):
            at = max(self.next, loop.time())
            self.next = at + 1 / RATE
            await asyncio.sleep(at - loop.time())
            server, qid = random.choice(servers) if turn else servers[hash(name) % len(servers)], random.randrange(65536)
            f = loop.create_future()
            self.waiting[(server, struct.pack(">H", qid))] = f
            self.t.sendto(question(qid, name, kind), (server, 53))
            try:
                b = await asyncio.wait_for(f, 3)
                r = answers(b)
            except (asyncio.TimeoutError, ValueError, IndexError, struct.error):
                continue
            if r[0] in (0, 3):
                return r
            await asyncio.sleep(0.3 * 2 ** turn)
        return None

    async def look(self, name, servers):
        r = await self.ask(name, 1, servers)
        if r and r[0] == 0 and not r[1]:
            six = await self.ask(name, 28, servers)
            if six and six[0] == 0:
                r = (0, six[1], r[2] | six[2])
        return r


def made_up(parent):
    return "".join(random.choices(string.ascii_lowercase, k=14)) + "." + parent


class Judge:
    def __init__(self, r):
        self.r, self.zones = r, {}

    async def zone(self, parent):
        """What the zone answers for names that are not there."""
        if parent not in self.zones:
            self.zones[parent] = asyncio.ensure_future(asyncio.gather(*[self.r.look(made_up(parent), s) for s in (FIRST, SECOND) for _ in range(BESIDE)]))
        said = [x for x in await self.zones[parent] if x]
        if len(said) < 2 * BESIDE - 2:
            self.zones.pop(parent, None)
            return None
        got = [x for x in said if x[1] or x[2]]
        addr = set().union(*[x[1] for x in got])
        nets = {ipaddress.ip_network(a + ("/24" if ":" not in a else "/48"), strict=False) for a in addr}
        # A zone that deals its addresses out of a pool is compared by network.
        return bool(got), addr, set().union(*[x[2] for x in got]), nets if len({x[1] for x in got}) > 1 else None

    async def own(self, name, r):
        """True, False, or None when that cannot be said."""
        if not r:
            return None
        # A CNAME to a name that is not there is a name all the same.
        if not (r[1] or r[2]):
            return False
        zone = await self.zone(name.split(".", 1)[1])
        if zone is None:
            return None
        any_name, addr, alias, nets = zone
        if not any_name:
            return True
        if not r[1]:
            return not r[2] <= alias
        if nets is not None:
            return any(not any(ipaddress.ip_address(a) in n for n in nets if n.version == ipaddress.ip_address(a).version) for a in r[1])
        return not r[1] <= addr

    async def __call__(self, name):
        for servers in (FIRST, SECOND):
            own = await self.own(name, await self.r.look(name, servers))
            if not own:
                return own
        return True


async def judge_all(names):
    loop = asyncio.get_running_loop()
    _, r = await loop.create_datagram_endpoint(Resolver, local_addr=("0.0.0.0", 0))
    j, gate, res = Judge(r), asyncio.Semaphore(400), {}

    async def one(n):
        async with gate:
            res[n] = await j(n)
    left = list(names)
    for wait in (0, 5, 15):
        await asyncio.sleep(wait if left else 0)
        await asyncio.gather(*[one(n) for n in left])
        left = [n for n in left if res[n] is None]
    # The servers of a domain may say for a while that nothing is there. A name
    # is not there only if it is not there later as well, whoever reported it.
    for wait in (30, 90):
        left = [n for n in names if not res[n]]
        if len(left) < 5:
            break
        await asyncio.sleep(wait)
        j.zones.clear()
        await asyncio.gather(*[one(n) for n in left])
    return res


def fakes(domain, names, k=30):
    """Names that are not there: random, and put together from labels in use."""
    labels = sorted({n[: -len(domain) - 1].split(".")[0] for n in names}) or ["www"]
    zones = [domain] * 2 + sorted({n.split(".", 1)[1] for n in names})[:200]
    return [made_up(random.choice(zones)) if i % 2 else "%s-%s.%s" % (random.choice(labels)[:30], "".join(random.choices(string.ascii_lowercase, k=8)), random.choice(zones)) for i in range(k)]


def verify(domain, facts, out, panel=None):
    mine, theirs = set(), set()
    with open(facts) as f:
        for line in f:
            j = json.loads(line)
            if j.get("kind") == "name" and clean(j["name"], domain):
                mine.add(clean(j["name"], domain))
    if panel:
        with open(panel) as f:
            theirs = set().union(*map(set, json.load(f)["tools"].values()))
    fake = fakes(domain, mine | theirs)
    res = asyncio.run(judge_all(sorted(mine | theirs | set(fake))))
    with open(out, "w") as f:
        json.dump({"names": {n: res[n] for n in sorted(mine)}, "panel": {n: res[n] for n in sorted(theirs)}, "made_up_asked": len(fake), "made_up_confirmed": sum(res[n] is True for n in fake)}, f)
    print("reported %d, confirmed %d; the others %d, confirmed %d; made-up names confirmed %d of %d; no answer %d" % (
        len(mine), sum(res[n] is True for n in mine), len(theirs), sum(res[n] is True for n in theirs), sum(res[n] is True for n in fake), len(fake), sum(x is None for x in res.values())))


def panel(raw, domains, dst):
    with open(domains) as f:
        domains = [x.strip() for x in f if x.strip() and x[0] != "#"]
    for d in domains:
        tools = {}
        for t in sorted(os.listdir(raw)):
            p = os.path.join(raw, t, d + ".raw")
            if os.path.exists(p):
                with open(p, errors="replace") as f:
                    text = f.read().lower()
                tools[t] = sorted({clean(m, d) for m in NAME.findall(text)} - {None})
        with open(os.path.join(dst, "names-%s.json" % d), "w") as f:
            json.dump({"domain": d, "tools": tools}, f)
        print(d, {t: len(x) for t, x in tools.items()})


def score(panels, runs, tool=None):
    rows, only, bad, wrong, silent = [], collections.Counter(), [], 0, 0
    for f in sorted(glob.glob(os.path.join(panels, "names-*.json"))):
        with open(f) as h:
            p = json.load(h)
        f = os.path.join(runs, p["domain"], "verified.json")
        if not os.path.exists(f):
            bad.append(p["domain"] + " (no run)")
            continue
        with open(f) as h:
            v = json.load(h)
        if v["made_up_confirmed"]:
            bad.append("%s (%d made-up names confirmed)" % (p["domain"], v["made_up_confirmed"]))
            continue
        if len(v["names"]) >= 20 and 2 * sum(x is True for x in v["names"].values()) < len(v["names"]) and not tool:
            bad.append("%s (%d of %d reported names confirmed)" % (p["domain"], sum(x is True for x in v["names"].values()), len(v["names"])))
            continue
        ok = {n for n, x in v["panel"].items() if x}
        others = {t: set(x) & ok for t, x in p["tools"].items() if not t.startswith("azhaq")}
        ref = set().union(*others.values())
        said = {n for n in p["tools"].get(tool, []) if v["panel"].get(n) is not None} if tool else {n for n, x in v["names"].items() if x is not None}
        silent += sum(x is None for x in list(v["names"].values()) + list(v["panel"].values()))
        mine = said & ok if tool else {n for n, x in v["names"].items() if x}
        wrong += len(said) - len(mine)
        for t, x in others.items():
            only[t] += len(x - mine)
        rows.append((len(ref), len(ref & mine), len(mine - ref)))
        print("%-24s others have %5d  %s has %5d (%3d%%)  still missing %5d  adds %5d" % (p["domain"], len(ref), tool or "azhaq", len(ref & mine), 100 * len(ref & mine) // max(1, len(ref)), len(ref - mine), len(mine - ref)))
    a, b = sum(r[0] for r in rows), sum(r[1] for r in rows)
    print("ALL missing %d of %d; has %.1f%%; mean over domains %.1f%%; adds %d; reported but not confirmed %d; no answer %d; missing by tool that has it %s" % (
        a - b, a, 100 * b / max(1, a), sum(100 * r[1] / max(1, r[0]) for r in rows) / max(1, len(rows)), sum(r[2] for r in rows), wrong, silent, dict(only.most_common())))
    if bad:
        print("NOT READ:", "; ".join(bad))


if __name__ == "__main__":
    jobs = {"panel": panel, "verify": verify, "score": score}
    if sys.argv[1:2] and sys.argv[1] in jobs:
        jobs[sys.argv[1]](*sys.argv[2:])
    else:
        sys.exit(__doc__)
