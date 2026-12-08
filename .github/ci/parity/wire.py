#!/usr/bin/env python3
"""wire.py begin|end|check|leak-size: what a run puts on the wire, against its ledger.

begin  --net NET --dns HOST:PORT   put the counter chains in place (iptables, OUTPUT chain)
end    --net NET --dns HOST:PORT --out FILE   read the counters into FILE, take the chains out
check  --counters FILE --ledger CSV --net NET --dns HOST:PORT [--summary FILE...] [--out FILE]
                                   compare, print the table, exit 1 when it does not hold
leak-size --ledger CSV --net NET --dns HOST:PORT   how many requests a forced leak sends

The counters sit in a chain that OUTPUT reaches only through a cgroup match, so
they count the packets of the processes wire.sh moved into that cgroup and no
other traffic of the machine. The ledger side is the CSV of `azhaq ledger -csv`.

Output holds counts only: no address, port, host or path.
"""
import argparse
import csv
import ipaddress
import json
import math
import re
import subprocess
import sys
import time

CGROUP = "azq-parity"
TOLERANCE = 0.01
# The first four bytes of a request line, as u32 reads them.
METHODS = (("GET", 0x47455420), ("HEAD", 0x48454144), ("POST", 0x504F5354), ("PUT", 0x50555420),
           ("OPTI", 0x4F505449), ("DELE", 0x44454C45), ("PATC", 0x50415443))
PAYLOAD = "0>>22&0x3C@12>>26&0x3C@0=0x%08X"  # the first four bytes of the TCP payload
BLOCK = 16  # addresses to a leaf chain: a packet meets 16 jumps and then at most 48 rules


def split_hostport(s):
    host, _, port = s.rpartition(":")
    return host, int(port)


def blocks(net):
    """The network's addresses in blocks of BLOCK: [(chain suffix, block network, [addresses])]."""
    n = ipaddress.ip_network(net, strict=True)
    if n.version != 4 or n.prefixlen < 24:
        raise ValueError("the counters take an IPv4 range of 256 addresses or fewer")
    out = []
    addrs = [str(a) for a in n]
    for i in range(0, len(addrs), BLOCK):
        part = addrs[i:i + BLOCK]
        base = ipaddress.ip_address(part[0])
        width = 32 - int(math.log2(len(part))) if len(part) > 1 else 32
        out.append((i // BLOCK, "%s/%d" % (base, width), part))
    return out


def chains(net):
    return ["AZQ-COUNT", "AZQ-NET", "AZQ-HTTP"] + ["AZQ-B%d" % k for k, _, _ in blocks(net)]


def restore_text(net, dns, cgroup=CGROUP):
    """The rules for `iptables-restore --noflush`: chains first, the jump from OUTPUT last."""
    dhost, dport = split_hostport(dns)
    out = ["*filter"] + [":%s - [0:0]" % c for c in chains(net)]
    add = lambda chain, rule: out.append("-A %s %s" % (chain, rule))
    syn = "-p tcp --syn"
    # In the scope: the range, one counter of each kind per address.
    add("AZQ-COUNT", "-d %s -j AZQ-NET" % net)
    add("AZQ-COUNT", "-d %s -j RETURN" % net)
    # The resolver the run was given (on this machine's own address).
    add("AZQ-COUNT", "-d %s/32 -p udp --dport %d -m comment --comment dns-udp" % (dhost, dport))
    add("AZQ-COUNT", "-d %s/32 %s --dport %d -m comment --comment dns-syn" % (dhost, syn, dport))
    add("AZQ-COUNT", "-d %s/32 -p udp --dport %d -j RETURN" % (dhost, dport))
    add("AZQ-COUNT", "-d %s/32 -p tcp --dport %d -j RETURN" % (dhost, dport))
    # Anything else the processes of the cgroup send.
    add("AZQ-COUNT", "-m comment --comment outside")
    # Only a segment that can hold a request line is read for one.
    add("AZQ-NET", "-p tcp -m length --length 45:65535 -j AZQ-HTTP")
    for k, bnet, _ in blocks(net):
        add("AZQ-NET", "-d %s -j AZQ-B%d" % (bnet, k))
    for name, word in METHODS:
        add("AZQ-HTTP", '-p tcp -m u32 --u32 "%s" -m comment --comment http_%s' % (PAYLOAD % word, name))
    for k, _, part in blocks(net):
        for a in part:
            add("AZQ-B%d" % k, "-d %s/32 %s -m comment --comment syn_%s" % (a, syn, a))
            add("AZQ-B%d" % k, "-d %s/32 -p udp -m comment --comment udp_%s" % (a, a))
            add("AZQ-B%d" % k, "-d %s/32 -m comment --comment pkt_%s" % (a, a))
    out.append("-I OUTPUT 1 -m cgroup --path %s -j AZQ-COUNT" % cgroup)
    out.append("COMMIT")
    return "\n".join(out) + "\n"


def restore6_text(cgroup=CGROUP):
    return "\n".join(["*filter", ":AZQ6-COUNT - [0:0]", "-A AZQ6-COUNT -m comment --comment outside6",
                      "-I OUTPUT 1 -m cgroup --path %s -j AZQ6-COUNT" % cgroup, "COMMIT"]) + "\n"


def remove_commands(net, cgroup=CGROUP):
    """The iptables arguments that take the chains out: the jump, then flush, then delete."""
    cs = chains(net)
    return ([["-D", "OUTPUT", "-m", "cgroup", "--path", cgroup, "-j", "AZQ-COUNT"]]
            + [["-F", c] for c in cs] + [["-X", c] for c in reversed(cs)])


# iptables-save quotes a comment that holds a character other than a letter, a digit, _ or -
# (the dots of an address), and leaves the others bare.
SAVED = re.compile(r'^\[(\d+):\d+\] -A AZQ6?-\S+ .*--comment (?:"([^"]+)"|(\S+))')


def parse_saved(text):
    """{comment: packets} from `iptables-save -c`, for the rules this file puts in."""
    out = {}
    for line in text.splitlines():
        m = SAVED.match(line)
        if m:
            name = m.group(2) or m.group(3)
            out[name] = out.get(name, 0) + int(m.group(1))
    return out


def sudo(args, **kw):
    return subprocess.run(["sudo", "-n"] + args, capture_output=True, text=True, **kw)


def begin(net, dns, cgroup=CGROUP, run=sudo, sleep=time.sleep):
    """Puts the chains in place. Returns (ok, ipv6 counted)."""
    text = restore_text(net, dns, cgroup)
    for attempt in range(5):  # the xtables lock may be held by another tool for a moment
        r = run(["iptables-restore", "-n"], input=text)
        if r.returncode == 0:
            break
        sleep(2)
    else:
        print("wire.py: iptables-restore failed: %s" % r.stderr.strip()[-300:], file=sys.stderr)
        return False, False
    r6 = run(["ip6tables-restore", "-n"], input=restore6_text(cgroup))
    return True, r6.returncode == 0


def end(net, dns, cgroup=CGROUP, run=sudo):
    """Reads the counters, takes the chains out. Returns the counters, or None when they cannot be read."""
    r = run(["iptables-save", "-c", "-t", "filter"])
    if r.returncode != 0:
        print("wire.py: iptables-save failed: %s" % r.stderr.strip()[-300:], file=sys.stderr)
        counters = None
    else:
        counters = parse_saved(r.stdout)
        r6 = run(["ip6tables-save", "-c", "-t", "filter"])
        counters["ipv6"] = 1 if r6.returncode == 0 else 0
        if r6.returncode == 0:
            counters.update(parse_saved(r6.stdout))
    for a in remove_commands(net, cgroup):
        run(["iptables"] + a)
    run(["ip6tables", "-D", "OUTPUT", "-m", "cgroup", "--path", cgroup, "-j", "AZQ6-COUNT"])
    run(["ip6tables", "-F", "AZQ6-COUNT"])
    run(["ip6tables", "-X", "AZQ6-COUNT"])
    return counters


def wire_counts(counters):
    """The counters as the totals the check reads."""
    def total(prefix):
        return sum(v for k, v in counters.items() if k.startswith(prefix))
    dest = sum(1 for k, v in counters.items() if k.startswith("pkt_") and v > 0)
    return {"syn": total("syn_"), "udp": total("udp_"), "packets": total("pkt_"), "http": total("http_"),
            "dns_udp": counters.get("dns-udp", 0), "dns_syn": counters.get("dns-syn", 0),
            "outside": counters.get("outside", 0) + counters.get("outside6", 0),
            "ipv6": bool(counters.get("ipv6")), "destinations": dest}


def ledger_counts(rows, net, dns):
    """What a ledger holds, from the rows of `azhaq ledger -csv`, by what each line is compared with."""
    nw = ipaddress.ip_network(net)
    dhost, dport = split_hostport(dns)

    def outside(addr):
        """Why a target is outside the range and the resolver, or "" when it is not."""
        host, _, port = addr.rpartition(":")
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return "name"  # a host name: where it went is the wire's to say
        if ip in nw or (str(ip) == dhost and port.isdigit() and int(port) == dport):
            return ""
        return "ipv6" if ip.version == 6 else "address"

    c = {"lines": 0, "tcp": 0, "udp": 0, "dns": 0, "http": 0, "http_plain": 0, "probe_http": 0, "outside_lines": 0,
         "source_lines": 0, "not_sent": 0, "outside_kinds": {}}
    for r in rows:
        kind = r.get("kind", "")
        if kind == "seal":
            continue
        c["lines"] += 1
        cls = r.get("class") or "target"
        if cls == "source":
            c["source_lines"] += 1
            continue
        target = r.get("target", "")
        # A line the transport failed before any byte left: at most a SYN, never a request or a datagram.
        if r.get("not_sent") == "true":
            c["not_sent"] += 1
            continue
        if kind in ("tcp", "udp", "dns") and cls in ("target", "dns"):
            why = outside(target if ":" in target else target + ":53")
            if why:
                c["outside_lines"] += 1
                k = "%s %s" % (kind, why)
                c["outside_kinds"][k] = c["outside_kinds"].get(k, 0) + 1
            elif kind == "dns":
                c["dns"] += 1
            else:
                c[kind] += 1
        elif kind in ("http", "chrome") and cls in ("target", "proxy"):
            if r.get("method") == "CONNECT":
                continue
            c["http"] += 1
            if target.startswith("http://"):
                c["http_plain"] += 1
        elif kind == "probe" and r.get("proto") == "http":
            c["probe_http"] += 1
    return c


def pct(a, b):
    """The difference of two counts as a percentage of the larger."""
    big = max(a, b)
    return 0.0 if big == 0 else round(abs(a - b) * 100.0 / big, 3)


def compare(counters, led, tol=TOLERANCE):
    """The three comparisons and the count outside the scope; ok says all of them hold."""
    w = wire_counts(counters)
    fails = []
    lim = tol * 100
    req_l, req_w = led["http_plain"] + led["probe_http"], w["http"]
    requests = {"ledger": req_l, "wire": req_w, "pct": pct(req_l, req_w)}
    dgram_l, dgram_w = led["udp"] + led["dns"], w["udp"] + w["dns_udp"]
    datagrams = {"ledger": dgram_l, "wire": dgram_w, "pct": pct(dgram_l, dgram_w)}
    # A kept-alive connection is many requests and one SYN, and the ledger has no line for an HTTP
    # connection: the SYNs are the ledger's tcp lines plus the connections of the HTTP requests, which are
    # at most one for each. So the SYNs may not be fewer than the tcp lines, nor exceed them by more than
    # the HTTP lines.
    conn_l, conn_w = led["tcp"], w["syn"] + w["dns_syn"]
    short = max(0, conn_l - conn_w)
    implied = max(0, conn_w - conn_l)
    over = max(0, implied - led["http"] - led["not_sent"])
    cpct = round(short * 100.0 / conn_l, 3) if short else round(over * 100.0 / max(conn_w, 1), 3)
    connections = {"ledger": conn_l, "wire": conn_w, "pct": cpct, "http_implied": implied,
                   "http_lines": led["http"] + led["not_sent"]}
    if led["lines"] == 0:
        fails.append("the ledger has no lines")
    for name, row in (("requests", requests), ("connections", connections), ("datagrams", datagrams)):
        if row["pct"] > lim:
            fails.append("%s: the ledger and the wire differ by %.2f%%, above %g%%" % (name, row["pct"], lim))
    if w["outside"] > 0:
        fails.append("%d packets went to addresses outside the scope" % w["outside"])
    return {"requests": requests, "connections": connections, "datagrams": datagrams, "outside_packets": w["outside"],
            "destinations": w["destinations"], "ledger_lines": led["lines"], "ledger_source_lines": led["source_lines"],
            "ledger_outside_lines": led["outside_lines"], "ledger_outside_kinds": led["outside_kinds"],
            "ledger_not_sent": led["not_sent"], "packets": w["packets"], "ipv6_counted": w["ipv6"],
            "tolerance_pct": lim, "ok": not fails, "failures": fails}


def table(r):
    o = ["ledger against the wire (iptables counters of the run's own cgroup)",
         "%-34s %9s %9s %8s" % ("", "ledger", "wire", "diff %")]
    for label, k in (("requests, clear-text HTTP", "requests"), ("connections: tcp lines, SYNs", "connections"),
                     ("datagrams: udp and dns lines", "datagrams")):
        x = r[k]
        o.append("%-34s %9d %9d %8.2f" % (label, x["ledger"], x["wire"], x["pct"]))
    c = r["connections"]
    o += ["  HTTP connections the SYNs imply: %d, of at most %d (one for each HTTP line, sent or not)" % (c["http_implied"], c["http_lines"]),
          "packets to the range: %d, to %d addresses" % (r["packets"], r["destinations"]),
          "packets outside the scope: %d%s" % (r["outside_packets"], "" if r["ipv6_counted"] else " (IPv6 not counted)"),
          "ledger lines: %d, to third-party sources %d, not sent %d, to addresses outside the scope %d%s" % (
              r["ledger_lines"], r["ledger_source_lines"], r["ledger_not_sent"], r["ledger_outside_lines"],
              " (%s)" % ", ".join("%s %d" % kv for kv in sorted(r["ledger_outside_kinds"].items()))
              if r["ledger_outside_kinds"] else ""),
          "result: %s" % ("ok, within %g%%" % r["tolerance_pct"] if r["ok"] else "FAILED")]
    o += ["  " + f for f in r["failures"]]
    return "\n".join(o) + "\n"


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def leak_size(led):
    """A forced leak is a little over 1% of the requests, and never fewer than ten."""
    return int(math.ceil(0.05 * (led["http_plain"] + led["probe_http"]))) + 10


def merge_summary(path, r):
    with open(path, encoding="utf-8") as f:
        s = json.load(f)
    keep = {k: r[k] for k in ("requests", "connections", "datagrams", "outside_packets", "destinations", "ok")}
    s["wire"] = keep
    with open(path, "w", encoding="utf-8") as f:
        json.dump(s, f, indent=1)
        f.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("begin", "end", "check", "leak-size"):
        p = sub.add_parser(name)
        p.add_argument("--net", required=True)
        p.add_argument("--dns", required=True)
        if name == "end":
            p.add_argument("--out", required=True)
        if name in ("check", "leak-size"):
            p.add_argument("--ledger", required=True)
        if name == "check":
            p.add_argument("--counters", required=True)
            p.add_argument("--summary", nargs="*", default=[])
            p.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        blocks(a.net)
        split_hostport(a.dns)
    except ValueError as e:
        print("wire.py: %s" % e, file=sys.stderr)
        return 2
    if a.cmd == "begin":
        ok, v6 = begin(a.net, a.dns)
        if not ok:
            print("::error title=parity::the counter chains could not be put in place")
            return 1
        if not v6:
            print("::warning title=parity::ip6tables is not available: IPv6 packets are not counted")
        return 0
    if a.cmd == "end":
        counters = end(a.net, a.dns)
        if counters is None:
            return 1
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(counters, f, indent=1, sort_keys=True)
            f.write("\n")
        return 0
    rows = read_rows(a.ledger)
    led = ledger_counts(rows, a.net, a.dns)
    if a.cmd == "leak-size":
        print(leak_size(led))
        return 0
    with open(a.counters, encoding="utf-8") as f:
        counters = json.load(f)
    r = compare(counters, led)
    sys.stdout.write(table(r))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1)
            f.write("\n")
    for s in a.summary:
        merge_summary(s, r)
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
