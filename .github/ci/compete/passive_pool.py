#!/usr/bin/env python3
"""passive_pool.py: pools the passive tools' results and grades each tool
against what independent DNS confirmed. No key exists for a public domain, so
the truth is built: every tool's names for a domain are pooled, each pooled
name is resolved twice through public resolvers by dnsx (wildcard answers
left out, then a second resolver set must agree), and a tool is credited with
the confirmed names it reported.

  passive_pool.py pool RESULTS DOMAINS OUT    OUT/pool/<domain>.txt to verify, OUT/sets.json
  passive_pool.py grade [--table-only] OUT DOMAINS
                                              OUT/summary.json; prints counts only; exits 1 when a bar
                                              against subfinder | dnsx is missed (or cannot be judged)

RESULTS holds one folder per tool (passive.sh's OUT): <tool>/<domain>.raw and
<tool>/<domain>.measure.json. OUT/verified/<domain>.jsonl is dnsx's second
pass. Archived URLs have no such check (requesting them would reach the
program's hosts), so they are compared by overlap only.
"""
import argparse
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rows  # noqa: E402

NAME_TOOLS = ("subfinder", "assetfinder", "amass", "bbot", "azhaq-subs")
# what the tool runs as: subfinder's names are confirmed by dnsx in the same measured unit
LABEL = {"subfinder": "subfinder|dnsx", "azhaq-subs": "azhaq -live"}
URL_TOOLS = ("gau", "waybackurls", "azhaq-urls")


def read_domains(path):
    with open(path) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


def tools_in(results):
    return sorted(t for t in os.listdir(results) if os.path.isdir(os.path.join(results, t)))


def measure(results, tool, domain):
    try:
        with open(os.path.join(results, tool, domain + ".measure.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def cmd_pool(a):
    domains = read_domains(a.domains)
    sets = {"names": {}, "urls": {}, "measure": {}}
    os.makedirs(os.path.join(a.out, "pool"), exist_ok=True)
    for tool in tools_in(a.results):
        kind = "names" if tool in NAME_TOOLS else "urls" if tool in URL_TOOLS else None
        if not kind:
            continue
        for d in domains:
            raw = os.path.join(a.results, tool, d + ".raw")
            got = set()
            if os.path.exists(raw):
                got = rows.names(tool, raw, d) if kind == "names" else rows.urls(tool, raw, d)
            sets[kind].setdefault(tool, {})[d] = sorted(got)
            sets["measure"].setdefault(tool, {})[d] = measure(a.results, tool, d)
    for d in domains:
        pool = set()
        for per in sets["names"].values():
            pool.update(per.get(d, []))
        with open(os.path.join(a.out, "pool", d + ".txt"), "w") as f:
            f.write("".join(n + "\n" for n in sorted(pool)))
    with open(os.path.join(a.out, "sets.json"), "w") as f:
        json.dump(sets, f)


def verified(out, domain):
    ok = set()
    path = os.path.join(out, "verified", domain + ".jsonl")
    if not os.path.exists(path) or os.path.exists(path + ".failed"):
        return None
    with open(path) as f:
        for line in f:
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if o.get("status_code", "NOERROR") == "NOERROR" and (o.get("a") or o.get("aaaa") or o.get("cname")):
                ok.add(rows.clean_name(o.get("host", "")))
    return ok


def ratio(a, b):
    return round(a / b, 3) if b else None


def measured(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def compare_names(summary, pairs):
    """Compare numeric observations only, without emitting domain names."""
    names = summary["names"]
    if summary["unverified_domains"] or not pairs or len(pairs) != summary["domains"]:
        return {"complete": False}
    ours, ref = names.get("azhaq-subs"), names.get("subfinder")
    if not ours or not ref or any(t["runs"] != summary["domains"] or t["failed_runs"]
                                 or not t["reported"] for t in (ours, ref)):
        return {"complete": False}
    if any(not measured(t.get(k)) for t in (ours, ref) for k in ("seconds", "max_peak_mb")):
        return {"complete": False}
    return {"complete": True,
            "confirmed": all(x * 100 >= y * 95 for x, y in pairs),
            "unverified_share": ours["confirmed"] * ref["reported"] >= ref["confirmed"] * ours["reported"],
            "time": ours["seconds"] < 2 * ref["seconds"],
            "memory": ours["max_peak_mb"] < 2 * ref["max_peak_mb"]}


def cmd_grade(a):
    domains = read_domains(a.domains)
    with open(os.path.join(a.out, "sets.json")) as f:
        sets = json.load(f)
    summary = {"names": {}, "urls": {}, "domains": len(domains), "unverified_domains": []}
    truth = {}
    for d in domains:
        v = verified(a.out, d)
        if v is None or (not v and any(per.get(d) for per in sets["names"].values())):
            summary["unverified_domains"].append(d)
        truth[d] = v or set()
    for tool, per in sets["names"].items():
        t = {"reported": 0, "confirmed": 0, "pool_confirmed": 0, "unique_confirmed": 0, "per_domain_recall": {}, "per_domain": []}
        for d in domains:
            mine = set(per.get(d, []))
            others = set()
            for other, p2 in sets["names"].items():
                if other != tool:
                    others.update(p2.get(d, []))
            conf = mine & truth[d]
            t["reported"] += len(mine)
            t["confirmed"] += len(conf)
            t["pool_confirmed"] += len(truth[d])
            t["unique_confirmed"] += len(conf - others)
            t["per_domain"].append(len(conf) if d not in summary["unverified_domains"] else None)
            t["per_domain_recall"][d] = ratio(len(conf), len(truth[d]))
        t["recall"] = ratio(t["confirmed"], t["pool_confirmed"])
        t["precision"] = ratio(t["confirmed"], t["reported"])
        summary["names"][tool] = t
    for tool, per in sets["urls"].items():
        t = {"reported": 0, "pool": 0, "unique": 0}
        for d in domains:
            mine = set(per.get(d, []))
            pool, others = set(), set()
            for other, p2 in sets["urls"].items():
                pool.update(p2.get(d, []))
                if other != tool:
                    others.update(p2.get(d, []))
            t["reported"] += len(mine)
            t["pool"] += len(pool)
            t["unique"] += len(mine - others)
        t["pool_share"] = ratio(t["reported"], t["pool"])
        summary["urls"][tool] = t
    for kind in ("names", "urls"):
        for tool, t in summary[kind].items():
            per = sets["measure"].get(tool, {})
            ms = [per[d] for d in domains if isinstance(per.get(d), dict)]
            # Check each sample before summing or taking a maximum. A valid
            # domain can otherwise mask a missing measurement on another.
            t["seconds"] = round(sum(m["seconds"] for m in ms), 1) if all(measured(m.get("seconds")) for m in ms) else 0
            t["max_peak_mb"] = max((m["peak_mb"] for m in ms), default=0) if all(measured(m.get("peak_mb")) for m in ms) else 0
            t["failed_runs"] = sum(1 for m in ms if m.get("exit") != 0 or m.get("timed_out", True))
            t["runs"] = len(ms)
    for t in summary["names"].values():
        t["unverified_share"] = ratio(t["reported"] - t["confirmed"], t["reported"])
    ours = summary["names"].get("azhaq-subs", {}).get("per_domain", [])
    reference = summary["names"].get("subfinder", {}).get("per_domain", [])
    pairs = list(zip(ours, reference))
    summary["comparison"] = compare_names(summary, pairs)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("names: tool, live (own), verified, recall, precision, unverified share, unique verified, seconds, max MB, failed runs")
    for tool, t in sorted(summary["names"].items(), key=lambda kv: -(kv[1]["recall"] or 0)):
        print("  %-14s %7d %7d %6s %6s %6s %6d %8.0f %6.0f %d/%d" % (LABEL.get(tool, tool), t["reported"], t["confirmed"],
              t["recall"], t["precision"], t["unverified_share"], t["unique_confirmed"], t["seconds"], t["max_peak_mb"],
              t["failed_runs"], t["runs"]))
    print("urls: tool, reported, pool share, unique, seconds, max MB, failed runs")
    for tool, t in sorted(summary["urls"].items(), key=lambda kv: -(kv[1]["pool_share"] or 0)):
        print("  %-12s %8d %6s %8d %8.0f %6.0f %d/%d" % (tool, t["reported"], t["pool_share"], t["unique"],
              t["seconds"], t["max_peak_mb"], t["failed_runs"], t["runs"]))
    print("names comparison: " + json.dumps(summary["comparison"], sort_keys=True))
    if summary["unverified_domains"]:
        print("domains without a DNS check: %d" % len(summary["unverified_domains"]))
    missed = sorted(k for k, v in summary["comparison"].items() if not v)
    if missed and not a.table_only:
        print("bars missed: " + ", ".join(missed))
        raise SystemExit(1)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pool")
    p.add_argument("results")
    p.add_argument("domains")
    p.add_argument("out")
    g = sub.add_parser("grade")
    g.add_argument("--table-only", action="store_true", help="print the table and exit 0 even when a bar is missed or cannot be judged")
    g.add_argument("out")
    g.add_argument("domains")
    a = ap.parse_args(argv)
    {"pool": cmd_pool, "grade": cmd_grade}[a.cmd](a)


if __name__ == "__main__":
    main()
