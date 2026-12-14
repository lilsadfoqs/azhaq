#!/usr/bin/env python3
"""estate_grade.py KEY OUT: grades every step estate.sh ran in OUT against
the estate's key, and the group as a whole (its steps' results together, from
the group's start), the way the trial grades a person (range/grade.py):

  surface   key hosts, ports and services the step named
  vulns     key vulnerabilities a lead identifies, by CVE (strong) or product
  first     seconds from the group's start to the first identified one
  names     key names reported, names reported that the key does not hold
            (a wildcard's answers, guesses), and hidden names (served by the
            proxy only, not in DNS) reported
  ident     of the key's services the step's rows cover, how many it named
            with product and version (parity/ident.py)

Writes OUT/summary.json and prints counts only.
"""
import glob
import json
import os
import shutil
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
sys.path.insert(0, os.path.join(here, "..", "range"))
import grade as rgrade  # noqa: E402


def key_names(key):
    est = key["estates"][0]
    apex = est["domain"].rstrip(".").lower()
    visible, hidden = set(), set()
    for h in est["hosts"]:
        if not h.get("up", True):
            continue
        names = [h["host"]] + list(h.get("aliases") or [])
        for n in names:
            n = n.rstrip(".").lower()
            if n == apex:
                continue
            if h.get("kind") == "service" and h.get("dns_visible") is False:
                hidden.add(n)
            else:
                visible.add(n)
    for ns in est.get("ns", []):
        visible.add(ns["host"].rstrip(".").lower())
    return apex, visible, hidden


def grade_names(key, path):
    apex, visible, hidden = key_names(key)
    try:
        with open(path) as f:
            got = {l.strip().lower() for l in f if l.strip()}
    except OSError:
        got = set()
    got = {n for n in got if n.endswith("." + apex)}
    return {"reported": len(got), "visible": [len(got & visible), len(visible)], "hidden": [len(got & hidden), len(hidden)],
            "not_in_key": len(got - visible - hidden)}


def one(key, step_dir):
    g = os.path.join(step_dir, "graded")
    rep = rgrade.grade(key, g)["phases"][0]
    try:
        with open(os.path.join(step_dir, "step.measure.json")) as f:
            m = json.load(f)
    except (OSError, ValueError):
        m = {}
    return {"surface": {k: rep["surface"][k] for k in ("hosts", "ports", "services")},
            "vulns": {k: rep["vulns"][k] for k in ("identified", "of", "strong")},
            "first_s": rep["time"]["first_match_s"], "leads": rep["leads"]["total"],
            "names": grade_names(key, os.path.join(g, "names.txt")),
            "urls": sum(1 for _ in open(os.path.join(g, "urls.txt"))) if os.path.exists(os.path.join(g, "urls.txt")) else 0,
            "measure": {k: m.get(k) for k in ("exit", "timed_out", "seconds", "cpu_seconds", "peak_mb", "tcp_connections", "udp_packets", "bytes_sent")}}


def merge(out, steps, start):
    """The group's steps together, as one person's surface and leads."""
    g = os.path.join(out, "group", "graded")
    os.makedirs(g, exist_ok=True)
    parts = {"surface-1.txt": [], "leads.jsonl": [], "names.txt": set(), "urls.txt": set()}
    end = start
    for s in steps:
        sg = os.path.join(s, "graded")
        for name in parts:
            try:
                with open(os.path.join(sg, name)) as f:
                    lines = [l for l in f.read().splitlines() if l.strip()]
            except OSError:
                continue
            if isinstance(parts[name], set):
                parts[name].update(lines)
            else:
                parts[name].extend(lines)
        try:
            with open(os.path.join(s, "step.measure.json")) as f:
                end = max(end, json.load(f).get("end") or end)
        except (OSError, ValueError):
            pass
    for name, lines in parts.items():
        with open(os.path.join(g, name), "w") as f:
            f.write("".join(l + "\n" for l in (sorted(lines) if isinstance(lines, set) else lines)))
    from estate_rows import iso  # noqa: E402
    with open(os.path.join(g, "phases.log"), "w") as f:
        f.write("phase 1 start %s\nphase 1 end %s\n" % (iso(start), iso(end)))
    return os.path.dirname(g), end - start


def ident(key_path, out, steps):
    """parity/ident.py on the group's rows: azhaq's export, or the stack's nmap, httpx and nuclei output."""
    rows_in = None
    exp = os.path.join(out, "azhaq-run", "replay", "export.jsonl")
    if os.path.exists(exp):
        rows_in = exp
    else:
        d = os.path.join(out, "ident-input")
        os.makedirs(d, exist_ok=True)
        for x in glob.glob(os.path.join(out, "services-*", "*.xml")):
            shutil.copy(x, os.path.join(d, "nmap-" + os.path.basename(os.path.dirname(x)) + "-" + os.path.basename(x).replace("nmap-", "")))
        for src, dst in (("web-httpx/web.jsonl", "httpx.jsonl"), ("vulns-nuclei/nuclei.jsonl", "nuclei.jsonl")):
            if os.path.exists(os.path.join(out, src)):
                shutil.copy(os.path.join(out, src), os.path.join(d, dst))
        r = subprocess.run([sys.executable, "-I", os.path.join(here, "..", "parity", "stack_rows.py"), "rows", d],
                           capture_output=True, text=True)
        rows_in = os.path.join(out, "ident-rows.jsonl")
        with open(rows_in, "w") as f:
            f.write(r.stdout)
    res = os.path.join(out, "ident.json")
    cmd = [sys.executable, "-I", os.path.join(here, "..", "parity", "ident.py"), "sample", key_path, rows_in,
           "--out", res, "--misses", os.path.join(out, "ident-misses.jsonl")]
    named = os.path.join(out, "azhaq-run", "replay", "findings.jsonl")
    if rows_in == exp and os.path.exists(named):
        cmd += ["--findings", named]  # what azhaq's report names on a listener
    subprocess.run(cmd, capture_output=True, text=True)
    try:
        with open(res) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def frac(p):
    return "%d/%d" % (p[0], p[1])


def main(argv=None):
    a = argv or sys.argv[1:]
    key_path, out = a[0], a[1]
    with open(key_path) as f:
        key = json.load(f)
    with open(os.path.join(out, "group.json")) as f:
        group = json.load(f)
    steps = sorted((d for d in glob.glob(os.path.join(out, "*")) if os.path.isdir(os.path.join(d, "graded"))
                    and os.path.exists(os.path.join(d, "step.measure.json"))), key=lambda d: os.path.getmtime(os.path.join(d, "step.measure.json")))
    summary = {"group": group["group"], "steps": {}}
    for s in steps:
        summary["steps"][os.path.basename(s)] = one(key, s)
    gdir, secs = merge(out, steps, group["start"])
    total = one(key, gdir)
    ms = [v["measure"] for v in summary["steps"].values()]
    total["measure"] = {"seconds": round(secs, 1), "peak_mb": max((m.get("peak_mb") or 0 for m in ms), default=0),
                        "cpu_seconds": round(sum(m.get("cpu_seconds") or 0 for m in ms), 1),
                        "tcp_connections": sum(m.get("tcp_connections") or 0 for m in ms),
                        "udp_packets": sum(m.get("udp_packets") or 0 for m in ms),
                        "failed_steps": sum(1 for m in ms if m.get("exit") not in (0, None) or m.get("timed_out"))}
    summary["group_total"] = total
    idt = ident(key_path, out, steps)
    if idt:
        summary["ident"] = {k: v for k, v in idt.items() if not isinstance(v, (list, dict)) or k in ("named", "versions")}
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("%s: step, seconds, peak MB, tcp conns, hosts, ports, services, vulns (strong), first s, leads, names visible, hidden, not in key, urls" % group["group"])
    for name, r in list(summary["steps"].items()) + [("GROUP", total)]:
        m, n = r["measure"], r["names"]
        print("  %-16s %6s %6s %7s %7s %7s %7s %5s (%s) %5s %5d %7s %5s %4d %6d" % (
            name, m.get("seconds"), m.get("peak_mb"), m.get("tcp_connections"), frac(r["surface"]["hosts"]), frac(r["surface"]["ports"]),
            frac(r["surface"]["services"]), "%d/%d" % (r["vulns"]["identified"], r["vulns"]["of"]), r["vulns"]["strong"],
            r["first_s"], r["leads"], frac(n["visible"]), frac(n["hidden"]), n["not_in_key"], r["urls"]))
    if idt:
        print("ident: " + json.dumps(summary.get("ident"))[:400])


if __name__ == "__main__":
    main()
