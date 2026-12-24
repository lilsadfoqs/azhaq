#!/usr/bin/env python3
"""summary.py sample KEY.json GRADE.json LEADS.jsonl [--cap-seconds N] [--worklist-rows HUNT.jsonl] [--out FILE]
summary.py headline WIDE.json WORKLIST.json [--out FILE]
summary.py agg SUMMARY.json... [--json]
summary.py compare A B [--repeat R1 R2] [--file NAME] [--json]
summary.py spread R1 R2 [--file NAME] [--json]

`sample` reduces one replay (grade.py's grade.json, the leads and the answer
key) to numbers: key vulnerabilities identified at 5, 15 and 30 minutes and at
the end (count and share of the key), seconds to the first match, precision
(matched leads over all leads), surface recall (hosts, ports, services), and
the leads and matches by kind. `agg` puts the samples side by side: the mean
and the minimum of each number across them. `compare A B` sets two builds'
fetched results (fetch.sh DIR: DIR/sK/summary.json) side by side on the same
ranges, per range and in total, with the difference; with `--repeat R1 R2`, two
runs of one build on those ranges, it marks a difference no larger than the
repeat spread. `spread R1 R2` prints only that spread.

With `--worklist-rows`, `sample` also counts the rows of hunt's default list
(`azhaq hunt -json`, no limit) and the version-only advisory candidates among
them. `headline` reads the two summaries of one range, the wide view's and the
worklist view's, and fails when the default list holds 50 rows or more, 20 or
more version-only advisory candidates, or recognises fewer planted problems
than the wide view.

The output holds counts and shares only. No product, CVE, host, address, port
or path of the key may appear in it: `sample` checks its own result against the
key and refuses to write it when one does.
"""
import argparse
import json
import os
import re
import statistics
import sys
from collections import Counter

WINDOWS = (("5m", 300), ("15m", 900), ("30m", 1800))


def frac(a, b):
    return round(a / b, 3) if b else None


def key_vulns(key):
    """The key's vulnerable hosts that were up, as grade.py counts them."""
    est = key["estates"][0]
    return [h for h in est["hosts"] if h.get("up", True) and h.get("vulnerable")]


def secrets_of(key):
    """Every string of the key that a summary must not repeat."""
    out = set()
    for est in key["estates"]:
        out.update(x for x in (est.get("domain"), est.get("net")) if x)
        for h in est["hosts"]:
            for k in ("host", "address", "target", "product", "version"):
                if h.get(k):
                    out.add(str(h[k]))
            out.update(c for c in h.get("cve", []) if c)
            out.update(str(p["port"]) for p in h.get("ports", []))
    return {s.lower() for s in out if len(s) >= 3}


def walk(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield str(k)
            yield from walk(v)
    elif isinstance(x, list):
        for v in x:
            yield from walk(v)
    elif isinstance(x, str):
        yield x


def check_clean(obj, key):
    """Raises when a string of obj contains a product, CVE, host, address or port of the key."""
    bad = secrets_of(key)
    for s in walk(obj):
        low = s.lower()
        for b in bad:
            if b.isdigit():
                hit = low == b
            else:
                hit = b in low
            if hit:
                raise ValueError("the summary would repeat a string of the answer key")


def worklist_counts(path):
    """The rows of hunt's default list (those that name an item) and the version-only advisory candidates among them."""
    rows = cand = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not isinstance(d, dict) or not d.get("key"):
                continue
            rows += 1
            if d.get("kind") == "identification" and d.get("label") == "version-only" and d.get("advisory_id"):
                cand += 1
    return {"rows": rows, "version_only_advisory": cand}


def sample(key, grade, leads, cap_s=None, worklist=None, name=None):
    ph = grade["phases"][0]
    found = ph["vulns"]["found"]
    total = ph["vulns"]["of"]
    secs = sorted(v["seconds"] for v in found if v["seconds"] is not None)
    ident = {name: {"count": sum(1 for s in secs if s <= limit)} for name, limit in WINDOWS}
    ident["end"] = {"count": ph["vulns"]["identified"]}
    for v in ident.values():
        v["fraction"] = frac(v["count"], total)
    # A lead that is neither unmatched nor place-only matched a key entry (a repeat of one included).
    unmatched = Counter((l.get("title"), l.get("host"), l.get("port")) for l in ph["leads"]["unmatched"] + ph["leads"]["place_only"])
    by_kind = {}
    # The same count with a listener and a product counted once, matched when one of its leads is:
    # a list that repeats a right row is not more precise.
    once, seen = {"matched": 0, "leads": 0}, {}
    for l in leads:
        k = (l.get("title"), l.get("host"), l.get("port"))
        row = by_kind.setdefault(l.get("kind") or "other", {"leads": 0, "matched": 0})
        row["leads"] += 1
        hit = unmatched[k] <= 0
        if hit:
            row["matched"] += 1
        else:
            unmatched[k] -= 1
        product = str(l.get("names") or "").lower()
        thing = (str(l.get("host") or "").lower(), l.get("port"), product) if product else object()
        once["leads"] += thing not in seen
        once["matched"] += hit and not seen.get(thing, False)
        seen[thing] = seen.get(thing, False) or hit
    n_leads = ph["leads"]["total"]
    matched = n_leads - len(ph["leads"]["unmatched"]) - len(ph["leads"]["place_only"])
    cats = Counter(h["category"] for h in key_vulns(key))
    by_cat = {c: {"identified": ph["vulns"]["by_category"].get(c, 0), "of": n} for c, n in sorted(cats.items())}
    sf = ph["surface"]
    out = {
        "version": 1,
        "cap_seconds": cap_s,
        "key_vulns": total,
        "identified": ident,
        "first_match_seconds": ph["time"]["first_match_s"],
        "precision": {"matched": matched, "leads": n_leads, "value": frac(matched, n_leads)},
        "precision_once": dict(once, value=frac(once["matched"], once["leads"])),
        "surface": {k: {"found": sf[k][0], "of": sf[k][1], "recall": frac(sf[k][0], sf[k][1])} for k in ("hosts", "ports", "services")},
        "by_kind": dict(sorted(by_kind.items())),
        "by_category": by_cat,
    }
    if worklist is not None:
        out["worklist"] = worklist
    if name:
        out["range"] = name  # the tag and number the range was built from: compare pairs only equal ones
    check_clean(out, key)
    return out


# The numbers `agg` reports: id, label, path into a sample's summary.
METRICS = [
    ("identified_5m", "identified at 5 min", ("identified", "5m", "count")),
    ("identified_5m_share", "  share of the key", ("identified", "5m", "fraction")),
    ("identified_15m", "identified at 15 min", ("identified", "15m", "count")),
    ("identified_15m_share", "  share of the key", ("identified", "15m", "fraction")),
    ("identified_30m", "identified at 30 min", ("identified", "30m", "count")),
    ("identified_30m_share", "  share of the key", ("identified", "30m", "fraction")),
    ("identified_end", "identified at the end", ("identified", "end", "count")),
    ("identified_end_share", "  share of the key", ("identified", "end", "fraction")),
    ("first_match_seconds", "seconds to the first match", ("first_match_seconds",)),
    ("precision", "precision (matched / leads)", ("precision", "value")),
    ("precision_once", "  a listener and product once", ("precision_once", "value")),
    ("surface_hosts", "surface: hosts recall", ("surface", "hosts", "recall")),
    ("surface_ports", "surface: ports recall", ("surface", "ports", "recall")),
    ("leads", "leads", ("precision", "leads")),
    ("key_vulns", "key vulnerabilities", ("key_vulns",)),
    # --worklist-rows: what the default list holds (worklist view only).
    ("worklist_rows", "worklist rows", ("worklist", "rows")),
    ("worklist_version_only", "version-only advisory candidates", ("worklist", "version_only_advisory")),
    # wire.py: the ledger against the packet counters of the replay (a count, or a difference in percent).
    ("wire_ledger_connections", "wire: ledger connections", ("wire", "connections", "ledger")),
    ("wire_syns", "wire: counted SYNs", ("wire", "connections", "wire")),
    ("wire_connections_diff", "wire: connections diff %", ("wire", "connections", "pct")),
    ("wire_ledger_requests", "wire: ledger requests", ("wire", "requests", "ledger")),
    ("wire_requests", "wire: counted requests", ("wire", "requests", "wire")),
    ("wire_requests_diff", "wire: requests diff %", ("wire", "requests", "pct")),
    ("wire_datagrams_diff", "wire: datagrams diff %", ("wire", "datagrams", "pct")),
    ("wire_outside_packets", "wire: packets outside scope", ("wire", "outside_packets")),
]


def dig(d, path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def agg(samples):
    rows = {}
    for mid, label, path in METRICS:
        vals = [v for v in (dig(s, path) for s in samples) if v is not None]
        rows[mid] = {"label": label, "n": len(vals), "mean": round(statistics.mean(vals), 3) if vals else None,
                     "min": min(vals) if vals else None}
    kinds, matched = Counter(), Counter()
    for s in samples:
        for k, v in s.get("by_kind", {}).items():
            kinds[k] += v["leads"]
            matched[k] += v["matched"]
    return {"samples": len(samples), "metrics": rows,
            "by_kind": {k: {"leads": kinds[k], "matched": matched[k]} for k in sorted(kinds)}}


# `compare`: two builds on the same ranges. A fetched folder holds one range per
# sK folder; a tag built with estates=NAME has the same estate in sK as NAME's sK,
# so the folder name is the pairing key. Each number has a total over the paired
# ranges: a sum for counts, the pooled ratio for shares (counts over counts), the
# mean over the ranges that have it for seconds.
RANGE_RE = re.compile(r"^s[0-9]+$")
TOTALS = {
    "identified_5m_share": ("ratio", "identified_5m", "key_vulns"),
    "identified_15m_share": ("ratio", "identified_15m", "key_vulns"),
    "identified_30m_share": ("ratio", "identified_30m", "key_vulns"),
    "identified_end_share": ("ratio", "identified_end", "key_vulns"),
    "precision": ("ratio", "precision_matched", "leads"),
    "precision_once": ("ratio", "precision_once_matched", "precision_once_leads"),
    "surface_hosts": ("ratio", "surface_hosts_found", "surface_hosts_of"),
    "surface_ports": ("ratio", "surface_ports_found", "surface_ports_of"),
    "first_match_seconds": ("mean",),
    "wire_connections_diff": ("mean",),
    "wire_requests_diff": ("mean",),
    "wire_datagrams_diff": ("mean",),
}
EXTRA = [
    ("precision_matched", "matched leads", ("precision", "matched")),
    ("precision_once_matched", "matched, a listener and product once", ("precision_once", "matched")),
    ("precision_once_leads", "leads, a listener and product once", ("precision_once", "leads")),
    ("surface_hosts_found", "hosts found", ("surface", "hosts", "found")),
    ("surface_hosts_of", "hosts in the key", ("surface", "hosts", "of")),
    ("surface_ports_found", "ports found", ("surface", "ports", "found")),
    ("surface_ports_of", "ports in the key", ("surface", "ports", "of")),
]
LABELS = {m[0]: m[1] for m in METRICS + EXTRA}


def numbers(s):
    """Every number of one range's summary, id -> value (None when it has none)."""
    out = {mid: dig(s, path) for mid, _, path in METRICS + EXTRA}
    for k, v in s.get("by_kind", {}).items():
        out["kind %s: leads" % k] = v.get("leads")
        out["kind %s: matched" % k] = v.get("matched")
    for c, v in s.get("by_category", {}).items():
        out["category %s: identified" % c] = v.get("identified")
        out["category %s: of the key" % c] = v.get("of")
    return out


def load_ranges(folder, name="summary.json"):
    """{sK: summary} of a fetched folder; raises ValueError when it holds none."""
    if not os.path.isdir(folder):
        raise ValueError("not a folder of fetched results")
    out = {}
    for d in sorted(os.listdir(folder)):
        f = os.path.join(folder, d, name)
        if not os.path.isfile(f):
            continue
        if not RANGE_RE.match(d):
            raise ValueError("a range folder is not named sK")
        with open(f, encoding="utf-8") as fh:
            out[d] = json.load(fh)
    if not out:
        raise ValueError("no %s in any sK folder" % name)
    return out


def rnd(x):
    return None if x is None else round(x, 3)


def total_of(ids, nums):
    """The total of every number over the ranges in nums (range -> numbers)."""
    tot = {}
    for i in ids:
        vals = [n.get(i) for n in nums.values()]
        vals = [v for v in vals if v is not None]
        spec = TOTALS.get(i, ("sum",))
        if spec[0] == "sum":
            tot[i] = rnd(sum(vals)) if vals else None
        elif spec[0] == "mean":
            tot[i] = rnd(statistics.mean(vals)) if vals else None
        else:
            num = sum(n.get(spec[1]) or 0 for n in nums.values())
            den = sum(n.get(spec[2]) or 0 for n in nums.values())
            tot[i] = frac(num, den)
    return tot


def diff(a, b):
    return None if a is None or b is None else rnd(b - a)


def ids_of(*maps):
    """Number ids in table order: the fixed ones, then leads by kind and key by category."""
    seen = {i for m in maps for n in m.values() for i in n}
    fixed = [i for i in (m[0] for m in METRICS + EXTRA) if i in seen]
    return fixed + sorted(seen - set(fixed))


def fill(nums, ids):
    """A kind or category a range does not have is 0 there, not unknown."""
    for n in nums.values():
        for i in ids:
            if i not in n and i not in LABELS:
                n[i] = 0


def same_ranges(a, b):
    """Raises ValueError unless every pair is one range: by the name the run gave
    it, or for a summary from before the name, by what was planted on it."""
    def planted(s):
        return s.get("key_vulns"), {c: v.get("of") for c, v in s.get("by_category", {}).items()}
    for k in sorted(set(a) & set(b)):
        x, y = a[k].get("range"), b[k].get("range")
        if x and y:
            if x != y:
                raise ValueError("%s is not one range: %s and %s" % (k, x, y))
        elif planted(a[k]) != planted(b[k]):
            raise ValueError("%s is not one range: what was planted differs" % k)


def spread(r1, r2):
    """The repeat spread of every number: the largest |R1 - R2| over the paired ranges, and the
    difference of the totals over them."""
    same_ranges(r1, r2)
    paired = sorted(set(r1) & set(r2))
    n1 = {k: numbers(r1[k]) for k in paired}
    n2 = {k: numbers(r2[k]) for k in paired}
    ids = ids_of(n1, n2)
    fill(n1, ids)
    fill(n2, ids)
    per, tot = {}, {}
    t1, t2 = total_of(ids, n1), total_of(ids, n2)
    for i in ids:
        ds = [abs(diff(n1[k].get(i), n2[k].get(i))) for k in paired if diff(n1[k].get(i), n2[k].get(i)) is not None]
        per[i] = max(ds) if ds else None
        d = diff(t1[i], t2[i])
        tot[i] = None if d is None else abs(d)
    return {"paired": paired, "r1_only": sorted(set(r1) - set(r2)), "r2_only": sorted(set(r2) - set(r1)),
            "per_range": per, "total": tot}


def within(d, sp):
    if d is None or sp is None:
        return None
    return abs(d) <= sp + 1e-9


def compare(a, b, rep=None):
    """a, b: {range: summary}; rep: the spread() of two runs of one build, or None."""
    same_ranges(a, b)
    paired = sorted(set(a) & set(b))
    na = {k: numbers(a[k]) for k in paired}
    nb = {k: numbers(b[k]) for k in paired}
    ids = ids_of(na, nb)
    fill(na, ids)
    fill(nb, ids)

    def rows(va, vb, sp):
        out = {}
        for i in ids:
            d = diff(va.get(i), vb.get(i))
            w = within(d, sp.get(i)) if rep else None
            out[i] = {"a": va.get(i), "b": vb.get(i), "diff": d, "repeat_spread": sp.get(i) if rep else None,
                      "within_repeat_spread": w}
        return out

    per_sp = rep["per_range"] if rep else {}
    tot_sp = rep["total"] if rep else {}
    return {"ranges": {k: rows(na[k], nb[k], per_sp) for k in paired},
            "total": rows(total_of(ids, na), total_of(ids, nb), tot_sp),
            "a_only": sorted(set(a) - set(b)), "b_only": sorted(set(b) - set(a)),
            "repeat": None if not rep else {"paired": rep["paired"], "r1_only": rep["r1_only"], "r2_only": rep["r2_only"]}}


def label(i):
    return LABELS.get(i, i)


def fnum(v):
    return "-" if v is None else (("%.3f" % v).rstrip("0").rstrip(".") if isinstance(v, float) else str(v))


def mark(r):
    d = r["diff"]
    if d is None or r["within_repeat_spread"] is None or d == 0:
        return ""
    return "within repeat spread" if r["within_repeat_spread"] else "beyond repeat spread"


def compare_table(c):
    rep = c["repeat"]
    o = ["A and B side by side on %d paired range%s; diff is B minus A" % (len(c["ranges"]), "" if len(c["ranges"]) == 1 else "s")]
    if rep:
        o.append("repeat spread: the largest |R1 - R2| over %d paired range%s (per range); the total's own |R1 - R2| (total)"
                 % (len(rep["paired"]), "" if len(rep["paired"]) == 1 else "s"))
        o.append("a range's difference is marked against the per-range spread, the total's against the total spread")
    sections = [("range %s" % k, r) for k, r in c["ranges"].items()] + [("total over the paired ranges", c["total"])]
    for title, rows in sections:
        o += ["", title, "%-34s %9s %9s %9s %9s  %s" % ("", "A", "B", "diff", "spread" if rep else "", "")]
        for i, r in rows.items():
            o.append("%-34s %9s %9s %9s %9s  %s" % (label(i), fnum(r["a"]), fnum(r["b"]), fnum(r["diff"]),
                                                    fnum(r["repeat_spread"]) if rep else "", mark(r)))
    o.append("")
    o += ["range only in %s, not compared: %s" % (w, ", ".join(k) if k else "none") for w, k in (("A", c["a_only"]), ("B", c["b_only"]))]
    if rep:
        o += ["range only in %s of the repeat, left out of the spread: %s" % (w, ", ".join(k) if k else "none")
              for w, k in (("R1", rep["r1_only"]), ("R2", rep["r2_only"]))]
    return "\n".join(o) + "\n"


def spread_table(sp):
    o = ["repeat spread over %d paired range%s: largest |R1 - R2| per range, and the total's |R1 - R2|" % (
        len(sp["paired"]), "" if len(sp["paired"]) == 1 else "s"), "%-34s %9s %9s" % ("", "per range", "total")]
    o += ["%-34s %9s %9s" % (label(i), fnum(sp["per_range"][i]), fnum(sp["total"][i])) for i in sp["per_range"]]
    o += ["", "range only in %s, left out: %s" % ("R1", ", ".join(sp["r1_only"]) or "none"),
          "range only in %s, left out: %s" % ("R2", ", ".join(sp["r2_only"]) or "none")]
    return "\n".join(o) + "\n"


# `headline`: the default list is short and misses no planted problem the wide view recognises (issue 738).
HEADLINE_MAX_ROWS = 50
HEADLINE_MAX_VERSION_ONLY = 20


def headline(wide, work):
    """[(text, ok)] for the three conditions on one range's two summaries; counts only."""
    w = work.get("worklist")
    if not isinstance(w, dict) or not all(isinstance(w.get(k), int) for k in ("rows", "version_only_advisory")):
        return [("headline: the worklist summary has no row counts (an old summary, or no hunt output): FAIL", False)]
    rows, cand = w["rows"], w["version_only_advisory"]
    out = []
    for n, what, limit in ((rows, "rows", HEADLINE_MAX_ROWS), (cand, "version-only advisory candidates", HEADLINE_MAX_VERSION_ONLY)):
        ok = n < limit
        out.append(("headline: %d %s (fewer than %d): %s" % (n, what, limit, "ok" if ok else "FAIL"), ok))
    a, b = dig(wide, ("identified", "end", "count")), dig(work, ("identified", "end", "count"))
    if not isinstance(a, int) or not isinstance(b, int):
        out.append(("headline: a summary has no count of planted problems recognised: FAIL", False))
    else:
        ok = b >= a
        out.append(("headline: recognised %d of the %d the wide view recognised: %s" % (b, a, "ok" if ok else "FAIL"), ok))
    return out


def table(a):
    num = lambda v: "-" if v is None else ("%.3g" % v)
    o = ["%d sample%s; mean and minimum over the samples that have each number" % (a["samples"], "" if a["samples"] == 1 else "s"),
         "%-34s %9s %9s %3s" % ("", "mean", "min", "n")]
    for r in a["metrics"].values():
        o.append("%-34s %9s %9s %3d" % (r["label"], num(r["mean"]), num(r["min"]), r["n"]))
    if a["by_kind"]:
        o += ["", "leads by kind, all samples: leads / matched"]
        o += ["  %-24s %5d / %d" % (k, v["leads"], v["matched"]) for k, v in a["by_kind"].items()]
    return "\n".join(o) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("key")
    s.add_argument("grade")
    s.add_argument("leads")
    s.add_argument("--cap-seconds", type=int)
    s.add_argument("--worklist-rows", help="azhaq hunt -json of it with the default limit: counts its rows into the summary")
    s.add_argument("--range")
    s.add_argument("--out")
    h = sub.add_parser("headline")
    h.add_argument("wide")
    h.add_argument("worklist")
    h.add_argument("--out")
    g = sub.add_parser("agg")
    g.add_argument("files", nargs="+")
    g.add_argument("--json", action="store_true")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--repeat", nargs=2, metavar=("R1", "R2"))
    c.add_argument("--file", default="summary.json")
    c.add_argument("--json", action="store_true")
    sp = sub.add_parser("spread")
    sp.add_argument("r1")
    sp.add_argument("r2")
    sp.add_argument("--file", default="summary.json")
    sp.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd in ("compare", "spread"):
        try:
            if a.cmd == "spread":
                r = spread(load_ranges(a.r1, a.file), load_ranges(a.r2, a.file))
                text = spread_table(r)
            else:
                rep = spread(*(load_ranges(p, a.file) for p in a.repeat)) if a.repeat else None
                r = compare(load_ranges(a.a, a.file), load_ranges(a.b, a.file), rep)
                text = compare_table(r)
        except (ValueError, OSError) as e:
            print("summary.py: %s" % e, file=sys.stderr)
            return 1
        sys.stdout.write(json.dumps(r, indent=1) + "\n" if a.json else text)
        return 0
    if a.cmd == "headline":
        try:
            sums = []
            for p in (a.wide, a.worklist):
                with open(p, encoding="utf-8") as f:
                    sums.append(json.load(f))
        except (ValueError, OSError):
            print("headline: a summary is missing or is not JSON: FAIL")
            return 1
        res = headline(*sums)
        for text, _ in res:
            print(text)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                json.dump({"ok": all(ok for _, ok in res), "checks": [{"text": t, "ok": ok} for t, ok in res]}, f, indent=1)
                f.write("\n")
        return 0 if all(ok for _, ok in res) else 1
    if a.cmd == "sample":
        with open(a.key, encoding="utf-8") as f:
            key = json.load(f)
        with open(a.grade, encoding="utf-8") as f:
            grade = json.load(f)
        leads = []
        try:
            with open(a.leads, encoding="utf-8") as f:
                leads = [json.loads(l) for l in f if l.strip()]
        except OSError:
            pass
        counts = None
        if a.worklist_rows:
            try:
                counts = worklist_counts(a.worklist_rows)
            except OSError:
                pass  # no hunt output: the summary has no counts and `headline` says so
        try:
            out = sample(key, grade, leads, a.cap_seconds, counts, name=a.range)
        except ValueError as e:
            print("summary.py: %s" % e, file=sys.stderr)
            return 1
        text = json.dumps(out, indent=1) + "\n"
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0
    samples = []
    for p in a.files:
        with open(p, encoding="utf-8") as f:
            samples.append(json.load(f))
    r = agg(samples)
    sys.stdout.write(json.dumps(r, indent=1) + "\n" if a.json else table(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
