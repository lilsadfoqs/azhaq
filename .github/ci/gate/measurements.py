"""Refresh the measured claims from the latest checked-in records, or check them in CI."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REPO = "https://github.com/lilsadfoqs/azhaq"
# Anchor each narrow claim to one check, independent of its position in the record.
CHECKS = {
    "subfinder": ("subs -live hackerone.com: every confirmed live name", "Live names accounted for, including source failures"),
    "dnsx": ("dns record types: azhaq's JSON values equal dnsx's", "DNS record values"),
    "httpx": ("probe: status, title and tech", "Status, title and technology on shared hosts"),
    "katana": ("known routes ≥ katana", "Known routes across the lab apps"),
    "ffuf": ("fuzz http://127.0.0.1:3101/: the JSON report", "JSON results excluding duration"),
    "gau": ("urls vulnweb.com: every URL", "Archive URLs accounted for, including explained drops"),
    "arjun": ("params: results ≥", "Parameter names checked against the lab server"),
    "naabu": ("ports 127.0.0.1 1-65535: results ≥", "Listening TCP ports on the lab host"),
    "gowitness": ("screenshots: results ≥", "Decodable, nonblank screenshots"),
    "notify": ("notify: the same requests", "Message bodies and content types at the stub"),
}


COUNTED = "TCP connections to the targets are counted by the runner's packet filter, the same way for each tool; the requests inside TLS are not visible there."


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def records(folder):
    return sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / folder).glob("*.json"))


def replacements(checks):
    for tool, (prefix, job) in CHECKS.items():
        matches = [(i, c) for i, c in enumerate(checks) if c["name"].startswith("[default] " + prefix)]
        if len(matches) == 1 and matches[0][1]["pass"] is True:
            yield tool, job, matches[0][0]


def section(text, name, lines):
    before, rest = text.split("<!-- " + name + ":begin -->")
    _, after = rest.split("<!-- " + name + ":end -->")
    return before + "<!-- " + name + ":begin -->\n" + "\n".join(lines) + "\n<!-- " + name + ":end -->" + after


def fit(record, path):
    tools, claims = [], []
    rows = [f"Source: [bench {record['commit']}]({REPO}/blob/next/{path}). Row numbers start at one in the checks array.", "",
            "| Tool | Job | Passing check |", "| --- | --- | --- |"]
    for tool, job, index in replacements(record["checks"]):
        tools.append(tool)
        line = f"| {tool} | {job} | {index+1} |"
        rows.append(line)
        claims.append(f"docs-fit.{tool}\tdocs/FIT.md\t{line}\tfile:{path}")
    names = ", ".join(tools[:-1]) + " and " + tools[-1] if len(tools) > 1 else "".join(tools)
    return names, rows, claims


def pairs(kind, samples):
    if kind == "estate":
        groups = {side: [s for s in samples if s["side"] == side] for side in ("azhaq", "stack")}
        if not groups["azhaq"] or sorted(s["sample"] for s in groups["azhaq"]) != sorted(s["sample"] for s in groups["stack"]):
            raise ValueError("unpaired estate samples")
        yield "Planted issues named", "identified", groups
    elif kind == "sites":
        for ours, refs in (("azhaq-run", ["zap", "nuclei"]), ("azhaq-crawl", ["katana"]), ("azhaq-dirs", ["ffuf"])):
            yield "Confirmed routes", "confirmed", {t: [s["tools"][t] for s in samples] for t in [ours] + refs}
        yield "Parameters", "params", {t: [s["tools"][t] for s in samples] for t in ("azhaq-params", "arjun")}
    else:
        for key, job, metric, ours in (("names", "Confirmed names", "confirmed", "azhaq-subs"),
                                       ("urls", "Reported URLs", "reported", "azhaq-urls")):
            tools = samples[0][key]
            yield job, metric, {t: [tools[t]] for t in [ours] + sorted(tools.keys() - {ours})}


def totals(rows, field):
    count = sum(r[field] for r in rows)
    seconds = sum(r["seconds"] for r in rows)
    peaks = [r.get("peak_mb", r.get("max_peak_mb")) for r in rows]
    peak = None if None in peaks else max(peaks)
    connections = sum(r["tcp_connections"] for r in rows) if all("tcp_connections" in r for r in rows) else None
    return count, seconds, peak, connections


def comparisons():
    runs = {}
    for path in records("bench/compete"):
        run = json.loads(read(path))
        kind = run["samples"][0]["kind"]
        if kind not in runs or runs[kind][0]["date"] < run["date"]:
            runs[kind] = run, path
    lines = ["### Head-to-head", "",
             "Latest successful run on file for each group. Tool links open the command lines at the measured commit. "
             "Counts and seconds are totals across samples, memory is the highest peak. "
             "**Behind** marks a lower count or higher cost than a reference in the same comparison. "
             f"Route totals overlap across tools. {COUNTED} A dash means unreported.", ""]
    claims = [f"readme.compete-connections\tREADME.md\t{COUNTED}\tfile:.github/ci/compete/targets.sh"]
    for kind in ("passive", "sites", "estate"):
        run, path = runs[kind]
        commit = run["commit"]
        label = f"[{kind} {run['tag']}]({REPO}/actions/runs/{run['run']})"
        source = f"{label} · {run['date'][:10]} · {run['version']} · [{commit[:8]}]({path})"
        claims.append(f"readme.compete-{kind}\tREADME.md\t{source}\tfile:{path}")
        lines.extend([source, "", "| Job | Command | Count | Seconds | Peak MB | TCP connections | Failed runs |",
                      "| --- | --- | ---: | ---: | ---: | ---: | ---: |"])
        for job, field, group in pairs(kind, run["samples"]):
            values = {name: totals(rows, field) for name, rows in group.items()}
            refs = list(values.values())[1:]
            for name, numbers in values.items():
                cells = []
                for i, n in enumerate(numbers):
                    cell = "—" if n is None else f"{n:,.1f}".removesuffix(".0")
                    if i == 0 and field == "identified":
                        cell += "/" + str(sum(r["of"] for r in group[name]))
                    if name.startswith("azhaq") and n is not None and any(
                            x[i] is not None and (n < x[i] if i == 0 else n > x[i]) for x in refs):
                        cell += " **Behind**"
                    cells.append(cell)
                row = group[name][0]
                failed = f"{row['failed_runs']}/{row['runs']}" if "failed_runs" in row else "—"
                command = f"[{name}]({REPO}/blob/{commit}/.github/ci/compete/{kind}.sh)"
                line = "| " + " | ".join([job, command, *cells, failed]) + " |"
                lines.append(line)
                claims.append(f"readme.compete-{kind}-{name}\tREADME.md\t{line}\tfile:{path}")
        lines.append("")
    return lines, claims


def pages():
    path = records("bench/history")[-1]
    names, rows, claims = fit(json.loads(read(path)), path)
    lines, ledger = comparisons()
    readme = section(read("README.md"), "compete", lines)
    sentence = ("For the [measured jobs](docs/FIT.md), it stands in for " + names +
                ", with their flags and JSON field names.") if names else "See the [measured jobs](docs/FIT.md)."
    readme, n = re.subn(r"(?<=binary for reconnaissance\. ).*?(?= It adds what)", sentence, readme)
    if n != 1:
        raise ValueError("missing README introduction")
    existing = [s for s in read("docs/claims/README.tsv").splitlines() if not s.startswith("readme.compete-")]
    return {"README.md": readme, "docs/FIT.md": section(read("docs/FIT.md"), "fit", rows),
            "docs/claims/FIT.tsv": "\n".join(claims) + "\n",
            "docs/claims/README.tsv": "\n".join(existing + ledger) + "\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for path, content in pages().items():
        if args.write:
            (ROOT / path).write_bytes(content.encode("utf-8"))
        elif not (ROOT / path).exists() or read(path) != content:
            raise SystemExit(path + " is stale. Run python3 .github/ci/gate/measurements.py --write")
