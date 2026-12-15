"""Publish only numeric measurements, never names, routes or raw tool output."""
import json
import math
import os
import sys
from pathlib import Path

PASSIVE = {"azhaq-subs", "subfinder", "bbot", "amass", "assetfinder", "gau", "waybackurls", "azhaq-urls"}
SITES = {"azhaq-run", "azhaq-crawl", "azhaq-params", "azhaq-dirs", "ffuf", "katana", "zap", "arjun", "nuclei"}


def numbers(row, fields):
    result = {}
    for key in fields.split():
        value = row.get(key)
        if value is None:
            continue
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError("invalid count for " + key)
        result[key] = value
    return result


def counts(kind, summary):
    if kind == "estate":
        total = summary["group_total"]
        out = numbers(total["measure"], "seconds peak_mb tcp_connections requests udp_packets failed_steps")
        out.update(numbers(total["vulns"], "identified of strong"))
        out.update(numbers(summary.get("ident", {}), "product version services"))
        for key in ("hosts", "ports", "services"):
            out[key + "_found"] = numbers({key: total["surface"][key][0]}, key)[key]
        return out
    if kind == "sites":
        out = numbers(summary, "site_routes_confirmed pooled asked reference_routes matched_routes")
        out["tools"] = {}
        for tool in sorted(SITES & summary["tools"].keys()):
            row = summary["tools"][tool]
            fields = numbers(row, "reported confirmed unique_confirmed params recall precision")
            fields.update(numbers(row["measure"], "seconds peak_mb tcp_connections requests"))
            out["tools"][tool] = fields
        return out
    if kind != "passive":
        raise ValueError("unknown group")
    out = numbers(summary, "domains")
    for group in ("names", "urls"):
        out[group] = {}
        for tool in sorted(PASSIVE & summary[group].keys()):
            row = summary[group][tool]
            fields = numbers(row, "reported confirmed unique_confirmed recall precision unverified_share unique seconds requests max_peak_mb failed_runs runs")
            if group == "names":
                fields["per_domain"] = [numbers({"n": n}, "n").get("n") for n in row["per_domain"]]
            out[group][tool] = fields
    return out


if __name__ == "__main__":
    kind, source, dest = sys.argv[1:]
    data = counts(kind, json.loads(Path(source).read_text(encoding="utf-8")))
    data.update(kind=kind, commit=os.environ["GITHUB_SHA"], started=int(os.environ["STARTED"]))
    Path(dest).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
