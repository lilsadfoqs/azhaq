# Head-to-head runs

`compete.yml` runs azhaq beside the recon tools people use instead of it, each
tool configured the way its users run it, and grades every tool the same way.
It answers "how does azhaq compare with what a practitioner would really run",
which the bench (`bench/`, matched flags on the local labs) and the parity
replay (`parity.yml`, azhaq alone on an estate) do not.

Push a tag `compete-NAME` whose message names the targets:

```
git tag -a compete-p1 -m "passive" && git push origin compete-p1
```

## passive: public bug bounty domains

`passive-domains.txt` lists domains whose public programs put the wildcard in
scope. Only passive work is done on them: each tool asks third-party sources
(certificate logs, archives, search APIs), never the domain's own hosts.

| Tool | Command (per domain, 15 minute cap) |
| --- | --- |
| subfinder | `subfinder -d D -all -silent -oJ` |
| assetfinder | `assetfinder --subs-only D` |
| amass | `amass enum -d D` (passive is its default), then `amass subs -names -d D` |
| bbot | `bbot -t D -p subdomain-enum -rf passive -y` |
| azhaq | `azhaq subs -d D -json` |
| gau | `gau --subs --threads 5 D` |
| waybackurls | `echo D \| waybackurls` |
| azhaq | `azhaq urls -d D -subs` |

No API keys are given to any tool. Each tool runs in a job of its own and all
jobs start together, so the sources are asked in the same window.

**Grading.** A public domain has no key, so the truth is built: every tool's
names for a domain are pooled, and each pooled name is resolved by dnsx through
public resolvers twice: first with wildcard answers left out (`-wd`), then
through other resolvers that must also answer A, AAAA or CNAME. A tool is
credited with the confirmed names it reported:

- **recall**: confirmed names it reported / confirmed names in the pool
- **precision**: confirmed names it reported / names it reported
- **unique**: confirmed names no other tool reported

Archived URLs cannot be confirmed without requesting them, which would reach
the programs' hosts, so they are compared by overlap only (share of the pooled
distinct URLs, and URLs no other tool listed).

Every run is measured by `measure.sh`: wall time, CPU time and peak memory of
the whole process tree (a cgroup per run), exit code, and whether the cap
stopped it.

## Output

What the tools found, and the graded sets, are encrypted to the maintainer's
age key and published under `compete/NAME/` on the `ci-results` branch. Between
jobs of one run they travel as artifacts encrypted with a key derived from the
run id (`seal.sh`). The log shows counts only.
