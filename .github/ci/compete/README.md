# Head-to-head runs

`compete.yml` runs azhaq beside the recon tools people use instead of it, each
tool configured the way its users run it, and grades every tool the same way.
It answers "how does azhaq compare with what a practitioner would really run",
which the bench (`bench/`, matched flags on the local labs) and the parity
replay (`parity.yml`, azhaq alone on an estate) do not.

Tag a commit of `next` (the workflow builds azhaq from the commit the tag is on,
so the commit must hold this folder) `compete-NAME`, with a message that names
the targets (`passive`, `sites`, `estate`) and, for estates, `count=N` (1 to 4),
`minutes=M` (azhaq's cap, default 30) and `groups=a,b` (default `stack,azhaq`).
`tools=a,b` runs only those passive tools, and `sites=a,b` only the sites whose
URL contains one of the words. `run.sh compete NAME WORDS...` pushes the tag on
HEAD; it needs the words and carries no Codex session (the secret `CODEX_AUTH_KEY`
is only a key here, for the estate seeds and the sealed artifacts):

```
.github/ci/run.sh compete p1 passive
.github/ci/run.sh compete s1 sites sites=testphp,testhtml5
.github/ci/run.sh compete e1 estate count=2 groups=stack,azhaq
```

## passive: public bug bounty domains

`passive-domains.txt` lists domains whose public programs put the wildcard in
scope. Only passive work is done on them: each tool asks third-party sources
(certificate logs, archives, search APIs), never the domain's own hosts.

| Tool | Command (per domain, 15 minute cap) |
| --- | --- |
| subfinder | `subfinder -d D -all -silent \| dnsx -silent -duc -a -aaaa -cname -resp -json` (one measured unit; dnsx 1.3.1, pinned in `../control/stack.tsv`) |
| assetfinder | `assetfinder --subs-only D` |
| amass | `amass enum -d D -config ~/.config/amass/config.yaml` (passive is its default; its own default config, no `-dir`: that folder is where enum looks for the config), then `amass subs -names -d D`; the engine and session logs are kept in `amass-D/` |
| bbot | `bbot -t D -p subdomain-enum -rf passive -y` |
| azhaq | `azhaq subs -d D -live -json` |
| gau | `gau --subs --threads 5 D` |
| waybackurls | `echo D \| waybackurls` |
| azhaq | `azhaq urls -d D -subs` |

No API keys are given to any tool. Each tool runs in a job of its own and all
jobs start together, so the sources are asked in the same window.

**Grading.** A public domain has no key, so the truth is built: every tool's
names for a domain are pooled, and each pooled name is resolved through public
resolvers (`verify-names.sh`). Wildcards are filtered by the harness itself,
not by any tool under comparison (`wildcards.py`): two made-up names are asked
under each parent zone, and a name whose every answer is among those is left
out. What is left must answer A, AAAA or CNAME again through other resolvers.
A tool is credited with the confirmed names it reported:

- **recall**: confirmed names it reported / confirmed names in the pool
- **precision**: confirmed names it reported / names it reported
- **unique**: confirmed names no other tool reported
- **unverified share**: names it reported that the check did not confirm, over names it reported (1 less precision)

Each name tool is read for what it reports as live: azhaq's rows at tier `dns` or
`http` (`subs -live` prints no other), and the rows of `subfinder | dnsx` that
carry an answer. bbot is read as before. The table prints, per tool, those
live names, how many the check confirmed, recall, precision, unverified share,
time and peak memory.

**Bars.** azhaq's `subs -live` against `subfinder | dnsx`, in `compare_names`:
confirmed names at least 0.95 times its count on every domain; unverified
share at most its; time under 2 times and peak memory under 2 times its. A
missed bar, a failed or capped run, or a domain with no DNS check makes
`grade` exit 1, so the grade step fails. The table, `summary.json` and the
public counts are printed and published first (the notice and the publish
step run whatever the grade's status). `grade --table-only` prints the table
and exits 0, for a run that only wants the numbers.

Archived URLs cannot be confirmed without requesting them, which would reach
the programs' hosts, so they are compared by overlap only (share of the pooled
distinct URLs, and URLs no other tool listed).

Every run is measured by `measure.sh`: wall time, CPU time and peak memory of
the whole process tree (a cgroup per run), exit code, and whether the cap
stopped it.

## estate: the trial's estates, graded against their key

Each sample builds a fresh estate from a secret seed (`parity/seed.sh`,
`range/build.py`, `range/up.py`), as the parity replay does. Every group of
tools runs on a runner of its own, on the same estate (the seed is the same),
with the same tools and wordlists installed. The estate's names resolve for
every tool through the system resolver too (split DNS for its domain only),
and what each step sends to the range and to its resolver is counted
(`targets.sh`: new TCP connections, UDP packets, bytes).

`estates=NAME` in the tag's message builds the estates of the earlier tag
`compete-NAME` instead of fresh ones (the seed is that tag's), so a later
build of one group (`groups=azhaq`) is measured on the estates the earlier
run's groups were: the two runs' counts are of the same hosts.

| Group | What runs |
| --- | --- |
| `azhaq` | the documented flow, unchanged (`parity/replay.sh`: `run -domain -cidr -resolvers -ports default -verify`, `hunt`, `export`) |
| `stack` | the usual chain, step by step, with the flags experienced users and the recon frameworks give each tool (below) |

The stack's steps, in the order a practitioner runs them (`estate.sh`):

| Step | Command (wordlists from SecLists at the bench's pinned commit) |
| --- | --- |
| names-puredns | `puredns bruteforce subdomains-top1million-110000.txt D -r NS --resolvers-trusted NS -l 0 --wildcard-tests 30` |
| names-dnsx | `dnsx -d D -w subdomains-top1million-110000.txt -r DNS -auto-wildcard -a -resp -t 500 -retry 2 -json` |
| names-alterx | `alterx -l NAMES -enrich \| puredns resolve -r NS` |
| vulns-takeover | `nuclei -l NAMES -tags takeover -rl 500 -c 50 -ni` (as reconFTW checks takeovers) |
| ports-top | `naabu -host NET -top-ports 1000 -rate 5000 -c 25 -retries 3 -verify -json` |
| web-httpx | `httpx -l NAMES+OPEN_PORTS -p <94 web ports> -threads 100 -rl 500 -pa -title -tech-detect -status-code -web-server -location -ip -cname -cdn -fhr -json` |
| vulns-nuclei | `nuclei -l WEB+OPEN_PORTS -rl 500 -c 50 -ni -jsonl` (the default templates, every severity) |
| ports-all | `naabu -list LIVE -p - -rate 5000 -c 25 -retries 3 -verify -json` |
| services-nmap | `nmap -sV -sC -Pn -n --open -T4 --max-retries 2 -p OPEN ADDRESS` per address |
| crawl-katana | `katana -list WEB -d 3 -jc -kf all -fs rdn -c 10 -p 10 -rl 500 -jsonl` |
| fuzz-ffuf | `ffuf -u WEB/FUZZ -w raft-medium-directories.txt -ac -mc all -fc 404 -sf -se -t 100 -recursion -recursion-depth 2 -maxtime 900` per web root |
| params-arjun | `arjun -i CRAWLED -m GET -t 20 -T 15 -c 250` (at most 500 endpoints, as reconFTW runs it: five threads a core) |
| shots-gowitness | `gowitness scan file -f WEB --threads 12 --timeout 30 --write-jsonl` |

The estates serve no UDP services, so no UDP scan runs. naabu runs as the
runner's user (a connect scan), as azhaq does.

**Grading** (`estate_rows.py`, `estate_grade.py`). Each step's own output is
read into the files the trial's grader reads (`range/grade.py`): a surface
file (hosts, ports, services named) and leads in the trial's format. A lead is
what `parity/to_leads.py` counts for azhaq, so both sides are read alike: a
service named with a product (nmap), a web answer's technology or server
(httpx), a finding (nuclei). Per step and for the group as a whole, from the
group's start:

- surface: key hosts, ports and services named
- vulnerabilities: key entries a lead identifies, by CVE or by product, and the
  seconds to the first one
- names: key names reported, hidden names (served by the proxy only) reported,
  and names the key does not hold (a wildcard's answers, guesses)
- identification: of the key's services, how many were named with product and
  version (`parity/ident.py`, the same rule for both sides)
- time, CPU, peak memory, connections and packets sent

## sites: public sites built for scanner testing

`sites.txt` lists sites their owners publish for testing scanners. Each is
mapped from a runner of its own, GET only, at about 10 requests a second, with
an identifying user agent (`sites.sh`):

| Tool | Command |
| --- | --- |
| katana | `katana -u URL -d 3 -jc -kf all -fs fqdn -c 3 -p 3 -rl 10` (the site's host only) |
| ffuf | `ffuf -u URL/FUZZ -w common.txt -ac -mc all -fc 404 -sf -se -t 5 -rate 10` |
| arjun | `arjun -i CRAWLED -m GET -t 2 -d 0.5` (the first 10 pages katana crawled) |
| nuclei | `nuclei -u URL -t LIST -rl 10 -c 5`: the technology, exposure and panel templates whose every request is a GET (`get_templates.py`; none intrusive) |
| zap | an automation plan: the traditional spider only (no form processed, so none posted), 10 minutes, its context the site's origin, one thread; paced by the Network add-on's rate limit (one rule, 10 a second, set in `zap.properties` with `-configfile`); `-silent`; then the alerts its passive rules raised and an export of every URL it requested (also as HAR, with each request's start time). Not `zap-baseline.py`: its spider posts forms and its browser spiders click and submit |
| azhaq | `crawl -d 3 -fs fqdn -rl 10`, `dirs -w common.txt -rate 10`, `params` on the same pages, and `run -url URL -allow =HOST:PORT -rate 10` |

Every tool is held to the site's own host and port: a site's permission does not cover its
subdomains or other ports (a bare `-allow HOST` lets `run` probe every name under HOST).

**Grading** (`sites_pool.py`). The routes (a URL without its query; static
files left out) every tool reported are pooled, and each is asked once with a
plain GET, redirects not followed, beside a made-up path of the same shape in
the same directory. A route is confirmed when it does not answer 404 or 410
and does not answer like the made-up path (a catch-all). Only what a tool
reports counts: its result file, not its logs (azhaq's request ledger lists
every request made, found or not). Per tool: routes reported and confirmed,
recall against all confirmed routes, precision, routes no other tool found,
parameters, time, memory and connections.

## Output

What the tools found, and the graded sets, are encrypted to the maintainer's
age key and published under `compete/NAME/` on the `ci-results` branch. Between
jobs of one run they travel as artifacts encrypted with a key derived from the
run id (`seal.sh`). The log shows counts only.

Each graded group also publishes a public `counts.json` beside its encrypted summary.
It holds the commit, the run start time in Unix seconds and numeric measurements.
Per-domain counts follow the input list order. Missing or failed verification and an empty answer for a nonempty pool are
reported as null. If public count generation fails, the publish step emits
a warning and still uploads the encrypted files.
The sites table counts the union of confirmed reference routes and its overlap
with the default map. [The release report](../gate/README.md) reads these files.
