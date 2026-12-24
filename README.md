# azhaq

The only recon tool you need. This branch is a new start; it finds the names under a domain, the machines of a range with what runs on them, and the routes and parameters of a web server. Each is a command of its own for now.

    azhaq '*.example.com'         the names under a domain; with -sites also what each shows on its front page
    azhaq 192.0.2.0/24            machines, all their ports, products and versions
    azhaq https://example.com     the routes and parameters of one web server

Every fact is one line of JSON on standard output, with the command that shows it again. The last line, `run`, says what was asked, what each rule found, and what was left out: `not_asked` are addresses the time did not reach, `listened` what became of the pages asked for parameters, and `names_unheard` how many names could not be told apart there, by the reason. A run over machines ends with `webs`, what each web server took, the longest first.

| `kind` | What it says |
|---|---|
| `name` | a name under the domain, with its addresses |
| `site` | what answers at the front page of a name (`-sites`) |
| `port`, `product` | an open port; a product, and its version when something says it |
| `route`, `file`, `client-route` | an address that is there; `client-route` is one that only the browser tells apart |
| `param` | names a page takes, in the query, in a form or (`in`) in JSON |
| `open` | what stands open and should not, wherever it is: a listing, a key, a log, a debugger; `severity` is that of the template, else a choice |
| `access` | an address that not everybody is given the same way: `as` is the status each role got, `same` who got the same page (what sets two roles apart on many pages, a name or a menu, does not count), `linked` whose pages lead there. The rule `given without a link` is the one to look at first; `the same for all` and `kept from all` say that an address was compared. Addresses with a query are compared one by one, at most 3 that differ only in numbers |
| `hole` | known holes: by the version (`rule` is `version`; `exploited` are those known to have been used), or shown by the target's answer (`rule` is the template). `anywhere` marks an answer that a made-up address gets as well |

With a session, azhaq says who gets what:

    azhaq https://example.com -as 'admin=Cookie: s=1f3' -as 'customer=Cookie: s=9ab'

The target is read as each of them and as nobody. Addresses that end a session or take something away (`logout`, `delete`) are not asked; the last line lists them. It also says when a session ended on the way, or made no difference anywhere. A `Cookie` or `Authorization` header given with `-H` is treated as one such role, `me`.

`azhaq '*.example.com' -all` does all of it in one run: the names, what their front pages show, the ports of their machines, and every site that is not the same as another, read in full. Machines of Cloudflare, Fastly and CloudFront are named and not called; names that point into a private network are left out unless `-private` is given. What was left out has a line of its own (`skipped`). Give it hours: `-time 6h`.

Some things are only done when asked for: `-probe` sends the requests that show known holes and tries factory passwords (each is told only when a made-up one does not open the door as well), `-back HOST` adds those that make the target call an address: azhaq listens at HOST, this machine as the target reaches it, on a port of its own for each (`HOST:4000-4999` keeps to some ports), and tells a hole when the call comes twice; `called_by` is who called. And `-post` tries names of parameters in POST bodies and lets `-probe` send requests that write. Use them where the rules of the target allow it.

## How it is measured

The ruler answers one question: after azhaq ran once, which confirmed facts do the other tools still have that azhaq does not? The aim is none. `ruler/web.py` reads routes, `ruler/names.py` names, `ruler/hosts.py` machines, `ruler/params.py` parameters and `ruler/holes.py` what stands open and known holes.

- The other tools ran on the same targets: katana, ffuf, feroxbuster, ZAP, nuclei and arjun for routes; subfinder with dnsx, amass, bbot and assetfinder for names; nmap, naabu, httpx and nuclei for machines; arjun, x8, katana and ZAP for parameters. What they reported is asked again on the day of the reading.
- A route is confirmed when it answers twice the same way, and not the way two made-up names beside it are answered.
- A name is confirmed when two sets of public resolvers know it. Where a zone answers any name, it must also have an address that made-up names beside it do not get.
- A port is open when the machine itself lists it. A version is confirmed when it is the one the machine was built with, or when the port says it.
- A parameter is confirmed when the page answers it differently from made-up ones of the same length, six times each and in any order, or when a form declares it. Both names are taken out of the answers before they are compared.
- The ruler asks made-up routes, names and parameters too. If it confirms one, that target is not read.

To see where the memory of a long run goes, set `AZHAQ_HEAP=heap`: azhaq then writes a profile when it holds 1, 2, 4 and 8 GB.

## Data of others

`internal/web/words.txt` is `common.txt`, `long.txt` is taken from `raft-medium-directories.txt`, `params.txt` is `burp-parameter-names.txt`, and `internal/names/words.txt` is `subdomains-top1million-110000.txt`, all of [SecLists](https://github.com/danielmiessler/SecLists), MIT, copyright Daniel Miessler. `known.txt` and `rare.txt` are the paths that [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) ask for, MIT, copyright ProjectDiscovery, Inc. `internal/prints/prints.json.gz`, which tells products by their answers, is made by `gen.py` beside it from nuclei-templates and from the technology list of [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), MIT, copyright ProjectDiscovery, Inc, and from the fingerprints of [Recog](https://github.com/rapid7/recog), BSD-2-Clause, copyright Rapid7 (`internal/prints/RECOG-COPYING`). `internal/prints/plugins.txt` are the plugins that nuclei-templates know. `internal/prints/probes.json.gz`, the requests that show known holes, is made by `probes.py` from nuclei-templates. `internal/prints/holes.json.gz`, the known holes of applications and of plugins of WordPress by version, is made by `holes.py` from the feeds of the [National Vulnerability Database](https://nvd.nist.gov/), which are in the public domain; NVD does not endorse this program. The names in `internal/web/more.txt`, and the last 1,918 of those in `params.txt`, were counted by `internal/web/gen/names.py` in the index of [Common Crawl](https://commoncrawl.org/) and in the nuclei templates.

## Is another tool still needed?

`ruler/uselog.py install DIR` puts a stand-in in DIR for every recon tool on this machine. With DIR first in the `PATH` of a person or an agent, each call of one is a line in a local log (`~/.azhaq-uses.jsonl`): when, which tool, its arguments without secrets, how much it said. `ruler/uselog.py read ~/.azhaq-uses.jsonl` shows the calls on targets that azhaq had already looked at. Each of them is something azhaq lacks. Nothing leaves the machine.
