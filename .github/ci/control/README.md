# orvel

orvel is a front end over a set of well-known recon tools. Each subcommand runs
one of them, passes your arguments through unchanged, and exits with that
tool's own exit code. **The tools' own documentation applies** to everything
orvel runs: `orvel SUBCOMMAND -h` shows the tool's own help.

orvel makes no claims of its own. It has no scope enforcement, no request
ledger, no safety features and no output format of its own: it sends what the
tools send, and prints what they print. Use it only on targets you are
authorized to test.

## The tools behind each subcommand

| Subcommand | Tool | Version |
| --- | --- | --- |
| `subs` | subfinder | 2.17.0 |
| `resolve` | dnsx | 1.3.1 |
| `perms` | alterx | 0.1.0 |
| `probe` | httpx | 1.12.0 |
| `crawl` | katana | 1.8.0 |
| `fuzz` | ffuf | 2.3.0 |
| `params` | arjun | 2.2.7 |
| `urls` | gau | 2.2.4 |
| `ports` | naabu | 2.6.1 |
| `scan` | nmap | the Ubuntu package (apt) of the machine; `orvel version` prints it |
| `vulns` | nuclei | 3.11.1 (templates are fetched by nuclei itself, as it normally does) |
| `shots` | gowitness | 3.2.2 |

The tools sit in the same folder as `orvel` (`./bin`), and `orvel version`
prints this table as installed. `orvel help` lists the subcommands.

```
orvel subs -d example.com -silent          # subfinder -d example.com -silent
orvel scan -sV -p 80,443 192.0.2.10        # nmap -sV -p 80,443 192.0.2.10
orvel version | orvel help
```

## `orvel run [-r RESOLVERS] TARGET...`

The chain experienced users run over these tools, with the flags they give
each, and nothing more than the commands below. TARGET is a domain, an address
or a range. The output goes to the folder `orvel-run-DATE` (or the folder in
`ORVEL_OUT`), each tool's output in its own file (JSON lines, nmap's XML in
`nmap/`), and the script prints where. `-r` (an address, or a file of
addresses) goes to every tool below that resolves names, as its `-r`; nuclei's
`-r` takes only a file, so an address is first written to `resolvers.txt` in
the folder.

1. `subfinder -dL domains.txt [-r RESOLVERS] -all -duc -silent -oJ -o subfinder.jsonl` (domains only)
2. `dnsx -d domains.txt -w WORDLIST [-r RESOLVERS] -auto-wildcard -a -resp -duc -silent -json -o brute.jsonl`
   (DNS brute force; only with a wordlist, below)
3. `alterx -l hosts.txt -enrich -silent -o alterx.txt` (permutations of the names so far; only with a wordlist)
4. `dnsx -l alterx.txt [-r RESOLVERS] -auto-wildcard -a -resp -duc -silent -json -o permutations.jsonl`
   (the permutations that resolve; only with a wordlist)
5. `dnsx -l hosts.txt [-r RESOLVERS] -a -cname -resp -duc -silent -json -o dnsx.jsonl` (the domains and
   every name found above)
6. `nuclei -l names.txt [-r RESOLVERS] -tags takeover -ni -duc -silent -jsonl -o nuclei-takeover.jsonl`
   (the names dnsx resolved)
7. `naabu -list resolved.txt [-r RESOLVERS] -top-ports 1000 -duc -silent -json -o naabu.jsonl`
   (the names dnsx resolved, and any address or range given)
8. `httpx -l hostports.txt [-r RESOLVERS] -title -tech-detect -status-code -web-server -follow-host-redirects -duc -silent -json -o httpx.jsonl`
   (`host:port` from naabu)
9. `nmap -sV -Pn -n --open -p PORTS -oX nmap/nmap-ADDRESS.xml ADDRESS` (once for each address naabu found
   open ports on, PORTS being its open ports; the address naabu reports for a name)
10. `katana -list urls.txt [-r RESOLVERS] -d 3 -jc -kf all -fs rdn -duc -silent -jsonl -o katana.jsonl`
    (the URLs httpx found)

The wordlist for steps 2 to 4 is the file in `ORVEL_WORDS`, else
`orvel-words.txt` beside `orvel` (the installer puts SecLists'
`subdomains-top1million-110000.txt` there, pinned by its sha256). With neither,
those three steps are skipped, and the script says so on stderr. They are skipped too
when the targets hold no domain.

`ORVEL_NO_PASSIVE=1` leaves step 1 out, for a scope that allows no question to a
public source: the names then come from the brute force and the permutations.
`orvel run -h` prints the usage and starts no tool, and a word that starts with
`-` and is not `-r` is a usage error (exit 2), not a target.

A tool that exits non-zero stops the run, with its exit code. A stage that
finds nothing stops it with exit 0 and says so on stderr. ffuf, arjun, gowitness and nuclei's
full template scan are not part of `run`: they are subcommands (`fuzz`, `params`,
`shots`, `vulns`).

## Installing

`install-stack.sh DIR` (in the repository's `.github/ci/control/`) puts orvel,
this README as `orvel-README.md` and the pinned tools above in DIR: release
binaries checked against their sha256, arjun in a virtualenv behind a wrapper,
nmap from apt, and the wordlist `orvel run` uses as `orvel-words.txt` (`words.tsv`,
checked against its sha256). The pins are the ones the repository's `bench` uses for
the same tools; nuclei's and alterx's are their own.
