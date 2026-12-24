# azhaq

The only recon tool you need. This branch is a new start; it maps web routes, and nothing else yet.

    azhaq TARGET

Every fact is one line of JSON on standard output, with the command that shows it again. The last line says what was asked, what each rule found, and what was not asked.

## How it is measured

`ruler/web.py` answers one question: after azhaq ran once, which confirmed routes do the other tools still have that azhaq does not? The aim is none.

- The other tools (katana, ffuf, ZAP, nuclei, arjun) ran on the same sites; their confirmed routes are kept.
- A route is confirmed when it answers twice the same way, and not the way two made-up names beside it are answered.
- The ruler asks made-up routes too. If it confirms one, that site is not read.

## Data of others

`internal/web/words.txt` is `common.txt`, and `long.txt` is taken from `raft-medium-directories.txt`, both of [SecLists](https://github.com/danielmiessler/SecLists), MIT, copyright Daniel Miessler. `known.txt` and `rare.txt` are the paths that [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) ask for, MIT, copyright ProjectDiscovery, Inc.
