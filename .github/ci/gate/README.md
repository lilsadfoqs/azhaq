# Release gate report

One table of every bar a release must meet, with the value each run measured,
the bound, and whether it passes. It replaces comparing the bench output, the
parity table and the head-to-head tables by hand before a tag.

```
.github/ci/fetch.sh bench NAME DIR                  # the bench record
.github/ci/parity/fetch.sh NAME DIR                 # one folder per parity run
python3 -I .github/ci/gate/report.py --release v0.30.0 --commit SHA \
  --bench bench-NAME=DIR --bench-prev bench-OLD=DIR \
  --parity-prev parity-OLD=DIR --parity parity-NEW=DIR \
  --repeat parity-NEW=DIR parity-AGAIN=DIR [--json]
```

`report.py` only reads folders the fetch scripts brought back; it never fetches
or decrypts. `NAME=` is the run's tag; without it the folder's name is shown.
The candidate's parity run and the repeat must use the previous release's
ranges (the parity tag word that reuses a run's ranges), so they pair range by range.

| Source | What is read | Used for |
| --- | --- | --- |
| bench | the record `DIR/<date>-<commit>.json`, its `checks` list (name, pass) | every check passes; no check that passed in the previous release fails |
| parity | `summary.json` and `summary-worklist.json` of each range, through `parity/summary.py compare ... --json` | not below the previous release, with the repeat spread; the headline view against the wide view |
| head-to-head | Repeat `--compete compete-NAME=DIR` for each run folder from `ci-results/compete/NAME`. The report reads only `counts.json` files. | Issues, time and identification on paired ranges, passive results across windows, and route and parameter coverage by site. |

Keep the same domain list and order across three passive windows at least six hours apart. A missing DNS measurement stays unknown. Each estate sample needs both groups from the same run. Pass `--commit SHA` to require every count file to match that commit.

`--commit SHA` also refuses a bench record taken on another commit.

## Results

| Result | Meaning |
| --- | --- |
| pass | the value meets the bound |
| fail | it does not, beyond the repeat spread |
| undecided | the value is below the bound by no more than the repeat spread: run one more tag on four more ranges and decide on all of them; if it is still undecided it counts as a fail |
| no value | the run that measures it was not given, or has no reader here |
| no bound yet | the bar's bound is not decided; the entry says from which release this fails |
| later release | the bar starts in a later release than the one asked for; it does not count |

Exit 0 only when every bar that applies to `--release` passes. Undecided exits 1.

## Bars

`bars.json` lists every bar: `metric`, `source`, `check` (how it is read),
`bound` (text; `null` when not decided), `from` (the first release it applies
to) and the plan item it comes from. A bar changes only through a commit that
edits this file. Bounds are only those the release plan, the bench README and
the product rules state; the table shows the previous release's actual number
where the bound is "not below the previous release".

Left for later, because the run that measures them does not exist yet or
publishes nothing this report can read: the ledger against the packet counters
(#740), the printed counts against the stored rows, the first-finding and
whole-range port bench jobs (#645, #650), the held-out products, the
read-only detections against the reference tool, the size of the headline
list, the export's archive-only URLs (#758), the roles job (#768, its bar is
`null` until the first number exists). A missing head-to-head group reads
"no value". Supply both sides of every range in a run. For the per-domain
comparison supply three windows at least six hours apart. A domain with
zero confirmed names on both sides leaves the comparison undecided (no value).
Identification counts need a nonzero reference total. Only sites with confirmed
routes and at least one reference parameter count toward T34-3. The s0 records
have two such sites, although the historical g0 note reports none.

## The release

`release.yml` requires a tag message that carries the line

```
python3 -I .github/ci/gate/report.py --release v0.30.0 --commit SHA ... --tag-line
gate-report: release=v0.30.0 commit=SHA result=pass bars=HASH runs=bench-NAME,parity-NEW
```

and `check-tag.sh` refuses the tag unless the line names this tag and commit,
says `pass`, holds the hash of the `bars.json` committed at that commit, and
each run it names is a tag on that commit. Tag with
`git tag -a v0.30.0 -m "release v0.30.0" -m "$(report.py ... --tag-line)"`.

What this does not check: the numbers. The results are encrypted on the
`ci-results` branch, so the workflow cannot read them without a decryption
step; the line is the report's run, attested by whoever tags. Checking the
numbers in the workflow, and a status the report run leaves on the commit,
come when the results can be read there.
