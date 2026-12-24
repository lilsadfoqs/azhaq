# Public comparison records

The initial snapshots transcribe numeric fields from the public job annotations and GROUP totals in the job logs. The run and job IDs point back to GitHub Actions. The sites annotations contain totals per tool, without the route intersections needed to reconstruct the historical coverage metric. HTTP request counts were not recorded, and ZAP's peak memory is left out: it ran in a container, and what was measured was the docker command. Times have the precision of the published tables.

For a new successful run, store one JSON file here with its tag, UTC date, commit, version, run ID and samples. Each sample is a public `counts.json` from the corresponding group. For estates include the sample number and side from the parent directory. Keep names, paths and raw logs out of these files.

Run `python3 .github/ci/gate/measurements.py --write` after adding records here or updating bench history. The script selects the newest record for each group and refreshes the README, the fit page and their claims. CI runs the same calculation with `--check`.
