# source-limit probe

`source_limit.py` measures how many calls the keyless passive source behind `subs`
takes in a row, and how long it refuses after that. Its limit is not documented, and
the pace `subs` keeps between calls was a chosen number, so the limit is measured on
the hosted runners, where `subs` runs in CI.

Start it from a bench tag; this runs only the `source-limit` job (no bench job):

```
.github/ci/run.sh bench NAME limit=example.com,example.org
```

The words are domains: letters, digits, dots and hyphens, comma-separated. The job
log holds one line per call and a summary table.

Run it by hand against any URL with one `{domain}` (the default is the URL the source
asks, `https://api.subdomain.center/?domain={domain}&engine=cuttlefish`):

```
python3 -I .github/ci/bench/source_limit.py [--url TEMPLATE] [--calls N] [--poll S] [--poll-max S] DOMAIN...
```

Per domain it calls back to back (`--calls`, default 30) until a call is refused (HTTP
530, 429 or 403, or no connection), then asks again every `--poll` seconds (default 15)
until a call is accepted (HTTP 2xx) or `--poll-max` seconds (default 600) have passed.
It exits 0 whenever it ran; a refusal is a result. The tests use a stand-in server on
127.0.0.1: `python3 -m unittest discover -s .github/ci/bench`.
