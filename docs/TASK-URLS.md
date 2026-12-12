# Task: list the archived URLs of a domain

## The job

Find the URLs that web archives hold for one domain: the Wayback Machine, Common Crawl, OTX, urlscan and Arquivo. Old routes and forgotten files show up there. Use it on a domain you may test.

## The safest command

```
azhaq urls -d example.com
```

It asks each archive for the URLs of `example.com` and prints each URL once. It sends no request to `example.com`: the summary's `requests` is 0. The archives are third parties, and their requests are counted apart, in each archive's row.

`-live` is the flag that asks the live site. It checks the URLs against it, and it is off here. `-providers wayback` asks one archive instead of five.

## The requests it sends

`urls` has no plan form of its own. `azhaq plan -domain example.com` sends nothing, and its `source queries:` line names `azhaq-urls 5`: the five archives, at least one query each. The pages an archive has, and the asks again after an answer of 429 or 503, come on top. A large domain is read page by page, each a short request.

After the run, each archive has a row in the summary with `requests` (retries included), `pages` and `seconds`.

## What to look at

- The URLs. With `-json`, each row has `url`, `source` (the archive that gave it first) and `archived` (when it was captured, in UTC).
- `junk` and `junk_reason` on a URL that looks like noise. `-keep-junk` with `-json` keeps those rows.
- The archive rows: `kept`, `duplicates` and `junk` say where each record went, and `error` says why an archive failed.
- The `partial_sources` list: an archive that gave URLs and then failed.

## When it fails

| Exit | When | What to do |
| --- | --- | --- |
| 0 | Every archive answered. Also when one failed at once and another answered in full: `failures` counts it. | Read `failed_sources`. |
| 2 | No domain was given. Nothing was sent. | Give `-d DOMAIN`. |
| 3 | An archive failed after giving URLs, or every archive failed. The results are short. | Run again, or ask the others with `-providers`. |

`-strict-exit` makes any failed archive exit 3. The shared meaning of each code is in [Output](OUTPUT.md#exit-codes). The full command page is [urls](commands/urls.md).
