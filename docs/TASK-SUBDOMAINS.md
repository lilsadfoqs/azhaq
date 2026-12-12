# Task: list the subdomains of a domain

## The job

Find the names under one domain that public sources already know, such as certificate logs and web archives. The domain's own servers are asked for nothing. Use it on a domain you may test.

## The safest command

```
azhaq subs -d example.com
```

It asks each passive source for names under `example.com` and prints each name once, one a line. It looks nothing up in DNS, so no query reaches a resolver, and it sends no request to `example.com` or to any name it lists. The names are what the sources say, not proof that they resolve.

Add `-live` when you want to know which names resolve: that sends DNS queries to public resolvers. Add `-http` when you want one request to each live name.

## The requests it sends

`subs` has no plan form of its own, so no number of requests is printed before the run. These are the facts from its page and its code:

- Each source is asked at its own address, not at `example.com`.
- `azhaq subs -ls` lists the sources, one a line. A `*` marks a source that needs a token, and a `~` one that gives more with a token. A source that needs a token and has none is skipped.
- `azhaq plan -domain example.com` sends nothing and prints a `source queries:` line for the passive sources a `run` would ask about that domain.
- After the run, the `sources` block of the `-json` summary says what each source was sent (`requests`), and how long it took (`seconds`).

## What to look at

- The names. With `-json`, each row has `host`, `input`, `source` (the first source that gave it), `sources` (all of them) and `tier`. The tier is `candidate` here: no lookup has confirmed the name.
- `unverified`, `true` on a name that no source asserted and no lookup checked: one that only the name history held, or only a source that guesses gave.
- The text `N of M sources answered, K failed`, and the line that opens with `DEGRADED:` when a source of the default set failed. The names the other sources gave stand.
- The `coverage:` note. It estimates what the sources know, not every name that exists.
- The `next:` line that offers `-live`.

## When it fails

| Exit | When | What to do |
| --- | --- | --- |
| 0 | At least one source answered for the domain, even when others failed. | Read the failed sources in the summary. |
| 2 | No domain was given, or none looks like a domain. Nothing was sent. | Give `-d DOMAIN`. |
| 3 | Every source failed for a domain, so the results are short. | Run again later. |

`-strict-exit` makes any failed source exit 3. The shared meaning of each code is in [Output](OUTPUT.md#exit-codes). The full command page is [subs](commands/subs.md).
