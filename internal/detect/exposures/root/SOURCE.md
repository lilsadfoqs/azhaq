# Root-page patterns

`templates.json.gz` is compiled from the MIT-licensed nuclei-templates (`http/exposures` and
`http/misconfiguration`, see `../../LICENSE.md`): the templates whose only request is a plain GET of
the base URL. They ask nothing of their own: each names a pattern (a token's format, a debug page's
words, a listing's title) in the page the run already holds for `/`.

- Release tag: (not given)
- Commit: 24dda237414169e75c8065c16c89431c7ebd4f31
- Root-only templates: 394
- Compiled: 368 requests from 368 templates
- Left out: 26 templates (left-out.tsv)

## Kinds

- token: 188
- config: 105
- debug: 48
- logs: 15
- api: 1
- listing: 4
- other: 7

## Selection

A template of `http/exposures` or `http/misconfiguration` is root-only when every request it has is a
GET with no body and no header of its own, whose only path is the base URL (`{{BaseURL}}` or
`{{BaseURL}}/`), with no flow, no variable, no payload and no request of another protocol. It is
compiled when every matcher and extractor it has is one the matcher supports (word, regex, status and
the expressions the compiler reads), a word or a pattern of the page is needed for a hit, and at
least one matcher reads the body (a check of the response headers alone is a check of the host's
posture, not a pattern in the page). A template that has extractors and no matcher is compiled as a
regex matcher over the same patterns: what it extracts is what it matches. A matcher of more than 16
patterns and no literal to prefilter them is left out (one template had 689: 623 ms for a 20 KiB page),
and so is a regex that nothing prefilters and that starts with no literal to skip to, when nothing in
its template holds back its turn: it would read the whole page on every answer (about 1 ms for each
20 KiB). A pattern whose literal
prefilter rejects a string its own regular expression matches is left out: the generator draws 30 such
strings from each pattern, seeded by the template's id, and looks for one (a search for a
counter-example, not a proof). The others are in left-out.tsv, each with its reason.

## Order

Units are in the template's severity (critical, high, medium, low, info), then its kind, then its id.

## Regenerate

```
go run ./scripts/detectgen -src DIR -rootpack internal/detect/exposures/root -tag TAG -commit SHA
go run ./scripts/detectgen -src DIR -check-rootpack internal/detect/exposures/root
```
