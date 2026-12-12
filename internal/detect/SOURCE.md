# Detection templates

`templates.json.gz` is compiled from the MIT-licensed nuclei-templates
(`http/technologies` and `http/exposed-panels`); see `LICENSE.md`.

- Release tag: v10.5.2
- Commit: 5442582a875f96887bfe403c6de562de460897e7
- Compiled: 2389 requests from 2388 templates
- Skipped: 380
- Extractors dropped (unsupported type or part, only the version is lost): 29
- Requests that state their product's NVD vendor:product (the template's cpe or metadata, or `scripts/detectgen/nvd_hand.tsv`): 1365

## Skipped by reason

- payloads: 240
- flow: 30
- request body: 22
- status 3xx needs an unfollowed redirect: 14
- raw request method POST: 13
- custom request headers: 11
- internal extractor: 10
- dsl function compare_versions: 8
- path uses variables: 6
- dsl identifier version: 5
- matcher uses variables: 3
- no matchers: 3
- raw request custom headers: 3
- dsl identifier status_code_1: 2
- dsl identifier body_1: 1
- dsl identifier http_body: 1
- dsl identifier status_code_2: 1
- matcher type xpath: 1
- method POST: 1
- path is not relative to the base URL: 1
- raw request host is not the target: 1
- raw request path uses variables: 1
- self-contained: 1
- template variables: 1

## Semantics kept and relaxed

- The caller supplies the response, so `redirects`, `host-redirects` and `max-redirects` are ignored;
  templates that need an unfollowed redirect (`redirects: false`, a 3xx status matcher) are skipped.
- `stop-at-first-match` only limits which paths a scanner requests, so every path is matched on its own.
- Extractors of other types than regex and kval, or on an unknown part, are dropped; the match stays.
- A template with one payload variable, its values written in the template and used only in the paths,
  is its own list of paths. Payloads from a file, several variables, or a variable in a matcher are skipped.
- A raw block of plain GET requests (a path under the base URL, no body, only Host and User-Agent, Accept,
  Accept-Language or Connection headers) is its own list of paths. Another method, a body, any other header,
  another host or a variable in the path is skipped.
- An extractor gives every match, as nuclei does; the version is the first value shaped like one (`6.1.1`, not `2005-2024`).

## Regenerate

Unpack a nuclei-templates release, then run from the repository root:

```
go run ./scripts/detectgen -src DIR -out internal/detect -tag TAG -commit SHA
```

The output is deterministic: the same release gives the same data, byte for byte (the compressed
bytes around it differ between Go releases). CI compiles the release this file names again and
fails on any difference in the data, listing the templates that differ:

```
go run ./scripts/detectgen -src DIR -check internal/detect
```
