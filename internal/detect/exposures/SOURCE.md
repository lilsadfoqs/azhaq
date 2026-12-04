# Exposure pack

`templates.json.gz` is compiled from the MIT-licensed nuclei-templates (`http/exposures` and
`http/misconfiguration`, see `../LICENSE.md`): the templates `ids.tsv` lists, each a plain GET read of a
configuration, secret, backup, version-control or development file.

- Release tag: (not given)
- Commit: 24dda237414169e75c8065c16c89431c7ebd4f31
- Listed: 222 templates
- Compiled: 216 requests from 216 templates
- Not compiled: 6 templates

## Order

Units are in the order a capped run asks them: the template's severity (critical, high, medium, low, info),
then its kind (credentials, vcs, config, backup, dev), then its id.

## Not compiled

- aem-crx-bypass: raw request
- aem-hash-querybuilder: raw request
- aem-secrets: custom request headers
- batflat-sqlite-exposure: matcher type binary
- putty-private-key-disclosure: path uses variables
- svn-wc-db: unsupported request key max-size

## Semantics

- The caller supplies the response, so `redirects` are ignored; a hit is the path's own answer, not a redirect's target.
- A unit needs a word, a pattern or an expression on the body or the headers; one that a status, or the lack of a
  word, could match alone is not compiled.
- Only GET requests with no body and no custom headers are compiled: a template with payloads, a POST, a raw
  request or a chained request is listed under Not compiled.

## Regenerate

```
go run ./scripts/detectgen -src DIR -pack internal/detect/exposures -tag TAG -commit SHA
```
