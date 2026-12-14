# Exposure pack

`templates.json.gz` is compiled from the MIT-licensed nuclei-templates (`http/exposures` and
`http/misconfiguration`, see `../LICENSE.md`): the templates `ids.tsv` lists, each a plain GET read of a
configuration, secret, backup, version-control or development file, a debug or status page, a log or
stack trace, an API description or a directory listing.

- Release tag: (not given)
- Commit: 24dda237414169e75c8065c16c89431c7ebd4f31
- Listed: 373 templates
- Compiled: 363 requests from 363 templates
- Not compiled: 10 templates

## Selection

The templates of the nuclei-templates tree under `http/exposures` and `http/misconfiguration` that are plain
GET reads and are about one of: configuration and secret files, backups, version control and development
files (kinds credentials, vcs, config, backup, dev); debug and status pages (debug); logs, histories and
stack traces (logs); API specifications, documentation and unauthenticated API reads (api); directory
listings (listing); whose paths no earlier azhaq list asked. A template of these groups with a body, a
method other than GET, a header of its own, or a path whose name declares a state change or is spelled to
get past a filter is not listed (see Left out), or is listed and named under Not compiled.

## Order

Units are in the order a capped run asks them: the template's severity (critical, high, medium, low, info),
then its kind (credentials, vcs, config, backup, dev, debug, logs, api, listing), then its id.

## Not compiled

- aem-crx-bypass: raw request
- aem-hash-querybuilder: raw request
- aem-secrets: custom request headers
- batflat-sqlite-exposure: matcher type binary
- chroma-api-exposure: raw request
- exposed-docker-api: path is not relative to the base URL
- magento-debug-log-exposure: unsupported request key max-size
- putty-private-key-disclosure: path uses variables
- svn-wc-db: unsupported request key max-size
- traefik-api-enabled: dsl identifier status_code_1

## Left out

Templates of the same groups that the pack does not list, each with its reason.

- aem-debugging-libraries: paths named rebuild, validate and test run the library cache rebuild, not a read
- aem-login-status: paths spelled with repeated slashes and a suffix to get past a request filter
- hikvision-env: paths carry a traversal spelling (..;) to get past authentication
- sitecore-debug-page: path carries a quote to provoke an error

## Semantics

- The caller supplies the response, so `redirects` are ignored; a hit is the path's own answer, not a redirect's target.
- A unit needs a word, a pattern or an expression on the body or the headers; one that a status, or the lack of a
  word, could match alone is not compiled.
- Only GET requests with no body and no custom headers are compiled: a template with payloads, a POST, a raw
  request or a chained request is listed under Not compiled.

## Regenerate

```
go run ./scripts/detectgen -src DIR -pack internal/detect/exposures -tag TAG -commit SHA
go run ./scripts/detectgen -src DIR -check-pack internal/detect/exposures
```
