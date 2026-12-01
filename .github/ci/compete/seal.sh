#!/bin/bash
# seal.sh pack DIR FILE | unpack FILE DIR: hands results from one job of a run
# to another through an artifact without showing them: a tarball encrypted
# with a key only this run can derive (an HMAC of the run id keyed by
# CODEX_AUTH_KEY, the repository's seed secret).
set -euo pipefail
key=${CODEX_AUTH_KEY:-}
[ -n "$key" ] || { echo "seal.sh: CODEX_AUTH_KEY is empty" >&2; exit 1; }
K=$(printf '%s' "compete:${GITHUB_RUN_ID:?}" | openssl dgst -sha256 -hmac "$key" | sed 's/.* //')
export K
case ${1:?usage: seal.sh pack DIR FILE | unpack FILE DIR} in
pack)
  tar -C "${2:?}" -czf - . | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:K -out "${3:?}"
  ;;
unpack)
  mkdir -p "${3:?}"
  openssl enc -d -aes-256-cbc -pbkdf2 -pass env:K -in "${2:?}" | tar -C "$3" -xzf -
  ;;
*)
  echo "seal.sh: pack or unpack" >&2
  exit 2
  ;;
esac
