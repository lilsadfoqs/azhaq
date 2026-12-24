#!/bin/bash
# fetch.sh NAME: a file of ruler-panel/, byte for byte. The contents API of
# GitHub guesses the charset of a sealed file, and at times changes it.
set -euo pipefail
exec curl -fsS --retry 8 --retry-max-time 300 "https://raw.githubusercontent.com/${GITHUB_REPOSITORY:?}/ruler-results/ruler-panel/${1:?}"
