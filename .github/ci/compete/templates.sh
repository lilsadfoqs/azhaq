#!/bin/bash
# templates.sh: installs nuclei's templates (nuclei -ut, which asks the GitHub
# API: GITHUB_TOKEN raises its limit), trying three times, and says how many
# there are. Fewer than 1000 is a warning: nuclei would then find nothing.
set -uo pipefail
dir=$HOME/nuclei-templates
n=0
for _ in 1 2 3; do
  timeout 300 nuclei -ut -silent > /dev/null 2>&1
  n=$(find "$dir" -name '*.yaml' 2> /dev/null | wc -l)
  [ "$n" -ge 1000 ] && break
  sleep 20
done
echo "nuclei templates: $n"
[ "$n" -ge 1000 ] || echo "::warning title=compete::nuclei templates missing ($n)"
