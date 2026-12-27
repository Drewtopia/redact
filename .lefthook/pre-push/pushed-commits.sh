#!/usr/bin/env bash
# A commit made where no hook ran reaches the push unchecked, so every pushed commit not yet
# on main is checked again. Git names the pushed refs on stdin.
set -euo pipefail

while read -r _ sha _ _; do
  case "$sha" in *[!0]*) ;; *) continue ;; esac # an all-zero sha is a branch deletion
  commits=$(git rev-list "origin/main..$sha")
  for c in $commits; do
    commit-check -m --no-banner --rev "$c"
  done
  # remerge shows only what a merge's author changed by hand, not what main already had.
  git log -p "origin/main..$sha" --diff-merges=remerge --format=medium --no-abbrev-commit \
    --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ |
    betterleaks stdin --git-diff --no-banner --redact -c .betterleaks.toml
done
