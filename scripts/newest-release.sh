#!/usr/bin/env bash
# Exits 0 when <tag> is the newest release, for the docs site. The tags of all
# releases come on stdin. A pre-release counts only until there is a full one.
# Usage: newest-release.sh <tag> < tags
set -euo pipefail
tags=$(cat)
full=$(grep -v -- - <<<"$tags" || true)
newest=$(sort -V <<<"${full:-$tags}" | tail -n 1)
[ -n "$newest" ] && [ "$1" = "$newest" ]
