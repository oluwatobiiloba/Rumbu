#!/usr/bin/env bash
# Tests newest-release.sh.
set -uo pipefail
cd "$(dirname "$0")"
fail=0
t() { # <want: yes or no> <tag> <release>...
  want=$1 tag=$2
  shift 2
  got=no
  bash newest-release.sh "$tag" < <(printf '%s\n' "$@") && got=yes
  [ "$got" = "$want" ] || { echo "newest-release-test: $tag of ($*): $got, want $want" >&2; fail=1; }
}
t yes v0.1.0-rc.1 v0.1.0-alpha.3 v0.1.0-rc.1 v0.1.0-beta.1
t yes v0.1.0-rc.10 v0.1.0-rc.9 v0.1.0-rc.10
t no v0.1.0-beta.1 v0.1.0-rc.1 v0.1.0-beta.1
t yes v0.1.0 v0.1.0-rc.1 v0.1.0
t no v0.1.0-rc.1 v0.1.0-rc.1 v0.1.0
t no v0.1.5 v0.2.0 v0.1.5 v0.1.4
t yes v0.10.0 v0.9.0 v0.10.0
t no v0.2.0-alpha.1 v0.1.0 v0.2.0-alpha.1
t no v0.1.0 v0.1.0-rc.1
t no v0.1.0
t no "" ""
[ "$fail" -eq 0 ] && echo "newest-release-test: ok"
exit "$fail"
