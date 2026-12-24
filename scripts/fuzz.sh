#!/usr/bin/env bash
# Runs every Fuzz function of the module, one after another, for the given time
# each (default 30s). All of them run, and the script fails if any failed.
set -euo pipefail
cd "$(dirname "$0")/.."
time=${1:-30s}
failed=()
while IFS=: read -r file func; do
  name=${func#func }
  name=${name%%(*}
  echo "== $name (${file%/*}, $time)"
  go test "./${file%/*}" -run '^$' -fuzz "^$name\$" -fuzztime "$time" || failed+=("$name")
done < <(grep -roE --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*\(' cmd internal test | sort)
if ((${#failed[@]})); then
  echo "failed: ${failed[*]}" >&2
  exit 1
fi
