#!/usr/bin/env bash
# Tests check-pinned.sh: a tree with full pins passes, and each loose pin fails.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sha=$(printf 'a%.0s' {1..40})
dig=sha256:$(printf 'b%.0s' {1..64})
failed=0

# tree <action ref> <workflow image> <generator> <compose image> <FROM>
tree() {
  mkdir -p "$tmp/.github/workflows" "$tmp/test/x"
  printf 'jobs:\n  a:\n    steps:\n      - uses: %s # v1\n    services:\n      r:\n        image: %s\n    with:\n      sbom: generator=%s\n' "$1" "$2" "$3" >"$tmp/.github/workflows/a.yml"
  printf 'services:\n  s:\n    image: %s\n' "$4" >"$tmp/test/x/compose.yaml"
  printf 'FROM --platform=$BUILDPLATFORM %s AS build\nFROM build\n' "$5" >"$tmp/Dockerfile"
  printf '.env*\nspikes/.env.spikes\n' >"$tmp/.gitignore"
}

expect() { # expect <ok|bad> <what>
  local got=ok
  ROOT=$tmp bash "$here/check-pinned.sh" >/dev/null 2>&1 || got=bad
  if [ "$got" != "$1" ]; then
    echo "check-pinned-test: $2: $got, want $1" >&2
    failed=1
  fi
}

good=("a/b@$sha" "r:3@$dig" "g:1@$dig" "s:1@$dig" "go:1@$dig")
names=("action" "workflow image" "SBOM generator" "compose image" "FROM")
tree "${good[@]}"
expect ok "full pins"
tree "a/b@$sha" "'r:3@$dig'" "g:1@$dig" "\"s:1@$dig\" # why" "go:1@$dig"
expect ok "quotes and a comment"
for i in 0 1 2 3 4; do
  for loose in "x:1" "x:1@${dig:0:20}" "x:1@${dig}0" "x@v4"; do
    refs=("${good[@]}")
    refs[i]=$loose
    tree "${refs[@]}"
    expect bad "${names[i]} $loose"
  done
done
[ "$failed" -eq 0 ] && echo "check-pinned-test: ok"
exit "$failed"
