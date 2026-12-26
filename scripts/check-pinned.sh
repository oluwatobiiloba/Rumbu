#!/usr/bin/env bash
# Fails if any workflow action, image: or generator= line, compose image or Dockerfile base is not pinned by digest/SHA,
# or if .gitignore lacks the secret-file ignore lines. Run from anywhere; ROOT overrides the repo root.
set -uo pipefail
ROOT="${ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"
fail=0
DIGEST='@sha256:[0-9a-f]{64}$'
bad() { echo "$1:$2: $3" >&2; fail=1; }

shopt -s nullglob
for f in .github/workflows/*.yml .github/workflows/*.yaml; do
  while IFS=: read -r n line; do
    ref=$(printf '%s' "$line" | sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]*#.*$//')
    case "$ref" in ./*) continue ;; esac
    [[ "$ref" =~ @[0-9a-f]{40}$ ]] || bad "$f" "$n" "uses not pinned to a 40-hex SHA: $ref"
  done < <(grep -nE '^[[:space:]-]*uses:' "$f")
  while IFS=: read -r n line; do
    ref=$(printf '%s' "$line" | sed -E 's/^[[:space:]-]*image:[[:space:]]*//; s/[[:space:]]*#.*$//; s/^["'"'"']//; s/["'"'"']$//')
    case "$ref" in '${{'*) continue ;; esac
    [[ "$ref" =~ $DIGEST ]] || bad "$f" "$n" "workflow image not pinned by @sha256:<64 hex>: $ref"
  done < <(grep -nE '^[[:space:]-]*image:[[:space:]]*[^[:space:]#]' "$f")
  while IFS=: read -r n line; do
    ref=$(printf '%s' "$line" | sed -E 's/^.*generator=//; s/[[:space:],].*$//')
    [[ "$ref" =~ $DIGEST ]] || bad "$f" "$n" "SBOM generator not pinned by @sha256:<64 hex>: $ref"
  done < <(grep -nE '^[^#]*generator=' "$f")
done

while IFS= read -r f; do
  while IFS=: read -r n line; do
    ref=$(printf '%s' "$line" | sed -E 's/^[[:space:]]*image:[[:space:]]*//; s/[[:space:]]+#.*$//; s/[[:space:]]*$//; s/^["'"'"']//; s/["'"'"']$//')
    [[ "$ref" =~ $DIGEST ]] || bad "$f" "$n" "image not pinned by @sha256:<64 hex>: $ref"
  done < <(grep -nE '^[[:space:]]*image:' "$f")
done < <(find test spikes -name 'compose.y*ml' -not -path '*/node_modules/*' 2>/dev/null | sort)

while IFS= read -r df; do
  stages=""
  while IFS=: read -r n line; do
    img=$(printf '%s' "$line" | sed -E 's/^[[:space:]]*[Ff][Rr][Oo][Mm][[:space:]]+(--[^[:space:]]+[[:space:]]+)*//' | awk '{print $1}')
    alias=$(printf '%s' "$line" | awk 'tolower($(NF-1))=="as"{print $NF}')
    if [ "$img" != scratch ] && [[ " $stages " != *" $img "* ]] && ! [[ "$img" =~ $DIGEST ]]; then
      bad "$df" "$n" "FROM not pinned by @sha256:<64 hex>: $img"
    fi
    [ -n "$alias" ] && stages="$stages $alias"
  done < <(grep -niE '^[[:space:]]*FROM[[:space:]]' "$df")
done < <(find . -name 'Dockerfile*' -not -name '*.dockerignore' -not -path '*/node_modules/*' -not -path './.git/*' | sort)

grep -qxF '.env*' .gitignore 2>/dev/null || bad .gitignore 0 "missing line: .env*"
grep -qxF 'spikes/.env.spikes' .gitignore 2>/dev/null || bad .gitignore 0 "missing line: spikes/.env.spikes"

[ "$fail" -eq 0 ] && echo "check-pinned: ok"
exit "$fail"
