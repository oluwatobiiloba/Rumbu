#!/usr/bin/env bash
# Follows README.md as a stranger would: runs its first-upload block word for
# word in an empty folder, then checks what it printed and how long it took.
# Needs Docker, curl and the image built as rumbufs:ci, which stands in for the
# published one (PUBLISHED=1 pulls that instead). It uses the names and the port
# that the README uses.
set -euo pipefail
cd "$(dirname "$0")/../.."
LIMIT=${LIMIT:-300} # the release gate: a first upload within five minutes
DOC=$PWD/README.md

BLOCK=$(awk '/^<!-- readme:start -->$/ {on=1; next} /^<!-- readme:end -->$/ {on=0} on && /^```/ {f=!f; next} on && f' "$DOC")
IMAGE=$(grep -oE 'ghcr\.io/oluwatobiiloba/rumbufs:[0-9][0-9A-Za-z.-]*' "$DOC" | sort -u)
[ -n "$BLOCK" ] || { echo "readme: no block found" >&2; exit 1; }
[ "$(grep -c . <<<"$IMAGE")" -eq 1 ] || { echo "readme: several versions: $IMAGE" >&2; exit 1; }
CLEAN=$(grep -oE 'docker rm -f rumbufs rumbufs-s3 && docker network rm rumbufs' "$DOC") || { echo "readme: the clean-up line changed" >&2; exit 1; }

for c in rumbufs rumbufs-s3; do
  if docker container inspect "$c" >/dev/null 2>&1; then echo "readme: a container named $c is already there" >&2; exit 1; fi
done
WORK=$(mktemp -d)
cleanup() {
  rc=$?
  [ "$rc" -eq 0 ] || { echo "--- rumbufs logs ---"; docker logs rumbufs 2>&1 | tail -20; } >&2 || true
  bash -c "$CLEAN" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT
[ -n "${PUBLISHED:-}" ] || docker tag rumbufs:ci "$IMAGE"

cd "$WORK"
SECONDS=0
bash -euo pipefail -c "$BLOCK" | tee out.txt
took=$SECONDS

[ "$(grep -c '^hello from rumbufs$' out.txt)" -eq 2 ] || { echo "readme: the file did not come back twice" >&2; exit 1; }
grep -q '"key":"hello.txt"' out.txt || { echo "readme: no answer to the upload" >&2; exit 1; }
[ "$took" -le "$LIMIT" ] || { echo "readme: took ${took}s, the limit is ${LIMIT}s" >&2; exit 1; }
bash -c "$CLEAN" >/dev/null
echo "readme ok: first upload and link in ${took}s"
