#!/usr/bin/env bash
# Runs the docs/quickstart.md blocks against Garage. Needs the image built as rumbufs:ci.
# Secrets are sourced into the environment and never printed; do not add `set -x`.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
DOC=docs/quickstart.md
IMAGE=$(grep -oE 'ghcr\.io/oluwatobiiloba/rumbufs:[0-9][0-9A-Za-z.-]*' "$DOC" | sort -u)
[ "$(grep -c . <<<"$IMAGE")" -eq 1 ] || { echo "the guide names several versions: $IMAGE" >&2; exit 1; }

WORK=
cleanup() {
  rc=$?
  [ -z "$WORK" ] || rm -rf "$WORK"
  if [ "$rc" -ne 0 ]; then
    echo "--- quickstart failed (exit $rc); rumbufs logs ---" >&2
    docker logs rumbufs >&2 2>&1 || true
  fi
  docker rm -f rumbufs >/dev/null 2>&1 || true
  docker compose -f "$ROOT/test/backends/compose.yaml" down -v >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT

# Extract only the fenced code between two markers (prose is skipped).
block() {
  awk -v from="<!-- quickstart:$1 -->" -v to="<!-- quickstart:$2 -->" '
    $0 == from {on=1; next}
    $0 == to {on=0}
    on && /^```/ {fence = !fence; next}
    on && fence {print}
  ' "$DOC"
}

docker compose -f test/backends/compose.yaml up -d
bash test/backends/setup.sh

set -a
# shellcheck disable=SC1091
. test/backends/.env.backends
set +a
export S3_ENDPOINT=http://garage:3900
export S3_REGION="$RUMBUFS_COMPAT_GARAGE_REGION"
export S3_BUCKET="$RUMBUFS_COMPAT_GARAGE_BUCKET"
export S3_ACCESS_KEY_ID="$RUMBUFS_COMPAT_GARAGE_ACCESS_KEY"
export S3_SECRET_ACCESS_KEY="$RUMBUFS_COMPAT_GARAGE_SECRET_KEY"

docker tag rumbufs:ci "$IMAGE"

START=$(block start use)
USE=$(block use end)
[ -n "$START" ] && [ -n "$USE" ] || { echo "quickstart markers not found in $DOC" >&2; exit 1; }

WORK=$(mktemp -d)
cd "$WORK"
# One shell so $API_KEY from the start block reaches the use block. The container must join the
# backend network between the two (the start block cannot know it).
bash -euo pipefail -c "$START
docker network connect rumbufs-backends_default rumbufs
$USE"
echo "quickstart ok"
