#!/usr/bin/env bash
# Gives an image that is already pushed its tags, and checks that each tag is
# that very image. Usage: tag-image.sh <name>@sha256:<digest> <name>:<tag>...
set -euo pipefail
src=$1
shift
[[ "$src" =~ @sha256:[0-9a-f]{64}$ ]] || { echo "tag-image: not a digest: $src" >&2; exit 2; }
(($# > 0)) || { echo "tag-image: no tags" >&2; exit 2; }
args=()
for t in "$@"; do args+=(-t "$t"); done
docker buildx imagetools create "${args[@]}" "$src"
for t in "$@"; do
  got=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$t")
  [ "$got" = "${src##*@}" ] || { echo "tag-image: $t is $got, want ${src##*@}" >&2; exit 1; }
  echo "tag-image: $t is ${src##*@}"
done
