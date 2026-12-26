#!/usr/bin/env bash
# Image check (C11): builds linux/amd64 and linux/arm64, pushes to a local registry and checks, per
# platform, that the sum of compressed layer sizes is at most 30,000,000 bytes, the user is
# non-root, and RUMBUFS_DEV is in neither the Dockerfile nor the image config Env.
#
# Needs a registry on REGISTRY (default 127.0.0.1:5000), for example a `registry:3` service in CI,
# and a docker-container buildx builder that can reach it. If CHECK_BUILDER is unset, the script
# creates a throwaway builder with host networking and removes it on exit. BUILDER_EXTRA_OPTS adds
# `docker buildx create` options (for example --driver-opt env.http_proxy=... behind a proxy).
#
# Remote mode: if IMAGE_REF is set (for example ghcr.io/owner/rumbufs:0.1.0-alpha.1), nothing is built
# or pushed. The script inspects that existing multi-platform image with the same checks. The release
# workflow uses this on the digest it just pushed. WANT_SBOM=1 also asks for an SBOM per platform.
set -euo pipefail
cd "$(dirname "$0")/.."
REGISTRY=${REGISTRY:-127.0.0.1:5000}
REMOTE=${IMAGE_REF:-}
REF=${REMOTE:-$REGISTRY/rumbufs:image-check}
MAX=30000000
BUILDER=${CHECK_BUILDER:-}
created=

cleanup() {
  rc=$?
  [ -z "$created" ] || docker buildx rm "$created" >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT

fail=0
bad() { echo "image-check: $*" >&2; fail=1; }

if grep -q 'RUMBUFS_DEV' Dockerfile; then bad "RUMBUFS_DEV appears in the Dockerfile"; fi

# Repository part of REF (no tag, no digest), used to address platform manifests by digest.
REPO=${REF%%@*}
case "${REPO##*/}" in *:*) REPO=${REPO%:*} ;; esac

if [ -n "$REMOTE" ]; then
  :
elif [ -z "$BUILDER" ]; then
  BUILDER=rumbufs-image-check
  docker buildx rm "$BUILDER" >/dev/null 2>&1 || true
  docker buildx create --name "$BUILDER" --driver docker-container --driver-opt network=host ${BUILDER_EXTRA_OPTS:-} \
    --buildkitd-config <(printf '[registry."%s"]\n  http = true\n  insecure = true\n' "$REGISTRY") >/dev/null
  created=$BUILDER
fi

if [ -z "$REMOTE" ]; then
  docker buildx build --builder "$BUILDER" --build-arg VERSION=ci \
    --platform linux/amd64,linux/arm64 -t "$REF" --push .
fi

INDEX=$(docker buildx imagetools inspect --raw "$REF")
# Platform manifest digests; attestation manifests (platform unknown/unknown) are skipped.
DIGESTS=$(printf '%s' "$INDEX" | tr -d '\n ' | grep -oE '\{[^{}]*"digest":"sha256:[0-9a-f]{64}"[^{}]*"platform":\{[^{}]*\}' || true)
[ -n "$DIGESTS" ] || { bad "no platform manifests found in the index"; exit 1; }

count=0
while IFS= read -r entry; do
  digest=$(printf '%s' "$entry" | grep -oE 'sha256:[0-9a-f]{64}' | head -1)
  os=$(printf '%s' "$entry" | grep -oE '"os":"[^"]+"' | cut -d'"' -f4)
  arch=$(printf '%s' "$entry" | grep -oE '"architecture":"[^"]+"' | cut -d'"' -f4)
  [ "$os" != unknown ] || continue
  man=$(docker buildx imagetools inspect --raw "$REPO@$digest")
  size=$(printf '%s' "$man" | tr -d '\n ' | grep -oE '"layers":\[.*\]' | grep -oE '"size":[0-9]+' | cut -d: -f2 | awk '{s+=$1} END{printf "%d", s}')
  cfgdigest=$(printf '%s' "$man" | tr -d '\n ' | grep -oE '"config":\{[^}]*\}' | grep -oE 'sha256:[0-9a-f]{64}')
  # A config is a blob, not a manifest, so imagetools cannot fetch it; read it from the registry API.
  if [ -n "$REMOTE" ]; then
    # Remote registries may need credentials; imagetools uses the docker login, and prints the config.
    cfg=$(docker buildx imagetools inspect --format '{{json .Image}}' "$REPO@$digest")
  else
    cfg=$(curl -fsS "http://$REGISTRY/v2/rumbufs/blobs/$cfgdigest")
  fi
  cfgc=$(printf '%s' "$cfg" | tr -d '\n ')
  user=$(printf '%s' "$cfgc" | grep -oE '"User":"[^"]*"' | head -1 | cut -d'"' -f4)
  echo "image-check: $os/$arch layers=$size bytes (max $MAX) user=${user:-<none>}"
  [ "$size" -le "$MAX" ] || bad "$os/$arch layer sum $size is over $MAX"
  case "$user" in nonroot:nonroot | 65532 | 65532:65532) ;; *) bad "$os/$arch user is '${user:-<none>}', want nonroot:nonroot or 65532" ;; esac
  if printf '%s' "$cfgc" | grep -oE '"Env":\[[^]]*\]' | grep -q 'RUMBUFS_DEV'; then bad "$os/$arch image Env has RUMBUFS_DEV"; fi
  count=$((count + 1))
done <<<"$DIGESTS"

if [ -n "${WANT_SBOM:-}" ]; then
  # BuildKit puts an SPDX document for each platform next to its manifest.
  for p in linux/amd64 linux/arm64; do
    n=$(docker buildx imagetools inspect --format "{{range (index .SBOM \"$p\").SPDX.packages}}{{.name}}{{println}}{{end}}" "$REF" | grep -c . || true)
    echo "image-check: $p SBOM lists $n packages"
    [ "$n" -ge 10 ] || bad "$p has no usable SBOM"
  done
fi

[ "$count" -eq 2 ] || bad "expected 2 platforms, found $count"
[ "$fail" -eq 0 ] && echo "image-check: ok"
exit "$fail"
