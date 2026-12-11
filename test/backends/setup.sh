#!/usr/bin/env bash
# Idempotent Garage bootstrap for CI/local tests. Writes test/backends/.env.backends.
set -euo pipefail
cd "$(dirname "$0")"
G="docker compose -f compose.yaml exec -T garage /garage"

for _ in $(seq 1 60); do
  $G status >/dev/null 2>&1 && break
  sleep 1
done
$G status >/dev/null

NODE_ID=$($G node id -q 2>/dev/null | cut -d@ -f1)
# Capture first: "grep -q" closing the pipe early makes pipefail flaky.
LAYOUT=$($G layout show 2>/dev/null || true)
if ! grep -q "${NODE_ID:0:16}" <<<"$LAYOUT"; then
  $G layout assign -z dc1 -c 1G "$NODE_ID"
  $G layout apply --version 1
fi

if ! $G key info rumbu-ci >/dev/null 2>&1; then
  $G key create rumbu-ci >/dev/null
fi
$G bucket info rumbu-ci >/dev/null 2>&1 || $G bucket create rumbu-ci >/dev/null
$G bucket allow --read --write --owner rumbu-ci --key rumbu-ci >/dev/null

# SeaweedFS: wait for the S3 gateway, create the bucket, then verify it exists.
for _ in $(seq 1 60); do
  curl -s -o /dev/null http://127.0.0.1:8333/ && break
  sleep 1
done
curl -s -o /dev/null http://127.0.0.1:8333/ || { echo "seaweedfs S3 on :8333 did not come up" >&2; exit 1; }

S="docker compose -f compose.yaml exec -T seaweedfs"
for _ in $(seq 1 60); do
  $S sh -c 'echo "s3.bucket.list" | weed shell -master=localhost:9333' >/dev/null 2>&1 && break
  sleep 1
done
# "already exists" counts as success; any other failure stops the script.
if ! OUT=$($S sh -c 'echo "s3.bucket.create -name rumbu-ci" | weed shell -master=localhost:9333' 2>&1); then
  printf '%s\n' "$OUT" | grep -qi 'already exist' || { echo "seaweedfs bucket create failed" >&2; exit 1; }
fi
LIST=$($S sh -c 'echo "s3.bucket.list" | weed shell -master=localhost:9333' 2>&1)
printf '%s\n' "$LIST" | grep -q 'rumbu-ci' || { echo "seaweedfs bucket rumbu-ci is missing" >&2; exit 1; }

INFO=$($G key info rumbu-ci --show-secret)
AK=$(printf '%s\n' "$INFO" | awk -F: '/Key ID/ {gsub(/ /,"",$2); print $2}')
SK=$(printf '%s\n' "$INFO" | awk -F: '/Secret key/ {gsub(/ /,"",$2); print $2}')
[ -n "$AK" ] && [ -n "$SK" ] || { echo "could not read key" >&2; exit 1; }

cat > .env.backends <<EOF
RUMBU_COMPAT_TARGETS=garage,seaweedfs
RUMBU_COMPAT_GARAGE_ENDPOINT=http://127.0.0.1:3900
RUMBU_COMPAT_GARAGE_REGION=garage
RUMBU_COMPAT_GARAGE_BUCKET=rumbu-ci
RUMBU_COMPAT_GARAGE_ACCESS_KEY=$AK
RUMBU_COMPAT_GARAGE_SECRET_KEY=$SK
RUMBU_COMPAT_SEAWEEDFS_ENDPOINT=http://127.0.0.1:8333
RUMBU_COMPAT_SEAWEEDFS_REGION=us-east-1
RUMBU_COMPAT_SEAWEEDFS_BUCKET=rumbu-ci
RUMBU_COMPAT_SEAWEEDFS_ACCESS_KEY=rumbu-ci
RUMBU_COMPAT_SEAWEEDFS_SECRET_KEY=rumbu-ci-secret-not-real
EOF
echo "wrote $(pwd)/.env.backends"
