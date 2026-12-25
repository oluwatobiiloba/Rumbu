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

if ! $G key info rumbufs-ci >/dev/null 2>&1; then
  $G key create rumbufs-ci >/dev/null
fi
$G bucket info rumbufs-ci >/dev/null 2>&1 || $G bucket create rumbufs-ci >/dev/null
$G bucket allow --read --write --owner rumbufs-ci --key rumbufs-ci >/dev/null
# The smallest permissions that docs/stores/garage.md names (MIN-PERM). Garage finds a
# key by a part of its name, so this one must not contain the other.
$G key info least-ci >/dev/null 2>&1 || $G key create least-ci >/dev/null
$G bucket allow --read --write rumbufs-ci --key least-ci >/dev/null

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
if ! OUT=$($S sh -c 'echo "s3.bucket.create -name rumbufs-ci" | weed shell -master=localhost:9333' 2>&1); then
  grep -qi 'already exist' <<<"$OUT" || { echo "seaweedfs bucket create failed" >&2; exit 1; }
fi
LIST=$($S sh -c 'echo "s3.bucket.list" | weed shell -master=localhost:9333' 2>&1)
grep -q 'rumbufs-ci' <<<"$LIST" || { echo "seaweedfs bucket rumbufs-ci is missing" >&2; exit 1; }

field() { awk -F: "/$1/ {gsub(/ /,\"\",\$2); print \$2}"; }
INFO=$($G key info rumbufs-ci --show-secret)
AK=$(field 'Key ID' <<<"$INFO")
SK=$(field 'Secret key' <<<"$INFO")
INFO=$($G key info least-ci --show-secret)
MIN_AK=$(field 'Key ID' <<<"$INFO")
MIN_SK=$(field 'Secret key' <<<"$INFO")
[ -n "$AK" ] && [ -n "$SK" ] && [ -n "$MIN_AK" ] && [ -n "$MIN_SK" ] || { echo "could not read key" >&2; exit 1; }

cat > .env.backends <<EOF
RUMBUFS_COMPAT_TARGETS=garage,seaweedfs
RUMBUFS_COMPAT_GARAGE_ENDPOINT=http://127.0.0.1:3900
RUMBUFS_COMPAT_GARAGE_REGION=garage
RUMBUFS_COMPAT_GARAGE_BUCKET=rumbufs-ci
RUMBUFS_COMPAT_GARAGE_ACCESS_KEY=$AK
RUMBUFS_COMPAT_GARAGE_SECRET_KEY=$SK
RUMBUFS_COMPAT_GARAGE_MIN_ACCESS_KEY=$MIN_AK
RUMBUFS_COMPAT_GARAGE_MIN_SECRET_KEY=$MIN_SK
RUMBUFS_COMPAT_SEAWEEDFS_ENDPOINT=http://127.0.0.1:8333
RUMBUFS_COMPAT_SEAWEEDFS_REGION=us-east-1
RUMBUFS_COMPAT_SEAWEEDFS_BUCKET=rumbufs-ci
RUMBUFS_COMPAT_SEAWEEDFS_ACCESS_KEY=rumbufs-ci
RUMBUFS_COMPAT_SEAWEEDFS_SECRET_KEY=rumbufs-ci-secret-not-real
RUMBUFS_COMPAT_SEAWEEDFS_MIN_ACCESS_KEY=rumbufs-ci-min
RUMBUFS_COMPAT_SEAWEEDFS_MIN_SECRET_KEY=rumbufs-ci-min-secret-not-real
EOF
echo "wrote $(pwd)/.env.backends"
