#!/usr/bin/env bash
# Phase 1 memory gate: runs rumbu:ci in a 128 MiB container and streams several GiB through it.
# Needs the image built as rumbu:ci. Outputs go to ${GATE_OUT:-test/gate/out}.
# Secrets are sourced into the environment and never printed; do not add `set -x`.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=${GATE_OUT:-$ROOT/test/gate/out}
case "$OUT" in /*) ;; *) OUT=$ROOT/$OUT ;; esac
export GATE_OUT=$OUT
NAME=rumbu-gate
PORT=${GATE_PORT:-18080}
LIMIT=134217728
mkdir -p "$OUT"
rm -f "$OUT/gate-report.json" "$OUT/gate-cases.json" "$OUT/bench.json"

cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "--- gate failed (exit $rc); rumbu logs (tail) ---" >&2
    docker logs --tail 40 "$NAME" >&2 2>&1 || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker compose -f "$ROOT/test/backends/compose.yaml" down -v >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT

docker compose -f test/backends/compose.yaml up -d
bash test/backends/setup.sh

set -a
# shellcheck disable=SC1091
. test/backends/.env.backends
set +a

eval "$(docker run --rm rumbu:ci apikey new)"
export RUMBU_GATE_URL="http://127.0.0.1:$PORT"
export RUMBU_GATE_API_KEY="$API_KEY"

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --network rumbu-backends_default \
  --memory=128m --memory-swap=128m -e GOMEMLIMIT=100MiB \
  -p "127.0.0.1:$PORT:8080" \
  -e RUMBU_DEV=true \
  -e RUMBU_STORES__FILES__ENDPOINT=http://garage:3900 \
  -e RUMBU_STORES__FILES__REGION="$RUMBU_COMPAT_GARAGE_REGION" \
  -e RUMBU_STORES__FILES__BUCKET="$RUMBU_COMPAT_GARAGE_BUCKET" \
  -e RUMBU_STORES__FILES__PATH_STYLE=true \
  -e RUMBU_STORES__FILES__ACCESS_KEY_ID="$RUMBU_COMPAT_GARAGE_ACCESS_KEY" \
  -e RUMBU_STORES__FILES__SECRET_ACCESS_KEY="$RUMBU_COMPAT_GARAGE_SECRET_KEY" \
  -e RUMBU_API_KEYS__GATE__HASH="$API_KEY_HASH" \
  -e RUMBU_API_KEYS__GATE__SCOPES=objects:read,objects:write,objects:delete \
  -e RUMBU_API_KEYS__GATE__PREFIXES='*' \
  rumbu:ci >/dev/null
ID=$(docker inspect -f '{{.Id}}' "$NAME")

ready=
for _ in $(seq 1 60); do
  if curl -fs "$RUMBU_GATE_URL/ready" | grep -q '"degraded":\[\]'; then ready=1; break; fi
  sleep 1
done
[ -n "$ready" ] || { echo "rumbu did not become ready" >&2; exit 1; }

go test -tags gate -count=1 -v -timeout 45m ./test/gate/
go run -tags bench ./test/bench

OOM=$(docker inspect -f '{{.State.OOMKilled}}' "$NAME")
RUNNING=$(docker inspect -f '{{.State.Running}}' "$NAME")
[ "$OOM" = false ] || { echo "container was OOM killed" >&2; exit 1; }
[ "$RUNNING" = true ] || { echo "container is not running" >&2; exit 1; }

RSS=$(curl -fs "$RUMBU_GATE_URL/metrics" | awk '$1=="rumbu_process_max_rss_bytes"{printf "%d", $2}')
PEAK=null
PEAKFILE=/sys/fs/cgroup/system.slice/docker-$ID.scope/memory.peak
if [ -r "$PEAKFILE" ]; then
  PEAK=$(cat "$PEAKFILE")
  echo "cgroup memory.peak = $PEAK bytes (limit $LIMIT)"
  [ "$PEAK" -lt "$LIMIT" ] || { echo "memory.peak $PEAK is not below $LIMIT" >&2; exit 1; }
else
  echo "skip: $PEAKFILE not present (not cgroup v2 with the systemd driver); memory.peak left null"
fi
echo "rumbu_process_max_rss_bytes = ${RSS:-unknown}"

printf '{\n  "memory_limit_bytes": %s,\n  "oom_killed": %s,\n  "memory_peak_bytes": %s,\n  "rumbu_process_max_rss_bytes": %s,\n  "cases": %s\n}\n' \
  "$LIMIT" "$OOM" "$PEAK" "${RSS:-null}" "$(cat "$OUT/gate-cases.json")" >"$OUT/gate-report.json"
echo "gate ok; report in $OUT/gate-report.json"
