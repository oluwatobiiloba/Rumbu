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

# The report is written even when a step fails, so each step records its own result.
set +e
go test -tags gate -count=1 -v -timeout 45m ./test/gate/
GATE_RC=$?
go run -tags bench ./test/bench
BENCH_RC=$?
set -e

ok() { [ "$1" = 0 ] && echo true || echo false; }
FAIL=0
check() { [ "$1" = true ] || FAIL=1; }

OOM=$(docker inspect -f '{{.State.OOMKilled}}' "$NAME")
RUNNING=$(docker inspect -f '{{.State.Running}}' "$NAME")
MEM=$(docker inspect -f '{{.HostConfig.Memory}}' "$NAME")
SWAP=$(docker inspect -f '{{.HostConfig.MemorySwap}}' "$NAME")
OOM_OK=false; [ "$OOM" = false ] && OOM_OK=true
RUN_OK=false; [ "$RUNNING" = true ] && RUN_OK=true
LIMITS_OK=false; { [ "$MEM" = "$LIMIT" ] && [ "$SWAP" = "$LIMIT" ]; } && LIMITS_OK=true

RSS=$(curl -fs "$RUMBU_GATE_URL/metrics" | awk '$1=="rumbu_process_max_rss_bytes"{printf "%d", $2}' || true)
REQUIRE=${REQUIRE_MEMORY_PEAK:-0}
RSS_OK=true
if [ -z "$RSS" ]; then
  echo "rumbu_process_max_rss_bytes could not be scraped"
  RSS=null
  [ "$REQUIRE" = 1 ] && RSS_OK=false
fi

PEAK=null
PEAK_STATE=skipped
PEAK_OK=true
PEAKFILE=/sys/fs/cgroup/system.slice/docker-$ID.scope/memory.peak
if [ -r "$PEAKFILE" ]; then
  PEAK=$(cat "$PEAKFILE")
  echo "cgroup memory.peak = $PEAK bytes (limit $LIMIT)"
  if [ "$PEAK" -lt "$LIMIT" ]; then PEAK_STATE=pass; else PEAK_STATE=fail; PEAK_OK=false; fi
elif [ "$REQUIRE" = 1 ]; then
  echo "FAIL: $PEAKFILE not present and REQUIRE_MEMORY_PEAK=1" >&2
  PEAK_STATE=missing; PEAK_OK=false
else
  echo "skip: $PEAKFILE not present (not cgroup v2 with the systemd driver); memory.peak left null"
fi
echo "rumbu_process_max_rss_bytes = $RSS"

CASES=$(cat "$OUT/gate-cases.json" 2>/dev/null || true)
[ -n "$CASES" ] || CASES='[]'
echo "retries after 503 per case:"
printf '%s' "$CASES" | grep -oE '"name":"[^"]+"|"retries_after_503":[0-9]+' | paste - - | sed 's/"name":"\([^"]*\)"[[:space:]]*"retries_after_503":/  \1: /' || true

GATE_OK=$(ok "$GATE_RC"); BENCH_OK=$(ok "$BENCH_RC")
printf '{\n  "memory_limit_bytes": %s,\n  "oom_killed": %s,\n  "memory_peak_bytes": %s,\n  "rumbu_process_max_rss_bytes": %s,\n  "checks": {\n    "gate_tests_passed": %s,\n    "bench_ran": %s,\n    "not_oom_killed": %s,\n    "still_running": %s,\n    "host_config_memory_and_swap_128m": %s,\n    "memory_peak_below_limit": "%s",\n    "rss_scraped_or_not_required": %s\n  },\n  "cases": %s\n}\n' \
  "$LIMIT" "$OOM" "$PEAK" "$RSS" "$GATE_OK" "$BENCH_OK" "$OOM_OK" "$RUN_OK" "$LIMITS_OK" "$PEAK_STATE" "$RSS_OK" "$CASES" >"$OUT/gate-report.json"
echo "report written to $OUT/gate-report.json"

for v in "$GATE_OK" "$BENCH_OK" "$OOM_OK" "$RUN_OK" "$LIMITS_OK" "$PEAK_OK" "$RSS_OK"; do check "$v"; done
[ "$LIMITS_OK" = true ] || echo "FAIL: HostConfig.Memory=$MEM MemorySwap=$SWAP, want $LIMIT for both" >&2
[ "$FAIL" = 0 ] || { echo "gate FAILED (see $OUT/gate-report.json)" >&2; exit 1; }
echo "gate ok"
