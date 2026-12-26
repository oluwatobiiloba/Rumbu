#!/usr/bin/env bash
# Memory gate: runs rumbufs:ci in a 128 MiB container and streams several GiB through it.
# Needs the image built as rumbufs:ci. Outputs go to ${GATE_OUT:-test/gate/out}.
# When BASELINE_IMAGE is set (the alpha.2 image), the bench also runs 3 times against each of
# COMPARE_CONTAINERS (5) fresh containers of each image, in turns, and `bench -compare` writes
# $OUT/bench-compare.json (15% limit; peak RSS is the mean over the containers). If that fails,
# COMPARE_MORE (10) more containers of each image are measured, and all of them together decide:
# peak RSS moves with the garbage collector, and 5 containers can miss the limit by chance (R238).
# That version was called Rumbu, so its settings start with RUMBU_ (R232).
# Secrets are sourced into the environment and never printed; do not add `set -x`.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=${GATE_OUT:-$ROOT/test/gate/out}
case "$OUT" in /*) ;; *) OUT=$ROOT/$OUT ;; esac
export GATE_OUT=$OUT
NAME=rumbufs-gate
PORT=${GATE_PORT:-18080}
CONTAINERS=${COMPARE_CONTAINERS:-5}
MORE=${COMPARE_MORE:-10}
LIMIT=134217728
mkdir -p "$OUT"
rm -rf "$OUT/gate-report.json" "$OUT/gate-cases.json" "$OUT/bench.json" "$OUT/cgroup-max.txt" "$OUT/bench-compare.json" "$OUT/compare"

SAMPLER=
cleanup() {
  rc=$?
  [ -n "$SAMPLER" ] && kill "$SAMPLER" >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ]; then
    echo "--- gate failed (exit $rc); rumbufs logs (tail) ---" >&2
    docker logs --tail 40 "$NAME" >&2 2>&1 || true
  fi
  docker rm -f "$NAME" "$NAME-new" "$NAME-base" >/dev/null 2>&1 || true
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

eval "$(docker run --rm rumbufs:ci apikey new)"
export RUMBUFS_GATE_URL="http://127.0.0.1:$PORT"
export RUMBUFS_GATE_API_KEY="$API_KEY"

# start_rumbufs NAME IMAGE PORT: a 128 MiB container on the backend network.
start_rumbufs() {
  local name=$1 image=$2 port=$3 p=RUMBUFS
  [ "$image" != "${BASELINE_IMAGE:-}" ] || p=RUMBU
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network rumbufs-backends_default \
    --memory=128m --memory-swap=128m -e GOMEMLIMIT=100MiB \
    -p "127.0.0.1:$port:8080" \
    -e "$p"_DEV=true \
    -e "$p"_STORES__FILES__PRESET=garage \
    -e "$p"_STORES__FILES__ENDPOINT=http://garage:3900 \
    -e "$p"_STORES__FILES__REGION="$RUMBUFS_COMPAT_GARAGE_REGION" \
    -e "$p"_STORES__FILES__BUCKET="$RUMBUFS_COMPAT_GARAGE_BUCKET" \
    -e "$p"_STORES__FILES__PATH_STYLE=true \
    -e "$p"_STORES__FILES__ACCESS_KEY_ID="$RUMBUFS_COMPAT_GARAGE_ACCESS_KEY" \
    -e "$p"_STORES__FILES__SECRET_ACCESS_KEY="$RUMBUFS_COMPAT_GARAGE_SECRET_KEY" \
    -e "$p"_API_KEYS__GATE__HASH="$API_KEY_HASH" \
    -e "$p"_API_KEYS__GATE__SCOPES=objects:read,objects:write,objects:delete \
    -e "$p"_API_KEYS__GATE__PREFIXES='*' \
    "$image" >/dev/null
}

# wait_ready URL: waits until /ready reports no degraded store.
wait_ready() {
  local i
  for i in $(seq 1 60); do
    if curl -fs "$1/ready" | grep -q '"degraded":\[\]'; then return 0; fi
    sleep 1
  done
  return 1
}

start_rumbufs "$NAME" rumbufs:ci "$PORT"
ID=$(docker inspect -f '{{.Id}}' "$NAME")
CG=/sys/fs/cgroup/system.slice/docker-$ID.scope

# Sample the container's cgroup while it runs. cgroup v2 charges kernel socket buffers to the
# container, and an OOM kill removes the cgroup, so the running maxima are kept in a file.
if [ -d "$CG" ]; then
  (
    max_anon=0; max_sock=0
    while [ -d "$CG" ]; do
      a=$(awk '$1=="anon"{print $2}' "$CG/memory.stat" 2>/dev/null || true)
      k=$(awk '$1=="sock"{print $2}' "$CG/memory.stat" 2>/dev/null || true)
      o=$(awk '$1=="oom_kill"{print $2}' "$CG/memory.events" 2>/dev/null || true)
      if [ "${a:-0}" -gt "$max_anon" ]; then max_anon=$a; fi
      if [ "${k:-0}" -gt "$max_sock" ]; then max_sock=$k; fi
      printf '%s %s %s\n' "$max_anon" "$max_sock" "${o:-0}" >"$OUT/cgroup-max.tmp"
      mv -f "$OUT/cgroup-max.tmp" "$OUT/cgroup-max.txt"
      sleep 0.2
    done
  ) &
  SAMPLER=$!
fi

wait_ready "$RUMBUFS_GATE_URL" || { echo "rumbufs did not become ready" >&2; exit 1; }

# The report is written even when a step fails, so each step records its own result.
set +e
go test -tags gate -count=1 -v -timeout 45m ./test/gate/
GATE_RC=$?
go run -tags bench ./test/bench
BENCH_RC=$?
set -e

# bench_runs NAME IMAGE PORT PREFIX: 3 bench runs against a fresh container,
# so RSS is not inflated by the gate cases or by earlier runs. Writes $OUT/compare/PREFIX-{1,2,3}.json.
bench_runs() {
  local name=$1 image=$2 port=$3 prefix=$4 i rc=0
  mkdir -p "$OUT/compare"
  start_rumbufs "$name" "$image" "$port" || return 1
  wait_ready "http://127.0.0.1:$port" || { echo "$name did not become ready" >&2; docker logs --tail 20 "$name" >&2 2>&1 || true; return 1; }
  for i in 1 2 3; do
    RUMBUFS_GATE_URL="http://127.0.0.1:$port" GATE_OUT="$OUT/compare/$prefix-$i" go run -tags bench ./test/bench || rc=1
    mv -f "$OUT/compare/$prefix-$i/bench.json" "$OUT/compare/$prefix-$i.json" || rc=1
  done
  docker rm -f "$name" >/dev/null 2>&1 || true
  return "$rc"
}

NEW_RC=0; BASE_RC=0; NEW_FILES=; BASE_FILES=
# compare_containers FROM TO: measures these containers of each image, then compares every
# container measured so far.
compare_containers() {
  local c i
  for c in $(seq "$1" "$2"); do
    bench_runs "$NAME-new" rumbufs:ci "$((PORT + 1))" "new-$c" || NEW_RC=1
    bench_runs "$NAME-base" "$BASELINE_IMAGE" "$((PORT + 2))" "base-$c" || BASE_RC=1
    for i in 1 2 3; do
      NEW_FILES=$NEW_FILES${NEW_FILES:+,}$OUT/compare/new-$c-$i.json
      BASE_FILES=$BASE_FILES${BASE_FILES:+,}$OUT/compare/base-$c-$i.json
    done
  done
  if [ "$NEW_RC" != 0 ] || [ "$BASE_RC" != 0 ]; then
    echo "bench runs for the comparison failed (new=$NEW_RC base=$BASE_RC)" >&2
    return 1
  fi
  go run -tags bench ./test/bench -compare "$BASE_FILES" "$NEW_FILES" \
    -per 3 -max 0.15 -out "$OUT/bench-compare.json"
}

COMPARE_RC=0
if [ -n "${BASELINE_IMAGE:-}" ]; then
  set +e
  compare_containers 1 "$CONTAINERS"
  COMPARE_RC=$?
  if [ "$COMPARE_RC" != 0 ] && [ "$NEW_RC$BASE_RC" = 00 ] && [ "$MORE" -gt 0 ]; then
    echo "comparison failed with $CONTAINERS containers of each image; measuring $MORE more, then all of them decide"
    compare_containers "$((CONTAINERS + 1))" "$((CONTAINERS + MORE))"
    COMPARE_RC=$?
  fi
  set -e
fi

ok() { [ "$1" = 0 ] && echo true || echo false; }
FAIL=0
check() { [ "$1" = true ] || FAIL=1; }

OOM=$(docker inspect -f '{{.State.OOMKilled}}' "$NAME")
RUNNING=$(docker inspect -f '{{.State.Running}}' "$NAME")
EXIT_CODE=$(docker inspect -f '{{.State.ExitCode}}' "$NAME")
echo "container: oom_killed=$OOM running=$RUNNING exit_code=$EXIT_CODE"
if [ -n "$SAMPLER" ]; then kill "$SAMPLER" >/dev/null 2>&1 || true; wait "$SAMPLER" 2>/dev/null || true; SAMPLER=; fi
CG_ANON=null; CG_SOCK=null; CG_OOM=null
if [ -s "$OUT/cgroup-max.txt" ]; then
  read -r CG_ANON CG_SOCK CG_OOM <"$OUT/cgroup-max.txt"
  echo "cgroup maxima while running: anon=$CG_ANON sock=$CG_SOCK bytes, oom_kill events=$CG_OOM"
fi
MEM=$(docker inspect -f '{{.HostConfig.Memory}}' "$NAME")
SWAP=$(docker inspect -f '{{.HostConfig.MemorySwap}}' "$NAME")
OOM_OK=false; [ "$OOM" = false ] && OOM_OK=true
RUN_OK=false; [ "$RUNNING" = true ] && RUN_OK=true
LIMITS_OK=false; { [ "$MEM" = "$LIMIT" ] && [ "$SWAP" = "$LIMIT" ]; } && LIMITS_OK=true

RSS=$(curl -fs "$RUMBUFS_GATE_URL/metrics" | awk '$1=="rumbufs_process_max_rss_bytes"{printf "%d", $2}' || true)
REQUIRE=${REQUIRE_MEMORY_PEAK:-0}
RSS_OK=true
if [ -z "$RSS" ]; then
  echo "rumbufs_process_max_rss_bytes could not be scraped"
  RSS=null
  [ "$REQUIRE" = 1 ] && RSS_OK=false
fi

PEAK=null
PEAK_STATE=skipped
PEAK_OK=true
PEAKFILE=$CG/memory.peak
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
echo "rumbufs_process_max_rss_bytes = $RSS"

CASES=$(cat "$OUT/gate-cases.json" 2>/dev/null || true)
[ -n "$CASES" ] || CASES='[]'
echo "retries after 503 per case:"
printf '%s' "$CASES" | grep -oE '"name":"[^"]+"|"retries_after_503":[0-9]+' | paste - - | sed 's/"name":"\([^"]*\)"[[:space:]]*"retries_after_503":/  \1: /' || true

GATE_OK=$(ok "$GATE_RC"); BENCH_OK=$(ok "$BENCH_RC"); COMPARE_OK=$(ok "$COMPARE_RC")
printf '{\n  "memory_limit_bytes": %s,\n  "oom_killed": %s,\n  "memory_peak_bytes": %s,\n  "rumbufs_process_max_rss_bytes": %s,\n  "cgroup_max_anon_bytes": %s,\n  "cgroup_max_sock_bytes": %s,\n  "cgroup_oom_kill_events": %s,\n  "checks": {\n    "gate_tests_passed": %s,\n    "bench_ran": %s,\n    "bench_compare_passed_or_not_requested": %s,\n    "not_oom_killed": %s,\n    "still_running": %s,\n    "host_config_memory_and_swap_128m": %s,\n    "memory_peak_below_limit": "%s",\n    "rss_scraped_or_not_required": %s\n  },\n  "cases": %s\n}\n' \
  "$LIMIT" "$OOM" "$PEAK" "$RSS" "$CG_ANON" "$CG_SOCK" "$CG_OOM" "$GATE_OK" "$BENCH_OK" "$COMPARE_OK" "$OOM_OK" "$RUN_OK" "$LIMITS_OK" "$PEAK_STATE" "$RSS_OK" "$CASES" >"$OUT/gate-report.json"
echo "report written to $OUT/gate-report.json"

for v in "$GATE_OK" "$BENCH_OK" "$COMPARE_OK" "$OOM_OK" "$RUN_OK" "$LIMITS_OK" "$PEAK_OK" "$RSS_OK"; do check "$v"; done
[ "$LIMITS_OK" = true ] || echo "FAIL: HostConfig.Memory=$MEM MemorySwap=$SWAP, want $LIMIT for both" >&2
[ "$FAIL" = 0 ] || { echo "gate FAILED (see $OUT/gate-report.json)" >&2; exit 1; }
echo "gate ok"
