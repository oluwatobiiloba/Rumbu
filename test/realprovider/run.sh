#!/usr/bin/env bash
# Weekly real-provider run: the compat suite against AWS and R2.
#
#   test/realprovider/run.sh [env-file]     (default: spikes/.env.spikes)
#
# With RUMBUFS_COMPAT_LARGE=1, run 1 also sends a 6 GiB file to each provider.
#
# The env file defines SPIKE_{AWS,R2}_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}.
# It is sourced inside a subshell, mapped to RUMBUFS_COMPAT_*, and never printed.
# SPIKE_{AWS,R2}_MIN_{ACCESS_KEY,SECRET_KEY} are optional: a second credential
# with only the permissions that docs/stores names, for MIN-PERM.
# This script never prints a credential, an endpoint or a bucket name.
set -euo pipefail
set +x # never trace: a trace would print the values

arg_file=${1:-}
if [ -n "$arg_file" ]; then # resolve against the caller's directory before the cd
	env_file="$(cd "$(dirname "$arg_file")" && pwd)/$(basename "$arg_file")"
else
	env_file=spikes/.env.spikes
fi
cd "$(dirname "$0")/../.."
if [ ! -f "$env_file" ]; then
	echo "run.sh: the env file does not exist: $env_file" >&2
	exit 2
fi

(
	set +u
	# No set -a: the file's variables stay unexported shell variables, so only
	# the mapped RUMBUFS_COMPAT_* values reach go test and the server child.
	# shellcheck disable=SC1090
	. "$env_file"
	set -u

	# Of the suite's own settings, only this one comes from the caller.
	for v in $(compgen -v RUMBUFS_COMPAT_ || true); do
		[ "$v" = RUMBUFS_COMPAT_LARGE ] || unset "$v"
	done

	# Map SPIKE_<P>_<F> to RUMBUFS_COMPAT_<P>_<F>; fail naming the variable only.
	mapped=()
	missing=0
	for p in AWS R2; do
		for f in ENDPOINT REGION BUCKET ACCESS_KEY SECRET_KEY; do
			src="SPIKE_${p}_${f}"
			dst="RUMBUFS_COMPAT_${p}_${f}"
			if [ -z "${!src-}" ]; then
				echo "run.sh: $src is empty or unset" >&2
				missing=1
				continue
			fi
			export "$dst=${!src}"
			# Regions are public words and bucket names are not credentials
			# (the R2 bucket name equals the project name): not leak-checked.
			case "$f" in REGION | BUCKET) ;; *) mapped+=("$dst") ;; esac
		done
	done
	for p in AWS R2; do
		for f in MIN_ACCESS_KEY MIN_SECRET_KEY; do
			src="SPIKE_${p}_${f}"
			[ -n "${!src-}" ] || continue
			export "RUMBUFS_COMPAT_${p}_${f}=${!src}"
			mapped+=("RUMBUFS_COMPAT_${p}_${f}")
		done
	done
	for v in $(compgen -v SPIKE_ || true); do unset "$v"; done
	# A line of the file that says "export" exported its variable anyway: unset
	# every name the file defines (names only, never values).
	for v in $(sed -n 's/^\(export \)\{0,1\}\([A-Za-z_][A-Za-z0-9_]*\)=.*/\2/p' "$env_file"); do
		case "$v" in PATH | HOME | PWD | SHELL | USER | TMPDIR | RUMBUFS_COMPAT_*) continue ;; esac
		unset "$v"
	done
	[ "$missing" -eq 0 ] || exit 2

	export RUMBUFS_COMPAT_TARGETS=aws,r2
	run_prefix="rp/$(date -u +%Y-%m-%d)-$(LC_ALL=C od -An -N4 -tx1 /dev/urandom | tr -d ' \n')/"
	export RUMBUFS_COMPAT_RUN_PREFIX="$run_prefix"
	echo "run prefix: $run_prefix"
	echo "CP6 not run: no versioned bucket configured"

	out=test/compat/out
	matrix_out=${MATRIX_OUT:-docs/compat}
	mkdir -p "$out"
	rc=0

	finish() {
		# Whatever happened above, sweep the run prefix, build the matrix, then
		# check that no value leaked. The sweep refuses an unsafe prefix itself.
		trap - EXIT
		quiet
		trap '' INT TERM # a second Ctrl-C must not stop the sweep
		local status=$rc
		echo "== sweep"
		if RUMBUFS_COMPAT_SWEEP=1 go test -tags compat -count=1 -timeout 50m -run '^TestSweepRunPrefix$' -v ./test/compat/ >"$out/sweep.log" 2>&1; then
			echo "sweep: ok"
		else
			echo "sweep: FAILED"
			status=1
		fi
		grep -E '^\s+sweep_test.go:[0-9]+: sweep ' "$out/sweep.log" | sed -E 's/^[[:space:]]+sweep_test.go:[0-9]+: //' || true

		echo "== matrix"
		if [ "$rc" -ge 128 ]; then
			echo "matrix: not written, the run was stopped"
		elif go run ./test/compat/matrix -in "$out" -out "$matrix_out" >"$out/matrix.log" 2>&1; then
			echo "matrix: written to $matrix_out"
		else
			echo "matrix: FAILED"
			status=1
		fi

		echo "== leak check"
		local leaked=0 name val n gst hits
		for name in "${mapped[@]}"; do
			val=${!name}
			# grep exits 0 when found, 1 when clean, 2 or more on an error. Its
			# stderr is dropped: it can echo a path, never the value.
			gst=0
			hits=$(grep -rlF -- "$val" "$out" "$matrix_out" 2>/dev/null) || gst=$?
			if [ "$gst" -eq 1 ]; then
				echo "leak check: $name clean"
			elif [ "$gst" -eq 0 ]; then
				n=$(printf '%s\n' "$hits" | wc -l | tr -d ' ')
				echo "leak check: $name FOUND in $n files"
				leaked=1
			else
				echo "leak check: $name ERROR"
				leaked=1
			fi
		done
		[ "$leaked" -eq 0 ] || status=1

		# Show the end of each log only when the check found nothing.
		for log in run1 run2 sweep; do
			echo "== tail of $out/$log.log"
			if [ "$leaked" -eq 0 ]; then tail -n 5 "$out/$log.log" 2>/dev/null || true; else echo "(withheld: the leak check failed)"; fi
		done
		echo "exit status: $status"
		exit "$status"
	}
	# The tests write to a log, so without this a long run looks stuck. It prints
	# the time and how many requests RumbuFS has answered, never a log line.
	alive() {
		local min=0
		while sleep 60; do
			min=$((min + 1))
			echo "   still running after $min min, $(grep -c '"msg":"request"' "$1" 2>/dev/null || true) requests so far"
		done
	}
	beat=
	quiet() {
		[ -z "$beat" ] || kill "$beat" 2>/dev/null || true
		beat=
	}
	trap finish EXIT
	# finish reports rc, so a run that was stopped must set it.
	trap 'rc=130; exit 130' INT
	trap 'rc=143; exit 143' TERM

	echo "== run 1"
	limit=75m # PUB-AUDIT alone writes, reads and deletes 10,000 files.
	if [ "${RUMBUFS_COMPAT_LARGE:-}" = 1 ]; then
		limit=14h # an upload token lives for 6 h, and there are two uploads.
		echo "   sends 6 GiB to each provider; the count of requests stands still meanwhile"
	fi
	: >"$out/server-run1.log" # or it would count the requests of an earlier run.
	alive "$out/server-run1.log" &
	beat=$!
	RUMBUFS_COMPAT_SERVER_LOG="$PWD/$out/server-run1.log" \
		go test -tags compat -count=1 -timeout "$limit" ./test/compat/... >"$out/run1.log" 2>&1 || {
		echo "run 1: FAILED"
		rc=1
	}
	quiet
	[ "$rc" -ne 0 ] || echo "run 1: ok"

	echo "== run 2 (checksums: when_supported)"
	rc2=0
	RUMBUFS_COMPAT_CHECKSUMS=when_supported RUMBUFS_COMPAT_SERVER_LOG="$PWD/$out/server-run2.log" \
		go test -tags compat -count=1 -timeout 30m -run '^TestHTTP$' ./test/compat/ >"$out/run2.log" 2>&1 || {
		echo "run 2: FAILED"
		rc=1
		rc2=1
	}
	[ "$rc2" -ne 0 ] || echo "run 2: ok"
)
