# Compatibility suite

The compat suite runs Rumbu's conformance, listing, copy and HTTP cases against real S3-compatible stores. Phase 2 runs it on Garage and SeaweedFS in CI; AWS and R2 follow. Each run writes one JSON report per target, and [matrix.md](matrix.md) shows them side by side.

## Statuses

| Status | Meaning |
|---|---|
| `pass` | The case ran and every assertion held. |
| `fail` | An assertion about Rumbu's own behaviour failed. Failures are listed first in `matrix.md`. |
| `unsupported` | The target's preset has the case's capability flag set to false, so the case did not run. |
| `observed` | The case recorded what the store did, such as a status code or an error kind. What it records never fails the suite, though an assertion attached to the case still can. |

A case that cannot reach a store, or whose SDK call is refused, is `observed` with the error kind, not `fail`: only Rumbu's behaviour fails a case. Details hold status codes, error kinds and counts only. They never hold a key, a credential, an endpoint or a provider's error message.

## Case ids

- `BE-*`: the `internal/backend/backendtest` conformance cases, run on the S3 driver.
- `LC-*`: listing through `listing.Service` (walk, cursor replay, mutation, sort order) and observations of continuation tokens and control-byte keys.
- `CP-*`: server-side copy and header patches, including what a patch keeps of storage class, encryption, tags, redirect and checksum.
- `CPUT-OBS`, `KEYLIM`, `S4-B`, `S4-NFC`: conditional writes, key-length limits, key round trips and Unicode normalisation.
- `HTTP-*`: the real `rumbu` binary, started on a free port with one store per target. Every response is checked against `api/openapi.yaml`.

## Running it

Start the backends and load the credentials (see `test/backends`), then:

```sh
set -a; . test/backends/.env.backends; set +a
go test -tags compat -count=1 -v ./test/compat/...
```

Each target named in `RUMBU_COMPAT_TARGETS` needs `RUMBU_COMPAT_<TARGET>_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}`; the target name is also the preset. The run writes `test/compat/out/<target>.json`, even when cases fail.

- `RUMBU_COMPAT_RUN_PREFIX` puts every key the new cases write under one prefix, which suits a shared bucket. The backendtest conformance cases keep their own `betest-` prefix.
- `RUMBU_COMPAT_SERVER_LOG` is a file that receives the server's log from the HTTP cases; without it the log is dropped.

## The matrix

```sh
go run ./test/compat/matrix -in test/compat/out -out docs/compat
```

This writes `matrix.md` and copies each report to `history/<YYYY-MM-DD>-<target>.json`, using the date the run started. It never overwrites a history file: a second report for the same day and target becomes `<date>-<target>-2.json`, then `-3`.

## Weekly real-provider run

`test/realprovider/run.sh [env-file]` runs the suite against AWS and R2 (the default env file is `spikes/.env.spikes`, git-ignored). The owner must be present: it uses real credentials and writes to real buckets. It needs `SPIKE_{AWS,R2}_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}` in the file. The script sources the file in a subshell, maps the values to `RUMBU_COMPAT_{AWS,R2}_*`, and never prints a value. Set `MATRIX_OUT` to write the matrix somewhere other than `docs/compat`.

```sh
test/realprovider/run.sh
```

It prints the run prefix (`rp/<UTC date>-<8 hex>/`, not secret) and then:

1. Run 1: the whole suite, with every key under the run prefix. Log: `test/compat/out/run1.log`. Reports: `out/aws.json`, `out/r2.json`.
2. Run 2 (C3): `TestHTTP` again with `RUMBU_COMPAT_CHECKSUMS=when_supported`, which sets `checksums: when_supported` on each store. Log: `out/run2.log`. Reports: `out/<target>-when_supported.json` (the matrix tool refuses dots in a target name). The report's `preset` stays the plain target, and the plain reports are never overwritten.
3. The sweep, always, even after a failed run: `TestSweepRunPrefix` first aborts the in-progress multipart uploads under the run prefix, then lists everything under it, deletes it, lists again and fails if anything remains. It logs counts, never keys, and records no case. Log: `out/sweep.log`.
4. The matrix: `go run ./test/compat/matrix -in test/compat/out -out docs/compat`, which also merges the `garage.json` and `seaweedfs.json` reports already in `out/`.
5. The leak check: the six mapped values (`ENDPOINT`, `ACCESS_KEY` and `SECRET_KEY` of both targets; regions are public words and bucket names are not credentials, so neither is checked) is searched for in `out/` and the matrix directory. It prints `leak check: <VARIABLE> clean` or `FOUND in <n> files`, never the value. The log tails are shown only when the check finds nothing.

On r2, `LC-MUT` failing is the documented listing deviation (ADR 0014 §1), not a regression.

The exit status is non-zero if run 1, run 2, the sweep, the matrix or the leak check failed. CP6 is not run: no versioned bucket is configured.

The sweep's safety rule: `TestSweepRunPrefix` skips unless `RUMBU_COMPAT_SWEEP=1`, and it stops with an error before any call unless `RUMBU_COMPAT_RUN_PREFIX` starts with `rp/`, ends with `/` and has a run name after `rp/`. It lists and aborts only under that prefix and refuses to delete a key outside it.
