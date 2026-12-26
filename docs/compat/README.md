# Compatibility suite

The compat suite runs RumbuFS's conformance, listing, copy and HTTP cases against real S3-compatible stores. CI runs it on Garage and SeaweedFS; the owner runs it on AWS and R2 by hand. Each run writes one JSON report per target, and [matrix.md](matrix.md) shows them side by side.

## Statuses

| Status | Meaning |
|---|---|
| `pass` | The case ran and every assertion held. |
| `fail` | An assertion about RumbuFS's own behaviour failed. Failures are listed first in `matrix.md`. |
| `unsupported` | The target's preset has the case's capability flag set to false, so the case did not run. |
| `observed` | The case recorded what the store did, such as a status code or an error kind. What it records never fails the suite, though an assertion attached to the case still can. |

A case that cannot reach a store, or whose SDK call is refused, is `observed` with the error kind, not `fail`: only RumbuFS's behaviour fails a case. Details hold status codes, error kinds and counts only. They never hold a key, a credential, an endpoint or a provider's error message.

## Case ids

- `BE-*`: the `internal/backend/backendtest` conformance cases, run on the S3 driver. Five of them test `conditional_put` and run only on a store that sets it: `BE-PutIfMatchCurrent`, `BE-PutIfMatchStale`, `BE-PutIfNoneMatchExisting`, `BE-CompleteIfNoneMatchExisting` and `BE-PresignPutIfNoneMatch`. The `BE-Presign*` cases (beta.1) need `presign` and send real HTTP requests without credentials. `BE-PresignPutTampered` holds the S1 cases T1 to T9, T11 and T12, plus a changed class, key and method: each must be refused and store nothing. `BE-ListParts`, `BE-ListUploads` and `BE-NoSuchUpload` (beta.1) check the multipart listings page by page.
- `LC-*`: listing through `listing.Service` (walk, cursor replay, mutation, sort order) and observations of continuation tokens. `LC-CTRLKEY`, `LC-URLENC` and `LC-UPLOADS` list files and open uploads with names that XML cannot carry or that a wrong decoding would change. The first two only recorded what a store does until 2026-12-25; since then they pass or fail.
- `CP-*`: server-side copy and header patches, including what a patch keeps of storage class, encryption, tags, redirect and checksum.
- `MIN-PERM`: every `BE-*` case and `rumbufs probe` again, with the smallest permissions that the store guides name. `unsupported` means that no such credential was given.
- `PUB-AUDIT` (`list_continuation`, v0.2): `rumbufs audit-public` over 10,000 files that the test stamped itself, a tenth of each kind, and a few under a rule. It must name exactly the public and the blocked ones, with the right state, reason, class and key type.
- `CPUT-OBS`, `KEYLIM`, `S4-B`, `S4-NFC`: conditional writes, key-length limits, key round trips and Unicode normalisation.
- `HTTP-*`: the real `rumbufs` binary, started on a free port with one store per target. Every response is checked against `api/openapi.yaml`.
- The alpha.3 exit-gate cases are `HTTP-*` cases too. The server's config gives each store two class-`pii` rules under the run prefix (`pubrule/**` and `lacc/*/ruled/**`), a key with `access:write`, a public rate limit of 1000 per second (burst 1000) and the public negative cache off. Every other case writes outside the two rule subtrees, so it runs with zero rules. The server's stdout and stderr are also kept in memory for the cases, and are never printed. Each case also talks to the store directly with the SDK, to plant objects RumbuFS did not write.
  - `HTTP-PUB-404` (no capability): a missing, an unstamped, a private, a wrong-case `Public` and a `public` object with class `PII` each get the public route's 404, byte-identical to the missing-key answer (the `Date` line apart), for a plain, `Range 0-0`, `Range 999999-`, `If-None-Match: *`, `If-Match`, `If-Modified-Since` and `If-Range` plus `Range` request. The 404 carries exactly `Cache-Control`, `Content-Length` and `Content-Type`.
  - `HTTP-PUB-SERVE` (no capability): a public class-`none` object gets 200, a 206 with the right bytes and `Content-Range`, an empty 304, an empty 412 and an empty 416 with `bytes */<size>`, with the public headers.
  - `HTTP-PUB-REDIRECT` (`presign`, v0.2): under `pubredir/**`, whose rule sets `public_redirect`, a public object of class `none` is answered with `302`. The link works without a credential, also with a `Range`, and the store sends the type, the file name and the cache header that RumbuFS chose. A changed link is refused, and so is an expired one. An object of class `internal` and one with metadata of another program are streamed, and a private one is the same `404` as a missing one.
  - `HTTP-PUB-PII` (`copy_replace_metadata`): ADR 0001's zero-rules cases 2 to 4. An unclassified private object flips to public and is served as class `none`. An explicit `pii` object under a caller key is 409 `public_pii_needs_opaque_key` on the flip and on a public PUT. A generated-key `pii` PNG is served inline and an SVG as an attachment, both with `noindex` and `no-store`. `sensitive` is 409 `sensitive_cannot_be_public` on a PUT and a flip.
  - `HTTP-PUB-COPY` (`server_side_copy`): ADR 0001's zero-rules case 5. Copy and move carry an explicit class, including a rule's class, and never lower one. A derived class is recomputed at the destination, and a copy drops `rumbufs-key`.
  - `HTTP-ZERO-1` (no capability): ADR 0001's zero-rules case 1. A presigned GET of a private object with no class is `409 presign_not_allowed` (`501` where the preset lacks `presign`), a private read writes an `object.read` audit line of class `pii`, and the key appears in the server's output only as its HMAC.
  - `HTTP-FLIP-KEEP` (`copy_replace_metadata`): ADR 0009 verification 6. A flip of an SDK-written object keeps the foreign metadata, the six content headers, and `rumbufs-id`, `rumbufs-key` and `rumbufs-v`.
  - `HTTP-LIST-ACCESS` (`list_continuation`): `include=access` over several pages gives each file its visibility, class and class source (default, object and rule), gives a folder no `access`, and lists each file once.
  - `HTTP-CANARY` (no capability): a key that carries a canary goes through the object, access, copy, move, list, batch-delete, presign and public routes. The server's captured output and every response (apart from the places that return a key by design) never contain it.
  - `HTTP-SIGNED-GET` (no capability, beta.1): a private object is read through a minted `/v1/d/` URL with no API key: a 200, two 206s, a current and a stale `If-Range`, a 416 with `bytes */<size>`, `401 token_invalid` for a broken token, and `404` once the object is deleted.
  - `HTTP-INTAKE` (no capability, beta.1): files are uploaded through a minted `/v1/u/` token with no API key, one small and one in parts. Each receipt has the right SHA-256 and size, and the objects are private, class `pii`, under generated keys, with the bytes sent. HTML named PNG is 415 and a body over `max_bytes` is 413, and neither leaves an object. The token is `401 token_invalid` on `/v1/d/`.
  - `HTTP-DISCONNECT` (no capability, beta.1): a client that declares 40 MiB goes away after 24 MiB, once through the API and once through intake. A multipart upload is open before that, and none is a moment later. No object is stored.
  - `HTTP-DIRECT` (`presign`, beta.1; the suite's server sets `allow_reusable_upload_urls`, so that it runs on garage too): files go straight to the store with a minted presigned PUT and are finished with `complete`, twice. A public one is 404 on the public route before `complete` and 200 after it. A presigned GET returns the bytes with the signed `Content-Disposition` and `Cache-Control`. A key that exists is `409 object_exists`, a wrong size is `422` and the file is gone, and an object that another writer put at the key is `422` and stays.
  - `HTTP-MULTIPART` (`presign`, beta.1): a file of two parts is stored through presigned part URLs. It is `404` until `complete`, which refuses a wrong list with `400` and then succeeds twice. Parts of another size are `422` and never become an object, another writer's object stays, and an aborted upload cannot be completed.
  - `HTTP-MULTIPART-6G` (`presign`, beta.1): a file of 6 GiB, over what one PUT or one copy can take, is stored through presigned part URLs. It is private with the right size, and the bytes around every place where two parts meet are the ones sent. A `public` one is refused with `501 requires_index`. It runs only with `RUMBUFS_COMPAT_LARGE=1`, in a test of its own (`TestLargeUpload`); without that the report does not list it.
  - The suite runs RumbuFS with the sweeper off: a real bucket may hold uploads of others. The sweeper itself is covered by unit tests with a fake clock, and `BE-ListUploads` checks on every store that the listing gives a true start date.
  - `PUB-TIMING` (no capability, an observation): 40 sequential public GETs each of a private and a missing key, with the negative cache off. It records the median and the 90th percentile of each, in milliseconds.

## Running it

Start the backends and load the credentials (see `test/backends`), then:

```sh
set -a; . test/backends/.env.backends; set +a
go test -tags compat -count=1 -v ./test/compat/...
```

Each target named in `RUMBUFS_COMPAT_TARGETS` needs `RUMBUFS_COMPAT_<TARGET>_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}`; the target name is also the preset. The run writes `test/compat/out/<target>.json`, even when cases fail. With `-run` or `-skip` it writes to `out/partial/` instead, so the full report stays.

- `RUMBUFS_COMPAT_RUN_PREFIX` puts every key the new cases write under one prefix, which suits a shared bucket. It must look like `rp/<run>/`, and the suite refuses to start without it for every target except garage and seaweedfs. The backendtest conformance cases keep their own `betest-` prefix.
- `RUMBUFS_COMPAT_SERVER_LOG` is a file that also receives the server's log from the HTTP cases. The cases read the same output from memory whether or not it is set, and a passing run never prints it.

- `RUMBUFS_COMPAT_LARGE=1` adds `HTTP-MULTIPART-6G`. It needs over 6 GiB free on the store, sends 6 GiB to each target, and needs a longer limit: add `-timeout 14h`, as `test/realprovider/run.sh` does. It passed on both at `eae6efe` on 2026-12-25 (`history/2026-12-25-aws-2.json` and `-r2-2.json`), where the upload took 2 h 7 min to AWS and 1 h to R2 on a home line. The matrix shows the case only when the last run included it. To run it alone, add `-run '^TestLargeUpload$'`.
- `RUMBUFS_COMPAT_<TARGET>_MIN_{ACCESS_KEY,SECRET_KEY}` is a second credential with only the permissions that the [store guides](../stores/README.md#the-smallest-permissions) name. `MIN-PERM` uses it. `test/backends/setup.sh` makes one for garage and seaweedfs.

## The browser test

`test/browser/run.sh` runs `TestBrowser` and `TestBrowserOtherOrigin` in a real headless Chrome, pinned by version and checksum and fetched once into `test/browser/.cache`. They need no container and no credentials: RumbuFS runs on its in-memory store, because the storage side of the same routes is in `HTTP-INTAKE` and `HTTP-SIGNED-GET`. A page on another origin uploads through intake, once as a file of several parts and once as a form that asks for `public`, and downloads through a signed URL. Its token and receipt open nothing, both files are private and class `pii`, and a stored web page does not run when its link is opened. A page whose origin is not listed gets nothing. Set `RUMBUFS_BROWSER` to use another Chrome.

## The matrix

```sh
go run ./test/compat/matrix -in test/compat/out -out docs/compat
```

This writes `matrix.md` and copies each report to `history/<YYYY-MM-DD>-<target>.json`, using the date the run started. It never overwrites a history file: a second report for the same day and target becomes `<date>-<target>-2.json`, then `-3`.

## Weekly real-provider run

`test/realprovider/run.sh [env-file]` runs the suite against AWS and R2 (the default env file is `spikes/.env.spikes`, git-ignored). The owner must be present: it uses real credentials and writes to real buckets. It needs `SPIKE_{AWS,R2}_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}` in the file. Add `SPIKE_{AWS,R2}_MIN_{ACCESS_KEY,SECRET_KEY}` for `MIN-PERM`. The script sources the file in a subshell, maps the values to `RUMBUFS_COMPAT_{AWS,R2}_*`, and never prints a value. Set `MATRIX_OUT` to write the matrix somewhere other than `docs/compat`.

```sh
test/realprovider/run.sh
```

It prints the run prefix (`rp/<UTC date>-<8 hex>/`, not secret) and then:

1. Run 1: the whole suite, with every key under the run prefix. With `RUMBUFS_COMPAT_LARGE=1` it includes the 6 GiB upload to each provider, which is traffic and storage you pay for. Log: `test/compat/out/run1.log`. Reports: `out/aws.json`, `out/r2.json`.
2. Run 2 (C3): `TestHTTP` again with `RUMBUFS_COMPAT_CHECKSUMS=when_supported`, which sets `checksums: when_supported` on each store. Log: `out/run2.log`. Reports: `out/<target>-when_supported.json` (the matrix tool refuses dots in a target name). The report's `preset` stays the plain target, and the plain reports are never overwritten.
3. The sweep, always, even after a failed run: `TestSweepRunPrefix` first aborts the in-progress multipart uploads under the run prefix, then lists everything under it, deletes it, lists again and fails if anything remains. It logs counts, never keys, and records no case. Log: `out/sweep.log`.
4. The matrix: `go run ./test/compat/matrix -in test/compat/out -out docs/compat`, which also merges the `garage.json` and `seaweedfs.json` reports already in `out/`.
5. The leak check: the mapped values (`ENDPOINT` and every key of both targets; regions are public words and bucket names are not credentials, so neither is checked) are searched for in `out/` and the matrix directory. It prints `leak check: <VARIABLE> clean` or `FOUND in <n> files`, never the value. The log tails are shown only when the check finds nothing.

On r2, `LC-MUT` failing is the documented listing deviation (ADR 0014 §1), not a regression. `BE-ListUploads` failed there on 2026-12-25 because the case expected a listing to repeat the upload IDs, which R2 does not do (R234). The case is corrected, and passes on r2 since.

The exit status is non-zero if run 1, run 2, the sweep, the matrix or the leak check failed. If you stop the script, it still sweeps, writes no matrix and exits with 130 or 143. CP6 is not run: no versioned bucket is configured.

The sweep's safety rule: `TestSweepRunPrefix` skips unless `RUMBUFS_COMPAT_SWEEP=1`, and it stops with an error before any call unless `RUMBUFS_COMPAT_RUN_PREFIX` starts with `rp/`, ends with `/` and has a run name after `rp/`. It lists and aborts only under that prefix and refuses to delete a key outside it.
