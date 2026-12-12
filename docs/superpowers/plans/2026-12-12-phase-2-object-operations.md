# Phase 2: Object Operations (`0.1.0-alpha.2`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Grow the alpha.1 skeleton into `0.1.0-alpha.2`. It adds:
- YAML multi-store config with store-scoped API keys;
- provider presets and capability flags, with `501 capability_not_supported` and `rumbu probe`;
- per-store checksum defaults;
- listing with a signed cursor, folders and sorted mode;
- same-store copy and move, batch delete and metadata PATCH;
- `createObject` (generated keys, plus raw and form uploads);
- per-route timeouts and body limits;
- the alpha.2 items deferred from the Phase 1 review.

The exit gate passes: the compat suite is green on Garage and SeaweedFS, and the first weekly real-provider run (AWS, R2) is recorded.

**Architecture:**
- `httpapi` keeps the fixed check order and gains key-less routes (list, create, copy, move, batch delete) plus PATCH on the object route.
- A new `listing` package owns the HMAC cursor, guarded provider walks and sorted mode.
- `transfer` gains the copy, move, header-patch, batch-delete and form-upload services.
- `backend` gains `Capabilities`, `List` and `Copy`. Presets declare the flags; the S3 driver and `memfake` both pass the extended conformance suite.
- `config` reads an optional YAML file, which env overrides field by field, through the same field table.

**Tech Stack:** Go 1.27 (toolchain go1.27.5), chi v5, AWS SDK for Go v2 (`service/s3` v1.117.1), `go.yaml.in/yaml/v3` v3.0.5 (already in `go.sum` as indirect; promoted to direct), `prometheus/client_golang`, `google/uuid`, `golang.org/x/text`, `pb33f/libopenapi-validator` (tests only). Garage v2.6.0 and SeaweedFS 4.56 in CI.

**Spec (executors read all of these):**
- `docs/handover/2026-12-12-phase-2-commencement.md`
- `docs/delivery-plan.md` (Phase 2 row, Tracks)
- `docs/architecture/overview.md` §2, §6, §7
- ADRs `0007`, `0008`, `0009`, `0011`, `0012` §2, `0013`, `0014`, `0015`, `0016`, `0017`
- `docs/security/threat-model.md` (alpha.2 rows: B1-6, B1-10, B1-13, B1-18, B3-7, B4-8, SP13, SP14, SP18, U6, U8)
- `api/openapi.yaml` (`listObjects`, `createObject`, `copyObject`, `moveObject`, `batchDeleteObjects`, `patchObjectMetadata`) and `api/README.md`
- `docs/decisions/rulings.md`, including "Carried forward from Phase 0"

## Context

Phase 1 merged (PR #7 `d003f18`, PR #8 `78a02a3`) and CI on `main` is green. The owner tagged `v0.1.0-alpha.1`; that release is unconfirmed and is owner work outside this plan.

Phase 2 is the delivery plan's "Object operations" release. It proves that the capability model holds on two backends. It also closes the alpha.2 items the Phase 1 final review deferred and the two Phase 0 carry items.

Owner rulings made while planning (2026-12-12), recorded as R80–R83 in Task 0:
- **R80.** All of `createObject` ships in alpha.2: raw and form bodies, generated keys `<prefix><UUIDv7>` and the `rumbu-key: generated` stamp. Public stays refused (`409 visibility_above_ceiling`) until alpha.3, so nothing new becomes readable. This reverses the Phase 1 move of `createObject` to alpha.3.
- **R81.** The weekly real-provider run is a local script for now. It runs the compat suite from the owner's Mac against AWS and R2, with credentials from `spikes/.env.spikes`, and the results are committed under `docs/compat/`. A scheduled GitHub workflow comes later.
- **R82.** `Idempotency-Key` is accepted and ignored in alpha.2, and the docs say so. A later phase owns the in-memory cache.
- **R83.** Every store must name a preset. A store without `PRESET` refuses startup, so alpha.1 env configs need one added line (upgrade note).

## Global Constraints

Everything in the Phase 1 plan's Global Constraints still holds: toolchain, `-race`, no `unsafe`, no `io.ReadAll` on bodies, `key.Key` in the backend interface, the problem format, the audit line format and the streaming values. Additions follow.

**Safety**
- `key.Prefix.Raw()` joins `key.Key.Raw()` under the forbidigo rule. Both may be called only in `internal/key`, `internal/backend/...`, `internal/listing/` and `internal/httpapi/render.go`. Update `.golangci.yml`.
- New import rules (`internal/archtest`):
  - `listing` imports neither `httpapi`, `transfer` nor `config`;
  - `access` and `key` still do no I/O;
  - only `backend/*` imports the AWS SDK.
- No raw key, prefix, cursor or filename in any log line, audit line, problem `detail` or metric label. A cursor is never logged; only its failure reason word is.

**Check order on the new routes.** This extends Phase 1's order.

| Step | Code | Notes |
| --- | --- | --- |
| 1 authenticate | `401 unauthenticated` | |
| 2 scope(s) | `403 scope_missing` | Copy needs `objects:read` and `objects:write`. Move needs those plus `objects:delete`. Batch delete needs `objects:delete`. List needs `objects:read`. Create and PATCH need `objects:write`. |
| 3 store exists and the key may use it | `404 not_found` | One identical body for both cases |
| 4 body | `415`, `413`, `400 invalid_request` | Only on JSON and form routes; copy and move read their keys here |
| 5 key or prefix grammar | `400 invalid_key` | |
| 6 reserved prefix | `403 reserved_prefix` | |
| 7 credential prefix | `403 prefix_not_allowed` | |
| 8 request parameters and headers | `400 invalid_request`, `requires_index`, `cursor_invalid` | |
| 9 capability | `501 capability_not_supported` | |
| 10 backend | | |

No backend call happens before step 10.

**Values (copied from the ADRs or set by this plan's calls)**

| Item | Value |
| --- | --- |
| List `limit` | default 1,000, capped at 1,000; below 1 or not an integer is `400 invalid_request` |
| Cursor | at most 4,096 bytes, checked first; `base64url(payload) "." base64url(mac)` with no padding; MAC is HMAC-SHA256 over `"rumbu-cursor-v1\x00" + payload` |
| Cursor payload | `{"v":1,"store":…,"prefix":…,"delim":…,"sort":…,"order":…,"pt":…}` in that member order |
| Default-mode walk | hop limit 10 provider calls per request |
| Sorted-mode walk | at most 20 provider calls per request; cap 10,000 entries per folder level (collecting stops at 10,001 → `400 sort_requires_index`) |
| Route timeouts | `list` 30 s, `object` 30 s, `copy` 5 min, `batch_delete` 2 min, `write_idle` 60 s |
| JSON body limits | copy and move 16 KiB; metadata PATCH 16 KiB; batch delete 4 MiB |
| Form fields | 64 KiB total for non-file fields; one file part |
| Batch delete | 1 to 1,000 keys (1,001 → `413`, 0 → `400 invalid_request`); 8 workers |
| Single copy limit | 5,368,709,120 bytes; above it, `501 requires_index` |
| User metadata | at most 2,048 bytes (names plus values) → `413 payload_too_large` |
| Filename | at most 255 bytes of UTF-8 before RFC 8187 percent-encoding |
| Generated key | `<prefix><UUIDv7, lowercase 8-4-4-4-12>`; a prefix longer than 988 bytes is `400 invalid_key` |
| Throttled backend | `503 backend_unavailable` with `Retry-After: 1` |
| S3 transport | `MaxConnsPerHost` = store `max_connections`, default 64 |

**Presets (C1)**

| Flag | garage | seaweedfs | aws | r2 | b2 | gcs | custom | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `list_continuation` | true | true | true | true | false | false | false | S6 TOK-REPLAY, LV*, CUR |
| `server_side_copy` | true | true | true | true | false | false | false | S3 C2 |
| `copy_replace_metadata` | true | true | true | true | false | false | false | S3 C2, C7 |
| `conditional_copy` | true | true | true | true | false | false | false | S3 C3, C4b, CP4 |

Every preset defaults to `checksums: when_required` (C3).

**New config names** (env form; the YAML path is the same lowercased with `.`, for example `stores.docs.capabilities.conditional_copy`)

| Env name | Default |
| --- | --- |
| `RUMBU_CONFIG` | none (path to a YAML file; `serve --config` and `probe --config` win over it) |
| `RUMBU_SERVER__TIMEOUTS__{LIST,OBJECT,COPY,BATCH_DELETE,WRITE_IDLE}` | `30s`, `30s`, `5m`, `2m`, `60s`; each must be above 0 |
| `RUMBU_STORES__<NAME>__PRESET` | **required**: `aws`, `b2`, `custom`, `garage`, `gcs`, `r2` or `seaweedfs` |
| `RUMBU_STORES__<NAME>__CAPABILITIES__<FLAG>` | the preset's value; `<FLAG>` is a flag above, uppercased |
| `RUMBU_STORES__<NAME>__CHECKSUMS` | `when_required` (or `when_supported`) |
| `RUMBU_STORES__<NAME>__MAX_CONNECTIONS` | `64` |
| `RUMBU_API_KEYS__<NAME>__STORES` | `*` or a comma list of store names; required when more than one store exists; with one store, absent means that store |

In YAML, `scopes`, `prefixes` and `stores` are sequences of strings, or the scalar `"*"` for `prefixes` and `stores`. Secrets accept `<field>_file`.

**Process (owner's standing rules)**
- Work on branch `phase-2`.
- Sonnet implementers stage only; the controller commits with `git commit -s`, signed by the owner's SSH agent. Use Conventional Commits and end each message with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- If the signer refuses, keep the work staged, ask the owner and retry. Never bypass signing. If the owner asks to batch-sign, use `git -c commit.gpgsign=false commit -s`, never push those commits, and re-sign with `git rebase -f -S <last signed>` before pushing.
- Every fetch and push goes through the credential helper and needs the owner's approval each time. Push only `phase-2`. `gh` is not logged in, so the owner gets a compare URL and a PR body file.
- Containers run on OrbStack: `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock` with a throwaway `DOCKER_CONFIG` in the scratchpad. Never modify `~/.docker`.
- Credentials:
  - Never print, `cat` or echo credentials.
  - `test/backends/.env.backends` and `spikes/.env.spikes` are sourced, never displayed. To learn variable names, list them with `sed 's/=.*//'` only.
- Every new Action is pinned to a 40-hex SHA from `git ls-remote`, and every image by `@sha256:`.
- An ADR decision changes only with the owner. New rulings go into `docs/decisions/rulings.md`.

## Review Focus

These are the five input classes most likely to hurt a user that no single task's happy-path tests reach. Each one's test is pinned in the named task.

1. **Keys with URL-special characters in copy and move.** `x-amz-copy-source` is URL-decoded by the provider. A key with `+`, `%`, a space, `?`, `#`, `&`, `//`, a leading `/` or non-ASCII text can copy the wrong object or fail.
   - What a user expects: the exact bytes are copied.
   - Tests: `CopyAwkwardKeys` in the conformance suite (Task 2), run on `memfake` and, in Task 4, on Garage and SeaweedFS; `TestCopyRequest` in Task 4 checks the wire encoding.
2. **A provider that misbehaves during a list walk.** The cases are a repeated token, empty truncated pages, a truncated page with no token, and pages made entirely of omitted keys (`.rumbu/` or invalid names).
   - What a user expects: a `503`, never a silent end of the listing, an endless loop or a duplicated entry.
   - Tests in Task 5: `TestRepeatedTokenTrips`, `TestEmptyTruncatedPageHops`, `TestTruncatedWithoutToken`, `TestNeverEmptyPageWithCursor` and `TestOmitsReservedAndInvalid`.
3. **A move whose delete fails after the copy succeeded.**
   - What a user expects: an error that does not claim success; both objects still exist and a retry is safe.
   - Tests: `TestMoveDeleteFailsKeepsBoth` in Task 6 and `TestMoveDeleteFailure503` in Task 10.
4. **A form whose rule-breaking part arrives after the file has streamed.** The cases are a second file and a field after the file, on both the single-PUT and the multipart path.
   - What a user expects: nothing stored and no open multipart upload.
   - Tests: `TestFormTrailingPartAbortsUpload` in Task 7 and `TestCreateFormErrors` in Task 11.
5. **YAML that looks valid but is not what the owner meant.** The cases are `yes` or `on` booleans, anchors and aliases, merge keys, duplicate keys, `${VAR}` in a key, the `$${` escape, an unset variable, env overriding YAML, a value plus its `_file`, and a prefix containing a comma.
   - What a user expects: startup refused with the YAML path and line, or exactly the value meant.
   - Tests: `TestYAMLStrict`, `TestExpand` and `TestYAMLListWithComma` in Task 3.

## Calls made in this plan (open to the owner's veto)

Task 0 records C1–C34 as rulings R84–R117.

| # | Call |
| --- | --- |
| C1 | alpha.2 has four capability flags, with presets as tabled above. b2, gcs and `custom` declare none. Later releases append flags. Config overrides each flag by name. |
| C2 | `conditional_copy: false` is not a 501. Copy, move and PATCH then compare the ETag from a HEAD before and after the copy, retry once on a mismatch, then answer `409 copy_conflict`. Last writer wins (ADR 0011 §2). |
| C3 | Per store, `checksums: when_required` or `when_supported` sets both request calculation and response validation. Every preset defaults to `when_required`, the setting S5 and Phase 1 measured. The weekly run tries `when_supported` on AWS and R2, and a preset default changes only on evidence. |
| C4 | YAML is read from `RUMBU_CONFIG`, or from `--config`, which wins. Env overrides YAML field by field, and an env list replaces the YAML list. YAML field names are the env field names lowercased. The file is strict: at most 1 MiB, one document, no anchors, aliases, merge keys or duplicate keys. Errors name the YAML path and line. |
| C5 | Store scoping (the Phase 0 carry item). A store the API key may not use answers the same `404 not_found` body as an unknown store and writes no audit line. `STORES` is required only when more than one store exists. |
| C6 | API key prefixes stay byte prefixes. An element without a trailing `/` logs a startup warning that names the entry and the element index. |
| C7 | Per-route timeouts as tabled. A route timeout is `503 backend_unavailable` (never the 499 path). It is logged at WARN and counted in `rumbu_route_timeouts_total{route}`. Uploads keep the per-part read deadline; GET has no total deadline but a 60 s write-idle deadline (R78). |
| C8 | JSON body limits are fixed constants as tabled. A wrong `Content-Type` is `415`, an oversized body `413`, and unknown members or trailing data `400 invalid_request`. |
| C9 | ADR 0014 open question 3: hop limit 10, sorted-mode limit 20 calls, list timeout 30 s. A repeated token (including the cursor's own), a truncated page without a token, or a tripped limit is `503 backend_unavailable`. It logs WARN and counts `rumbu_list_guard_trips_total{store,guard}`. |
| C10 | The cursor payload adds `order`, bound like `sort`, so a changed direction cannot skip entries. Sorted-mode `pt` is `[group, value, key]`. `group` is `"folder"` or `"file"`; `value` is the key (name), the size, or the last-modified time in Unix nanoseconds. There is no `exp` (ADR 0014 open question 4). This amends ADR 0014. |
| C11 | Sorted mode always lists folders first, by name, then files. `order=desc` reverses the order within each group. |
| C12 | On list, `include=access` is `400 invalid_request` until alpha.3, which owns it. `q` and `visibility` are `400 requires_index`. |
| C13 | The list `prefix` must lie within one of the key's prefixes (a byte prefix) unless the key has `*`. Otherwise it is `403 prefix_not_allowed`; listings are never filtered silently. |
| C14 | Listings do not send `EncodingType=url`, because S6 ran without it. A compat observation records how each provider lists keys that contain control bytes. |
| C15 | Copy and move, part 1:<br>- The same source and destination key is `400 invalid_request`.<br>- The destination is `private`.<br>- Its class is the higher of the source's explicit class and an existing destination's explicit class.<br>- Copy stamps a new `rumbu-id`. Move keeps the source's, or stamps one if the source has none.<br>- No `rumbu-key` is written. |
| C16 | Copy and move, part 2:<br>- `rumbu-filename` is carried only when the destination's effective class is `none` or `internal`.<br>- The source's non-Rumbu metadata and its six content headers are written.<br>- Storage class, SSE settings and the website redirect are preserved.<br>- Tags follow the provider default, `TaggingDirective: COPY`. |
| C17 | A move is a conditional copy, then a delete of the source. If the delete fails, the answer is `503 backend_unavailable`, the destination stays, and `object.move` is audited with `outcome: error`. Retrying the move is safe. |
| C18 | Batch delete works key by key: HEAD, then DELETE (as R49 and R72), on 8 workers. A duplicate key is processed once. A key outside the credential prefixes rejects the whole request before any backend call. An invalid or reserved key gets a per-key error. S3 `DeleteObjects` is not used, because the audit needs a HEAD for each key. |
| C19 | Metadata PATCH, part 1:<br>- It preserves every metadata name byte for byte. It stamps no `rumbu-id`, because it is not an access change.<br>- Values must be valid HTTP field values of at most 1,024 bytes.<br>- `content_type` must parse as a media type. |
| C20 | Metadata PATCH, part 2: `expires` is RFC 3339 and is stored as an HTTP date. A stored `Expires` is read as its raw string and resent unchanged (the Phase 0 carry item). |
| C21 | `createObject`, part 1:<br>- A generated key skips the HEAD before the write (UUIDv7; threat model I-7).<br>- Form fields other than `visibility`, `classification` and `file` are ignored but count toward the 64 KiB.<br>- `Rumbu-Visibility` or `Rumbu-Classification` headers on a form request are `400 invalid_request`. |
| C22 | `createObject`, part 2:<br>- A form with no `file` part is `400 invalid_request`.<br>- A part after the file is a body read error, so the upload aborts and nothing is stored. |
| C23 | GET and HEAD serve `rumbu-filename` as `filename*=UTF-8''<RFC 8187>` in `Content-Disposition`, only when the effective class is `none` or `internal` (ADR 0009 "honoured"). |
| C24 | `rumbu probe [--config f] <store>`:<br>- It checks the four flags under `.rumbu/probe/<uuidv7>/` and removes everything it wrote.<br>- It prints `flag preset probed` rows.<br>- Exit codes: 0 when all flags match, **3** when any differs (new code), 1 on failure, 2 on usage. |
| C25 | Conditional PUT (ADR 0011 §1) is verified, not adopted. Compat observations record `If-None-Match: *` and a stale `If-Match` on `PutObject` and `CompleteMultipartUpload` per provider. PUT is unchanged in alpha.2, and the overwrite race stays documented. |
| C26 | Backend throttling is HTTP 429 or the codes `SlowDown`, `TooManyRequests`, `RequestLimitExceeded` or `Throttling`. It maps to the new kind `backend.ErrThrottled` and answers `503 backend_unavailable` with `Retry-After: 1`. This amends ADR 0017 §2. |
| C27 | When the HEAD after a successful write fails, the driver returns `backend.ErrUnverified` with the info it has: the ETag from the write and the server `Date` as `LastModified`. Callers treat the write as a success, fill in the size, and log WARN. No abort follows a successful complete. |
| C28 | Budget hold-and-wait: an upload that holds a part buffer never waits for a second one. The second in-flight part is a non-blocking try; without it, the upload sends one part at a time (amends ADR 0013 §3). |
| C29 | Audit:<br>- Copy and move write `object.read` for the source, then `object.copy` or `object.move`. On failure only the destination event is written, with `outcome: error`.<br>- Batch delete writes one `object.delete` per key; a reserved key writes `policy.deny`.<br>- 408 and 413 on uploads stay `outcome: error` (settled).<br>- A 501 on copy, move or PATCH writes the operation's event with `outcome: error`.<br>- A listing writes nothing except denials. |
| C30 | Client gone:<br>- An upload body that ends early (`io.ErrUnexpectedEOF`) or a reset connection is `transfer.ErrClientGone`: status 499, no body and no audit. A malformed chunk stays `400 invalid_request`.<br>- On GET, a failed write to the client counts as client gone. Only a failed backend read is audited as `backend_unavailable`. |
| C31 | Response headers:<br>- `416` carries `Content-Range: bytes */<size>`, taken from a HEAD; a missing object gives 404.<br>- A stale `If-Range` with an unsatisfiable Range answers the full 200.<br>- `304` carries `Last-Modified`. |
| C32 | The S3 transport sets `MaxConnsPerHost`, and its idle connections are closed on shutdown. The first `SetReadDeadline` failure is logged once per process. |
| C33 | Compat reporting:<br>- Each target writes `test/compat/out/<target>.json`, one record per case: id, capability, and status `pass`, `fail`, `unsupported` or `observed`.<br>- `test/compat/matrix` merges the files into `docs/compat/matrix.md` and keeps every report in `docs/compat/history/`.<br>- `RUMBU_COMPAT_RUN_PREFIX` gives each real-provider run a unique key prefix. |
| C34 | Benchmark gate (overview §7.8):<br>- CI benchmarks the alpha.1 image and the new image in the same job.<br>- It fails when throughput, as a share of direct Garage, drops by more than 15% (median of 3 runs), or when peak RSS grows by more than 15%.<br>- p99 is reported but not gated, because it is too noisy on shared runners. |

**Contract additions** (owner approval comes with this plan, and `api/README.md` is updated in Task 15): `listObjects` gains `501`; `copyObject` and `moveObject` gain `413` and `415`; `patchObjectMetadata` and `batchDeleteObjects` gain `415`. Without them, C1 and C8 would answer statuses the contract does not declare.

## File structure

```
internal/key/             key.go (+Prefix, ParsePrefix→Prefix, Generated, PrefixWithin)
internal/auth/            verifier.go (+Entry.Stores/AllStores, AllowsStore, AllowsPrefix)
internal/backend/         backend.go (+Capabilities, List, Copy, types), caps.go (presets), errors.go (+ErrThrottled,
                          ErrInvalidToken, ErrUnverified), meta.go (+rumbu-filename, MetadataSize, Foreign), instrument.go
internal/backend/memfake/ memfake.go (+List, Copy, hooks)
internal/backend/backendtest/ suite.go (+Cases(), list and copy cases)
internal/backend/s3/      s3.go, list.go, copy.go, errors.go
internal/config/          config.go (Sources, Load), fields.go, env.go, yaml.go, expand.go
internal/listing/         cursor.go (Codec), listing.go (Service)
internal/access/          access.go (+DecideCopy, filename rule, ServeHeaders filename)
internal/transfer/        copy.go (Copy, Move, PatchHeaders), batch.go (DeleteMany), form.go (OpenForm),
                          upload.go, budget.go, read.go
internal/httpapi/         timeouts.go, jsonbody.go, list.go, create.go, copy.go, batch.go, patch.go, objects.go,
                          server.go, render.go, problem.go
internal/obs/             metrics.go (+route timeouts, list guard, list omitted)
internal/audit/           record.go (+EventObjectCopy, EventObjectMove)
cmd/rumbu/                main.go (--config, probe, exit 3), serve.go, probe.go
test/compat/              report.go, main_test.go, list_test.go, copy_test.go, observe_test.go, http_test.go,
                          contract.go, matrix/main.go
test/realprovider/        run.sh
test/bench/               compare.go (+test), main.go (-compare)
docs/compat/              README.md, matrix.md, history/
docs/upgrade/             0.1.0-alpha.2.md
```

---

## Part A: keys, backend contract and config

### Task 0 (controller): branch and baseline

- [ ] **Step 1:** `git switch -c phase-2` from `main` at `78a02a3` or later.
- [ ] **Step 2:** Copy this plan to `docs/superpowers/plans/2026-12-12-phase-2-object-operations.md`.
- [ ] **Step 3:** Update `docs/decisions/rulings.md`:
  - add the owner rows R80–R83 (Context above);
  - add the controller rows R84–R117 (calls C1–C34, linking the plan);
  - change "R1 to R79" to "R1 to R117" in the header.
- [ ] **Step 4:** Commit the plan, `docs/handover/2026-12-12-phase-2-commencement.md` and the rulings change with the message `docs: add Phase 2 plan, handover note and rulings R80–R117`.
- [ ] **Step 5:** Run `make test` and `make lint`. Expected: both pass. Run `df -h /`. If less than 10 GiB is free, ask the owner to run `docker builder prune` before Task 4.

### Task 1: `key.Prefix`, generated keys and store-scoped principals

**Files:**
- Modify `internal/key/key.go`, `key_test.go`, `internal/auth/verifier.go`, `auth_test.go`, `internal/config/fields.go` (the `ParsePrefix` call site) and `.golangci.yml` (`^key\.Prefix\.Raw$`, and the exclusion path gains `internal/listing/`).

**Interfaces:**
- Produces:
  - `type Prefix struct{ s string }`.
  - `func ParsePrefix(s string) (Prefix, error)`. The return type was `string`; the rules are unchanged.
  - `func (p Prefix) Raw() string`, `func (p Prefix) IsReserved() bool` (true when it starts with `.rumbu/`) and `func (p Prefix) IsEmpty() bool`.
  - `Prefix`'s `String`, `GoString`, `LogValue` and `MarshalJSON` all return `"redacted"`.
  - `func Generated(p Prefix, id string) (Key, error)`. `id` must match `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`. The result is `Parse(p.Raw()+id)`.
  - `func PrefixWithin(p Prefix, allowed string) bool`, a byte-prefix test.
  - `auth.Entry` gains `Stores []string` and `AllStores bool`.
  - `func (p Principal) AllowsStore(name string) bool`.
  - `func (p Principal) AllowsPrefix(pr key.Prefix) bool`: true when `all` is set, or when `PrefixWithin` matches an allowed prefix.
  - A zero `Entry` allows no store. Task 8 updates the `httpapi` test harness to `AllStores: true`.

- [ ] **Step 1: Write the failing tests.**
  - `TestParsePrefix` (updated): `""`, `docs/` and `a//` parse, and `Raw()` returns the input. `a/../` and `a\x00` fail with `ErrInvalid`.
  - `TestPrefixIsReserved`: true for `.rumbu/` and `.rumbu/x/`; false for `.rumbu`, `""` and `a/.rumbu/`.
  - `TestGenerated`:
    - prefix `avatars/` and id `01938a3c-7d2e-7b1a-9c4d-2f6e8a0b1c3d` give the raw key `avatars/01938a3c-7d2e-7b1a-9c4d-2f6e8a0b1c3d`;
    - a 989-byte prefix fails;
    - the ids `ABC` and an uppercase UUID fail.
  - `TestPrefixRedaction`: `fmt` with `%v`, `%s`, `%#v`, slog and `json.Marshal` all print `redacted`.
  - `TestAllowsStore`:
    - `AllStores` allows `docs`;
    - `Stores: [docs]` allows `docs` but not `media`;
    - a zero `Entry` allows nothing.
  - `TestAllowsPrefix`:
    - `All` allows `""`;
    - prefixes `[docs/]` allow `docs/` and `docs/a/`, and refuse `""`, `doc` and `img/`.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/key/... ./internal/auth/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the interfaces above. Fix the `config/fields.go` call site.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/key/... ./internal/auth/... ./internal/config/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(key,auth): add the Prefix type, generated keys and store-scoped principals`.

### Task 2: backend contract: capabilities, presets, List, Copy, memfake and conformance

**Files:**
- Create `internal/backend/caps.go` and `caps_test.go`.
- Modify `backend.go`, `errors.go`, `meta.go`, `meta_test.go`, `instrument.go`, `instrument_test.go`, `memfake/memfake.go`, `memfake/memfake_test.go`, `backendtest/suite.go` and `s3/s3.go`. In `s3/s3.go`, `List` and `Copy` are stubs that return `ErrBackend` with cause `"not implemented"`; Task 4 replaces them. `s3.Config` gains `Caps backend.Capabilities`, returned by `Capabilities()`.

**Interfaces:**
- Produces:
  ```go
  type Capabilities struct{ ListContinuation, ServerSideCopy, CopyReplaceMetadata, ConditionalCopy bool }
  func Preset(name string) (Capabilities, bool)
  func PresetNames() []string // aws, b2, custom, garage, gcs, r2, seaweedfs
  func FlagNames() []string   // conditional_copy, copy_replace_metadata, list_continuation, server_side_copy
  func (c Capabilities) Flag(name string) (value, known bool)
  func (c *Capabilities) SetFlag(name string, v bool) (known bool)

  // Backend gains:
  Capabilities() Capabilities
  List(ctx context.Context, o ListOptions) (ListPage, error)
  Copy(ctx context.Context, src, dst key.Key, o CopyOptions) (ObjectInfo, error) // always REPLACE

  type ListOptions struct{ Prefix key.Prefix; Delimiter, Token string; MaxKeys int32 }
  type ListPage struct{ Objects []ListObject; Prefixes []string; NextToken string; Truncated bool }
  type ListObject struct{ Key string; Size int64; ETag string; LastModified time.Time } // Key is raw provider text
  type ContentHeaders struct{ ContentType, CacheControl, ContentDisposition, ContentEncoding, ContentLanguage, Expires string }
  // ObjectInfo gains CacheControl, ContentDisposition, ContentEncoding, ContentLanguage, Expires (raw) string,
  // and Preserve map[string]string: opaque driver attributes passed back unchanged on Copy.
  func (i ObjectInfo) Headers() ContentHeaders
  type CopyOptions struct{ IfMatch string; Headers ContentHeaders; Metadata, Preserve map[string]string }
  var ErrThrottled, ErrInvalidToken, ErrUnverified // new kinds; Error gains LastModified time.Time (ErrNotModified only)
  // meta.go:
  // Meta gains Filename string, stored as rumbu-filename (RFC 8187 encoded); an invalid encoding decodes to "".
  const MaxMetadataBytes = 2048
  func MetadataSize(m map[string]string) int        // sum of len(name)+len(value)
  func Foreign(m map[string]string) map[string]string // every name except the six Rumbu names (case-insensitive), as stored
  ```
- `memfake` gains:
  - `NewWithCaps(Capabilities) *Fake` (`New` keeps every flag true);
  - `SetListHook(func(ListOptions, ListPage) ListPage)`;
  - `PutRaw(raw string, data []byte, meta map[string]string)`, which stores keys that `key.Parse` refuses;
  - `Unverified(op string, on bool)`: the op succeeds but returns `ErrUnverified` with ETag and `LastModified` set and `Size` 0;
  - `IgnoreCopyIfMatch(on bool)`;
  - `PeakConcurrent(op string) int`.
  Its List sorts by bytes, groups by delimiter, counts files and folders together against `MaxKeys`, and uses the token `base64url(last name returned)`; an undecodable token gives `ErrInvalidToken`. Its Copy has S3 REPLACE semantics. Objects keep the five extra headers and `Preserve`.
- `backendtest` gains `type Case struct{ Name, Capability string; Fn func(*testing.T, Env) }` and `func Cases() []Case`; `Run` iterates `Cases()`.

- [ ] **Step 1: Write the failing tests.**
  - `TestPresets`:
    - garage, seaweedfs, aws and r2 have all four flags true;
    - b2, gcs and custom have all four false;
    - `Preset("minio")` returns `ok=false`.
  - `TestFlags`:
    - `FlagNames()` is sorted;
    - `SetFlag("conditional_copy", false)` changes only that flag;
    - `SetFlag("nope", true)` returns false.
  - `TestFilenameRoundTrip`:
    - `Meta{Filename: "résumé final.pdf"}.Encode()` holds `rumbu-filename: r%C3%A9sum%C3%A9%20final.pdf`, and decoding gives the same name;
    - the stored value `%zz` decodes to `""`.
  - `TestMetadataSize`: `{"ab":"cde"}` gives 5.
  - `TestForeign`: from `{"Rumbu-Visibility":"private","rumbu-owner":"x","x-team":"a"}`, `Foreign` keeps `rumbu-owner` and `x-team`.
  - `TestInstrumentPassesListCopyCapabilities`.
  - New conformance cases in `backendtest`, with capability in brackets:
    - `ListFlat` [list_continuation]: five keys under a fresh prefix list in byte order;
    - `ListDelimiter` [list_continuation]: `p/a`, `p/b/c` and `p/b/d` with `/` give the file `p/a` and the folder `p/b/`;
    - `ListPaging` [list_continuation]: 7 entries at `MaxKeys` 2 each appear exactly once, and replaying a token returns an identical page;
    - `ListPrefixScoping` [list_continuation]: siblings outside the prefix are absent;
    - `CopyNewKey` [server_side_copy]: the six headers sent appear on the destination, the metadata is replaced, the bytes are equal and the source is unchanged;
    - `CopySelfReplace` [copy_replace_metadata]: the metadata changes, the six headers are equal and the ETag is unchanged (S3 C2);
    - `CopyStaleIfMatch` [conditional_copy]: after an overwrite, a copy with the old ETag gives `ErrPreconditionFailed` and the writer's object is untouched (S3 C4b);
    - `CopyMissingSource`: `ErrNotFound`;
    - `CopyAwkwardKeys` [server_side_copy]: each of `sp ace`, `plus+sign`, `pct%25x`, `q?mark`, `hash#x`, `amp&eq=1`, `a//b`, `/lead` and `é/ü` copies to `<k>.copy` with equal bytes;
    - `HeadersRoundTrip`: `Copy` sets all six headers and `Head` returns them unchanged, including `Expires: Tue, 01 Jan 2030 00:00:00 GMT`.
  - `TestMemfakeConformance` runs `backendtest.Run` on `memfake.New()`. Also: `TestMemfakeListHook`, `TestMemfakePutRaw`, `TestMemfakeUnverified` and `TestMemfakeIgnoreCopyIfMatch`.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/backend/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** RFC 8187 encoding keeps the attr-chars `A-Za-z0-9!#$&+-.^_`|~` and percent-encodes every other byte in uppercase hex.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/backend/... && go build ./... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(backend): add capabilities, presets, List and Copy to the backend contract`.

### Task 3: config: YAML, multi-store, presets, timeouts and store-scoped keys

**Files:**
- Create `internal/config/yaml.go`, `expand.go`, `yaml_test.go` and `expand_test.go`.
- Modify `config.go`, `fields.go`, `env.go`, `config_test.go`, `go.mod` (`go.yaml.in/yaml/v3` becomes direct), `cmd/rumbu/main.go`, `serve.go`, `main_test.go` and `serve_test.go`.

**Interfaces:**
- Consumes: `backend.Preset`, `PresetNames`, `FlagNames` and `SetFlag` (Task 2); `key.ParsePrefix` (Task 1).
- Produces:
  ```go
  type Sources struct {
      Environ    []string
      ReadFile   func(string) ([]byte, error)
      Hostname   string
      ConfigFile string // from --config; wins over RUMBU_CONFIG
  }
  func Load(s Sources) (*Config, []string, error)
  type Timeouts struct{ List, Object, Copy, BatchDelete, WriteIdle time.Duration } // Config.Server.Timeouts
  // Store gains: Preset string; Caps backend.Capabilities; Checksums string; MaxConnections int
  // APIKeys entries carry Stores/AllStores after resolution (C5)
  ```
- A `field` gains `list bool` and `setList func(l *loader, name string, vals []string) error`. The env form splits list values on commas, as before.
- `RUMBU_CONFIG` is handled before the field table.
- CLI: `rumbu serve [--config <path>]`. The flag's value must not be empty (exit 2 otherwise). The usage text lists `--config` and `probe`.

- [ ] **Step 1: Write the failing tests** in `yaml_test.go`, `expand_test.go` and `config_test.go`.
  - `TestYAMLMultiStore`: YAML with stores `docs` (preset `garage`) and `media` (preset `aws`) loads two stores with their presets' capabilities.
  - `TestYAMLEnvOverrides`:
    - YAML `bucket: a` plus env `RUMBU_STORES__DOCS__BUCKET=b` gives `b`;
    - a store set only in env is created;
    - an env `SCOPES` replaces the YAML `scopes` list.
  - `TestYAMLStrict`, table-driven. Each case must refuse with an error containing the given text, and never echo a secret value:

    | Input | Error contains |
    | --- | --- |
    | `stores.docs.bukcet` | `stores.docs.bukcet` and `unknown key` and `line` |
    | `dev: yes` | `must be exactly true or false` |
    | `&a` / `*a` | `anchors and aliases are not allowed` |
    | `<<: *a` | same |
    | duplicate `bucket` | `duplicate key` |
    | `---` twice | `one YAML document` |
    | `stores: x` | `must be a mapping` |
    | `bucket: [a]` | `must be a scalar` |
    | `scopes: "objects:read,objects:write"` | `must be a YAML sequence` |
    | 1 MiB + 1 byte | `larger than 1 MiB` |
    | `secret_access_key` and `secret_access_key_file` | `use one` |
    | `${UNSET_X}` | `UNSET_X is not set` |
    | `${bad` | `unclosed` |

  - `TestExpand`, table-driven:
    - `${A}` becomes A's value, and `x${A}y` expands in place;
    - `$${A}` gives the literal `${A}`, and `$$` stays `$$`;
    - a value of A that contains `${B}` is not expanded again;
    - `${A:-d}` is refused;
    - `${A}` used as a key is an unknown key, because keys are not expanded.
  - `TestYAMLListWithComma`: `prefixes: ["a,b/"]` is a single element.
  - `TestPresetRequired`:
    - an env store without `PRESET` gives `RUMBU_STORES__DOCS__PRESET is required (one of aws, b2, custom, garage, gcs, r2, seaweedfs)`;
    - a YAML store without it gives `stores.docs.preset is required (…)`;
    - `minio` is refused with the same list of names.
  - `TestCapabilityOverride`:
    - `b2` with `capabilities: {conditional_copy: true}` sets that flag only;
    - an unknown flag is refused with the list of flags;
    - env `…__CAPABILITIES__CONDITIONAL_COPY=false` on `garage` turns it off.
  - `TestChecksums`: the default is `when_required`, `when_supported` is accepted, and `always` is refused.
  - `TestMaxConnections`: the default is 64; `0` is refused.
  - `TestTimeouts`: the defaults are as tabled; `0s` and `-1s` are refused.
  - `TestAPIKeyStores`:
    - with two stores and no `STORES`, the error is `RUMBU_API_KEYS__APP__STORES is required when more than one store is configured`;
    - with one store and no `STORES`, `Stores` is that store;
    - `*` sets `AllStores`;
    - an unknown store name is refused;
    - YAML `stores: [docs]` works.
  - `TestAPIKeyPrefixWarning`: `PREFIXES=docs` warns about `RUMBU_API_KEYS__APP__PREFIXES element 1 has no trailing /` and says it is a byte prefix; `docs/` gives no warning.
  - `TestConfigFileFlagWins`: `ConfigFile` and `RUMBU_CONFIG` both set means the `ConfigFile` path is read.
  - Remove the alpha.1 test that refused a second store.
  - Extend `TestFieldNamesSingleUnderscore` (or its equivalent) to the new fields.
  - `cmd/rumbu`:
    - `TestServeConfigFlag`: serve with a YAML file and the fake backend becomes ready;
    - `TestDispatchConfigFlagMissingValue`: exit 2.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/config/... ./cmd/rumbu/...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Parse with `yaml.Unmarshal` into a `yaml.Node`, then walk it to build `(path, envTemplate, value | values, line)` items.
  - Expand `${VAR}` over `Sources.Environ` after the parse.
  - Apply the YAML items through the field setters, then the env items. A field set from env discards its YAML value, and `_FILE` conflicts are checked within each source.
  - Errors take the form `<yaml.path> (line N): <msg>`.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/config/... ./cmd/rumbu/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(config): add strict YAML, multiple stores, presets, timeouts and store-scoped API keys`.

> **Usage checkpoint A.** Stop. Ask the owner to check `/usage` before Part B.

## Part B: driver, listing and object services

### Task 4: S3 driver: List, Copy, checksums, connections, throttling and unverified writes

**Files:**
- Create `internal/backend/s3/list.go` and `copy.go`.
- Modify `s3.go`, `errors.go`, `s3_test.go`, `cmd/rumbu/serve.go` and `serve_test.go`.

**Interfaces:**
- Consumes: the Task 2 types; `config.Store.{Caps,Checksums,MaxConnections}` (Task 3).
- Produces:
  - `s3.Config` gains `Caps backend.Capabilities`, `Checksums string` and `MaxConns int`.
  - `func (d *Driver) Close()` closes idle connections.
  - `List` calls ListObjectsV2 with `Prefix`, `Delimiter`, `ContinuationToken` and `MaxKeys`; it never sends `StartAfter` or `EncodingType`.
  - A 400 with code `InvalidArgument` or `InvalidToken`, when a token was sent, maps to `ErrInvalidToken`; Task 13 refines the mapping from its observations.
  - `Copy` calls CopyObject:
    - `CopySource` is `PathEscape(bucket) + "/" + ` the key with each `/`-segment escaped by `url.PathEscape`, and `+` written as `%2B`;
    - `MetadataDirective` is `REPLACE`;
    - the six headers are sent, with `Expires` as the raw value via `smithyhttp.SetHeaderValue` (an API option);
    - `CopySourceIfMatch` is sent when `IfMatch` is set;
    - the `Preserve` keys `storage-class`, `sse`, `sse-kms-key-id` and `website-redirect` go into their input fields;
    - a HEAD follows the copy.
  - `Head` fills the five extra headers (`ExpiresString` raw) and `Preserve`.
  - Throttling and `Error.LastModified` follow C26 and C31.
  - When the follow-up HEAD after `Put`, `CompleteMultipart` or `Copy` fails, the result is C27's `ErrUnverified`, with `LastModified` from `awsmiddleware.GetServerTime(out.ResultMetadata)` or else `time.Now().UTC()`.
  - The transport sets `MaxConnsPerHost`. `Checksums` selects `aws.RequestChecksumCalculationWhen{Required,Supported}` and the matching response validation.
  - `serve.go`:
    - passes `Caps`, `Checksums` and `MaxConnections`;
    - calls `Close()` on every driver after `srv.Shutdown`;
    - `backendResult` gains `throttled`.

- [ ] **Step 1: Write the failing tests** (httptest-based, in the existing style).
  - `TestListRequestAndPage`:
    - the query has `list-type=2`, `prefix`, `delimiter`, `continuation-token` and `max-keys`, and no `start-after` or `encoding-type`;
    - an XML reply with Contents, CommonPrefixes and `NextContinuationToken` maps to `ListPage`.
  - `TestListInvalidTokenMapped`: a 400 `InvalidArgument` with a token gives `ErrInvalidToken`; without a token it gives `ErrBackend`.
  - `TestCopyRequest`: for the key `a b+c%d?e#f`, `x-amz-copy-source` is `bkt/a%20b%2Bc%25d%3Fe%23f`. The request carries `x-amz-metadata-directive: REPLACE`, `Expires: 0` verbatim, `x-amz-copy-source-if-match`, `x-amz-meta-*` and `x-amz-storage-class` (from `Preserve`).
  - `TestCopyStale412`: `ErrPreconditionFailed`.
  - `TestHeadReadsHeadersAndPreserve`: `Expires: 0` comes back as `"0"`; storage class and SSE land in `Preserve`.
  - `TestThrottlingMapped`:
    - 503 `SlowDown` and 429 give `ErrThrottled`;
    - 503 `InternalError` gives `ErrUnavailable`.
  - `Test304CarriesLastModified`.
  - `TestPostWriteHeadFailureIsUnverified`: PUT 200 with an ETag and `Date`, then HEAD 500, gives `ErrUnverified` with the ETag set and `LastModified` equal to `Date`. The same holds for CompleteMultipart.
  - `TestChecksumsMode`: `when_supported` sends an `x-amz-checksum-*` header on PutObject; `when_required` sends none.
  - `TestTransportLimits`: `MaxConnsPerHost` equals the config value.
  - `TestCloseIdleConnections`: after `Close`, the test server sees the idle connection close (`ConnState`).
  - `cmd/rumbu`: `TestBackendResultThrottled`; `TestShutdownClosesDrivers` (a fake driver records `Close`).
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/backend/s3/... ./cmd/rumbu/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the interfaces above. Replace the Task 2 stubs.
- [ ] **Step 4: Run the unit tests, then conformance on both CI backends.**
  - `go test -race ./internal/backend/... ./cmd/rumbu/...`
  - `docker compose -f test/backends/compose.yaml up -d && bash test/backends/setup.sh`
  - `set -a; . test/backends/.env.backends; set +a; go test -tags compat -count=1 -run 'TestBackendConformance' ./test/compat/...`
  - Expected: PASS on garage and seaweedfs, including `CopyAwkwardKeys`.
- [ ] **Step 5: Stage.** Controller commit: `feat(s3): add List and Copy, checksum modes, connection limits, throttling and unverified writes`.

### Task 5: `internal/listing`: signed cursor, guarded walks and sorted mode

**Files:**
- Create `internal/listing/cursor.go`, `cursor_test.go`, `listing.go` and `listing_test.go`.
- Modify `internal/obs/metrics.go` (`rumbu_list_guard_trips_total{store,guard}` and `rumbu_list_omitted_keys_total{store,reason}`) and `internal/archtest/arch_test.go`.

**Interfaces:**
- Consumes: `backend.Backend.List` and `ErrInvalidToken` (Task 2); `key.Parse` and `key.ParsePrefix` (Task 1).
- Produces:
  ```go
  var ErrCursorInvalid = errors.New("cursor invalid")        // wrapped with a reason word
  var ErrSortRequiresIndex = errors.New("sort requires index")
  var ErrListGuard = errors.New("list guard tripped")        // wrapped with the guard word
  func Reason(err error) string // length|split|mac|json|version|binding|provider, or the guard word:
                                // repeated_token|hop_limit|page_cap|truncated_without_token
  type Binding struct{ Store, Prefix, Delim, Sort, Order string }
  func NewCodec(keys [][]byte) (*Codec, error) // ≥1 key, each exactly 32 bytes; the first signs
  func (c *Codec) Encode(b Binding, pt json.RawMessage) (string, error)
  func (c *Codec) Decode(s string, want Binding) (json.RawMessage, error)
  type Request struct{ Store string; Prefix key.Prefix; Delimiter string; Limit int; Sort string; Desc bool; Cursor string }
  type Entry struct{ Folder bool; Key key.Key; Prefix key.Prefix; Size int64; ETag string; LastModified time.Time }
  type Page struct{ Entries []Entry; NextCursor string }
  type Limits struct{ HopLimit, SortedCalls, SortCap int } // 10, 20, 10000
  type Hooks struct{ Omitted func(store, reason string, n int); GuardTrip func(store, guard string) }
  func NewService(c *Codec, l Limits, h Hooks) *Service
  func (s *Service) List(ctx context.Context, be backend.Backend, r Request) (Page, error)
  ```
- Decode checks run in this order: length, then split (exactly one `.`), then base64, then the MAC tried against each key with `hmac.Equal`, then JSON (`DisallowUnknownFields`), then `v == 1`, then the binding.
- In default mode `pt` is a JSON string. In sorted mode it is `[group, value, key]` (C10).
- Default mode (ADR 0014 §1, §3, §4):
  - one provider call per hop, with `MaxKeys = min(Limit, 1000)`;
  - drop store-root `.rumbu/` keys and folders (reason `reserved`), and names that fail `key.Parse` or `ParsePrefix` (reason `invalid`);
  - merge files and folders and sort them by bytes;
  - follow empty truncated pages up to `HopLimit`;
  - set `NextCursor` only on a non-empty truncated page;
  - a provider `ErrInvalidToken` becomes `ErrCursorInvalid` with reason `provider`.
- Sorted mode: walk with `MaxKeys` 1000, collect, sort (C11), then take the `Limit` entries strictly after `pt`.

- [ ] **Step 1: Write the failing tests.**
  - Cursor tests:
    - `TestCursorRoundTrip`.
    - `TestCursorTamper`, table-driven. Each case gives `errors.Is(err, ErrCursorInvalid)` and the stated `Reason`:

      | Change | Reason |
      | --- | --- |
      | a flipped payload byte, or a flipped MAC byte | `mac` |
      | no `.` | `split` |
      | 4,097 bytes | `length` (rejected before any HMAC is computed; count calls with a test hook on the codec) |
      | a signed payload with an extra member | `json` |
      | a signed payload with `v: 2` | `version` |
      | any one of store, prefix, delim, sort or order differs | `binding` |

    - `TestCursorRotation`: a cursor made under `[k1]` decodes under `[k2,k1]` and fails under `[k2]` (`mac`).
    - `TestCursorWireForm`: the cursor has exactly one `.`, no `=` padding, and the payload has no `kid`.
  - Listing tests, on `memfake` with `files` as the store name:
    - `TestDefaultModeMergesAndSortsPage`: from the keys `a0`, `a/x`, `a-/x` and `a` with `/`, the entries are `a`, `a-/`, `a/`, `a0` in that order, each with the right kind.
    - `TestDefaultModeWalkEachOnce`: 25 keys at `Limit` 4 appear exactly once each across pages, and the last page has no cursor.
    - `TestOmitsReservedAndInvalid`:
      - the root holds `.rumbu/probe/x`, an NFD key added with `PutRaw`, and `docs/.rumbu/x`;
      - the delimited root listing omits `.rumbu/` and the NFD key, and keeps `docs/`;
      - the flat listing also omits `.rumbu/probe/x`;
      - the hook sees `("files","reserved",1)` and `("files","invalid",1)`.
    - `TestEmptyTruncatedPageHops`: 3 injected empty truncated pages are skipped; 11 give `ErrListGuard` with reason `hop_limit`, and `GuardTrip` is called.
    - `TestRepeatedTokenTrips`: `NextToken` equal to the token sent, including a cursor's own `pt`, gives `repeated_token`.
    - `TestTruncatedWithoutToken`: `truncated_without_token`.
    - `TestNeverEmptyPageWithCursor`: a full truncated page, then an empty untruncated one (the r2 EMPTY case), gives page 1 with a cursor and page 2 empty with no cursor.
    - `TestSortedModeFoldersFirst`: `sort=size` asc and desc. Folders come first by name (reversed under desc), then files by size, then by key.
    - `TestSortedModeKeysetPaging`: 30 entries at `Limit` 7 appear exactly once each. A key inserted before the position between pages is not returned; one inserted after it is.
    - `TestSortCap`:
      - 10,000 files pass;
      - 10,001 give `ErrSortRequiresIndex`;
      - 10,000 valid files plus 5 invalid ones (`PutRaw`) pass.
    - `TestSortedCallCap`: a hook forcing 1-entry truncated pages trips `page_cap` after 20 calls.
    - `TestCursorBoundToRequest`: a cursor from prefix `a/` used with `b/` fails with reason `binding`.
    - `TestProviderInvalidTokenIsCursorInvalid`.
    - `TestLimitCapped`: with `Limit` 5000, the hook sees `MaxKeys` 1000.
  - `archtest`: add the `listing` import rule.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/listing/... ./internal/archtest/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Comparison in sorted mode:
  ```go
  // group: folders (0) before files (1); then value (int64 or key bytes); then key bytes.
  // desc negates the value and key comparison inside each group, never the group order.
  ```
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/listing/... ./internal/archtest/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(listing): add the signed cursor, guarded provider walks and sorted mode`.

### Task 6: `transfer` object operations: copy, move, header patch and batch delete

**Files:**
- Create `internal/transfer/copy.go`, `copy_test.go`, `batch.go` and `batch_test.go`.
- Modify `internal/transfer/budget.go` (`Limits.MaxSingleCopy`, default 5,368,709,120), `internal/access/access.go` and `access_test.go`.

**Interfaces:**
- Consumes: `backend.Copy`, `Capabilities`, `Foreign`, `MetadataSize`, `MaxMetadataBytes` and `ErrUnverified` (Task 2).
- Produces:
  ```go
  // access
  func DecideCopy(src backend.Meta, dst *backend.Meta) backend.Meta // C15, C16; ID left empty
  // WriteRequest gains Generated bool; Filename string. DecideWrite keeps Filename only when the effective class
  // is none or internal and the name is valid UTF-8 of at most 255 bytes.
  // transfer
  var ErrRequiresIndex, ErrCopyConflict, ErrMetadataTooLarge, ErrSourceNotDeleted
  type CopyResult struct {
      Info backend.ObjectInfo; Meta backend.Meta; Class backend.Class; Visibility backend.Visibility
      Source backend.ObjectInfo; SourceMeta backend.Meta
  }
  func (s *Service) Copy(ctx context.Context, be backend.Backend, src, dst key.Key) (CopyResult, error)
  func (s *Service) Move(ctx context.Context, be backend.Backend, src, dst key.Key) (CopyResult, error)
  type HeaderPatch struct{ ContentType, CacheControl, ContentDisposition, ContentEncoding, ContentLanguage, Expires *string }
  type PatchResult struct{ Info backend.ObjectInfo; Meta backend.Meta; Class backend.Class; Visibility backend.Visibility }
  func (s *Service) PatchHeaders(ctx context.Context, be backend.Backend, k key.Key, p HeaderPatch) (PatchResult, error)
  type DeleteOutcome struct{ Key key.Key; Existing *backend.ObjectInfo; Err error }
  func (s *Service) DeleteMany(ctx context.Context, be backend.Backend, keys []key.Key) []DeleteOutcome // input order, 8 workers
  ```
- `HeaderPatch`: a nil field is unchanged; a pointer to `""` clears the header. `Expires` arrives already formatted as an HTTP date.
- Copy flow:
  1. HEAD the source. `ErrNotFound` passes through; a size above `MaxSingleCopy` gives `ErrRequiresIndex`.
  2. HEAD the destination. Any error other than not-found fails closed.
  3. `DecideCopy`, then the new or kept id.
  4. Build the metadata from `Foreign(source)` plus `Encode()`. If it is over 2,048 bytes, return `ErrMetadataTooLarge` before any copy.
  5. `Copy`, with `IfMatch` set when `ConditionalCopy` is declared.
  6. On a 412, or on a HEAD-compare mismatch (C2), repeat once from step 1; a second failure gives `ErrCopyConflict`.
  7. `ErrUnverified` counts as success, with the size from the source.
- Move then deletes the source. If that fails, it returns `ErrSourceNotDeleted` wrapping the backend error, together with the result.

- [ ] **Step 1: Write the failing tests** (`memfake`).
  - `TestCopyStampsDestination`. The source has explicit `pii`, `rumbu-key: generated`, `x-team: a` and six headers. The destination gets:
    - `rumbu-visibility: private` and `rumbu-classification: pii`;
    - a new UUIDv7 `rumbu-id`, different from the source's, and no `rumbu-key`;
    - `x-team: a` and equal headers.
    The source is unchanged.
  - `TestCopyClassIsHigher`, table-driven over (source, existing destination, result):
    - (internal, sensitive) gives sensitive;
    - (sensitive, none) gives sensitive;
    - (unset, none) gives none;
    - (unset, absent) writes no class.
  - `TestCopyFilenameRule`: a source with a filename and explicit `none` keeps it; an existing destination with `pii` drops it.
  - `TestMoveKeepsIDAndDeletesSource`; `TestMoveWithoutSourceIDStampsOne`.
  - `TestCopyOverLimitRequiresIndex` (`MaxSingleCopy` 10, object 11 bytes): no `Copy` call.
  - `TestCopyStaleRetriesOnceThenConflict`:
    - one injected `ErrPreconditionFailed` leads to success, and `Calls()` shows HEAD, HEAD, Copy, HEAD, HEAD, Copy;
    - two give `ErrCopyConflict`.
  - `TestCopyHeadCompareWithoutConditionalCopy`: with `ConditionalCopy` false, `IfMatch` is empty; an ETag change between the HEADs causes one retry, and a second change gives `ErrCopyConflict`.
  - `TestCopyMetadataTooLarge`: 2,000 bytes of foreign metadata give `ErrMetadataTooLarge` with no `Copy` call.
  - `TestCopyDestinationHeadErrorFailsClosed`.
  - `TestMoveDeleteFailsKeepsBoth`: `ErrSourceNotDeleted`, and both objects exist.
  - `TestCopyUnverifiedIsSuccess`.
  - `TestPatchHeadersMergesAndPreservesMeta`:
    - set `cache_control` and clear `content_language`; the other four headers are unchanged;
    - the metadata map is byte-identical, including the absence of `rumbu-id` on a pre-existing object;
    - `Copy` ran with `src == dst` and an `IfMatch`.
  - `TestPatchExpiresRawPreserved`: a stored `Expires` of `"0"`, after a `cache_control`-only patch, is still `"0"`.
  - `TestPatchOverLimitRequiresIndex`; `TestPatchMissing` (`ErrNotFound`).
  - `TestDeleteManyOrderAndConcurrency`:
    - 20 keys with `Delete` blocked, then released, peak at most 8 concurrent (`PeakConcurrent`);
    - outcomes come back in input order;
    - a HEAD failure on key 3 gives that outcome's error, and `Delete` is not called for it (R72).
  - `access`: `TestDecideCopy` (table); `TestDecideWriteFilename` (`none` keeps the name; unset, 256 bytes or invalid UTF-8 drop it).
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/transfer/... ./internal/access/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/transfer/... ./internal/access/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(transfer): add copy, move, header patch and batch delete services`.

### Task 7: `transfer` uploads: form reader, generated keys and the deferred upload and read fixes

**Files:**
- Create `internal/transfer/form.go` and `form_test.go`.
- Modify `upload.go`, `budget.go`, `read.go`, `upload_test.go` and `read_test.go`.

**Interfaces:**
- Consumes: `access.WriteRequest.{Generated,Filename}` (Task 6); `backend.ErrUnverified` (Task 2).
- Produces:
  ```go
  var ErrClientGone, ErrFormFieldAfterFile, ErrMultipleFiles, ErrFormFieldsTooLarge, ErrFormInvalid
  const FormFieldLimit = 64 << 10
  type Form struct {
      Visibility, Classification       string
      VisibilitySet, ClassificationSet bool
      Filename, ContentType            string // part.FileName() (base name), part Content-Type or application/octet-stream
      File                             io.Reader
  }
  func OpenForm(body io.Reader, contentType string) (*Form, error)
  // Hooks gains ReadDeadlineFailed func(error) (called once per Service) and PostWriteUnverified func(op string)
  func (s *Service) Size(ctx context.Context, be backend.Backend, k key.Key) (int64, error) // HEAD for a 416's Content-Range
  ```
- `OpenForm` reads parts with `multipart.NewReader` and stops at the part named `file`.
  - A part after `file` makes `File`'s final read return `ErrFormFieldAfterFile`, or `ErrMultipleFiles` when that part is a file part (named `file` or carrying a filename). A clean end returns `io.EOF`.
  - `readErr` passes these sentinels and `ErrClientGone` through unchanged.
  - `io.ErrUnexpectedEOF` and a reset connection map to `ErrClientGone` (C30).
- `Put` with `req.Generated` skips the HEAD. A backend `ErrUnverified` is success, with the size set to the bytes sent and the hook called. No abort happens after `CompleteMultipart` returns.
- C28 budget change: the second in-flight part is taken with a non-blocking try.
- C31 read change: in `Get`, a Range with a stale `If-Range` that the backend calls unsatisfiable refetches the whole object.

- [ ] **Step 1: Write the failing tests.**
  - `TestOpenFormFieldsThenFile`:
    - the fields are `visibility=private` and `classification=none`;
    - the file part has filename `../x/résumé.pdf` and type `image/png`;
    - the form gives `Filename == "résumé.pdf"`, `ContentType == "image/png"`, the file bytes, then `io.EOF`.
  - `TestFormFieldAfterFile`, `TestFormSecondFile` (the final read returns the sentinel, not EOF).
  - `TestFormFieldsLimit`: fields totalling 65,536 bytes are accepted; 65,537 give `ErrFormFieldsTooLarge`.
  - `TestFormNoFile` and `TestFormDuplicateVisibility` give `ErrFormInvalid`. An unknown field `submit` is ignored but counted.
  - `TestFormTrailingPartAbortsUpload`, through `Service.Put` on `memfake`:
    - a 20 MiB file followed by a field gives `ErrFormFieldAfterFile`, with `OpenUploads() == 0` and no object;
    - a 10-byte file followed by a second file gives `ErrMultipleFiles`, with no object and no `Put` call.
  - `TestPutGeneratedSkipsHead`: no `Head` before the write, and `rumbu-key: generated` is stamped.
  - `TestClientGoneMidBody`: a reader that gives `io.ErrUnexpectedEOF` after 1 MiB yields `ErrClientGone`; a reader that fails with a malformed-chunk error yields `ErrBodyBroken`.
  - `TestNoHoldAndWaitAtSaturation`:
    - budget 16 MiB, and two 24 MiB unknown-length uploads;
    - `UploadPart` is blocked until both uploads hold one part, then released;
    - both succeed, and `Exhausted` is never called.
  - `TestReadDeadlineErrorLoggedOnce`: a `ReadDeadliner` that always fails calls the hook exactly once across two uploads.
  - `TestPutUnverifiedIsSuccess`, for both the single PUT and the multipart complete. On the multipart path, `AbortMultipart` is not called.
  - `TestGetStaleIfRangeUnsatisfiableIsFull`: a 10-byte object, `bytes=20-` and a stale `If-Range` return the full object (`Range == nil`).
  - `TestSize`.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/transfer/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/transfer/... && make lint`. Expected: PASS, with every Phase 1 transfer test still green.
- [ ] **Step 5: Stage.** Controller commit: `feat(transfer): add the streaming form reader and generated-key writes; fix hold-and-wait, client-gone and If-Range`.

> **Usage checkpoint B.** Stop. Ask the owner to check `/usage` before Part C.

## Part C: HTTP operations

### Task 8: `httpapi` plumbing: timeouts, JSON bodies, store scoping, capabilities and the deferred HTTP fixes

**Files:**
- Create `internal/httpapi/timeouts.go`, `jsonbody.go` and `plumbing_test.go`.
- Modify `server.go`, `objects.go`, `problem.go`, `middleware.go`, `contract_test.go` (the harness gets a second store `other` and `AllStores` entries), `internal/obs/metrics.go` (`rumbu_route_timeouts_total{route}`), `internal/audit/record.go` (`EventObjectCopy`, `EventObjectMove`), `api/openapi.yaml` (the contract additions for `413` and `415`) and `cmd/rumbu/serve.go` (`Timeouts`).

**Interfaces:**
- Consumes: `auth.Principal.AllowsStore` (Task 1); `transfer.ErrClientGone` and `Size` (Task 7); `backend.ErrThrottled` and `ErrUnverified` (Task 2).
- Produces:
  ```go
  type Timeouts struct{ List, Object, Copy, BatchDelete, WriteIdle time.Duration } // Deps.Timeouts; zero → defaults
  // Deps gains Listing *listing.Service (Task 9 wires it in serve.go)
  func (s *server) withTimeout(route string, d time.Duration) func(http.Handler) http.Handler
      // context.WithTimeoutCause(ctx, d, errRouteTimeout)
  func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool // answers 415/413/400 itself
  func (s *server) prepareStore(w http.ResponseWriter, r *http.Request, scopes ...auth.Scope) (*objReq, bool)
      // steps 1–3 for key-less routes; objReq.k is unset
  func (s *server) requireCap(w http.ResponseWriter, r *http.Request, o *objReq, flag string, event string) bool
      // 501 capability_not_supported; audits event with outcome error when event != ""
  func writeProblemStatus(w http.ResponseWriter, r *http.Request, c Code, status int, detail string)
      // requires_index at 501
  ```
- `prepare` and `prepareStore` answer `404 "No such store."` both for an unknown store and for one the key may not use (C5).
- `fail` makes these decisions:
  - a route timeout (`context.Cause` is `errRouteTimeout`) is a 503 with a WARN log and a metric;
  - `ErrClientGone` is `markGone` (499);
  - `ErrThrottled` adds `Retry-After: 1`.
- `getObject` gets these changes:
  - the body is copied through a writer that calls `SetWriteDeadline(now + WriteIdle)` before every write and clears it at the end;
  - a reader wrapper records whether the backend's read failed, so a client write failure counts as client gone (C30);
  - a 416 gets `Content-Range: bytes */<size>` from `transfer.Size`;
  - a 304 sets `Last-Modified`.

- [ ] **Step 1: Write the failing tests.**
  - `TestStoreScopingIdentical404`: a key with `Stores: [files]` requests store `other` (exists) and store `nope` (missing). Both answer 404 `not_found` with `"No such store."` and bodies equal apart from `request_id`, and no audit line is written.
  - `TestRouteTimeoutIs503`:
    - `Timeouts.Object` is 50 ms and `Head` is blocked;
    - DELETE answers 503 `backend_unavailable` with a body;
    - `rumbu_route_timeouts_total{route="deleteObject"}` is 1, and a WARN `route timeout` line has a `request_id`.
  - `TestClientCancelStill499`.
  - `TestThrottledHasRetryAfter`.
  - `TestClientDropMidPutIs499`, on a raw socket: send `Content-Length: 2097152` and 100 KiB, then close. The access log shows 499, with no audit line.
  - `TestGetWriteIdleDeadline`, on a raw socket:
    - `WriteIdle` is 200 ms and the object is 64 MiB of class `pii`;
    - the client reads the headers, then stops;
    - the handler returns within 2 s, the access log shows 499, and the audit line is `object.read` `allow`.
  - `TestGetBackendReadFailureAudited`: a `memfake` body that fails mid-stream gives an audit `outcome: error`, `reason: backend_unavailable`.
  - `Test416HasContentRange`: a 10-byte object with `bytes=20-` answers 416 with `Content-Range: bytes */10`. `bytes=-0` on a missing key answers 404.
  - `Test304HasLastModified`; `TestStaleIfRangeUnsatisfiableIs200`.
  - `TestPutUnverifiedIs201`: `memfake.Unverified("Put", true)` still answers 201 with `ObjectInfo`, and a WARN line is logged.
  - `TestDecodeJSON`, table-driven:
    - `text/plain` gives 415;
    - a body of `limit+1` bytes gives 413;
    - an unknown member gives 400 `invalid_request`;
    - `{}{}` gives 400;
    - `application/json; charset=utf-8` is accepted.
  - `api`: `go test ./api/...` still passes with the added `413` and `415` responses.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/httpapi/... ./api/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/httpapi/... ./api/... ./cmd/rumbu/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(httpapi): add route timeouts, JSON body limits and store scoping; fix 416, 304, If-Range and client-gone answers`.

### Task 9: `listObjects`

**Files:**
- Create `internal/httpapi/list.go` and `list_test.go`.
- Modify `server.go` (`GET /v1/stores/{store}/objects` under `withTimeout("listObjects", List)`), `render.go`, `routes_test.go` (remove `listObjects`; the count becomes 18), `api/openapi.yaml` (`listObjects` gains `501`) and `cmd/rumbu/serve.go` (build `listing.NewService` from `cfg.CursorKeys`, with metric hooks).

**Interfaces:**
- Consumes: `listing.Service`, `Request`, `ErrCursorInvalid`, `ErrSortRequiresIndex`, `ErrListGuard` and `Reason` (Task 5); `prepareStore` and `requireCap` (Task 8); `Principal.AllowsPrefix` (Task 1).
- Produces: `func (s *server) listObjects(w http.ResponseWriter, r *http.Request)`. The query parameters follow the contract (C12, C13):
  - a repeated parameter is `400 invalid_request`;
  - `delimiter` must be exactly one non-control rune;
  - `order` is ignored without `sort`.
- Error mapping:
  - `ErrCursorInvalid` is `400 cursor_invalid` with the fixed detail `"The cursor is not valid."`, plus an INFO log of `Reason`;
  - `ErrSortRequiresIndex` is `400 sort_requires_index`;
  - `ErrListGuard` is a 503.
- Each entry is rendered as `{"kind","key","size","last_modified","etag"}`; folders carry only `kind` and `key`.

- [ ] **Step 1: Write the failing tests**, each validated against the contract by the harness.
  - `TestListFolderView`: entry kinds, the in-page order, `next_cursor`, then the last page without one.
  - `TestListParams`, table-driven:

    | Request | Answer |
    | --- | --- |
    | `limit=0`, `limit=abc` | 400 `invalid_request` |
    | `limit=5000` | at most 1,000 entries |
    | `delimiter=ab`, `delimiter=%01` | 400 |
    | `sort=bogus` | 400 |
    | `order=desc` without `sort` | ignored |
    | `q=x`, `visibility=public` | 400 `requires_index` |
    | `include=access` | 400 `invalid_request` |
    | `prefix=a/../` | 400 `invalid_key` |
    | `prefix=.rumbu/x` | 403 `reserved_prefix`, with a `policy.deny` audit |
    | `limit=1&limit=2` | 400 |

  - `TestListPrefixNotAllowed`: with prefixes `[docs/]`, `prefix=` is 403 `prefix_not_allowed`; `docs/` and `docs/a` answer 200.
  - `TestListCursorInvalidIdentical`: a tampered cursor, a cursor for another prefix, a cursor from store `files` used on `other`, and a 4,097-byte cursor all get bodies equal apart from `request_id`. The log carries the reason word and never the cursor text.
  - `TestListCursorRecheckedPerPage` (B1-18): key A (`[docs/]`) gets a cursor; key B (`[img/]`) replays it with `prefix=docs/` and gets 403 `prefix_not_allowed`.
  - `TestListCapability501`; `TestListGuard503` (with the metric and a WARN line); `TestListRouteTimeout503`; `TestListNoAudit`.
  - `TestListSortRequiresIndex`: 10,001 keys give 400 `sort_requires_index`.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/httpapi/... ./api/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the handler above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/httpapi/... ./api/... ./cmd/rumbu/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(httpapi): add listObjects with signed cursors and sorted mode`.

### Task 10: `copyObject`, `moveObject` and `batchDeleteObjects`

**Files:**
- Create `internal/httpapi/copy.go`, `batch.go`, `copy_test.go` and `batch_test.go`.
- Modify `server.go` (`POST /copy` and `/move` under `Copy`; `/batch-delete` under `BatchDelete`), `render.go` and `routes_test.go` (remove three entries; the count becomes 15).

**Interfaces:**
- Consumes: `transfer.Copy`, `Move`, `DeleteMany`, `ErrRequiresIndex`, `ErrCopyConflict`, `ErrMetadataTooLarge` and `ErrSourceNotDeleted` (Task 6); `decodeJSON`, `prepareStore`, `requireCap` and `writeProblemStatus` (Task 8).
- Produces the handlers `copyObject`, `moveObject` and `batchDeleteObjects`. They follow the check order in Global Constraints, then C15–C18 and C29.
- Copy needs `server_side_copy`. Error mapping:
  - `ErrRequiresIndex` → 501 `requires_index`;
  - `ErrCopyConflict` → 409 `copy_conflict`;
  - `ErrMetadataTooLarge` → 413 `payload_too_large`;
  - `ErrSourceNotDeleted` → 503 `backend_unavailable`.
- Copy answers 201 and move 200, each with the destination's `ObjectInfo`. Batch delete answers 200 with `{"deleted":[…],"errors":[{"key","code"}]}`.

- [ ] **Step 1: Write the failing tests.**
  - `TestCopyCreatesDestination`:
    - the answer is 201 with a new `object_id`;
    - two audit lines share one `request_id`: `object.read` (the source's `key_hmac`, derived `pii`, `private`), then `object.copy` (the destination).
  - `TestCopyNeedsReadOnSource` (B1-10, SP18): a key with only `objects:write` gets 403 `scope_missing`, and `memfake.Calls()` is empty.
  - `TestMoveNeedsDeleteOnSource`: `objects:read` plus `objects:write` gets 403.
  - `TestCopyPrefixBothKeys`: a source outside the key's prefixes gets 403; so does a destination outside them.
  - `TestCopySameKey400`, `TestCopyFolderMarker400` and `TestCopyReservedDestination403`.
  - `TestCopyOverLimit501RequiresIndex`: the audit line is `object.copy` `error` `requires_index`.
  - `TestCopyConflict409`; `TestCopyCapability501` (audited as an error).
  - `TestMoveDeletesSource`: 200; audit lines `object.read` and `object.move`; a GET on the source answers 404.
  - `TestMoveDeleteFailure503`: the destination exists, and the audit line is `object.move` with `outcome: error`.
  - `TestCopyIdempotencyKeyIgnored` (R82).
  - `TestBatchDeleteMixed`. The keys are `[docs/a, docs/missing, "a/../b", ".rumbu/x", docs/a]`, where `docs/a` exists. The answer is:
    ```json
    {"deleted":["docs/a","docs/missing"],"errors":[{"key":"a/../b","code":"invalid_key"},{"key":".rumbu/x","code":"reserved_prefix"}]}
    ```
    The audit has two `object.delete` lines and one `policy.deny`.
  - `TestBatchDeleteOutsidePrefix403`: no backend call is made.
  - `TestBatchDelete1001Is413`, `TestBatchDeleteEmpty400` and `TestBatchDeleteBodyOver4MiB413`.
  - `TestBatchDeletePerKeyBackendError`: the failed key appears as `{"key":…,"code":"backend_unavailable"}` with an `object.delete` `error` audit line; the others are deleted.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/httpapi/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the handlers above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/httpapi/... ./api/... && make lint`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(httpapi): add copy, move and batch delete`.

### Task 11: `patchObjectMetadata`, `createObject` and filename serving

**Files:**
- Create `internal/httpapi/patch.go`, `create.go`, `patch_test.go` and `create_test.go`.
- Modify `objects.go` (`objectHeaders` passes the filename), `internal/access/access.go` (`ServeHeaders(c backend.Class, contentType, filename string)`), `server.go` (PATCH on the object route under `Object`; `POST /v1/stores/{store}/objects` with no route timeout) and `routes_test.go` (remove two entries; the count becomes 13).

**Interfaces:**
- Consumes: `transfer.PatchHeaders` (Task 6); `OpenForm`, the form sentinels and `Put` with `Generated` (Task 7); `key.Generated` and `ParsePrefix` (Task 1); the Task 8 helpers.
- Produces the handlers `patchObjectMetadata` and `createObject`.
  - PATCH needs `copy_replace_metadata`. Its body is a `MetadataPatch` decoded into `transfer.HeaderPatch` (C19, C20).
  - `createObject`:
    - the key is `key.Generated(prefix, newID())`, checked with `AllowsKey`;
    - a `multipart/form-data` body takes the form path, and any other body is stored raw (C21, C22);
    - it answers 201 with `ObjectInfo`, including the generated key, and audits `object.write`.
  - Form error mapping:
    - `ErrFormFieldAfterFile` → 400 `form_field_after_file`;
    - `ErrMultipleFiles` → 400 `multiple_files`;
    - `ErrFormFieldsTooLarge` → 413;
    - `ErrFormInvalid` → 400 `invalid_request`.

- [ ] **Step 1: Write the failing tests.**
  - `TestPatchMetadata`: setting `cache_control` and clearing `content_language` answers 200. The stored headers (read through `memfake.Object`) show the change, and the audit line is `object.write` with the same `object_id`.
  - `TestPatchPreservesRumbuNames`: `rumbu-id`, `rumbu-key`, `rumbu-v` and foreign names are unchanged.
  - `TestPatchValidation`, table-driven:
    - `{}`, `{"content_type":"not a type"}`, `{"cache_control":"a\nb"}`, `{"expires":"tomorrow"}` and `{"x":1}` give 400;
    - a `text/plain` body gives 415;
    - 16 KiB + 1 gives 413.
  - `TestPatchMissing404`, `TestPatchConflict409`, `TestPatchCapability501` and `TestPatchOverLimit501`.
  - `TestCreateRawGeneratesKey`:
    - `POST ?prefix=avatars/` answers 201, and the key matches `^avatars/[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`;
    - the stored object has `rumbu-key: generated`;
    - `Rumbu-Visibility: public` gives 409 `visibility_above_ceiling`.
  - `TestCreateForm`:
    - with `classification=none` and the file `résumé.pdf`, the name is stored, and GET answers `Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf`;
    - without `classification`, no name is stored.
  - `TestCreateFormErrors`: each of these leaves no object and `OpenUploads() == 0`:
    - a field after the file;
    - a second file;
    - 64 KiB + 1 of fields;
    - no file;
    - a `Rumbu-Visibility` header on a form request.
  - `TestCreatePrefixChecks`:
    - `.rumbu/` gives 403 `reserved_prefix`;
    - a prefix outside the key's prefixes gives 403;
    - a 989-byte prefix gives 400 `invalid_key`;
    - no prefix stores the object at the store root.
  - `TestCreateIdempotencyKeyIgnored`.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/httpapi/... ./internal/access/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the handlers above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./... && make lint`. Expected: PASS, with `TestRoutesMatchSpec` showing 13 not-yet-implemented operations.
- [ ] **Step 5: Stage.** Controller commit: `feat(httpapi): add metadata PATCH, createObject with form uploads, and filename serving`.

> **Usage checkpoint C.** Stop. Ask the owner to check `/usage` before Part D.

## Part D: probe, compat, gates, records and the real-provider run

### Task 12: `rumbu probe`

**Files:** Create `cmd/rumbu/probe.go` and `probe_test.go`. Modify `main.go` (dispatch, usage and `exitDifference = 3`).

**Interfaces:**
- Consumes: `config.Load`, `serveHooks.newBackend` and `backend.Preset`.
- Produces:
  ```go
  func probe(ctx context.Context, args, environ []string, stdout, stderr io.Writer, hooks serveHooks) int
  type probeRow struct{ Flag string; Preset, Probed bool }
  func runProbe(ctx context.Context, be backend.Backend, declared backend.Capabilities) ([]probeRow, error)
  ```
- Every key lives under `.rumbu/probe/<uuidv7>/`. The checks are:
  - **`list_continuation`:** walk 3 objects at `MaxKeys` 1. Each appears once, and replaying the first token gives the same page.
  - **`server_side_copy`:** copy, then the bytes of the copy are equal.
  - **`copy_replace_metadata`:** a `Copy` sets all six headers, then a copy-to-self with new metadata and the headers from a HEAD. All six headers are kept and the metadata changes.
  - **`conditional_copy`:** after an overwrite, a stale `IfMatch` gives `ErrPreconditionFailed` and the metadata is unchanged.
- An unexpected result marks that flag false, with the reason word on stderr.
- Cleanup deletes every key written, on a fresh 30 s context, then lists the run prefix and deletes anything left.

- [ ] **Step 1: Write the failing tests.**
  - `TestProbeAllMatch`: `memfake` with preset `garage` exits 0 and prints 4 rows.
  - `TestProbeReportsDifference`: with `IgnoreCopyIfMatch(true)`, the `conditional_copy` row shows `true false`, and the exit code is 3.
  - `TestProbeCleansUp`: `memfake` is empty afterwards, even when a check fails.
  - `TestProbeWritesOnlyUnderProbePrefix`.
  - `TestProbeUsage`: no store, or an unknown store, exits 2.
- [ ] **Step 2: Run the tests.** Command: `go test ./cmd/rumbu/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the command above.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./cmd/rumbu/... && make lint`. Expected: PASS. Then run once against the local Garage: `go run ./cmd/rumbu probe --config <scratch yaml> garage`. Expected: exit 0.
- [ ] **Step 5: Stage.** Controller commit: `feat(cli): add rumbu probe to check a store's preset`.

### Task 13: compat suite: report, new cases, HTTP layer, matrix and CI

**Files:**
- Create `test/compat/report.go`, `main_test.go`, `list_test.go`, `copy_test.go`, `observe_test.go`, `http_test.go`, `contract.go`, `test/compat/matrix/main.go`, `matrix_test.go` and `docs/compat/README.md`.
- Modify `backend_test.go` (iterate `backendtest.Cases()`, use the target name as the preset, and the run prefix), `smoke_test.go` (a `testKey` helper), `.github/workflows/ci.yml` (upload `test/compat/out/*.json` as `compat-reports`) and `.gitignore` (`test/compat/out/`).

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `func rec(t *testing.T, target, id, capability string)`, which sets the status from `t.Failed()` or `t.Skipped()` in `t.Cleanup`;
  - `func observe(t *testing.T, target, id, capability, detail string)`;
  - `func testKey(t *testing.T, name string) string`, which prepends `RUMBU_COMPAT_RUN_PREFIX`.
- `TestMain` writes `test/compat/out/<target>.json`:
  ```json
  {"target":"garage","preset":"garage","rumbu_version":"<git describe>","started":"<RFC 3339>",
   "cases":[{"id":"LC-WALK","capability":"list_continuation","status":"pass","detail":""}]}
  ```
  A case whose flag is false in the target's preset is skipped and reported as `unsupported`.

- [ ] **Step 1: Write the failing cases.** IDs are given with their capability.
  - **Conformance:** every `backendtest` case is reported by its name.
  - **Listing cases.** They walk through `listing.Service` over a 150-key, 3-level tree that includes `a`, `a-`, `a0`, `a/` and `a-/`.
    - `LC-WALK` [list_continuation]: every folder walked at `Limit` 7 gives each entry exactly once.
    - `LC-REPLAY`: replaying a cursor returns the same page.
    - `LC-MUT`: a key added after the position appears; one added before it does not.
    - `LC-SORTED`: a `sort=name` walk is in byte order.
  - **Listing observations:**
    - `LC-TOKPREFIX`: the entry count when a token from prefix A is used with prefix B.
    - `LC-BADTOKEN`: the error kind for the token `Zm9v` and for a truncated valid token. This answers ADR 0014 open question 1, and it also asserts that Rumbu answers either `cursor_invalid` or a 503, never a silent wrong page.
    - `LC-CTRLKEY` (C14): keys with `0x1f` and `0x7f` are written with the raw SDK. Record whether ListObjectsV2 lists them or fails; if they are listed, assert that Rumbu omits them.
  - **Copy cases:**
    - `CP-RESEND` (the ADR 0011 §2 case and the Phase 0 carry item) [copy_replace_metadata]: an object with all six headers is patched with `PatchHeaders` (`cache_control` only), and the other five stay equal. A second object whose raw `Expires` is `"0"` keeps `"0"`; if the provider refused that PUT, the case is observed instead.
    - `CP-NEWKEY` [server_side_copy]: headers and foreign metadata are kept.
    - `CP-STALE` [conditional_copy].
    - `CP-ATTRS` (U6) observation: storage class, SSE `AES256`, tags (`PutObjectTagging`; unsupported if refused), website redirect and a CRC32 checksum. For each, record `kept`, `dropped` or `unsupported` after `PatchHeaders`. Assert `kept` for the attributes in `Preserve` when the provider reported them before.
  - **`CPUT-OBS`** (C25) observation: the statuses of `If-None-Match: *` on an existing key, a stale `If-Match` on `PutObject`, and `If-None-Match: *` on `CompleteMultipartUpload`.
  - **`KEYLIM`** (R68) observation: binary-search the largest single segment and the largest total key length (in 200-byte segments) up to 1,024, and record both.
  - **ID mapping:** the existing `TestS4BKeyRoundTrip` and the NFC/NFD observation report as `S4-B` and `S4-NFC`.
  - **The HTTP layer** (`http_test.go`):
    - `TestMain` builds `../../cmd/rumbu` once.
    - It writes a YAML config with one store per target: the store name and preset are the target name, and `access_key_id: ${RUMBU_COMPAT_<T>_ACCESS_KEY}` exercises expansion. A second API key is limited to the first store. `dev: true` is set only when some endpoint is `http://`; otherwise the harness passes random secrets.
    - It starts the binary on a free port.
    - Cases per target:
      - `HTTP-LIST`: 12 creates, then a walk at limit 5 gives each entry once;
      - `HTTP-COPY`, `HTTP-MOVE`, `HTTP-BATCH` and `HTTP-PATCH` (checked with a raw-SDK HEAD);
      - `HTTP-FORM`: a 9 MiB form (the multipart path) with `classification=none`, then the GET `filename*`;
      - `HTTP-SCOPE`: the limited key on the other store gets 404.
    - Every response is validated against `api/openapi.yaml` with libopenapi-validator (`contract.go`).
  - **Matrix:** `TestMatrixRender` renders two fixture reports to a golden `matrix.md`. Failures are listed first, and history files are never overwritten (a same-day file gets `-2`).
- [ ] **Step 2: Run against Garage and SeaweedFS.**
  - `set -a; . test/backends/.env.backends; set +a; go test -tags compat -count=1 -v ./test/compat/...`
  - Expected: every non-observation case passes on both, and observations are recorded.
- [ ] **Step 3: Implement the matrix tool** (`go run ./test/compat/matrix -in test/compat/out -out docs/compat`).
  - `matrix.md` has one row per case (id and capability) and one column per target.
  - Each report is copied to `docs/compat/history/<YYYY-MM-DD>-<target>.json`.
  - `docs/compat/README.md` explains the statuses and how to run.
- [ ] **Step 4: Run the tests again.** Command: `go test ./test/compat/matrix/... && make lint`, then the Step 2 command. Expected: PASS. Keep `test/compat/out/garage.json` and `seaweedfs.json` for Task 16.
- [ ] **Step 5: Stage.** Controller commit: `test(compat): add case reports, listing, copy and HTTP cases, observations and the matrix tool`.

### Task 14: gates: benchmark comparison, the quickstart preset and the `TestS5Abort` fix

**Files:**
- Create `test/bench/compare.go` and `compare_test.go`.
- Modify `test/bench/main.go` (`-compare old.json new.json -max 0.15 -out bench-compare.json`), `test/gate/run.sh`, `test/gate/gate_test.go`, `test/quickstart/run.sh`, `docs/quickstart.md` and `.github/workflows/ci.yml`.

**Interfaces:**
- `func Compare(old, new []Run, max float64) (Result, error)`.
  - A `Run` is one bench JSON. Throughput share is `rumbu.throughput / direct.throughput`, per size and op, with the median of 3 runs per image.
  - The result fails when a share drops by more than `max`, or when `rumbu_process_max_rss_bytes` grows by more than `max`. p99 is reported only.
- `run.sh`:
  - the container gets `RUMBU_STORES__…__PRESET=garage`;
  - when `BASELINE_IMAGE` is set, it reruns the bench 3 times against each image and calls `-compare`;
  - the baseline container gets the alpha.1 env (no `PRESET`, which alpha.1 would refuse as unknown).
- CI `gate` job:
  - `git fetch --depth=1 origin tag v0.1.0-alpha.1`, then `git worktree add ../a1 v0.1.0-alpha.1`;
  - `docker buildx build --load -t rumbu:a1 ../a1`;
  - `BASELINE_IMAGE=rumbu:a1`;
  - upload `bench-compare.json`.

- [ ] **Step 1: Write the failing tests.**
  - `TestCompare`:
    - a 14% drop passes and a 16% drop fails;
    - RSS growth of 16% fails;
    - the median of 3 runs ignores one outlier run.
  - `TestS5Abort` is restructured: the poller goroutine sends errors on a channel, and only the test goroutine calls `t.Fatalf`. A list error now fails within 5 s. Prove it with a short-lived deliberate error injected under the `gate` build tag, then remove the injection.
- [ ] **Step 2: Run the tests.** Command: `go test -tags bench ./test/bench/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the comparison and the script and CI changes. Add the `PRESET` line to the quickstart doc and script, and to the gate container env.
- [ ] **Step 4: Run the local gate.**
  - `df -h /` must show at least 10 GiB free.
  - `docker buildx build --load -t rumbu:ci .`
  - `git worktree add /private/tmp/claude-501/s/083440462805/scratchpad/a1 v0.1.0-alpha.1 && docker buildx build --load -t rumbu:a1 <that path>`
  - `BASELINE_IMAGE=rumbu:a1 bash test/gate/run.sh`
  - `bash test/quickstart/run.sh`
  - Expected: the gate report checks are true and `bench-compare.json` passes. The local memory figure is informational under OrbStack (R79); CI is the authority.
- [ ] **Step 5: Stage.** Controller commit: `ci(gate): compare the benchmark with alpha.1, add PRESET to the quickstart, and fail TestS5Abort fast`.

> **Usage checkpoint D.** Stop. Ask the owner to check `/usage` before the records and the real-provider run.

### Task 15: records and docs

**Files:**
- Modify:
  - `docs/decisions/0011-overwrite-and-copy.md`, `0013-streaming.md`, `0014-listing.md`, `0015-config-health-capabilities.md`, `0016-audit-record.md` and `0017-state-rule-and-errors.md`;
  - `docs/security/threat-model.md`;
  - `docs/deployment.md`, `api/README.md`, `docs/delivery-plan.md` and `docs/decisions/rulings.md`.
- Create `docs/upgrade/0.1.0-alpha.2.md`.

Each record change is an amendment line plus the text, dated, citing the plan call:
- [ ] **Step 1: ADR 0014.**
  - Add C9's values and answer open question 3.
  - Add C10 (`order`, the `pt` shape, no `exp`) and answer open question 4.
  - Add C11, C12 and C14.
  - Leave open question 1 to Task 16, with a placeholder note "answered by the alpha.2 compat run".
- [ ] **Step 2: ADR 0015.**
  - Add C4's YAML rules, with `RUMBU_CONFIG` and `--config`.
  - Add the presets table (C1) and R83's required `PRESET`.
  - Add capability overrides, `checksums` (C3), `max_connections` (C32) and the store-scoped API keys with the identical 404 (C5).
  - Add `rumbu probe` exit code 3 (C24).
- [ ] **Step 3: ADR 0011, 0013, 0016 and 0017.**
  - ADR 0011: copy and move semantics (C15–C17); the metadata PATCH rules (C19, C20); C25 as "results in the compat matrix".
  - ADR 0013: C28; R78 is closed by the write-idle deadline (C7).
  - ADR 0016: the audit decisions in C29.
  - ADR 0017 §2: `Retry-After` on a throttled `backend_unavailable` (C26). The catalogue table is unchanged.
- [ ] **Step 4: Threat model.**
  - Add §12, "alpha.2 evidence", mapping these rows to the test names in this plan: B1-6, B1-10, B1-13, B1-18 (cursor part), B3-7 (list part, route timeouts), B4-8, SP13, SP14 and SP18.
  - Note U6's status as "observed in the compat matrix".
  - Note U8: "CP6 not run unless a versioned bucket is configured; unsupported in the guide".
- [ ] **Step 5: Operator docs.**
  - `docs/deployment.md`:
    - YAML config with an example of two stores;
    - presets and `rumbu probe`;
    - route timeouts, with "R78 closed";
    - checksums;
    - the R2 listing deviation (ADR 0014 §1);
    - key limits per provider (R68);
    - "`Idempotency-Key` has no effect in alpha.2" (R82).
  - `api/README.md`: the contract additions; `include=access` returns 400 until alpha.3; the same-key copy and move 400; R82.
  - `docs/upgrade/0.1.0-alpha.2.md`: add `PRESET` (R83), `STORES` for multi-store setups, and the new `serve --config`.
  - `rulings.md`:
    - mark the two Phase 0 carry items (rows for Phase 2) done;
    - add any execution rulings as R118 onward;
    - add the deferred-review items as a "Carried to Phase 5" list.
  - `delivery-plan.md`: a status line for Phase 2.
- [ ] **Step 6: Verify.** Command: `go test ./api/... && npx --yes @redocly/cli@2.88.0 lint --config .redocly.yaml api/openapi.yaml`. Expected: PASS. Every link in the changed docs resolves (check with `grep -o '](\.[^)]*)'` and `ls` on each path).
- [ ] **Step 7: Stage.** Controller commit: `docs: record the alpha.2 decisions in the ADRs, threat model, deployment notes and upgrade note`.

### Task 16 (controller with the owner): first weekly real-provider run

- [ ] **Step 1: Confirm the credentials.** The owner confirms that `spikes/.env.spikes` holds the AWS and R2 credentials. List only the variable names: `sed 's/=.*//' spikes/.env.spikes`.
- [ ] **Step 2: Create `test/realprovider/run.sh`.**
  - It sources the file inside a subshell with no `set -x` and maps the values to `RUMBU_COMPAT_{AWS,R2}_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY,PATH_STYLE}`.
  - It sets `RUMBU_COMPAT_TARGETS=aws,r2` and `RUMBU_COMPAT_RUN_PREFIX=rp/<date>-<8 hex>/`.
  - It runs `go test -tags compat -count=1 ./test/compat/...`.
  - It repeats the HTTP layer with `checksums: when_supported` (C3).
  - It runs `CP6` (ADR 0011 §3) only when `RUMBU_COMPAT_AWS_VERSIONED_BUCKET` is set; otherwise the case records `not run`.
  - Finally it greps the reports for each credential value without printing it, and fails if any value is found.
- [ ] **Step 3: Run it** (needs the owner's go-ahead). Merge the reports from Task 13 (garage, seaweedfs) with aws and r2: `go run ./test/compat/matrix -in test/compat/out -out docs/compat`.
- [ ] **Step 4: Triage the results.**
  - r2 listing anomalies are recorded and match the documented deviation.
  - Any failing non-observation case on aws: stop and report it to the owner before continuing.
- [ ] **Step 5: Fill in the results.**
  - ADR 0014 open question 1 (from `LC-BADTOKEN`), with the `ErrInvalidToken` mapping adjusted if needed (plus a test).
  - ADR 0011 §1 (`CPUT-OBS`) and §2 (`CP-ATTRS`).
  - The U6 row in the threat model.
  - ADR 0015, if `when_supported` passed on a provider (no preset change without the owner).
- [ ] **Step 6: Stage.** Controller commit: `test(compat): record the first weekly real-provider run (aws, r2) and the compat matrix`.

> **Usage checkpoint E.** Stop. Ask the owner to check `/usage` before the final review.

### Task 17 (controller): phase close, final review and PR

- [ ] **Step 1: Run every check.**
  - `make test`, `make lint`, `make vuln`, `go test ./api/...` and the Redocly lint.
  - The local compat run (Task 13).
  - goreleaser `check` (v2.20.6, reinstalled with `GOBIN=<scratchpad> go install`).
  - gitleaks 8.30.1 on the full history (reinstalled the same way).
- [ ] **Step 2: Final review.** One whole-branch Sonnet review against this plan and the spec list, with an eye for:
  - operator-facing logging on every new 5xx path;
  - config validation messages;
  - leaks of raw keys, prefixes or cursors;
  - unchecked goroutines.
  Then one fix wave, resuming the implementer.
- [ ] **Step 3: Push.** Update the delivery-plan status line. Push `phase-2` (each fetch and push needs the owner's approval through the credential helper).
- [ ] **Step 4: Hand over the PR.** Give the owner the compare URL `https://github.com/oluwatobiiloba/rumbu/compare/main...phase-2` and a PR body at `/private/tmp/claude-501/s/083440462805/scratchpad/pr-phase-2.md`. The body ends with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
- [ ] **Step 5: List the owner's to-dos.**
  - Merge the PR once CI is green, including `compat`, `gate` with `bench-compare` and `quickstart`.
  - Tag `v0.1.0-alpha.2`.
  - Decide on the next weekly run's date.

## Order and dependencies

```
T0 → T1 → T2 → T3 →(A)→ T4 → T5 → T6 → T7 →(B)→ T8 → T9 → T10 → T11 →(C)→ T12 → T13 → T14 →(D)→ T15 → T16 →(E)→ T17
```

Letters in brackets are usage checkpoints.
- Docker (OrbStack) is needed in Tasks 4, 12 (one probe run), 13, 14 and 17.
- Real-provider credentials are used only in Task 16, and only with the owner present.
- Tasks 5 and 6 depend only on Tasks 1 and 2, so a fix round in one does not block the other. Task 7 also needs Task 6's `access.WriteRequest` fields.

## Verification (exit gate)

Phase 2 is done when these hold in CI on the PR, not by inspection:
1. The `compat` job is green on Garage and SeaweedFS: conformance, listing, copy, HTTP-layer and S4/S5 cases, with observations recorded. Its `compat-reports` artifact holds one JSON per target.
2. `docs/compat/matrix.md` and `docs/compat/history/` record the first weekly real-provider run on AWS and R2 (R81).
3. `TestRoutesMatchSpec` passes with exactly 13 operations not yet implemented: every alpha.2 operation, `createObject` included (R80), is registered and contract-validated.
4. The `gate` job passes the memory gate, the S5 cases and `bench-compare.json`, which shows no regression above 15% against alpha.1. The `quickstart` job passes with `PRESET` set.
5. `make lint`, `make vuln`, the spec lint, the generated-client check, `pinned` and `secrets` are green.
6. Threat model §12 maps every alpha.2 mitigation to a passing test named in this plan.
