# Phase 4: Direct transfers, signed URLs and intake (`0.1.0-beta.1`) Implementation Plan

> **For agentic workers:** implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A browser can upload and download private files with zero config, and nothing it sends can change visibility or class. The nine operations are already in `api/openapi.yaml`; this phase builds them:
- signed tokens (`internal/token`) on the signing key ring, with lifetime caps per class;
- `mintDownloadUrl` and `getSignedDownload`;
- `mintUploadToken` and `intakeUpload`;
- `presignGet`, `presignPut` and `completeUpload`;
- `createMultipart`, `getMultipartPartUrls` and `abortMultipart`;
- the orphan sweeper;
- the S1 tampering cases as compat tests on Garage, SeaweedFS, AWS, R2 and B2;
- the carried Phase 3 items.

**Architecture:**
- `token` mints and verifies. It knows claims, purposes, the key ring and the class caps. It does no I/O and knows nothing of HTTP.
- `backend.Backend` grows presigning, `ListParts` and `ListMultipartUploads`. Only `backend/s3` imports the AWS SDK.
- `transfer` gains the direct-upload steps: prepare, complete and abort. `access.Policy` stays the only place that decides visibility and class.
- `sniff` is a small pure package that says whether file bytes agree with a declared type. Intake and `complete` share it.
- `sweeper` walks open multipart uploads per store and aborts the old ones.
- `httpapi` adds the mints (API key) and the token routes (no API key) as separate route groups.

**Tech Stack:** Go 1.27 (toolchain go1.27.5), chi v5, AWS SDK for Go v2 (`service/s3` v1.117.1), `aidanwoods.dev/go-paseto` v1.6.0 (new direct dependency, R182), `golang.org/x/time/rate`, `pb33f/libopenapi-validator` (tests). CI runs Garage v2.6.0 and SeaweedFS 4.56.

**Spec (read before starting a task):**
- `docs/delivery-plan.md` (the Phase 4 row)
- ADRs `0001`, `0003`, `0010`, `0011` §1, §4 and §5, `0012`, `0013`, `0015` §8, `0016`, `0017`
- `docs/architecture/overview.md` §3 and §8
- `docs/security/threat-model.md`: every row marked `beta.1`, plus U3, U4, U11 and A19
- `docs/spikes/S1-presign-signed-headers.md` and `spikes/s1presign/main.go`
- `api/openapi.yaml` and `api/README.md`
- `docs/decisions/rulings.md`, including "Carried to Phase 4"

## Context

Phase 3 is merged (PR #11, `13f3059`) and tagged `v0.1.0-alpha.3`. In alpha.3 a private file can be read only with an API key, so a browser cannot fetch or send one. The signing key ring is already parsed from `RUMBU_SIGNING_KEYS` and used by nothing.

Owner rulings, approved with the phase plan on 2026-12-22:
- **R178.** The sweeper aborts multipart uploads only. A single presigned PUT that is never completed stays in the bucket, `private`, and the docs say so. There is no "pending" marker.
- **R179.** A presigned PUT is issued for new keys only. The mint refuses an existing key, and `If-None-Match: *` is signed where the store honours it.
- **R180.** Cross-origin browser access is opt-in: a list of origins for `/v1/u` and `/v1/d`, off by default. Direct uploads to the bucket get a CORS guide.
- **R181.** The sweeper's default age is 48 hours, above the 24-hour maximum token life.

Still open: the owner's B2 account, bucket and credentials (R157), needed before Task 10.

## Global Constraints

Everything in the earlier plans' Global Constraints still holds: `-race`, no `unsafe`, no `io.ReadAll` on bodies, `key.Key` in the backend interface, the problem format, the audit line format, streaming, route timeouts and body limits, and the memory gate at 128 MiB. Additions follow.

**Safety**
- **Import rules** (`internal/archtest`, extended):
  - `token` imports only `backend`, `key` and `aidanwoods.dev/go-paseto` besides the standard library, and no `net`, `net/http`, `os` or `log`;
  - only `token` imports `go-paseto`;
  - `sniff` imports nothing internal;
  - `sweeper` does not import `httpapi` or `config`.
- **`Key.Raw()` and `Prefix.Raw()`.** `.golangci.yml` allows both in `internal/token/`, because the claims need the bytes. `token` never logs, and its errors hold no claim.
- **Tokens and presigned URLs are secrets.** Neither appears in a log line, audit line, problem `detail`, metric label or error string. A download token is audited as the HMAC of the whole token, an upload token as its `jti` (ADR 0016 §3).
- **Claims are strict.** An unknown class, visibility or mode, a missing required claim, or `exp` not after `iat` is `token_invalid`. Nothing defaults.

**Check order, mints** (API key; the Phase 3 order, no backend call before step 10)

| Step | Code |
| --- | --- |
| 1–8 | As in Phase 3: authenticate, scope, store, body, key grammar, reserved prefix, credential prefix, parameters. `max_uses` and `max_downloads` are `400 requires_index`; `bound_meta` over 1 KB is `400 bound_meta_too_large` |
| 8a rules and class, config only | `403 scope_missing`, `409 visibility_above_ceiling`, `409 presign_not_allowed` (`presign_direct: false`, or a rule class that refuses it), `413`, `415` |
| 9 capability | `501 capability_not_supported` (`presign`) |
| 10 backend | presign PUT and multipart create: `409 object_exists`. Presign GET and download mint: `404 not_found`. Then the class refusals that need the stored object |

**Check order, token routes** (no API key)

1. Rate limit per client IP: `429`.
2. Token: malformed or wrong purpose `401 token_invalid`; unknown key ID `401 token_revoked`; failed decryption `401 token_invalid`; then expiry, `401 token_expired`.
3. Token mode against the route (an intake token on `/complete`, a direct token on the intake POST): `401 token_invalid`.
4. Rate limit per upload token, by `jti`: `429`.
5. Store still configured, key still valid and not reserved: `401 token_invalid`.
6. Current rules against the claims (class cap, `signed_url_max_ttl`, `max_bytes`, `types`): `401 token_invalid`, never trimmed.
7. Body and parameters, then the backend.

**Values**

| Item | Value |
| --- | --- |
| Class caps | `none` and `internal` 24 h, `pii` 15 min, `sensitive` 5 min; config can only lower them |
| Default lifetime when `ttl_seconds` is absent | 15 min, or the cap when lower |
| Lifetime granted | The lowest of the request, the class cap and the rules' `signed_url_max_ttl`, in whole seconds, at least 1 s |
| Longest token accepted or minted | 8,192 bytes |
| `bound_meta` | At most 1,024 bytes of valid UTF-8 |
| Mint, parts and `complete` bodies | At most 16 KiB JSON; parts and `complete` at most 1 MiB |
| Part URLs per request | At most 1,000 (the contract's `maxItems` drops from 10,000) |
| Part size | The smallest MiB multiple of at least 8 MiB that fits the size in 10,000 parts |
| Single presigned PUT | At most 5,368,709,120 bytes |
| Public multipart upload | At most 5,368,709,120 bytes, else `501 requires_index` (R186) |
| Sniffed bytes | The first 512 |
| Sweeper | Every hour, uploads older than 48 h; the age must be at least 25 h |

**New config names** (env form; the YAML path is the same name lowercased with `.`)

| Env name | Default | Notes |
| --- | --- | --- |
| `RUMBU_TOKENS__TTL_CAP__{NONE,INTERNAL}` | `24h` | A value above the default refuses startup |
| `RUMBU_TOKENS__TTL_CAP__PII` | `15m` | Same |
| `RUMBU_TOKENS__TTL_CAP__SENSITIVE` | `5m` | Same |
| `RUMBU_TOKENS__INTAKE_DEFAULT_TTL` | `15m` | Can only be lowered |
| `RUMBU_TOKENS__CORS_ORIGINS` | none | Exact origins (`https://app.example.com`) or `*`; a comma list in env, a sequence in YAML |
| `RUMBU_TOKENS__RATE_LIMIT__{PER_SECOND,BURST,CLIENTS}` | `50`, `100`, `10000` | Per client IP, on `/v1/u` and `/v1/d` |
| `RUMBU_TOKENS__UPLOAD_RATE_LIMIT__{PER_SECOND,BURST,TOKENS}` | `5`, `20`, `10000` | Per upload token |
| `RUMBU_SWEEPER__MAX_AGE` | `48h` | At least `25h` |
| `RUMBU_SWEEPER__INTERVAL` | `1h` | Above 0 |
| `RUMBU_STORES__<NAME>__SWEEP_MULTIPART` | `true` | `false` turns the sweeper off for a store |
| `RUMBU_STORES__<NAME>__CAPABILITIES__PRESIGN` | the preset's value | Generated from `backend.FlagNames()` |

**Presets.** `presign` (new flag): `true` for garage, seaweedfs, aws and r2 (S1); `false` for b2, gcs and custom. b2 changes only on Task 10's evidence.

**New problem code (R185):** `object_exists` | 409 | `Object already exists` | A direct upload was asked for a key that already holds an object. Appended to ADR 0017 §3 and the contract in Task 6.

**New audit event (R190):** `upload.abort`, written when a direct multipart upload is aborted by its token holder (actor `upload_token`) or by the sweeper (actor `system`, id `sweeper`). Added to ADR 0016 §4 in Task 8.

**Process (the owner's standing rules)**
- **Branch.** Work on `phase-4`.
- **Commits.** `git commit -s`, signed by the owner's SSH agent, Conventional Commits. If the signer refuses, keep the work staged, ask the owner and retry. Never bypass signing for a pushed commit.
- **Git network access.** Every fetch and push needs the owner's approval. Push only `phase-4`. The owner pushes a change to `.github/workflows/*`.
- **Containers.** OrbStack, with a throwaway `DOCKER_CONFIG`. Leave containers you did not start alone.
- **Credentials.** Never print, `cat` or echo them. Real-provider runs are the controller's alone.
- **Pinning.** Actions to a 40-hex SHA, images by `@sha256:`.
- **Decisions.** An ADR decision changes only with the owner. New rulings go into `docs/decisions/rulings.md`.
- **Usage budget.** Stop at each checkpoint so the owner can check `/usage`.

## Review Focus

The input classes most likely to hurt a user that no happy-path test reaches.

1. **`complete` meets an object the token did not upload.** On a store without conditional writes, another writer can replace the key between the mint and `complete`. Rumbu must not delete, publish or describe that object. The token carries the `rumbu-id` it stamped (`oid`); a stored object with another id is `422 upload_mismatch` and is left alone (R188). Tests: `TestCompleteForeignObjectUntouched`, `TestCompleteForeignObjectOnGarage` (compat).
2. **A rule tightened, or a class raised, after a token was minted.** Every use is checked against current rules, so the token is refused, not trimmed. Tests: `TestRedeemAfterClassRaised`, `TestRedeemAfterRuleTightened`, `TestCompleteAfterRuleTightened`.
3. **A `complete` that is repeated.** The first may have landed with its answer lost, so a repeat must succeed; a multipart upload is then already gone (`NoSuchUpload`). Tests: `TestCompleteTwice`, `TestCompleteMultipartAnswerLost`. A repeat also re-applies `vis`, so it can publish again a file that was set `private` after the first `complete` (U11, open).
4. **Bytes that disagree with the declared type.** HTML named `image/png`, a DOCX that sniffs as a ZIP, an SVG that sniffs as XML, an empty file, a text file with no signature. Real files must not be refused, and scripts must not pass as images. Tests: `TestAgrees` (Task 4).
5. **A token string that is almost right.** Another purpose, another store's key ring, a truncated or padded string, a non-canonical base64 tail, a removed key. No answer may differ in a way that helps a forger. Tests: `TestVerifyRefuses`, `FuzzVerify` (Task 2), `TestTokenErrorsHTTP` (Task 3).

## Calls made in this plan (open to the owner's veto)

| Ruling | Call |
| --- | --- |
| R182 | **PASETO library.** `aidanwoods.dev/go-paseto` v1.6.0; the v2 path has only alpha releases. Rumbu uses the parser without its expiry rule and checks `exp` itself after decryption, so a forged token never learns about expiry. |
| R183 | **Key IDs follow ADR 0012** in both rings: 1 to 32 characters of `[A-Za-z0-9_-]`. The code followed R55, which allowed dots and 64 characters; that part of R55 is superseded. A ring that uses either now refuses startup, and the upgrade note says so. |
| R184 | **Two more upload claims**, `size` (declared) and `oid` (the `rumbu-id` Rumbu stamps), because `complete` cannot do its checks without them. Rate limits count by `jti`, never by the token string. |
| R185 | **An existing key is `409 object_exists`** at mint, a new code. `write_conflict` means a race was lost and nothing was stored, which is a different fact. Multipart create follows the same new-keys-only rule in beta.1; allowing overwrite later would only relax a refusal. |
| R186 | **A public multipart upload over 5,368,709,120 bytes** is `501 requires_index` at mint, because `complete` could not copy the object to flip it. |
| R187 | **One capability flag, `presign`,** covers PUT, GET and part URLs. `rumbu probe` checks it with a round trip and a tampered PUT. |
| R188 | **`complete` deletes only its own object.** ADR 0011 §5 deletes on a mismatch; that holds only while the stored `rumbu-id` equals the token's `oid`. |
| R189 | **`mintDownloadUrl` returns a path,** `/v1/d/{token}`, not an absolute URL. Building one would mean trusting the `Host` header. |
| R190 | **Audit event `upload.abort`,** above. |
| R191 | **Sniffing.** A type agrees when the bytes match it, when the sniffer's answer is a container or superset of it (ZIP for OOXML, ODF and EPUB; XML for SVG and `+xml`; plain text for text formats), or when the sniffer has no answer and the declared type is not one it always recognises. Anything else is `415`. |
| R192 | **CORS** covers only `/v1/u/*` and `/v1/d/*`, sends no credentials header, and answers `OPTIONS` only when origins are configured. Otherwise `OPTIONS` stays the fixed `404`. |
| R193 | **Redemption judges the object it sends,** not only the HEAD. This replaces Task 3's "GET conditioned on the HEAD's ETag": raising a class can leave the ETag unchanged. |
| R194 | **Signed downloads are inline** only for class `none` and a raster image, and only when asked. A response with no stored name says `filename="download"`. |
| R195 | **`signed_url_max_ttl` below 1 s** refuses startup. |
| R196 | **Sniffing in practice.** `application/octet-stream` claims nothing; letters-only signatures do not count in a text file; HTML sent as `text/plain` is refused; only the media type and `charset` are stored. |
| R197 | **Mint limits wider than the rules are refused,** and a file the token refuses is `policy.deny` by `intake_token`. |
| R198 | **`object.created` is a log line from `httpapi`** until v0.4, when `internal/events` arrives. |
| R199 | **A presigned GET is for class `none` only,** because the store answers it and Rumbu could not audit a read of `internal`. |
| R200 | **A direct token carries its mint's limits,** and a stricter rule at `complete` refuses the token without deleting the file. |
| R201 | **`complete` publishes with a conditional copy** of the object it checked; a public presigned PUT needs that capability at mint. |
| R202 | **One lifetime for the URL and its token,** capped by the class the object has while it is private. |
| R203 | **Multipart uploads are cut in one fixed way.** A wrong part list is `400` and keeps the upload; parts of a wrong size are `422` and abort it. |
| R204 | **A multipart `complete` looks at the key first** and never joins over another writer's object it can see. |
| R205 | **A part URL needs all the rules of a mint;** an abort needs only the token. |
| R206 | **The sweeper announces itself,** skips uploads without a date, gives up on a store after 5 failed aborts in a row, and audits every abort. |
| R207 | **The browser test pins a Chrome build,** not an image, and runs Rumbu on its in-memory store. |

---

## Part A: tokens and downloads

### Task 1: Branch, records and the key ID rule

**Files:** create this plan; modify `docs/README.md`, `docs/delivery-plan.md`, `docs/decisions/rulings.md`, ADRs `0011` and `0012`, `docs/security/threat-model.md`, `internal/config/ring.go`, `internal/config/config_test.go`.

- [x] **Step 1:** Status lines for Phase 3 (merged, tagged) and Phase 4 (started). Rulings R178–R192.
- [x] **Step 2:** Amend ADR 0011 §5 (R178, R179, R188) and ADR 0012 §1, §2 and §4 (R182, R183, R184). Threat model: U3, B2-8, A19, and a new U11 for the repeated `complete`.
- [x] **Step 3:** `TestRing` first: accept `b_x-y` and a 32-character ID; refuse `b.2` and a 33-character ID, in both rings. It fails, then tighten `kidRE`.
- [x] **Step 4:** Commit `docs: start phase 4 with the plan and rulings R178-R192`, then `fix(config): hold key IDs to ADR 0012`.

### Task 2: `internal/token` and its config

**Files:** create `internal/token/{token,claims,caps}.go` and tests; modify `go.mod`, `internal/config/{config,fields}.go`, `internal/archtest/arch_test.go`, `.golangci.yml`, ADR 0015 §8.

**Interfaces (produces):**
- `type Key struct{ ID string; Secret []byte }`; `func NewRing(keys []Key, now func() time.Time) (*Ring, error)`.
- `type Download struct{ Store string; Key key.Key; Class backend.Class; Inline bool; Issued, Expires time.Time }`.
- `type Upload struct{ ID, Store string; Mode Mode; Prefix key.Prefix; Key key.Key; Class backend.Class; Visibility backend.Visibility; MaxBytes, Size int64; SizeSet bool; Types []string; BoundMeta, UploadID, ObjectID string; Issued, Expires time.Time }`, with `Mode` one of `Intake` and `Direct`, and `SizeSet` saying whether a size was declared.
- `(*Ring).MintDownload(d Download, ttl time.Duration) (token string, expires time.Time, err error)`, `MintUpload`, `VerifyDownload(string) (Download, error)`, `VerifyUpload`. Minting sets `Issued` and `Expires`.
- `ErrInvalid`, `ErrExpired`, `ErrRevoked`, `ErrTooLong`, `ErrTooShort`.
- `type Caps struct{ None, Internal, PII, Sensitive time.Duration }`; `func DefaultCaps() Caps`; `func (c Caps) For(backend.Class) time.Duration`, where an unset or unknown class gets the `sensitive` cap; `func (c Caps) Grant(cls backend.Class, seconds int64, def, ruleMax time.Duration) (time.Duration, error)`; `func (c Caps) Allows(cls backend.Class, lifetime, ruleMax time.Duration) bool`.

- [x] **Step 1: Failing tests**
  - `TestRoundTrip` for a download, an intake and a direct token, every field compared.
  - `TestVerifyRefuses`: wrong purpose, truncated, one flipped character in each section, empty, over 8,192 bytes, no footer, a public-purpose token (`v4.public`), an unknown class, visibility or mode, a missing claim, `exp` equal to `iat`: all `ErrInvalid`. A removed key: `ErrRevoked`. An expired token with a valid signature: `ErrExpired`; the same token with a forged body: `ErrInvalid`.
  - `TestRotation`: the first key signs, a second still verifies, removing it gives `ErrRevoked`.
  - `TestGrant`: request below, at and above the cap; a lower `signed_url_max_ttl`; a sub-second result refused.
  - `TestErrorsHoldNoClaims` and `FuzzVerify` (never panics; any accepted input round-trips).
  - Config: each cap accepted below and refused above its default; `INTAKE_DEFAULT_TTL` refused above 15 min.
- [x] **Step 2: Implement.** The footer is the key ID. The implicit assertions are `rumbu/download/v1` and `rumbu/upload/v1`.
- [x] **Step 3:** Archtest and lint rules. `make lint test vuln`.
- [x] **Step 4:** Commit `feat(token): PASETO v4.local tokens with key rotation and class caps`.

**Checkpoint: the owner checks `/usage`.**

### Task 3: Signed downloads

**Files:** create `internal/httpapi/{mint,download,tokenroutes}.go` and tests; modify `server.go`, `problem.go`, `cmd/rumbu/serve.go`, `internal/config`, `internal/transfer`, `internal/access/serve.go`. (The string-keyed limiter moved to Task 4, its first user.)

- [x] **Step 1: Failing tests**
  - Mint: scope, prefix, reserved key, missing object `404`, `max_downloads`, `ttl_seconds` clamped by class and by rule, `inline` for a type Rumbu does not inline served as an attachment, `url.mint` audited.
  - Redeem: `200`, `206`, `416`; `private, no-store`, `nosniff` and `sandbox`; `TestRedeemAfterClassRaised`, `TestRedeemAfterRuleTightened`; a deleted object `404`; `url.redeem` audited with the token's HMAC; `auth.fail` for each token error.
  - `TestTokenErrorsHTTP`, `TestTokenNeverLogged` (the canary covers logs, audit, metrics and problem bodies), `429` with `Retry-After`.
  - CORS: off gives `404` on `OPTIONS` and no headers; on gives them for a listed origin only, with `Vary: Origin`.
- [x] **Step 2: Implement.** HEAD, checks, a GET, then the same checks on the GET's own metadata (R193), so a change in between is never served under the old decision.
- [x] **Step 3:** Commit `feat(httpapi): signed download URLs`. The compat case `HTTP-SIGNED-GET` is written and has not run yet.

## Part B: uploads

### Task 4: Intake

**Files:** create `internal/httpapi/intake.go`, `internal/sniff/`; modify `internal/ratelimit` (a string-keyed limiter beside the address one), `internal/config` (`UPLOAD_RATE_LIMIT`), `internal/transfer/upload.go` (a SHA-256 of the body and a hook on its first bytes), `server.go`, `create.go` (the body handling is shared).

- [x] **Step 1: Failing tests**
  - `TestAgrees` (R191): the table in Review Focus 4.
  - Mint: prefix rules, class below the prefix's class `409`, `max_bytes` and `types` outside the rules refused, `max_uses`, `bound_meta` at 1,024 and 1,025 bytes.
  - Upload: raw and form bodies; the client's filename, visibility and class ignored; a generated key and `rumbu-key: generated`; the receipt has exactly four members; a type mismatch `415` and an oversize body `413`, each storing nothing; a client that leaves aborts its parts; per-IP and per-token `429`; `intake.upload` audited with the `jti`; the `object.created` log line has `intake: true` and `bound_meta`, and no raw key.
  - `TestReceiptGrantsNothing`: the intake token is refused on every other route.
- [x] **Step 2: Implement** on the existing bounded-memory upload path.
- [x] **Step 3:** Commit `feat(httpapi): write-only intake uploads`. The memory gate and the compat case `HTTP-INTAKE` need containers and have not run yet.

**Checkpoint.**

### Task 5: Presigning in the backend

**Files:** modify `internal/backend/{backend,caps,instrument}.go`, `backendtest/suite.go`, `memfake`, `s3`; `cmd/rumbu` (`probe`); ADR 0015 §8.

**Interfaces (produces):**
- `PresignGet(ctx, k, PresignGetOptions) (PresignedRequest, error)`, `PresignPut(ctx, k, PutOptions, ttl)`, `PresignPart(ctx, k, uploadID, n, ttl)`, with `type PresignedRequest struct{ URL, Method string; Headers map[string]string }`.
- `ListParts(ctx, k, uploadID, ListPartsOptions) (PartPage, error)`, `ListMultipartUploads(ctx, ListUploadsOptions) (UploadPage, error)` and the helper `backend.AllParts`. Both listings are paged in the interface, so the suite can test paging on a real store without 1,000 parts.
- `backend.ErrNoSuchUpload`: the upload was completed, aborted or never existed. It is not `ErrNotFound`, which would turn a failed proxy PUT into a `404`.
- `Capabilities.Presign`.

- [x] **Step 1: Failing conformance cases:** a presigned PUT stores the signed metadata; a changed, added or removed signed header is refused; `If-None-Match: *` refuses a second PUT where `conditional_put` is true; a presigned GET sets the signed response headers; parts list in order across pages.
- [x] **Step 2: Implement** the S3 driver and the fake. The fake serves its presigned URLs over `httptest`, so handler tests run the real browser flow.
- [x] **Step 3:** `rumbu probe` checks `presign`. The new `BE-*` cases run on Garage and SeaweedFS with the compat suite, which needs containers and has not run yet.
- [x] **Step 4:** Commit `feat(backend): presigned requests and multipart listing`.

### Task 6: Presigned GET, PUT and `complete`

**Files:** create `internal/transfer/direct.go`, `internal/httpapi/{presign,complete}.go`; modify ADR 0017 §3, `api/openapi.yaml`, `internal/access` (`CheckPresign`).

- [x] **Step 1: Failing tests**
  - Refusals: GET for `pii` (explicit and derived), `sensitive` and, by R199, `internal`; PUT for `sensitive`; `presign_direct: false`; no `presign` capability; an existing key `409 object_exists`; public `pii`.
  - `Content-Type` is always signed, as `application/octet-stream` when none was given.
  - `complete`: size over `max_bytes` `413`, another size `422`, a bad type `415`, each deleting only its own object; `TestCompleteForeignObjectUntouched`; `vis` applied last; a visibility that became illegal keeps the object `private` with the matching `409`; `TestCompleteTwice`; `object.write` audited and `object.created` logged once per call that finishes.
- [x] **Step 2: Implement.** The mint resolves `vis` with `Policy.DecideWrite`, so a direct upload and a proxy PUT decide alike. `complete` publishes only the object it checked (R201).
- [x] **Step 3:** Commit `feat(httpapi): presigned GET and PUT with a validating complete`. The compat case `HTTP-DIRECT` (which covers the foreign object on Garage) needs containers and has not run yet.

### Task 7: Presigned multipart

- [x] **Step 1: Failing tests:** part size at 1 byte, at 80,000 MiB and at the 5 TiB limit; a public upload over 5 GB; part numbers outside the plan `400`; `complete` sums `ListParts` before completing; a missing or wrong part ETag; `TestCompleteMultipartAnswerLost`; abort by the holder, then `404` on a repeat; every step refused after its token expires.
- [x] **Step 2: Implement.** Size and part checks run before `CompleteMultipart`, so a bad upload is aborted and never becomes an object.
- [x] **Step 3:** Commit `feat(httpapi): presigned multipart uploads`. The compat case `HTTP-MULTIPART` needs containers and has not run yet.

**Checkpoint.**

## Part C: operations and proof

### Task 8: The sweeper

- [x] **Step 1: Failing tests** with a fake clock: an upload of 47 h stays and one of 49 h goes; a store with `SWEEP_MULTIPART=false` is never listed; a listing or abort failure is logged and the sweep goes on; `NoSuchUpload` counts as done; shutdown stops it; `upload.abort` is audited with `key_hmac`.
- [x] **Step 2: Implement.** Every replica sweeps; a double abort is harmless. A listed name that is not a valid key is skipped and counted.
- [x] **Step 3:** The deployment guide warns that the sweeper aborts **any** tool's multipart uploads in the bucket once they pass the age, since the listing does not say who started them, and says how to turn it off. Commit `feat(sweeper): abort old multipart uploads`.

### Task 9: Browser test and large upload

- [x] **Step 1:** `test/browser/run.sh` and `cmd/rumbu/browser_test.go`: a page on another origin uploads through intake, downloads through a signed URL, and confirms the receipt opens nothing. Pinned browser build (R207). The CI job is written and has not run yet.
- [ ] **Step 2:** (written; not yet run on a real store) A 6 GB multipart upload through part URLs, opt-in by environment variable, on Garage and in the real-provider run.
- [ ] **Step 3:** (written; not yet run on a real store) A disconnect during a proxied and an intake upload leaves no open multipart upload.

### Task 10: Provider proof (needs the owner's B2 access)

- [ ] **Step 1:** S1's T1 to T12 as compat tests through the real driver, plus `TestCompleteForeignObjectOnGarage`.
- [ ] **Step 2:** Run on Garage and SeaweedFS in CI, and on AWS, R2 and B2 by the controller. Record the matrix.
- [ ] **Step 3:** A provider that fails T1, T2, T3, T4, T6 or T7 keeps `presign: false`. Set b2's flags from its evidence.

### Task 11: Close out

- [x] **Step 1:** (R208) Triage "Carried to Phase 4": fix correctness items, re-defer cosmetic ones with a reason.
- [x] **Step 2:** Threat model (a beta.1 section, U3 and U4 closed or restated, U11), deployment guide, quickstart, uploads and downloads, the bucket CORS guide, `docs/upgrade/0.1.0-beta.1.md`.
- [ ] **Step 3:** (`make check`'s parts and the browser test pass locally; the rest needs the storage machine or CI) `make check`, the compat suite, the memory gate, the quickstart, the browser test.
- [ ] **Step 4:** Whole-branch review, then the PR. The owner merges and tags `v0.1.0-beta.1`.

## Exit gate

- Tampered presigned PUTs cannot change visibility or class on any real provider, or that preset has `presign: false`.
- A real browser uploads through intake and downloads through a signed URL, and the receipt grants no read access.
- Removing a signing key kills its links, a 6 GB multipart upload completes, and a disconnect leaves no orphaned parts.
- CI is green, including the 128 MiB memory gate.

**Not in this phase:** `max_uses`, `max_downloads`, webhooks, tus uploads, rate limits on the API-key routes.
