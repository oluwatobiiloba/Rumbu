# Phase 1: Walking Skeleton (`0.1.0-alpha.1`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Take Rumbu from a version stub to a released walking skeleton. That means one S3 store configured from env, API keys with scopes and prefix limits, proxied PUT, GET, HEAD and DELETE with bounded memory, problem responses, operator routes, JSON logs and audit lines, graceful shutdown, and a release pipeline. The Phase 1 exit gate passes in CI.

**Architecture:**
- One Go module.
- `httpapi` (chi) authenticates the request, checks scope, store, key and prefix in a fixed order, then calls `transfer`.
- `transfer` owns streaming: Rumbu's own multipart under a global part-buffer budget, plus Range and conditional handling.
- `transfer` talks to a `backend.Backend` that takes only `key.Key`. Drivers are S3 (AWS SDK v2) and an in-memory fake; both pass one conformance suite.
- Access state lives in `rumbu-*` object metadata and is read fail-closed. A small `access` seed decides writes and serving headers; the full rule engine arrives in alpha.3.

**Tech Stack:**
- Go 1.27 (toolchain go1.27.4), `CGO_ENABLED=0`.
- chi v5; AWS SDK for Go v2 (`service/s3` v1.117.1, already in `go.mod`); `prometheus/client_golang`; `google/uuid` (UUIDv7); `golang.org/x/text/unicode/norm`; `golang.org/x/sync/semaphore`; `pb33f/libopenapi` and `pb33f/libopenapi-validator` (tests only).
- golangci-lint v2.15.0; govulncheck.
- Garage v2.6.0 and SeaweedFS 4.56 (already pinned in `test/backends/compose.yaml`).
- goreleaser v2; distroless static, non-root; GHCR.

**Spec (executors read all of these):**
- `docs/handover/2026-12-11-phase-1-commencement.md`
- `docs/delivery-plan.md` (Phase 1 row, Tracks)
- `docs/architecture/overview.md` §2, §3.1–3.2, §6–8
- ADRs `0005`, `0007`, `0008`, `0009`, `0011` (§1, §6), `0013`, `0015`, `0016`, `0017`
- `docs/security/threat-model.md` (alpha.1 rows)
- `api/openapi.yaml` (operations `putObject`, `getObject`, `headObject`, `deleteObject`, `getHealth`, `getReady`, `getVersion`, `getMetrics`) and `api/README.md`
- `docs/decisions/rulings.md` ("Carried forward from Phase 0", Phase 1 rows)

## Context

Phase 0 merged on 2026-12-11 (`94ee081`). It left the design in ADRs 0001 and 0003–0017, the v0.1 contract, threat model v1 and spike reports S1–S6. The code is still a `version` stub.

Phase 1 builds the thinnest path that works end to end and ships it as `0.1.0-alpha.1`. Every later phase adds to this skeleton. The exit gate proves three things in CI:
- the quickstart `docker run` against Garage passes;
- 1 GiB is proxied under a 128 MiB container limit with a 64 MiB part-buffer budget;
- the image is multi-arch, non-root and 30 MB or less.

Owner rulings made while planning (2026-12-11):
- **R41.** Append `invalid_request` (400, title "Invalid request") to the ADR 0017 catalogue and the OpenAPI enum. It covers a malformed header, parameter or body that no more specific code covers. Phase 1 uses it for bad `Rumbu-Visibility` and `Rumbu-Classification` values and for a malformed or cut-off upload body.
- **R42.** In alpha.1, PUT handles the access headers as a private-only subset:
  - `Rumbu-Visibility` absent or `private` stores the object private.
  - `public` is `409 visibility_above_ceiling`, because alpha.1 has no rules, so its ceiling is private.
  - A valid `Rumbu-Classification` is stamped as explicit and can only be raised (`409 class_cannot_be_lowered`).

## Global Constraints

**Toolchain and safety**
- Module `github.com/oluwatobiiloba/rumbu`. `go 1.27`, `toolchain go1.27.4`. `CGO_ENABLED=0` for every build.
- No `unsafe` (depguard). Every test run uses `-race` (`make test`).
- No `io.ReadAll` on request or backend bodies (forbidigo, existing rule). Small JSON bodies go through `http.MaxBytesReader`; alpha.1 has none.
- Every `backend.Backend` method takes `key.Key`, never `string`.
  - `Key.Raw()` may be called only in `internal/key`, `internal/backend/...` and `internal/httpapi/render.go` (forbidigo with an exclusion rule).
- `exhaustive` covers every `switch` over `backend.Visibility` and `backend.Class`.

**Wire formats (permanent; copied from the ADRs)**
- Problems (ADR 0017 §2):
  - `Content-Type: application/problem+json` and `Cache-Control: no-store`.
  - Members, in this order: `type` (`urn:rumbu:problem:<code>`), `title` (fixed per code), `status`, `code`, `detail`, `request_id`.
  - `instance` is never sent.
  - `request_id` is a UUIDv7 that Rumbu generates; it is never taken from the client.
  - `Retry-After: 1` accompanies `budget_exhausted`.
- `detail` never contains a raw key, filename, query string, token or secret. A key appears only as `hmac:<first 32 hex of HMAC-SHA256(RUMBU_LOG_HMAC_KEY, store + ":" + key)>`.
- Check order on `/v1` routes:
  1. authenticate (`401 unauthenticated`)
  2. scope (`403 scope_missing`)
  3. store exists (`404 not_found`)
  4. key grammar (`400 invalid_key`)
  5. reserved prefix (`403 reserved_prefix`)
  6. credential prefix (`403 prefix_not_allowed`)
  7. request headers (`400 invalid_request`)
  8. backend.

  No backend call happens before step 8.
- Every `401` has the same body apart from `request_id`: `detail` is `"A valid API key is required."`, and the response carries `WWW-Authenticate: Bearer`.
- API key (ADR 0015 §4):
  - Shown once as `rmb_<id>_<secret>`. `id` is 12 characters and `secret` 52, both lowercase base32 (`a-z2-7`) with no padding, 69 characters in total. The secret is 32 bytes from `crypto/rand`.
  - Stored as `<id>:sha256:<lowercase hex of SHA-256 of the 52-char secret string>`.
- Metadata (ADR 0009):
  - Names: `rumbu-visibility`, `rumbu-classification`, `rumbu-key`, `rumbu-id`, `rumbu-v`. Names match case-insensitively on read; values match exactly.
  - A PUT stamps `rumbu-visibility=private`, a fresh `rumbu-id` (UUIDv7, lowercase), `rumbu-v=1`, and `rumbu-classification` only for an explicit class.
  - Client `x-amz-meta-*` headers are never forwarded.
- Audit line (ADR 0016):
  - Bare JSON on stdout, fields in this order: `v, ts, event, outcome, reason, actor, store, object_id, key_hmac, class, visibility, request_id, replica, client_ip`.
  - `ts` is RFC 3339 UTC with exactly nine fractional digits.
  - Application log lines never carry a top-level `event` field.

**Streaming (ADR 0013)**
- Part size:
  - unknown length: 8 MiB;
  - known length: `ceil(size/10000)` rounded up to a whole MiB, clamped to 8–16 MiB;
  - a known length over 10,000 × 16 MiB is `413 payload_too_large` before any backend call.
- At most 2 parts in flight per upload. Global budget 64 MiB. At most 16 concurrent part-uploading requests.
- A full budget or cap waits at most 1 s, then answers `503 budget_exhausted` with `Retry-After: 1`. Acquire happens late, after the first bytes of the part arrive.
- Per-part read deadline: 60 s, then `408 client_timeout`.
- Any read error other than `io.EOF` aborts the multipart upload. Abort runs on `context.Background()` with a 30 s deadline.
- An upload that ends inside the first part buffer uses one `PutObject`.

**Config env names (permanent once v0.1 ships)**

| Env name | Default |
| --- | --- |
| `RUMBU_DEV` | `false`. Only `true` or `false` are accepted. |
| `RUMBU_LOG_HMAC_KEY` | none |
| `RUMBU_SIGNING_KEYS` | none |
| `RUMBU_CURSOR_KEY` | none |
| `RUMBU_SERVER__ADDR` | `:8080` |
| `RUMBU_SERVER__ALLOW_PLAIN_HTTP` | `false` |
| `RUMBU_SERVER__DRAIN_DELAY` | `0s` |
| `RUMBU_SERVER__SHUTDOWN_TIMEOUT` | `20s` |
| `RUMBU_LOG__LEVEL` | `info` |
| `RUMBU_AUDIT__REPLICA` | host name |
| `RUMBU_AUDIT__RAW_IP` | `false` |
| `RUMBU_TRANSFER__BUFFER_BUDGET_MIB` | `64` |
| `RUMBU_TRANSFER__MAX_CONCURRENT_UPLOADS` | `16` |
| `RUMBU_TRANSFER__PART_READ_TIMEOUT` | `60s` |
| `RUMBU_STORES__<NAME>__{ENDPOINT,REGION,BUCKET,PATH_STYLE,ACCESS_KEY_ID,SECRET_ACCESS_KEY}` | none |
| `RUMBU_API_KEYS__<NAME>__{HASH,SCOPES,PREFIXES}` | none |

- Each secret also accepts a `_FILE` form: the three top-level secrets, `ACCESS_KEY_ID` and `SECRET_ACCESS_KEY`.
- `<NAME>` follows the store-name grammar `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, at most 63 characters, mapped to env by uppercasing and turning `-` into `_`.

**Process (owner's standing rules)**
- Work on branch `phase-1`.
- Implementers (Sonnet) stage only; the controller commits with `git commit -s` (signed by the owner's agent), using Conventional Commits and a `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` trailer.
- If the signer refuses, keep the work staged, ask the owner and retry. Never bypass signing.
- Push only `phase-1`. `main` changes only through the owner's PR merge.
- Docker runs on OrbStack with a throwaway `DOCKER_CONFIG` in the session scratchpad. Never modify `~/.docker`.
- Never print, `cat` or echo provider credentials, access keys or secrets. `test/backends/.env.backends` is git-ignored and is sourced, never displayed.
- Every new GitHub Action is pinned to a 40-hex SHA found with `git ls-remote` (R16). Every new image is pinned by `@sha256:`.
- A decision in an ADR changes only with the owner. New decisions go into `docs/decisions/rulings.md`.

## Review Focus

These are the five input classes most likely to hurt a user that no single task's happy-path tests reach. Each has its test pinned in the named task.

1. **Raw keys leaking through error strings.**
   - What can happen: the AWS SDK's `*url.Error` and smithy errors can embed the request URL, which holds the bucket and the raw key. Logging `err` would print the key.
   - What a user expects: no raw key in any log line, audit line, problem body or metric.
   - Tests: `TestErrorStringRedactsURL` in Task 6, and the canary test `TestCanaryNeverEscapes` in Task 10.
2. **Uploads that stall, drop or get cancelled mid-body.**
   - What a user expects: nothing is left behind. That means no open multipart upload, no part-buffer weight still held and no partial object, including when the stall happens during shutdown.
   - Tests:
     - Task 7: `TestTrickleClientTimesOut`, `TestBrokenBodyAborts` and `TestCancelWhileWaitingReleasesNothing`.
     - Task 10: `TestSlowClient408` over a real socket.
     - Task 11: `TestShutdownAbortsInFlightUpload`.
3. **Keys that are valid but awkward on the wire.**
   - The cases: `a%2Fb` versus `a%252Fb`, `%2E` segments, `a//b`, a leading `/`, a trailing `/` on GET versus HEAD, 1,024-byte multibyte keys, and NFD versus NFC.
   - What a user expects: each key reaches exactly one object or an exact 400, and never a redirect.
   - Tests: `TestRawWire` in Task 10, which sends raw request lines over a socket, and `TestS4BKeyRoundTrip` in Task 6.
4. **Overwriting an object whose class is explicit, malformed or from a newer schema.**
   - What a user expects: a PUT never lowers the class.
   - Test: `TestPutKeepsExistingExplicitClass` in Task 7, covering explicit `pii`, a malformed class that reads as `sensitive`, and `rumbu-v: 2`, which also reads as `sensitive`.
5. **SIGTERM during traffic.**
   - What a user expects: `/ready` turns to 503 `draining` at once, in-flight requests finish within `shutdown_timeout` or are aborted cleanly, and the process exits 0.
   - Test: `TestServeDrainsOnCancel` in Task 11.

## Calls made in this plan (open to the owner's veto)

| # | Call | Why |
| --- | --- | --- |
| C1 | Config is loaded by a hand-written, table-driven loader, not koanf v2 | Strict unknown keys, strict scalars, `_FILE` and typed secrets are all custom. koanf would only hold the map. alpha.2 flattens YAML into the same path→value map |
| C2 | API keys are named config entries (`RUMBU_API_KEYS__<NAME>__HASH/SCOPES/PREFIXES`). `HASH` holds the ADR's stored form verbatim. `PREFIXES` is required, and `*` means the whole store. `rumbu apikey new` prints `API_KEY=…` and `API_KEY_HASH=…` | ADR 0015 §4 says a config with "two entries of the same id refuses startup", which implies entries are not keyed by id. A required `PREFIXES` fails closed |
| C3 | alpha.1 accepts exactly one store and refuses more ("multiple stores arrive in alpha.2") | Store scoping on API keys is a Phase 2 item (rulings carry-forward) |
| C4 | Contract checking uses `libopenapi-validator` in tests only. A helper replaces the greedy key with one segment before validation and also checks problem headers. A route drift test maps every chi route to a spec operation; unimplemented operations sit in an explicit list | The plan named libopenapi-validator; the key grammar cannot be expressed in the schema anyway |
| C5 | Authenticated GET passes `If-Match`, `If-None-Match`, `If-Modified-Since` and `If-Unmodified-Since` to the backend (as the spec says).<br>Range is normalised locally: malformed or multi-range is ignored (full 200), and `bytes=-0` is a local 416.<br>`If-Range` is evaluated locally: a mismatch refetches the full object | The S3 API has no `If-Range`. Malformed and multi-range handling differ per provider (S2 C8, C9); RFC 9110 allows ignoring them |
| C6 | Object responses always send `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`. `Content-Disposition` is `attachment` unless the effective class is `none` and the type is PNG, JPEG, WebP or GIF | v0.1 download-XSS blocker. Every object alpha.1 writes is private, which derives `pii` |
| C7 | PUT HEADs the existing key first (class carry, ADR 0011 §1). The S3 driver HEADs after a write to return `LastModified`. DELETE HEADs first to fill audit `object_id` and `class` | Correct class handling from day one; the contract requires `last_modified` |
| C8 | Audit in alpha.1:<br>- `object.read` only for GET 200 or 206 when the class is not `none`, plus `outcome: error` on a 5xx.<br>- HEAD, 304, 412, 416 and 404 are not audited.<br>- `visibility_above_ceiling` and `class_cannot_be_lowered` are written as `policy.deny`.<br>- `auth.fail` carries the id when the key shape parsed | ADR 0016 §4–5; the Phase 3 carry item settles the 404 and 501 cases |
| C9 | An unknown route or a method the alpha does not serve is `404 not_found`, never 405 or a redirect | The catalogue has no 405 code; no path ever redirects (ADR 0007 §7) |
| C10 | Release:<br>- the existing multi-stage `Dockerfile` is built by `docker/build-push-action`; goreleaser builds binaries, checksums and the changelog;<br>- GHCR only;<br>- a pre-release gets only the full-version tag, while `X`, `X.Y` and `X.Y.Z` start at `v0.1.0`;<br>- provenance and SBOM stay in Phase 5 | One Dockerfile means the PR image check tests exactly what ships. Docker Hub waits for the name checks |
| C11 | "30 MB" means the sum of compressed layer sizes in each platform manifest, as a registry reports them, at most 30,000,000 bytes | Confirms the overview §4 proposal |
| C12 | `/ready` checks every 15 s with a 5 s timeout and up to 10% jitter. None of the three is configurable in alpha.1. The metric is `rumbu_store_degraded{store}` | ADR 0015 §5 left timeout, jitter and the metric name to Phase 1 |
| C13 | `RUMBU_LOG_HMAC_KEY` is standard base64 of at least 32 bytes. A ring entry is `kid:base64(32 bytes)` with `kid` matching `^[A-Za-z0-9._-]{1,64}$` | ADR 0015 §3 fixes the ring shape but not these details |
| C14 | CLI exit codes: 0 success, 1 runtime failure or refused config, 2 usage error | They become a stable surface at v1.0 |
| C15 | Peak memory is recorded two ways: from the container's cgroup `memory.peak`, and from an in-process gauge `rumbu_process_max_rss_bytes` (from `getrusage`) | Overview §7.8 and the ADR 0005 benchmark |
| C16 | The compat JSON report and published matrix start in alpha.2. Phase 1 compat cases carry their S5 or capability ID in the test name | Delivery Tracks; the Phase 2 gate needs the matrix |
| C17 | ADR 0007's generated-TypeScript-client run (S4-K9, K14) moves to the v0.5 SDK work. Its server half, raw `.` and `..` giving 400, is in Task 10 | No client ships before v0.5; the server behaviour is what alpha.1 can prove |

## File structure

```
cmd/rumbu/                main.go (dispatch), serve.go, healthcheck.go, apikey.go, *_test.go
internal/key/             key.go (Key, Parse, ParsePrefix), ref.go (Init, Sum, Ref), *_test.go, fuzz_test.go
internal/config/          config.go (types, Load), fields.go (field table), env.go (name mapping),
                          secret.go, ring.go, *_test.go
internal/auth/            apikey.go (Generate, ParseHeader, ParseStored), verifier.go (Verifier, Principal, Scope)
internal/obs/             log.go (LineWriter, NewLogger), metrics.go, rss_unix.go, rss_other.go
internal/audit/           record.go, logger.go
internal/backend/         backend.go (interface, types), errors.go, meta.go (enums, codec), instrument.go
internal/backend/backendtest/  suite.go (conformance suite, imported by tests only)
internal/backend/memfake/      memfake.go
internal/backend/s3/           s3.go, errors.go, *_test.go (httptest-based unit tests)
internal/access/          access.go (DecideWrite, Resolve, ServeHeaders): the alpha.1 seed of the alpha.3 package
internal/transfer/        budget.go, partsize.go, upload.go, rangehdr.go, conditions.go, read.go
internal/httpapi/         server.go (New, routes), problem.go, middleware.go, authn.go, objects.go,
                          render.go, operator.go, readiness.go, contract_test.go (helper), *_test.go
internal/archtest/        arch_test.go (import-boundary rules)
test/compat/              smoke_test.go (t.Cleanup), backend_test.go, unseekable_test.go (all //go:build compat)
test/gate/                run.sh, gate_test.go (//go:build gate)
test/bench/               main.go (//go:build bench)
test/quickstart/          run.sh
docs/quickstart.md, docs/deployment.md
scripts/image-check.sh
.goreleaser.yaml, .github/workflows/{ci,release,nightly}.yml
```

---

## Part A: foundations (pure packages)

### Task 0 (controller): branch and baseline

- [ ] **Step 1:** `git switch -c phase-1` from `main` at `94ee081` or later.
- [ ] **Step 2:** Copy this plan to `docs/superpowers/plans/2026-12-11-phase-1-walking-skeleton.md`.
- [ ] **Step 3:** Commit it with `docs/handover/2026-12-11-phase-1-commencement.md` and the R41/R42 rows added to `docs/decisions/rulings.md`. Commit message: `docs: add Phase 1 plan, handover note and rulings R41–R42`.
- [ ] **Step 4:** Run `make test` and `make lint`. Expected: both pass (baseline).

### Task 1: `internal/key`, the one key constructor

**Files:** Create `internal/key/key.go`, `ref.go`, `key_test.go`, `ref_test.go` and `fuzz_test.go`. Modify `go.mod` (promote `golang.org/x/text` to a direct dependency) and `Makefile` (add a `fuzz-short` target).

**Interfaces:**
- Produces:
  - `type Key struct{ s string }`
  - `func Parse(s string) (Key, error)`. It applies ADR 0008 rules 1–4. A trailing `/` is allowed here; the caller applies the per-operation rule.
  - `func (k Key) Raw() string`, `func (k Key) IsFolderMarker() bool` (ends with `/`) and `func (k Key) IsReserved() bool` (starts with `.rumbu/`).
  - `func HasPrefix(k Key, p string) bool`, a byte-prefix test on the raw key, so `auth` never calls `Raw()`.
  - `func ParsePrefix(s string) (string, error)`: the prefix form, where `""` and a trailing `/` are allowed.
  - `var ErrInvalid = errors.New("invalid key")`. Every error wraps it with a fixed reason and never contains the key.
  - `func Init(secret []byte)` (atomic, so later calls replace the secret for tests) and `func Sum(input string) string`. `Sum` returns `"hmac:"` plus 32 hex characters, or `"redacted"` before `Init`.
  - `type Ref struct{ Store string; Key Key }` with `HMAC() string`. `String`, `GoString`, `LogValue` and `MarshalJSON` all return the HMAC.
  - `Key`'s `String`, `GoString`, `LogValue` and `MarshalJSON` all return `"redacted"`.

- [ ] **Step 1: Write the failing tests.** `TestParse` is table-driven from ADR 0008's Consequences list.

```go
reject := []string{"", "\x00a", "a\x1fb", "a\x7fb", strings.Repeat("a", 1025), "a/./b", "a/..", ".", "..",
    "./a", "../a", "a/.", "café", "\xff"}
accept := []string{"a//b", "/a", "a%2Fb", strings.Repeat("a", 1024), strings.Repeat("é", 512), "café",
    ".rumbu/x", "a/", "...", ".a", "a..b", ".rumbu", "%2E"}
// for accept: k.Raw() == s byte for byte
```

Then add these tests:
- `TestIsReserved`: true for `.rumbu/x` and `.rumbu/`; false for `.rumbu`, `.rumbux/y` and `a/.rumbu/x`.
- `TestParsePrefix`: accepts `""`, `docs/` and `a//`; rejects `a/../` and `a\x00`.
- `TestRefRedaction`:
  - before `Init`, every form prints `redacted`;
  - after `Init([]byte("k"))`, `fmt.Sprintf` with `%v %s %q %+v %#v`, `slog` JSON and `json.Marshal` of a `Ref` all equal `Sum("docs:kyc/a.pdf")`, and none contains `kyc/a.pdf`;
  - `Sum` matches `^hmac:[0-9a-f]{32}$` and equals the first 32 hex characters of HMAC-SHA256 computed independently in the test.
- `FuzzParse`:
  - if `err == nil`: `k.Raw() == s`, and an independent oracle in the test (utf8, length, control bytes, dot segments, `norm.NFC.IsNormalString`) agrees;
  - if `err != nil`: `errors.Is(err, ErrInvalid)` and `!strings.Contains(err.Error(), s)` when `len(s) > 3`;
  - seeds: the accept and reject lists above.

- [ ] **Step 2: Run the tests.** Command: `go test ./internal/key/...`. Expected: FAIL (undefined: Parse).
- [ ] **Step 3: Implement.** Use `norm.NFC.IsNormalString` for the NFC check, and split on `/` for the dot-segment check. `Init` stores the secret in an `atomic.Pointer[[]byte]`.
- [ ] **Step 4: Run the tests and the short fuzz.**
  - Command: `go test -race ./internal/key/... && go test ./internal/key -run '^$' -fuzz FuzzParse -fuzztime 30s`. Expected: PASS.
  - Add the target `fuzz-short:` to the Makefile. It runs each fuzz target for 30 s; Task 8 adds its target to it.
- [ ] **Step 5: Stage.** Stage `internal/key`, `go.mod`, `go.sum` and the `Makefile`. Controller commit: `feat(key): add the validated Key type, prefix form and keyed-HMAC redaction`.

### Task 2: `internal/auth`, API keys, scopes and prefixes

**Files:**
- Create `internal/auth/apikey.go`, `verifier.go` and tests.
- Modify `.gitleaks.toml` to add the rule `rumbu-api-key` with regex `rmb_[a-z2-7]{12}_[a-z2-7]{52}`.

**Interfaces:**
- Consumes: `key.Key` and `key.HasPrefix` (Task 1).
- Produces:
  - `type Scope string`, with constants `ObjectsRead = "objects:read"`, `ObjectsWrite = "objects:write"`, `ObjectsDelete = "objects:delete"` and `AccessWrite = "access:write"`, and `func ParseScope(s string) (Scope, bool)`.
  - `func Generate(rand io.Reader) (apiKey, stored string, err error)`
  - `func ParseStored(s string) (id string, hash [32]byte, err error)`
  - `type Entry struct{ ID string; Hash [32]byte; Scopes []Scope; Prefixes []string; All bool }`
  - `func NewVerifier(entries []Entry) (*Verifier, error)`, which refuses a duplicate id.
  - `func (v *Verifier) Verify(authorization string) (p Principal, keyID string, ok bool)`. `keyID` is set whenever the key shape parsed.
  - `type Principal struct{ KeyID string; scopes …; prefixes …; all bool }` with `Has(Scope) bool` and `AllowsKey(k key.Key) bool`. `AllowsKey` uses `key.HasPrefix`.

- [ ] **Step 1: Write the failing tests.**
  - `TestGenerateFormat`:
    - the key matches `^rmb_[a-z2-7]{12}_[a-z2-7]{52}$` and is 69 characters long;
    - the stored form matches `^[a-z2-7]{12}:sha256:[0-9a-f]{64}$`;
    - the ids match, and the hex equals `sha256(secret)`.
  - `TestVerify`, table-driven:
    - valid keys succeed with both `Bearer` and `bearer`;
    - `Basic x`, a missing header, `Bearer rmb_short`, uppercase characters and an extra field all fail with no id;
    - an unknown id and a wrong secret fail with the id set.
  - `TestVerifyAlwaysHashesOnce`: inject a counting hash function. An unknown id gives exactly one hash and one `subtle.ConstantTimeCompare` against a dummy; a wrong secret gives one hash.
  - `TestNewVerifierDuplicateID`
  - `TestAllowsKey`:
    - `All` allows everything;
    - prefixes `docs/` and `img/` allow `docs/a` but not `docsx/a` or `img`.
  - `TestParseScope`: the four scopes pass; `objects:admin` and `""` fail.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/auth/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Encode with `base32.StdEncoding.WithPadding(base32.NoPadding)` and lowercase the result. The id is 12 characters drawn from 8 random bytes (60 bits used). Compare with `subtle.ConstantTimeCompare`.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/auth/...`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(auth): add hashed API keys with scopes and prefix limits`.

### Task 3: `internal/config`, strict env config

**Files:** Create `internal/config/{config,fields,env,secret,ring}.go` and tests.

**Interfaces:**
- Consumes:
  - `key.ParsePrefix` (Task 1);
  - `auth.ParseStored`, `auth.ParseScope` and `auth.Entry` (Task 2).
- Produces:
  - `func Load(environ []string, readFile func(string) ([]byte, error), hostname string) (*Config, []string, error)`. It returns the config, the warnings, and an error that names the env var at fault.
  - `type Config struct { Dev bool; LogHMACKey Secret; SigningKeys, CursorKeys Ring; Server Server; Log Log; Audit Audit; Transfer Transfer; Stores map[string]Store; APIKeys map[string]auth.Entry; Generated []string }`. `APIKeys` is keyed by entry name.
  - `Server{Addr string; AllowPlainHTTP bool; DrainDelay, ShutdownTimeout time.Duration}`
  - `Log{Level slog.Level}`
  - `Audit{Replica string; RawIP bool}`
  - `Transfer{BufferBudgetMiB, MaxConcurrentUploads int; PartReadTimeout time.Duration}`
  - `Store{Endpoint, Region, Bucket string; PathStyle bool; AccessKeyID, SecretAccessKey Secret}`
  - `type Secret struct{ b []byte }` with `Bytes()` and `String()`. Every printing method (`String`, `GoString`, `LogValue`, `MarshalJSON`, `Format`) returns `[redacted]`.
  - `type Ring []RingKey`, where `RingKey{ID string; Key Secret}`; the first entry signs.
  - `func EnvName(store string) string` and `func NameFromEnv(env string) (string, error)`.

**Rules to encode (ADR 0015):**
- Only variables that start with `RUMBU_` are read. Any unknown one refuses startup, naming the variable.
- Values are never `${VAR}`-expanded.
- A variable and its `_FILE` together refuse startup. A file value loses one trailing newline.
- Outside dev mode:
  - a missing `RUMBU_LOG_HMAC_KEY`, `RUMBU_SIGNING_KEYS` or `RUMBU_CURSOR_KEY` refuses startup;
  - an `http://` endpoint refuses startup.
- In dev mode, a missing secret is generated (32 random bytes; the ring becomes `dev:<b64>`), and its name is appended to `Generated`.
- Endpoints: empty, or `http(s)://host[:port]` with no path, userinfo, query or fragment.
- Exactly one store.
- API keys: `HASH`, `SCOPES` and `PREFIXES` are all required.
  - A `HASH` that starts with `rmb_` is refused with the message "store the hash from `rumbu apikey new`, not the key".
  - A duplicate id refuses startup. So do an unknown scope, an invalid prefix, and a prefix under `.rumbu/`.
- Scalars: bools are only `true` or `false`; ints are decimal and greater than 0; durations use `time.ParseDuration` and must be at least 0; log level is one of `debug`, `info`, `warn`, `error`.
- Warnings:
  - dev mode is on;
  - each generated secret;
  - U10: the listen address is not loopback (`127.0.0.0/8`, `::1` or `localhost`) and `ALLOW_PLAIN_HTTP` is not `true`. An empty host counts as not loopback.

- [ ] **Step 1: Write the failing tests.** Each test feeds `Load` an environ slice built from a valid base:
  - `TestLoadDevMinimal`
  - `TestMissingSecretRefusedOutsideDev`: table over the three secrets; the error names each one.
  - `TestValueAndFileRefused` and `TestFileSecretRead`
  - `TestUnknownKeyRefused`: `RUMBU_STORES__FILES__BUCKETT`, `RUMBU_SERVR__ADDR` and `RUMBU_FOO`; the error contains the exact name.
  - `TestDevValue`: `true` and `false` are accepted; `1`, `TRUE` and `yes` are refused.
  - `TestPlainHTTPEndpointRefusedOutsideDev`
  - `TestEndpointShape`
  - `TestExactlyOneStore`: zero stores and two stores are both refused.
  - `TestStoreNameFromEnv`: `MY_DOCS` gives `my-docs`; `A___B`, `1ABC`, `A_` and `_A` are refused.
  - `TestStoreNameEnvRoundTrip`: a property test over a few thousand names generated from the grammar. `NameFromEnv(EnvName(n)) == n`, and no two names give the same `EnvName`.
  - `TestFieldNamesSingleUnderscore`: walks the field table; no field name contains `__` or starts or ends with `_`.
  - `TestRing`: valid with two keys; duplicate kid, a 31-byte key, a bad kid and an empty entry are all refused.
  - `TestLogHMACKeyMin32Bytes`
  - `TestAPIKeyEntries`: covers the API-key rules above.
  - `TestSecretsNeverPrinted`: `%v %+v %#v`, `json.Marshal` and `slog` JSON of the whole `Config` contain none of the secret values.
  - `TestPlainHTTPListenerWarning`: `:8080` and `0.0.0.0:8080` warn; `127.0.0.1:8080`, `[::1]:8080`, `localhost:8080`, and `:8080` with allow set, do not.
  - `TestEnvValuesNotExpanded`: a bucket value of `${HOME}` stays literal.
  - `TestDefaults`: the values in Global Constraints.
  - `TestNonRumbuEnvIgnored`: `AWS_ACCESS_KEY_ID` and `HOME` are ignored.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/config/...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `fields.go` holds one table of `{path, secret bool, set func(*Config, name, value string) error}`, with `<name>` placeholders for stores and API keys.
  - `Load` maps each variable to a path (`RUMBU_` stripped, split on `__`, lowercased, and `_`→`-` only in the name segment), finds the field, and applies it.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/config/... ./internal/auth/...`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(config): add strict env config with secrets, dev mode and one store`.

### Task 4: `internal/obs` and `internal/audit`

**Files:** Create `internal/obs/{log,metrics,rss_unix,rss_other}.go`, `internal/audit/{record,logger}.go` and tests. Modify `go.mod` to add `prometheus/client_golang` (current release) and `google/uuid`.

**Interfaces:**
- Produces, in `obs`:
  - `type LineWriter struct` with `NewLineWriter(io.Writer) *LineWriter`. It writes each `Write` call whole, under a mutex.
  - `func NewLogger(w io.Writer, level slog.Level) *slog.Logger`. It uses a JSON handler, and its `ReplaceAttr` renames a top-level `event` attribute to `app_event`.
  - `type Metrics struct{ Registry *prometheus.Registry; … }` and `func NewMetrics() *Metrics`. It registers the Go and process collectors plus:
    - `rumbu_http_requests_total{route,method,status}`
    - `rumbu_http_request_duration_seconds{route,method}`
    - `rumbu_backend_requests_total{store,op,result}`
    - `rumbu_store_degraded{store}`
    - `rumbu_upload_buffer_bytes_in_use`
    - `rumbu_upload_budget_exhausted_total`
    - `rumbu_uploads_in_flight`
    - `rumbu_uploads_aborted_total{reason}`
    - `rumbu_process_max_rss_bytes`, a GaugeFunc over `MaxRSSBytes()`
  - `func MaxRSSBytes() int64`, implemented with `syscall.Getrusage`. It returns KiB × 1024 on Linux and bytes on darwin, and 0 on other platforms.
- Produces, in `audit`:
  - `type Actor struct{ Type string \`json:"type"\`; ID string \`json:"id,omitempty"\` }`
  - `type Record struct` with the ADR 0016 fields in order. Every field except `v`, `ts`, `event`, `outcome`, `actor` and `replica` is `omitempty`.
  - Constants for the events and outcomes used in alpha.1: `object.read`, `object.write`, `object.delete`, `auth.fail`, `policy.deny`, `config.load`; `allow`, `deny`, `error`.
  - `func NewLogger(w io.Writer, replica string, rawIP bool, now func() time.Time) *Logger`
  - `func (l *Logger) Emit(r Record)`. It sets `v` to 1, `ts` and `replica`, and writes one line.
  - `func (l *Logger) ClientIP(a netip.Addr) string`. It returns `key.Sum("ip|" + a.String())`, or the raw address when `rawIP` is set.

- [ ] **Step 1: Write the failing tests.**
  - `TestConfigLoadLineExact`: with the clock fixed at `2026-12-07T14:00:00.000000001Z` and replica `rumbu-0`, `Emit` of `config.load` produces exactly the ADR 0016 example line plus `\n`.
  - `TestTimestampNineDigits`: zero nanoseconds give `.000000000Z`.
  - `TestRecordFieldOrder`: the decoded key order equals the ADR list.
  - `TestClientIP`: the hashed form is `Sum("ip|10.0.0.1")`; the raw form is `10.0.0.1`; `::ffff:0:1`-style addresses print in RFC 5952 form.
  - `TestLineWriterNoInterleave`: 50 goroutines × 100 lines through one `LineWriter`; every output line is valid JSON.
  - `TestLoggerRenamesEvent`: `logger.Info("x", "event", "y")` gives no top-level `event` and gives `app_event`.
  - `TestMetricsNames`: every metric name above is present after one observation each.
  - `TestMaxRSS`: greater than 0 on linux and darwin.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/obs/... ./internal/audit/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use `json.Marshal` on the struct; the field order comes from the struct definition.
- [ ] **Step 4: Run the tests.** Same command with `-race`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(obs,audit): add JSON logs, metrics and zero-PII audit lines`.

> **Usage checkpoint A.** Stop. Ask the owner to check `/usage` before Part B.

---

## Part B: backends

### Task 5: `internal/backend`, the interface, metadata codec, fake and conformance suite

**Files:**
- Create `internal/backend/{backend,errors,meta,instrument}.go` and `backendtest/suite.go`.
- Create `memfake/memfake.go`, `meta_test.go`, `memfake/memfake_test.go` and `instrument_test.go`.

**Interfaces:**
- Produces, in `backend`:

```go
type Backend interface {
	Head(ctx context.Context, k key.Key, c Conditions) (ObjectInfo, error)
	Get(ctx context.Context, k key.Key, o GetOptions) (*Object, error)
	Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o PutOptions) (ObjectInfo, error)
	Delete(ctx context.Context, k key.Key) error
	CreateMultipart(ctx context.Context, k key.Key, o PutOptions) (uploadID string, err error)
	UploadPart(ctx context.Context, k key.Key, uploadID string, n int32, body io.ReadSeeker, size int64) (etag string, err error)
	CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []CompletedPart) (ObjectInfo, error)
	AbortMultipart(ctx context.Context, k key.Key, uploadID string) error
	CheckBucket(ctx context.Context) error
}
type Conditions struct{ IfMatch, IfNoneMatch string; IfModifiedSince, IfUnmodifiedSince time.Time } // zero = absent
type GetOptions struct{ Conditions; Range string }                                                   // "bytes=…" or ""
type PutOptions struct{ ContentType string; Metadata map[string]string }                             // logical rumbu-* names
type ObjectInfo struct{ Size int64; ETag string; LastModified time.Time; ContentType string; Metadata map[string]string }
type Object struct{ Info ObjectInfo; Body io.ReadCloser; Range *ContentRange }                       // Range nil = full body
type ContentRange struct{ Start, End, Total int64 }
type CompletedPart struct{ Number int32; ETag string }
```

- Errors, in `errors.go`:
  - The kinds: `ErrNotFound`, `ErrNotModified`, `ErrPreconditionFailed`, `ErrRangeNotSatisfiable`, `ErrUnavailable`, `ErrBackend` (any other backend failure; maps to 500).
  - `type Error struct{ Op string; Kind error; ETag string; Cause string }`:
    - `Unwrap() error` returns `Kind`;
    - `Error()` returns `"<op>: <kind>: <Cause>"`;
    - `Cause` is already sanitised by the driver;
    - `ETag` is set only for `ErrNotModified`.
- Metadata, in `meta.go`:
  - `type Visibility uint8` with `Private` (the zero value) and `Public`.
  - `type Class uint8` with `ClassUnset`, `ClassNone`, `ClassInternal`, `ClassPII`, `ClassSensitive`, in that order. It has `String()`.
  - `LookupVisibility(s) (Visibility, bool)` and `LookupClass(s) (Class, bool)` are strict.
  - `ParseVisibility(s string) Visibility` and `ParseClass(s string, present bool) Class` fail closed (overview §8).
  - `type Meta struct{ Visibility Visibility; Class Class; KeyGenerated bool; ID string }`
  - `func DecodeMeta(m map[string]string) Meta`
  - `func (m Meta) Encode() map[string]string`
- Instrumentation, in `instrument.go`: `type Observer func(op string, err error, d time.Duration)` and `func Instrument(b Backend, obs Observer) Backend`.
- In `memfake`:
  - `func New() *Fake`, which implements `Backend` with S3 semantics:
    - quoted MD5 ETags, and `"<md5>-N"` for multipart;
    - conditions per RFC 9110, applied in the S3 order;
    - a single range: a start at or past the size gives `ErrRangeNotSatisfiable`, and an end past the size is clamped;
    - the minimum part size is not enforced.
  - Test hooks: `Fail(op string, err error)`, `Block(op string) (release func())`, `OpenUploads() int`, `Calls() []string` and `Object(k string) (data []byte, meta map[string]string, ok bool)`.
- In `backendtest`: `func Run(t *testing.T, newBackend func(t *testing.T) Backend)`. Test objects go under a unique prefix, and each is deleted through `t.Cleanup`.

- [ ] **Step 1: Write the failing tests.**
  - `TestDecodeMeta`, table-driven from ADR 0009 §3 and §6:
    - visibility: missing gives private; `public` gives public; `Public`, ` public`, `public,public` and `""` give private;
    - class: missing gives Unset; `pii` gives PII; `PII`, `""` and `secret` give Sensitive;
    - `rumbu-key`: `generated` gives true; `Generated` gives false;
    - `rumbu-v`: missing or `1` is normal; `2` or `x` gives Private and Sensitive;
    - `rumbu-id`: a lowercase UUIDv7 is kept; `nope` becomes `""`;
    - names: `Rumbu-Visibility: public` gives public;
    - `rumbu-owner` is ignored.
  - `TestEncodeMeta`: private with no class gives exactly `{rumbu-visibility: private, rumbu-v: 1, rumbu-id: <id>}`; adding PII adds `rumbu-classification: pii`.
  - `backendtest.Run` cases, each as a subtest with an ID in its name:
    - `BE-PutHeadGetDelete`
    - `BE-HeadMissing` and `BE-GetMissing` (`ErrNotFound`)
    - `BE-DeleteMissing` (nil)
    - `BE-Range206` (Content-Range start, end and total)
    - `BE-RangePastEnd` (`ErrRangeNotSatisfiable`)
    - `BE-IfNoneMatch304` (`ErrNotModified` with the ETag)
    - `BE-IfMatch412`
    - `BE-HeadIfNoneMatch304`
    - `BE-Multipart` (a 5 MiB part plus a 1-byte part; the bytes round-trip)
    - `BE-AbortMultipart` (`Get` gives `ErrNotFound` afterwards)
    - `BE-MetadataRoundTrip` (lowercase names, exact values)
    - `BE-ContentType`
    - `BE-ZeroByte` (`Get` returns an empty body)
    - `BE-CheckBucket`
  - `TestMemfakeConformance` calls `backendtest.Run(t, func(*testing.T) Backend { return memfake.New() })`.
  - `TestInstrument`: the observer sees each op name and error.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/backend/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Keep `meta.go` free of I/O; `access` and `transfer` import it.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/backend/...`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(backend): add the Backend interface, fail-closed metadata codec and in-memory fake`.

### Task 6: `internal/backend/s3`, the driver, compat suite and Phase 0 carry items

**Files:**
- Create `internal/backend/s3/{s3,errors}.go` and `s3_test.go`.
- Create `test/compat/backend_test.go` and `unseekable_test.go`.
- Modify `test/compat/smoke_test.go`, `test/backends/setup.sh` and `spikes/harness/redact_test.go`; create `spikes/harness/report_test.go`.

**Interfaces:**
- Consumes: Task 5's `Backend`, `Error`, and the kinds.
- Produces:
  - `type Config struct{ Endpoint, Region, Bucket string; PathStyle bool; AccessKeyID, SecretAccessKey string }`
  - `func New(c Config) (*Driver, error)`
  - Client settings:
    - `s3.New(s3.Options{…})` with static credentials only, and never `config.LoadDefaultConfig` (so `AWS_*` env is never read);
    - `RequestChecksumCalculation` and `ResponseChecksumValidation` both `WhenRequired` (S5);
    - one `http.Transport` per store: dial 5 s, TLS handshake 5 s, `ResponseHeaderTimeout` 30 s, idle 90 s, `MaxIdleConnsPerHost` 64.
  - Error mapping in `errors.go`:

    | Backend answer | Maps to |
    | --- | --- |
    | 404, `NoSuchKey` or `NotFound` | `ErrNotFound` |
    | 304 | `ErrNotModified`, with the ETag read from `smithyhttp.ResponseError.Response.Header` |
    | 412 | `ErrPreconditionFailed` |
    | 416 or `InvalidRange` | `ErrRangeNotSatisfiable` |
    | 5xx, 401, 403, a timeout or a network error | `ErrUnavailable` |
    | Anything else | `ErrBackend` |

  - `Cause` never holds the URL, bucket or key:
    - for a smithy `APIError`, `ErrorCode()` only;
    - for a `*url.Error`, `Op` plus the inner error with any URL replaced by `[url]`;
    - otherwise `%T`.
  - After `Put` and `CompleteMultipart`, the driver HEADs the key and returns the full `ObjectInfo`.

- [ ] **Step 1: Write the failing unit tests.** No Docker is needed: an `httptest` server fakes S3 XML responses.
  - `TestErrorMapping`: one row per table entry above.
  - `TestNotModifiedCarriesETag`
  - `TestErrorStringRedactsURL`: endpoint `http://127.0.0.1:1` (refused) and key `kyc/canary-7f3a9c2e.pdf`. The error string contains neither `canary-7f3a9c2e`, nor `kyc%2F`, nor the bucket name.
  - `TestNoAWSEnvRead`: with `AWS_ACCESS_KEY_ID` set to a sentinel, the request the fake server sees is signed with the configured key id.
  - `TestMetadataLogicalNames`: `x-amz-meta-rumbu-v` comes back as `rumbu-v`.
- [ ] **Step 2: Write the compat tests** (`//go:build compat`).
  - `TestBackendConformance`: runs `backendtest.Run` for each target in `RUMBU_COMPAT_TARGETS`. `BE-AbortMultipart` also lists multipart uploads through the SDK and expects none for its key.
  - `TestS5HTTPUnseekableGuard`: a raw SDK `PutObject` with an opaque `io.Reader` over HTTP fails with an error containing `not seekable`. This documents why `Put` takes `io.ReadSeeker` (ADR 0013 §6).
  - `TestS4BKeyRoundTrip` (ADR 0008 Consequences; S4-B1 to B3 on the CI backends):
    - every accepted key from Task 1's list round-trips byte-identical through the driver's `Put`, `Get` and `Delete`, including `a//b`, `/a`, `a%2Fb`, a 1,024-byte key and NFC `café`;
    - it records, without asserting, whether the backend keeps NFC and NFD `café` as two objects when written directly through the SDK. Rumbu itself refuses NFD.
- [ ] **Step 3: Implement the driver and the carry items.**
  - `smoke_test.go`: delete through `t.Cleanup`.
  - `setup.sh`:
    - wait for SeaweedFS on `:8333` with a 60 s `curl` loop;
    - drop `|| true` from the bucket create;
    - verify the bucket with `s3.bucket.list`, and fail if `rumbu-ci` is missing (an "already exists" result counts as success).
  - Spike harness:
    - `TestWriteTable` checks a golden table;
    - the escaped-secret test asserts the full escaped secret is absent, not just a prefix.
- [ ] **Step 4: Run the tests.**
  - Command: `go test -race ./internal/backend/s3/... && (cd spikes && go test ./harness/...)`. Expected: PASS.
  - Then, locally (OrbStack, throwaway `DOCKER_CONFIG`): `docker compose -f test/backends/compose.yaml up -d && bash test/backends/setup.sh && set -a && . test/backends/.env.backends && set +a && go test -tags compat -count=1 ./test/compat/...`. Expected: PASS on garage and seaweedfs.
  - If a `BE-*` case fails on a real backend, stop and report the backend, the case and the observed status to the controller. Do not weaken the suite.
- [ ] **Step 5: Stage.** Controller commit: `feat(backend/s3): add the S3 driver with sanitised errors and the compat conformance suite`.

> **Usage checkpoint B.** Stop. Ask the owner to check `/usage` before Part C.

---

## Part C: transfer and HTTP

### Task 7: `internal/access` seed and `internal/transfer` uploads

**Files:** Create `internal/access/access.go` and its test, and `internal/transfer/{budget,partsize,upload}.go` and tests.

**Interfaces:**
- Produces, in `access` (pure, with no I/O):
  - `type WriteRequest struct{ Visibility backend.Visibility; VisibilitySet bool; Class backend.Class }`. `ClassUnset` means no class was requested.
  - `var ErrVisibilityAboveCeiling, ErrClassCannotBeLowered`
  - `func DecideWrite(existing *backend.Meta, req WriteRequest) (backend.Meta, error)`. The R42 rules:
    - `public` gives `ErrVisibilityAboveCeiling`;
    - the floor is the existing explicit class;
    - a requested class below the floor gives `ErrClassCannotBeLowered`;
    - otherwise the requested class or the floor is stamped;
    - visibility is always `Private`.
  - `type Source string` (`"explicit"` or `"derived"`) and `func Resolve(m backend.Meta) (backend.Visibility, backend.Class, Source)`. Under `auto`, a derived private class is `ClassPII` and a derived public class is `ClassNone`.
  - `func ServeHeaders(c backend.Class, contentType string) (disposition, cacheControl string)`, implementing C6.
- Produces, in `transfer`:
  - `type Limits struct{ BudgetBytes int64; MaxUploads int; PartReadTimeout, AcquireWait, AbortTimeout time.Duration; MaxParts int }`. Defaults: 64 MiB, 16, 60 s, 1 s, 30 s, 10,000.
  - `type Hooks struct{ InUse func(bytes int64); Exhausted func(); Aborted func(reason string); InFlight func(n int) }`. A nil func is a no-op; `serve` wires the hooks to `obs.Metrics`. Abort reasons: `client_timeout`, `body_broken`, `too_large`, `budget`, `backend`, `canceled`.
  - `type Budget struct` with `NewBudget(l Limits, h Hooks) *Budget` and `InUse() int64`.
  - `func PartSizeFor(size int64, maxParts int) (int64, error)`. A size of -1 means unknown length.
  - `type ReadDeadliner interface{ SetReadDeadline(time.Time) error }`
  - `type PutResult struct{ Info backend.ObjectInfo; Meta backend.Meta; Class backend.Class; Visibility backend.Visibility }`
  - `func (s *Service) Put(ctx context.Context, be backend.Backend, k key.Key, body io.Reader, size int64, contentType string, req access.WriteRequest, rd ReadDeadliner) (PutResult, error)`. The flow:
    1. `be.Head`; a not-found result is fine.
    2. `access.DecideWrite`.
    3. Stamp the metadata.
    4. Take a concurrency slot.
    5. For each part: read a 64 KiB peek under the deadline, then acquire weight, then fill the part, then upload it. At most 2 parts are in flight.
    6. Complete, or use a single `Put` when the body ends in the first part.
  - Errors: `ErrBudgetExhausted`, `ErrClientTimeout`, `ErrTooLarge` and `ErrBodyBroken`. Backend errors pass through unchanged.
  - `func NewService(b *Budget, l Limits, newID func() string) *Service`

- [ ] **Step 1: Write the failing tests.** All use `memfake`; `Limits` are shrunk where noted.
  - `TestDecideWrite`, table-driven over the R42 rules: `none` over existing `pii` is refused; `sensitive` over `pii` is allowed; no request over a malformed existing class stamps `sensitive`.
  - `TestResolve` and `TestServeHeaders`:
    - `none` with `image/png; charset=x` is `inline`;
    - `none` with SVG or `text/html` is `attachment`;
    - `pii` with PNG is `attachment`;
    - Cache-Control is always `private, no-store`.
  - `TestPartSizeFor`:

```go
{-1, 8 * MiB}, {0, 8 * MiB}, {10000 * 8 * MiB, 8 * MiB}, {10000*8*MiB + 1, 9 * MiB},
{10000 * 16 * MiB, 16 * MiB}, {10000*16*MiB + 1, ErrTooLarge}
```

  - Upload tests:
    - `TestPutSmallUsesSinglePut`: 1 KiB of unknown length; `Calls()` contains `Put` and no `CreateMultipart`.
    - `TestPutUnknownLengthMultipart`: 20 MiB + 1 byte gives parts of 8 MiB, 8 MiB and 4 MiB + 1; the SHA-256 round-trips.
    - `TestPutKnownLength17MiB`: parts of 8 MiB, 8 MiB and 1 MiB.
    - `TestPutStampsMetadata`: exactly three `rumbu-*` names; the id is UUIDv7.
    - `TestPutKeepsExistingExplicitClass`: an existing `pii` keeps `pii`; an existing `rumbu-classification: PII` gives `sensitive`; an existing `rumbu-v: 2` gives `sensitive`.
    - `TestPutRefusalsMakeNoWrite`: on the two access errors, `Calls()` holds only `Head`.
  - Budget tests:
    - `TestBudgetExhausted`: budget 16 MiB and `AcquireWait` 50 ms. Upload A holds two parts because `Block("UploadPart")` holds them. Upload B gets `ErrBudgetExhausted` within 50–500 ms.
    - `TestConcurrencyCap`: with `MaxUploads` 1, a second upload gets `ErrBudgetExhausted`.
    - `TestCancelWhileWaitingReleasesNothing`: B's context is cancelled while it waits. It returns within 100 ms with `context.Canceled`, and `InUse()` is unchanged.
  - Failure tests:
    - `TestTrickleClientTimesOut`: a fake `ReadDeadliner` makes the body return `os.ErrDeadlineExceeded` once its deadline passes; `PartReadTimeout` is 50 ms. The result is `ErrClientTimeout`, with `OpenUploads() == 0` and `InUse() == 0`.
    - `TestBrokenBodyAborts`: `io.ErrUnexpectedEOF` after 9 MiB gives `ErrBodyBroken`, no object and no open upload.
    - `TestUnknownLengthOverMaxParts`: with `MaxParts` 2 and 17 MiB, the result is `ErrTooLarge` and the upload is aborted.
    - `TestKnownLengthTooLargeNoBackendCall`
    - `TestAbortUsesFreshContext`: the request context is cancelled, yet the context the fake's `AbortMultipart` receives is not cancelled and has a deadline at most 30 s away.
    - `TestUploadPartFailureAborts`
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/access/... ./internal/transfer/...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Adapt `spikes/s5memory/main.go` (`multipart`, `readFill`, `bufPool`) to the `Backend` interface, with the fixes ADR 0013 requires: acquire late, wait at most 1 s, abort with a deadline, and the concurrency slot.
  - Sort the completed parts with `slices.SortFunc`.
  - Release every weight and slot through `defer`.
- [ ] **Step 4: Run the tests.** Command: `go test -race -count=3 ./internal/access/... ./internal/transfer/...`. Expected: PASS, and no flakes in 3 runs.
- [ ] **Step 5: Stage.** Controller commit: `feat(transfer): add bounded-memory proxy uploads with own multipart and the access write seed`.

### Task 8: `internal/transfer` read path, Range and conditionals

**Files:** Create `internal/transfer/{rangehdr,conditions,read}.go`, their tests and `rangehdr_fuzz_test.go`.

**Interfaces:**
- Produces:
  - `type ByteRange struct{ Start, End, Suffix int64 }`. `End` is -1 for an open end; `Suffix` is greater than 0 for `bytes=-N`.
  - `type RangeResult uint8` with `RangeNone` (absent or ignored), `RangeOK` and `RangeUnsatisfiable`.
  - `func ParseRange(h string) (ByteRange, RangeResult)` and `func (r ByteRange) Header() string`.
  - `func ReadConditions(h http.Header) backend.Conditions`. An unparsable HTTP-date is ignored.
  - `type ReadRequest struct{ Conditions backend.Conditions; Range ByteRange; RangeSet bool; IfRange string }`
  - `func (s *Service) Get(ctx, be, k, rr ReadRequest) (*backend.Object, error)`. If-Range is handled per C5: on a mismatch, close the body and GET again with no Range; a weak validator never matches.
  - `func (s *Service) Head(ctx, be, k, c backend.Conditions) (backend.ObjectInfo, error)` and `func (s *Service) Delete(ctx, be, k) (existing *backend.ObjectInfo, err error)`. Delete HEADs first; a missing object still deletes and returns nil info.

- [ ] **Step 1: Write the failing tests.**
  - `TestParseRange`:

```go
{"bytes=0-9", OK}, {"bytes=5-", OK}, {"bytes=-10", OK}, {"BYTES=0-1", OK}, {"bytes=-0", Unsatisfiable},
{"bytes=9-0", None}, {"bytes=0-1,4-5", None}, {"items=0-1", None}, {"bytes=abc", None},
{"bytes= 0-1", None}, {"bytes=0-99999999999999999999", None}, {"", None}
```

  - `FuzzParseRange`: no panic. When the result is `OK`, `ParseRange(r.Header())` returns the same range and `OK`. Add it to `make fuzz-short`.
  - `TestReadConditions`: valid dates parse; an invalid date gives a zero time; `If-Match` passes through verbatim.
  - `TestGetIfRange`, using memfake:
    - a matching strong ETag gives 206;
    - a mismatched ETag gives the full body with `Range == nil` and two `Get` calls;
    - a `W/` validator gives the full body;
    - a matching date gives 206.
  - `TestDeleteReturnsExisting`
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/transfer/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** The range unit is case-insensitive. Digits only, no whitespace, and overflow checks through `strconv.ParseInt`.
- [ ] **Step 4: Run the tests.** Command: `go test -race ./internal/transfer/... && go test ./internal/transfer -run '^$' -fuzz FuzzParseRange -fuzztime 30s`. Expected: PASS.
- [ ] **Step 5: Stage.** Controller commit: `feat(transfer): add Range normalisation, conditional pass-through and If-Range`.

### Task 9: `internal/httpapi` core, the R41 code, operator routes and the contract harness

**Files:**
- Modify:
  - `docs/decisions/0017-state-rule-and-errors.md`: append the `invalid_request` row and an "Amended 2026-12-11 (R41)" line;
  - `api/openapi.yaml`: the enum, `x-rumbu-codes` and the `BadRequest` description;
  - `api/README.md`: "33 codes" and R41.
- Create `internal/httpapi/{server,problem,middleware,authn,operator,readiness}.go`, `contract_test.go`, `problem_test.go`, `operator_test.go`, `readiness_test.go` and `routes_test.go`.
- Modify `go.mod`: add chi v5, and `libopenapi-validator` for tests.

**Interfaces:**
- Consumes: `auth.Verifier`, `obs.Metrics`, `audit.Logger`, `transfer.Service`, `backend.Backend`.
- Produces:
  - `type Deps struct{ Stores map[string]backend.Backend; Verifier *auth.Verifier; Transfer *transfer.Service; Audit *audit.Logger; Log *slog.Logger; Metrics *obs.Metrics; Readiness *Readiness; Version string; NewID func() string }`
  - `func New(d Deps) http.Handler`
    - The router is chi with `NotFound` and `MethodNotAllowed` both answering `404 not_found` (C9).
    - No `RedirectSlashes` or `StripSlashes`.
    - Object routes are `"/v1/stores/{store}/objects/*"` for PUT, GET, HEAD and DELETE.
  - `type Code string`, with the 33 constants, and `var catalogue map[Code]struct{ Status int; Title string }`.
  - `func writeProblem(w http.ResponseWriter, r *http.Request, c Code, detail string)`
  - Middleware: `requestID`, `recoverer` (gives `500 internal`), `accessLog` and `metrics`.
    - `accessLog` writes one slog line per request: `request_id`, `method`, `route` (the chi pattern, or `unmatched`), `status`, `bytes_out`, `duration_ms`, `store`, `key` (a `key.Ref`) and `client_ip` (`audit.ClientIP`).
    - It never logs the raw path, the query or headers.
  - `authenticate(r) (auth.Principal, bool)`. On failure it writes the fixed 401 with `WWW-Authenticate: Bearer` and the `auth.fail` audit line.
  - `type Checker interface{ CheckBucket(ctx context.Context) error }`
  - `func NewReadiness(stores map[string]Checker, onDegraded func(store string, degraded bool)) *Readiness`
    - `Run(ctx)`: the first round, then every 15 s ± up to 1.5 s, each check with a 5 s timeout;
    - `Drain()`;
    - `Status() (status string, degraded []string)`. The status is `starting`, `ok` or `draining`; `degraded` is sorted.
- Operator routes:
  - `/health` gives `{"status":"ok"}`.
  - `/ready` gives 200 with `{"status":"ok","degraded":[…]}`, or 503 while starting or draining.
  - `/version` gives `{"version":…}`.
  - `/metrics` uses `promhttp.HandlerFor(Registry)`.
- `contract_test.go` provides `checkContract(t, req *http.Request, resp *http.Response, body []byte)`:
  - It rewrites the key part of the path to `k` (C4).
  - It runs the libopenapi-validator response validation.
  - On a problem response, it also asserts `Content-Type: application/problem+json`, `Cache-Control: no-store`, `Retry-After` exactly when `budget_exhausted`, and no `instance`.
  - For HEAD, it checks only that the status is declared.
  - If libopenapi-validator cannot load the spec or match an operation, stop and report to the controller with the error. Do not drop the check.

- [ ] **Step 1: Make the R41 change.**
  - Row text for ADR 0017 §3: `| \`invalid_request\` | 400 | Invalid request | A header, parameter or body is malformed and no more specific code applies (R41, owner) |`.
  - Run `go test ./api/...`, the Redocly lint command from `api/README.md`, and `cd api/ts-check && npm ci && npm run check`. Expected: PASS, so the ADR table and the spec agree both ways and the generated client still compiles.
- [ ] **Step 2: Write the failing tests.**
  - `TestCatalogueMatchesSpec`: load `../../api/openapi.yaml` with libopenapi. The `Problem` schema's `x-rumbu-codes` must equal `catalogue` (code, status, title) both ways, with 33 entries.
  - `TestProblemShape`:
    - the members are exactly `type, title, status, code, detail, request_id`, in that order;
    - `request_id` parses as a UUID with version 7 and differs between two requests;
    - `budget_exhausted` carries `Retry-After: 1`.
  - `TestUnauthenticatedIdentical`: no header, `Basic`, malformed, unknown id and wrong secret. Status, headers and body are identical once `request_id` is removed.
  - `TestUnknownRoutes404`:
    - `GET /nope`, `PATCH /v1/stores/files/objects/a`, `GET /v1/stores/files/objects` and `POST /v1/stores/files/copy` all give a `404 not_found` problem;
    - no response is 301, 302, 307, 308 or 405.
  - `TestHealthNeverCallsBackend`: memfake `Calls()` stays empty after `/health`, `/version` and `/ready`.
  - `TestReady`:
    - before `Run` finishes: 503 `starting`;
    - after a round with one failing store: 200 with `degraded:["files"]` and `rumbu_store_degraded{store="files"} 1`;
    - on recovery the store is removed;
    - after `Drain()`: 503 `draining`;
    - a check that never returns counts as degraded after 5 s; the test uses an injectable timeout.
  - `TestMetricsExposition`: 200, `text/plain`, and `rumbu_http_requests_total` is present.
  - `TestRoutesMatchSpec` (C4):
    - `chi.Walk` gives the (method, pattern) pairs, with `*` mapped to `{key}`;
    - each pair matches a spec operation;
    - each spec operation is either registered or in `notYetImplemented`. That list holds the 19 other operationIds, each with its target release;
    - HEAD is matched to `headObject`.
  - Every test that gets a response calls `checkContract`.
- [ ] **Step 3: Run the tests.** Command: `go test ./internal/httpapi/... ./api/...`. Expected: FAIL (undefined).
- [ ] **Step 4: Implement.** Write the problem body with a struct in member order, plus `json.Marshal`. Generate request ids with `uuid.NewV7`.
- [ ] **Step 5: Run the tests.** Command: `go test -race ./internal/httpapi/... ./api/...`. Expected: PASS.
- [ ] **Step 6: Stage.** Controller commit: `feat(httpapi): add router, problem responses, operator routes and contract checks; add invalid_request (R41)`.

### Task 10: object handlers, audit, wire tests and import boundaries

**Files:**
- Create `internal/httpapi/{objects,render}.go`, `objects_test.go`, `rawwire_test.go`, `audit_test.go`, `canary_test.go` and `internal/archtest/arch_test.go`.
- Modify `.golangci.yml`: add the forbidigo rule for `Key.Raw` with `analyze-types: true`, and exclusion paths for `internal/key/`, `internal/backend/` and `internal/httpapi/render.go`.

**Interfaces:**
- Consumes: Task 9's `Deps` and helpers, and Tasks 7 and 8's `Service`.
- Produces:
  - Handlers `putObject`, `getObject`, `headObject` and `deleteObject`.
  - `render.go` holds the only `Raw()` use outside `key` and `backend`: `objectInfoJSON(k key.Key, info backend.ObjectInfo, id string)`, which builds the 201 body `{key,size,etag,last_modified,content_type,object_id}`.
- Key extraction: take the chi wildcard. If `r.URL.RawPath != ""`, run `url.PathUnescape` on it exactly once (the S4 spike server's logic). A trailing `/` is rejected for PUT and GET with `400 invalid_key`.
- Request headers:
  - `Content-Type`; absent means `application/octet-stream`.
  - `Rumbu-Visibility` and `Rumbu-Classification` through `backend.Lookup*`; a bad value is `400 invalid_request`.
  - `Content-Length` decides between a known and an unknown length.
- Error mapping:

  | Error | Response |
  | --- | --- |
  | `ErrNotFound` | 404 `not_found` |
  | `ErrNotModified` | 304, empty, with `ETag` |
  | `ErrPreconditionFailed` | 412 `precondition_failed` |
  | `ErrRangeNotSatisfiable` and a local `RangeUnsatisfiable` | 416 `range_not_satisfiable` |
  | `ErrUnavailable` | 503 `backend_unavailable` |
  | `ErrBackend` and anything unknown | 500 `internal` |
  | `ErrBudgetExhausted` | 503 `budget_exhausted` |
  | `ErrClientTimeout` | 408 `client_timeout`, with `Connection: close` |
  | `ErrTooLarge` | 413 `payload_too_large` |
  | `ErrBodyBroken` | 400 `invalid_request` |
  | The two access errors | 409 with the matching code |

- Response headers:
  - GET 200 and 206 carry `ETag`, `Last-Modified`, `Accept-Ranges: bytes`, `Content-Type`, `Content-Length`, `Content-Range` (206 only) and the C6 headers.
  - HEAD carries the same headers with `Content-Length` set to the object size.
  - Bodies stream with `io.Copy`.
- Audit: one record per request, per C8. `class` and `visibility` come from `access.Resolve(backend.DecodeMeta(info.Metadata))`.

- [ ] **Step 1: Write the failing tests.** The server is `httptest.NewServer(New(deps))` with memfake, and every response passes through `checkContract`.
  - `TestObjectLifecycle`:
    - PUT gives 201 with all six `ObjectInfo` fields, and `object_id` is a UUIDv7;
    - GET gives 200 with matching bytes and every header listed;
    - HEAD gives the same headers and no body;
    - DELETE gives 204, and a following GET gives 404.
  - `TestPutDefaultContentType`
  - `TestPutIgnoresClientMetadata`: `x-amz-meta-rumbu-visibility: public` and `x-amz-meta-foo: 1` are sent, yet the stored meta has no `foo`, and its visibility is `private`.
  - `TestPutAccessHeaders`:
    - visibility `public` gives 409 `visibility_above_ceiling`, and `pubic` gives 400 `invalid_request`;
    - class `PII` gives 400, and `sensitive` is stored explicit;
    - `none` over an existing `sensitive` gives 409 `class_cannot_be_lowered`.
  - `TestRangeAndConditions`:
    - `bytes=0-4` gives 206 and `Content-Range: bytes 0-4/N`;
    - `bytes=-0` gives 416 with no backend `Get` call;
    - `bytes=0-1,3-4` gives 200 with the full body;
    - `If-None-Match` with the ETag gives 304, the `ETag` header and an empty body;
    - a wrong `If-Match` gives 412;
    - HEAD with `If-None-Match` gives 304.
  - `TestTrailingSlash`: GET or PUT on `a/` gives 400 `invalid_key`; HEAD on a missing `a/` gives 404; DELETE on `a/` gives 204.
  - `TestCheckOrder`, using memfake `Calls()`:
    - no credentials on an unknown store gives 401;
    - a read-only key doing PUT on an unknown store gives 403 `scope_missing`;
    - the right scope on an unknown store gives 404;
    - a bad key gives 400;
    - `.rumbu/x` gives 403 `reserved_prefix`;
    - a key outside the credential's prefixes gives 403 `prefix_not_allowed`;
    - a bad header gives 400 `invalid_request`;
    - `Calls()` is empty after each of these.
  - `TestPrefixOnDecodedKey` (B1-18), with a key limited to `docs/`:
    - `docs%2F..%2Fsecret` gives 400;
    - `secret%2Fx` gives 403 `prefix_not_allowed`;
    - `docs%2Fa` gives 201.
  - `TestBackendErrorsNotRelayed`:
    - `Fail("Get", &backend.Error{Kind: ErrUnavailable, Cause: "x-amz-request-id CANARYERR"})` gives 503 `backend_unavailable`, and `CANARYERR` is absent from the body and headers;
    - `ErrNotFound` gives 404, never 503.
  - `TestBudgetExhaustedHTTP`: 503 with `Retry-After: 1`.
  - `TestSlowClient408`: real socket, `PartReadTimeout` 200 ms. Send the headers and a 1 KiB chunk, then stall. The response is 408 `client_timeout`, and memfake has no open uploads.
  - `TestBrokenChunkedBody`: a malformed chunk size gives 400 `invalid_request` and the upload is aborted.
  - `TestRawWire` (ADR 0007's Phase 1 table), sending raw `PUT`, `GET` and `HEAD` lines over `net.Dial`:
    - `%2E`, `%2e` and `%2E%2E` give 400 `invalid_key`;
    - `%252E` gives 201, and GET then gives 200 for the stored key `%2E`;
    - `a%2Fb` and `a%252Fb` are two different stored keys;
    - `/objects/` gives 400;
    - `/objects/.` and `/objects/..` give 400;
    - `a//b` and `/a` are stored exactly as sent;
    - no response has a 3xx status or a `Location` header.
  - `TestAudit`:
    - PUT writes `object.write` / `allow` with `object_id`, `key_hmac`, `class: pii` and `visibility: private`;
    - GET writes `object.read` with `class: pii`;
    - HEAD, 404 and 400 write nothing;
    - DELETE writes `object.delete`;
    - a malformed key writes `auth.fail` with no actor id, and an unknown id writes it with the id;
    - a scope failure writes `policy.deny` with reason `scope_missing`;
    - a GET 503 writes `object.read` / `error` with reason `backend_unavailable`.
  - `TestCanaryNeverEscapes`:
    - Key `kyc/canary-7f3a9c2e.pdf`, sent both literally and as `%2F`.
    - Paths: PUT, GET, HEAD, DELETE, 404, 403 prefix, 503 and 412.
    - Assertion: `canary-7f3a9c2e` is absent from every stdout line (logs and audit), every response header, every response body except the PUT 201 `key` field, and `/metrics`.
  - `TestAccessLogLine`: one line per request, carrying `route=/v1/stores/{store}/objects/*` and an `hmac:` key, and no `canary`.
  - `TestImportBoundaries`, in `internal/archtest` with `go/parser` over `internal/`:
    - `key` imports nothing from `net`, `os` or `io/fs`;
    - only `internal/backend/s3` imports `github.com/aws/...`;
    - `backend` and `access` import none of `httpapi`, `auth`, `transfer`, `config`, `obs`;
    - `access` does no I/O;
    - nothing under `internal/` imports `httpapi`.
- [ ] **Step 2: Run the tests.** Command: `go test ./internal/httpapi/... ./internal/archtest/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Set the read deadline with `http.NewResponseController(w)`, and clear it with `SetReadDeadline(time.Time{})` once the body is done.
- [ ] **Step 4: Run all tests and lint.**
  - Command: `make test && make lint`. Expected: PASS.
  - Then prove the forbidigo rule works: add a temporary `_ = k.Raw()` in `internal/transfer`, run `make lint`, expect a forbidigo error, and revert.
- [ ] **Step 5: Stage.** Controller commit: `feat(httpapi): add proxy PUT, GET, HEAD and DELETE with audit and wire-level key tests`.

> **Usage checkpoint C.** Stop. Ask the owner to check `/usage` before Part D.

---

## Part D: process, gates and release

### Task 11: `cmd/rumbu`, with serve, healthcheck, apikey and graceful shutdown

**Files:** Modify `cmd/rumbu/main.go`, `main_test.go` and `Dockerfile`. Create `serve.go`, `healthcheck.go`, `apikey.go` and their tests.

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int`. Commands: `serve` (also the default when there are no args), `healthcheck`, `apikey new`, `version`. A usage error exits 2.
  - `type serveHooks struct{ newBackend func(name string, c config.Store) (backend.Backend, error); listening func(addr string) }`, for tests.
  - `serve` follows these steps:
    1. `config.Load` (error: exit 1, with the message on stderr);
    2. `key.Init`;
    3. logger, then warnings logged at WARN level;
    4. metrics;
    5. drivers wrapped in `backend.Instrument`;
    6. verifier, budget and service;
    7. audit `config.load` (actor `system` / `startup`);
    8. listen;
    9. `Readiness.Run`;
    10. `http.Server{ReadHeaderTimeout: 10s, IdleTimeout: 120s, MaxHeaderBytes: 64 << 10}`;
    11. on SIGTERM or SIGINT (`signal.NotifyContext`), or when `ctx` is cancelled: `Drain()`, sleep `DrainDelay`, `Shutdown` with `ShutdownTimeout`, then `Close()`; exit 0.
  - `healthcheck`:
    - it reads only `RUMBU_SERVER__ADDR` (default `:8080`), using `127.0.0.1` when the host is empty or `0.0.0.0`;
    - it sends `GET /health` with a 2 s timeout;
    - it exits 0 on 200 and 1 otherwise.
  - `apikey new` prints exactly two lines, `API_KEY=rmb_…` and `API_KEY_HASH=<id>:sha256:<hex>`.
  - Dockerfile:
    - `EXPOSE 8080`;
    - `HEALTHCHECK --interval=10s --timeout=3s CMD ["/rumbu","healthcheck"]`;
    - `ENTRYPOINT ["/rumbu"]` and `CMD ["serve"]`;
    - no `RUMBU_DEV` anywhere.

- [ ] **Step 1: Write the failing tests.**
  - `TestRunDispatch`: `version`, unknown command (exit 2) and `apikey new` (two lines matching the regexps; the hash agrees with the key).
  - `TestHealthcheck`: 200 gives 0, 503 gives 1, and a closed port gives 1.
  - `TestServeRefusesBadConfig`: exit 1, stderr names the variable, and stdout holds no `config.load`.
  - `TestServeEndToEnd`, using memfake hooks on `127.0.0.1:0` in dev mode:
    - the first stdout line with an `event` field is `config.load`;
    - after `/ready` is 200: PUT, GET and DELETE work;
    - the dev and U10 warnings appear as log lines.
  - `TestServeDrainsOnCancel`, with `DrainDelay` 300 ms:
    - a slow upload is in flight;
    - when `ctx` is cancelled, `/ready` returns 503 `draining` during the delay;
    - the upload completes;
    - `run` returns 0.
  - `TestShutdownAbortsInFlightUpload`, with `ShutdownTimeout` 100 ms: a stalled upload is aborted, memfake `OpenUploads() == 0`, and the exit code is 0.
- [ ] **Step 2: Run the tests.** Command: `go test ./cmd/rumbu/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Build `serve`, `healthcheck` and `apikey new` to the Interfaces block. `serve` converts `config.Transfer` into `transfer.Limits` (`BudgetBytes = BufferBudgetMiB << 20`) and wires `transfer.Hooks` and `backend.Instrument` to `obs.Metrics`.
- [ ] **Step 4: Run the tests and build the image.**
  - Command: `go test -race ./cmd/rumbu/... && make build && docker buildx build --load -t rumbu:dev .`. Expected: PASS.
  - Then `docker run --rm rumbu:dev apikey new` prints two lines.
- [ ] **Step 5: Stage.** Controller commit: `feat(cmd): add serve, healthcheck and apikey commands with graceful shutdown`.

### Task 12: quickstart, deployment notes and the CI quickstart job

**Files:** Create `docs/quickstart.md`, `docs/deployment.md` and `test/quickstart/run.sh`. Modify `.github/workflows/ci.yml` (new job `quickstart`) and `docs/README.md` (links).

- [ ] **Step 1: Write the quickstart.** Runnable blocks sit between `<!-- quickstart:start -->` and `<!-- quickstart:use -->` markers.
  - The start block:
    - `eval "$(docker run --rm ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.1 apikey new)"`;
    - a `docker run -d --name rumbu -p 127.0.0.1:8080:8080` with `RUMBU_DEV=true`, one store `files` taken from `$S3_ENDPOINT`, `$S3_REGION`, `$S3_BUCKET`, `$S3_ACCESS_KEY_ID` and `$S3_SECRET_ACCESS_KEY`, `PATH_STYLE=true`, and API key `quickstart` with all three object scopes and `PREFIXES='*'`.
  - The use block:
    - wait until `/ready` returns 200;
    - `curl -fsS -X PUT --data-binary`, then `GET` (compare the bytes), then `DELETE`.
  - The prose:
    - says dev mode is for local testing only;
    - explains how production differs: the three secrets, an HTTPS endpoint, and TLS in front;
    - gives the one-line opt-out note for later (`default_classification: none`, alpha.3).
- [ ] **Step 2: Write the deployment notes.** They cover:
  - terminate TLS in front of Rumbu (U10, and `server.allow_plain_http`);
  - nginx `proxy_pass http://upstream;` with no URI, and no `rewrite`. Before writing this, fetch nginx.org's `ngx_http_proxy_module` page to re-verify the wording. This closes the rulings carry item; record the fetch date;
  - Caddy's default `reverse_proxy`;
  - container memory of at least the budget plus 64 MiB, and `GOMEMLIMIT` at about 80% of the limit;
  - `/metrics` is unauthenticated and must be network-restricted (R38);
  - every replica shares all three secrets, which can come from `*_FILE`;
  - `docker stop -t` at least `DRAIN_DELAY + SHUTDOWN_TIMEOUT + 5s`;
  - one store in alpha.1;
  - a PUT over an existing key is last-writer-wins.
- [ ] **Step 3: Write `test/quickstart/run.sh`.**
  1. Bring up the backends and run `setup.sh`.
  2. Map `.env.backends` Garage values to the `S3_*` variables, with the endpoint `http://garage:3900`.
  3. Tag the locally built `rumbu:ci` as the quickstart image name.
  4. Extract and run the start block with `bash -euo pipefail`.
  5. Run `docker network connect rumbu-backends_default rumbu`.
  6. Run the use block.
  7. On exit, always run `docker rm -f rumbu` and print `docker logs rumbu` on failure. The logs hold no secrets because the config is never logged.

  Then add the CI job `quickstart`. It uses the pinned checkout and the existing buildx actions, runs `docker buildx build --load -t rumbu:ci .`, then `bash test/quickstart/run.sh`.
- [ ] **Step 4: Run it locally on OrbStack.** Command: `docker buildx build --load -t rumbu:ci . && bash test/quickstart/run.sh`. Expected: exit 0.
- [ ] **Step 5: Stage.** Controller commit: `docs: add quickstart and deployment notes; ci: run the quickstart against Garage`.

### Task 13: exit gates for memory, the S5 cases, benchmark baseline and image checks

**Files:**
- Create `test/gate/run.sh`, `test/gate/gate_test.go` (`//go:build gate`), `test/bench/main.go` (`//go:build bench`) and `scripts/image-check.sh`.
- Modify `.github/workflows/ci.yml` (job `gate`; the `image` job extended) and `scripts/check-pinned.sh` (also check `image:` lines in workflows).

**Gate run (`test/gate/run.sh`):**
- It starts the backends and runs `rumbu:ci` with `--memory=128m --memory-swap=128m -e GOMEMLIMIT=100MiB` on the compose network, in dev mode, with default limits.
- It runs `go test -tags gate -timeout 45m ./test/gate/`.
- Afterwards it asserts `docker inspect -f '{{.State.OOMKilled}}'` is `false` and the container is still running.
- It reads `/sys/fs/cgroup/system.slice/docker-<id>.scope/memory.peak`. If the file is present, it asserts the value is below 134,217,728. If the file is missing (local OrbStack), it skips with a message.
- It writes `gate-report.json` with the peak, `rumbu_process_max_rss_bytes` from `/metrics`, and the time per case.

**Gate cases** (`gate_test.go`, with names from ADR 0013 §6). Each streams a PRNG body chunked (unknown length) and verifies a GET through Rumbu by streaming SHA-256:
- `TestS5MP1GiB`: one 1 GiB upload.
- `TestS5MP4x256MiB`: four concurrent 256 MiB uploads.
- `TestS5MP16x64MiB`: sixteen concurrent 64 MiB uploads.
- `TestS5Abort`: the client drops at 300 MiB. Afterwards there is no object, and SDK `ListMultipartUploads` on the Garage bucket shows none for the key.

**Benchmark (`test/bench/main.go`):**
- It records a baseline only (overview §7.8): 50 × 1 MiB and 5 × 64 MiB PUT and GET, through Rumbu and directly to Garage with the SDK.
- It writes `bench.json` with throughput, p50 and p99 for each path, p99 overhead, and peak RSS.
- It has no threshold in alpha.1.

**Image check (`scripts/image-check.sh`, per C11):**
- It builds `linux/amd64,linux/arm64` and pushes to a local `registry:3` (pinned by digest) at `localhost:5000`.
- For each platform manifest found by `docker buildx imagetools inspect --raw`, it sums `layers[].size` and fails if the total is over 30,000,000 bytes.
- It fails if the config `User` is not `nonroot:nonroot` (or `65532`).
- It fails if `RUMBU_DEV` appears in the `Dockerfile` or in the image config `Env` (B3-1, B4-3).
- It prints the per-platform sizes.

- [ ] **Step 1: Write the gate test, run script, bench and image check.**
- [ ] **Step 2: Run them locally.** Command: `bash test/gate/run.sh`. Expected: all four cases pass, `OOMKilled=false`, and `gate-report.json` is written (the cgroup peak may be skipped on OrbStack).
- [ ] **Step 3: Run the image check.** Command: `bash scripts/image-check.sh`. Expected: both platforms are at or under 30,000,000 bytes, the user is non-root, and there is no `RUMBU_DEV`. Record the sizes in the commit body.
- [ ] **Step 4: Add the CI jobs.**
  - `gate` on every PR and push: `timeout-minutes: 60`. It uploads `gate-report.json` and `bench.json` with `actions/upload-artifact` (pinned).
  - `image`: replace the plain build with `scripts/image-check.sh`, with a `registry:3` service pinned by digest.
  - Extend `check-pinned.sh` to the workflow `image:` lines, then run it. Expected: `check-pinned: ok`.
  - Add `gate` and `bench` to `run.build-tags` in `.golangci.yml`, so that `make lint` covers the new files.
- [ ] **Step 5: Stage.** Controller commit: `test: add the 1 GiB memory gate, S5 cases, benchmark baseline and image checks`.

### Task 14: release pipeline and nightly fuzzing

**Files:** Create `.goreleaser.yaml`, `.github/workflows/release.yml` and `.github/workflows/nightly.yml`. Modify `ci.yml` (job `release-check`) and `CONTRIBUTING.md` (a short "Releasing" section).

- [ ] **Step 1: Write the goreleaser config.**
  - Builds: `linux` and `darwin` × `amd64` and `arm64`, `CGO_ENABLED=0`, `-trimpath`, and `-ldflags "-s -w -X main.version={{.Version}}"`.
  - Archives as `tar.gz`, plus `checksums.txt`.
  - Changelog from git, grouped by Conventional Commit type.
  - `release.prerelease: auto`.
  - No goreleaser docker section (C10).
- [ ] **Step 2: Write `release.yml`.**
  - It runs on `push: tags: ['v*']`, with `permissions: contents: write, packages: write` and `environment: release`.
  - Steps:
    1. checkout with `fetch-depth: 0`;
    2. setup-go;
    3. goreleaser-action, pinned, running `release --clean`;
    4. QEMU and buildx;
    5. `docker/login-action` to `ghcr.io` with `GITHUB_TOKEN`;
    6. `docker/metadata-action` with tags `type=semver,pattern={{version}}`, plus `{{major}}.{{minor}}` and `{{major}}` only when not a pre-release;
    7. `docker/build-push-action` with `linux/amd64,linux/arm64`, `build-args: VERSION=${{ github.ref_name }}` and `push: true`;
    8. a final step that runs `scripts/image-check.sh` against the pushed tag.
  - Pin every action by SHA with a version comment.
- [ ] **Step 3: Add `release-check` to `ci.yml`.** It runs `goreleaser check` and `goreleaser build --snapshot --clean` (no publish).
- [ ] **Step 4: Write `nightly.yml`.**
  - It runs on `schedule` (cron `17 3 * * *`) and `workflow_dispatch`, with read-only permissions.
  - It runs `FuzzParse` and `FuzzParseRange` for 10 minutes each with `-fuzztime 10m`, and uploads `testdata/fuzz` on failure.
  - This starts the "14 nightly runs" history that the Phase 5 gate needs.
- [ ] **Step 5: Verify locally.**
  - `go tool` cannot run goreleaser, so use the pinned binary in the scratchpad: `goreleaser check && goreleaser build --snapshot --clean`. Expected: binaries for 4 targets, each reporting `version` correctly.
  - `bash scripts/check-pinned.sh`. Expected: ok.
- [ ] **Step 6: Stage.** Controller commit: `ci: add goreleaser release pipeline to GHCR and nightly fuzzing`.

> **Usage checkpoint D.** Stop. Ask the owner to check `/usage` before the final review.

### Task 15 (controller): phase close, final review and PR

- [ ] **Step 1: Docs.**
  - Add a `docs/security/threat-model.md` §10 "alpha.1 evidence" table, mapping each alpha.1 mitigation to its test (the table below).
  - Update the `docs/delivery-plan.md` Status with a Phase 1 line.
  - Add the C1–C16 calls to `rulings.md` as controller rulings R43+, each pointing to this plan.
  - Add a README status line.
- [ ] **Step 2:** Run `make check && make fuzz-short && bash scripts/check-pinned.sh`, plus the compat, quickstart and gate runs locally. Expected: all pass.
- [ ] **Step 3:** Run a whole-branch review with one Sonnet reviewer over `git diff main...phase-1`, against this plan and the Global Constraints. Fix rounds go back to the implementer.
- [ ] **Step 4:** Push `phase-1`, then give the owner the compare URL and a PR body file in the scratchpad. `gh` is not logged in.
- [ ] **Step 5: Owner actions after merge.**
  1. Confirm CI is green on `main`.
  2. Add a required reviewer to the `release` environment.
  3. Push the tag `v0.1.0-alpha.1` (the controller does not push tags).
  4. Confirm the GHCR image and the release run's image check.

**alpha.1 threat-model mitigations and their tests**

| ID | Test(s) |
| --- | --- |
| B1-1 | `auth.TestVerify`, `TestVerifyAlwaysHashesOnce`; `httpapi.TestUnauthenticatedIdentical` |
| B1-2 | `httpapi.TestCheckOrder` |
| B1-12 | `transfer.TestBudgetExhausted`, `TestConcurrencyCap`, `TestTrickleClientTimesOut`, `TestBrokenBodyAborts`, `TestCancelWhileWaitingReleasesNothing`; `httpapi.TestSlowClient408`; gate `TestS5MP*`, `TestS5Abort` |
| B1-17 | `key.TestIsReserved`; `httpapi.TestCheckOrder` (reserved row) |
| B1-18 | `httpapi.TestPrefixOnDecodedKey`, `TestRawWire` (the list-cursor part is alpha.2) |
| B3-1 | `config.TestPlainHTTPEndpointRefusedOutsideDev`; `scripts/image-check.sh` |
| B3-5 | `httpapi.TestBackendErrorsNotRelayed`; `s3.TestErrorMapping` |
| B3-6 | `config.TestSecretsNeverPrinted`, `TestValueAndFileRefused`; `s3.TestErrorStringRedactsURL` |
| B3-7 | `httpapi.TestBackendErrorsNotRelayed` (503, never 404); `s3` transport timeouts (per-route timeouts are alpha.2) |
| B3-8 | `httpapi.TestReady` |
| B4-1 | `config.TestUnknownKeyRefused`, `TestEnvValuesNotExpanded` |
| B4-3 | `config.TestDevValue`; `scripts/image-check.sh` |
| B4-4 | `cmd.TestServeEndToEnd` (`config.load` line); `audit.TestConfigLoadLineExact` |
| B4-6 | `config.TestAPIKeyEntries` (a raw `rmb_` key is refused), `TestFileSecretRead`; the gitleaks `rumbu-api-key` rule |
| B4-7 | `config.TestMissingSecretRefusedOutsideDev` |
| U10 | `config.TestPlainHTTPListenerWarning`; `cmd.TestServeEndToEnd` (warning line) |

## Order and dependencies

The tasks run in this order:

0 → 1 → 2 → 3 → 4 → **A** → 5 → 6 → **B** → 7 → 8 → 9 → 10 → **C** → 11 → 12 → 13 → 14 → **D** → 15.

Bold letters are usage checkpoints. Tasks 6, 11, 12 and 13 need Docker (OrbStack). Only Task 6's compat run touches backend credentials, and those are local Garage and SeaweedFS keys only; no real-provider credentials are used in Phase 1.

## Verification (exit gate)

- **Quickstart:** CI job `quickstart` runs the `docker run` from `docs/quickstart.md` against Garage, and PUT, GET and DELETE succeed.
- **Memory:** CI job `gate` passes 1 × 1 GiB, 4 × 256 MiB and 16 × 64 MiB in a `--memory=128m` container. The 64 MiB budget is the default, `OOMKilled=false`, and `memory.peak` is below 128 MiB. The report is uploaded.
- **Image:** CI job `image` shows each platform at or under 30,000,000 bytes compressed, with a non-root user and no `RUMBU_DEV`.
- **Contract:** every handler test response passes `checkContract`, and `TestRoutesMatchSpec` passes.
- **Everything else:** `make check`, `make fuzz-short`, `check-pinned`, `secrets` and `spec` are green; `release-check` builds snapshot binaries.
- **Final step:** after the owner merges and tags, the release workflow publishes `ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.1`, and its image check passes.
