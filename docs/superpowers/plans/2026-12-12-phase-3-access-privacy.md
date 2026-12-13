# Phase 3: Access, privacy and PII defaults (`0.1.0-alpha.3`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Grow alpha.2 into `0.1.0-alpha.3`, in which visibility cannot leak, with no state and no rules. It adds:
- the rule engine (`internal/access`: patterns, defaults against ceilings, the class that is never lowered, effective visibility);
- `default_classification` and `rules` per store;
- rules applied on every write and read;
- conditional writes where the store honours them;
- the access GET and PATCH;
- `include=access` on list;
- the public route `/p/{store}/{key}`, with a per-IP rate limit, a bounded negative cache and hardened serving;
- `rumbu policy explain`;
- the carried Phase 2 items.

The exit gate passes on AWS and R2, as amended by R157 (B2 moves to beta.1). Garage and SeaweedFS run in CI.

**Architecture:**
- `access` becomes a per-store `Policy` that does no I/O. It is built once from config, and every handler asks it for a decision: `Effective`, `DecideWrite`, `DecideCopy`, `DecideFlip`, `PublicHeaders` and `Explain`.
- `transfer` receives the policy on every write. It also gains `SetAccess` (copy-to-self) and local precondition and range evaluation.
- The new `publicroute` package serves `/p/`. It knows only the backend, the policies, a `ratelimit.Limiter` and its own negative cache, and answers only fixed 404, 429 and 503 errors.
- A small `clientip` resolver gives the public route and the audit the same address, honouring `trusted_proxies`.

**Tech Stack:** Go 1.27 (toolchain go1.27.5), chi v5, AWS SDK for Go v2 (`service/s3` v1.117.1), `go.yaml.in/yaml/v3`, `golang.org/x/time/rate` (new direct dependency, latest release; the delivery plan's named limiter), `golang.org/x/sync/errgroup`, `golang.org/x/text/unicode/norm`, `prometheus/client_golang`, `pb33f/libopenapi-validator` (tests). CI runs Garage v2.6.0 and SeaweedFS 4.56.

**Spec (executors read all of these):**
- `docs/handover/2026-12-12-phase-3-commencement.md`
- `docs/delivery-plan.md` (the Phase 3 row and Tracks)
- ADRs `0001`, `0007`, `0008`, `0009`, `0010`, `0011`, `0013`, `0015` §6–§8, `0016`, `0017`
- `docs/architecture/overview.md` §2, §3.1, §3.2, §3.6, §7 and §8
- `docs/architecture/pii-and-visibility.md`
- `docs/security/threat-model.md`: every row marked `alpha.3`, §5 and U1/U7
- `api/openapi.yaml` (`getObjectAccess`, `patchObjectAccess`, `getPublicObject`, `listObjects` `include`, `AccessInfo`, `AccessPatch`) and `api/README.md`
- `docs/decisions/rulings.md`, including "Carried forward from Phase 0" (the Phase 3 rows) and "Carried to Phase 5"

## Context

Phase 2 is merged: PR #9 (`432e276`) and the gate fix PR #10 (`6f392be`, R156). `v0.1.0-alpha.2` is tagged. alpha.2 refuses every request for public visibility with `409 visibility_above_ceiling` (R80). Under the delivery plan, alpha.3 is the release that makes public serving safe:
- public serving with no state and no rules;
- PII-grade defaults for private objects;
- public PII only under generated keys;
- byte-identical 404s.

Owner rulings made while planning (2026-12-12), recorded in Task 0:
- **R157.** B2 is deferred to beta.1. The alpha.3 exit gate runs on AWS and R2. R40 and the delivery plan move "B2 must be run" to the beta.1 gate, and the owner's B2 account to-do moves there too. The b2 preset is unchanged.
- **R158.** `rumbu policy explain` prints the text format of the ADR 0010 examples:
  - human output only, with no `--json`;
  - a `--generated` flag to evaluate the key as a generated one;
  - config only, with no backend call;
  - the docs say the text may change between releases.
  
  The ADR 0010 §7 "proposed" status ends.
- **R159.** Conditional writes are adopted where the store honours them:
  - **Capability flag.** A new flag, `conditional_put`: `true` for aws, r2 and seaweedfs; `false` for garage, b2, gcs and custom.
  - **Conditions sent.** A content PUT over a HEADed key sends `If-Match: <HEAD ETag>`, or `If-None-Match: *` when the HEAD found nothing. A multipart upload sends the condition on `CompleteMultipartUpload`.
  - **A lost race.** It stores nothing and answers a new `409 write_conflict`, appended to ADR 0017.
  - **Where the flag is false,** the last writer still wins, as documented.
  
  This amends ADR 0011 §1 and C25.

## Global Constraints

Everything in the Phase 1 and Phase 2 plans' Global Constraints still holds: the toolchain, `-race`, no `unsafe`, no `io.ReadAll` on bodies, `key.Key` in the backend interface, the problem format, the audit line format, streaming, and the per-route timeouts and body limits. Additions follow.

**Safety**
- **`Key.Raw()`.** `.golangci.yml` adds `internal/access/` to the `Key.Raw` exclusion, because pattern matching needs the bytes. `access` never logs, so nothing there can leak a raw key.
- **Import rules** (`internal/archtest`, extended):
  - `access` imports only `backend`, `key` and the standard library or `x/text`;
  - `lru` imports nothing internal;
  - `ratelimit` imports only `lru`;
  - `clientip` imports nothing internal;
  - `publicroute` imports neither `httpapi`, `config` nor `listing`;
  - `access`, `key`, `lru` and `ratelimit` import neither `net/http`, `net` nor `os`;
  - only `backend/*` imports the AWS SDK.
- **Logs and responses.** No raw key, prefix, filename or client address appears in any log line, audit line, problem `detail` or metric label (C16). Keys stay HMAC-hashed for every class.
- **The public route** relays no backend status other than 200 or 206, and no backend header or body (R19). Its only error bodies are the three fixed ones from ADR 0017 §4, with no `detail` or `request_id`.

**Check order** (Phase 2 order, extended; no backend call before step 10)

| Step | Code | Notes |
| --- | --- | --- |
| 1 authenticate | `401 unauthenticated` | |
| 2 scope(s) | `403 scope_missing` | Access GET needs `objects:read`. Access PATCH needs `access:write` |
| 3 store | `404 not_found` | Identical body, not audited |
| 4 body | `415`, `413`, `400 invalid_request` | Access PATCH JSON at most 16 KiB |
| 5 key grammar | `400 invalid_key` | |
| 6 reserved prefix | `403 reserved_prefix` | |
| 7 credential prefix | `403 prefix_not_allowed` | |
| 8 parameters and headers | `400 invalid_request` and others | `include` takes only `access`, once |
| 8a access request, config only | `403 scope_missing` (public above the rule default without `access:write`), `409 visibility_above_ceiling`, `413 payload_too_large`, `415 unsupported_media_type` (rule limits from `Content-Length` and `Content-Type`) | Each writes `policy.deny` (C8) |
| 9 capability | `501 capability_not_supported` | Copy and move also need `copy_replace_metadata`. The access PATCH needs `server_side_copy` and `copy_replace_metadata` |
| 10 backend | `409 class_cannot_be_lowered`, then `sensitive_cannot_be_public`, then `public_pii_needs_opaque_key` (`policy.deny`); `409 write_conflict`, `409 copy_conflict`, `501 requires_index` (outcome `error`) | |

**Public route order (C12):**
1. Rate limit: `429`.
2. Any method other than GET: `404`.
3. Unknown store, invalid key or reserved prefix: `404`.
4. Negative cache hit: `404`.
5. Backend call. A Range or `If-Range` request gets a HEAD; any other gets a GET. A failure is `503`; a missing object is `404` and is cached.
6. Effective visibility is not `public`: `404`, cached.
7. Preconditions, evaluated locally: `412` or `304`.
8. Range, evaluated locally: `416`, or a ranged GET that is verified again.
9. Serve.

**Values** (copied from the ADRs or set by this plan's calls)

| Item | Value |
| --- | --- |
| `public_cache_ttl` | `0` to `1h` inclusive. Absent or `0` means `Cache-Control: no-store` |
| Public `Cache-Control` with a TTL | class `none`: `public, max-age=<s>`; `internal` and `pii`: `private, max-age=<s>` |
| Inline on the public route | `image/png`, `image/jpeg`, `image/webp`, `image/gif` only |
| Hardened public `pii` headers | `X-Robots-Tag: noindex, nofollow` and `Referrer-Policy: no-referrer` |
| Every public 200, 206 and 304 | `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` |
| Rate limit (per client) | 50 per second, burst 100, 10,000 clients in an LRU; IPv6 keyed by `/64` |
| Public `429` | Fixed body, `Retry-After: 1` |
| Negative cache | TTL 5 s, 10,000 entries; TTL `0s` disables it |
| `include=access` | Default and maximum `limit` 100; HEAD per file with 8 workers |
| Access PATCH body | At most 16 KiB JSON |
| Flip size limit | 5,368,709,120 bytes; above it, `501 requires_index` |
| Fixed public bodies | Exactly the three JSON lines of ADR 0017 §4, with `Content-Type: application/problem+json`, `Cache-Control: no-store` and `Content-Length` |

**Presets** (C1 table plus R159)

| Flag | garage | seaweedfs | aws | r2 | b2 | gcs | custom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `conditional_put` (new) | false | true | true | true | false | false | false |

**New config names.** The env form is shown. The YAML path is the same name lowercased with `.` (for example `public.rate_limit.per_second`).

| Env name | Default | Notes |
| --- | --- | --- |
| `RUMBU_STORES__<NAME>__DEFAULT_CLASSIFICATION` | `auto` | `auto`, `none`, `internal`, `pii` or `sensitive` |
| `stores.<name>.rules` | none | **YAML only.** The env name `RUMBU_STORES__<NAME>__RULES` refuses startup with `rules can only be set in the config file` (C5) |
| `RUMBU_STORES__<NAME>__CAPABILITIES__CONDITIONAL_PUT` | the preset's value | Generated from `backend.FlagNames()` |
| `RUMBU_SERVER__TRUSTED_PROXIES` | none | CIDRs, or bare addresses meaning one host; a comma list in env, a sequence in YAML |
| `RUMBU_SERVER__CLIENT_IP_HEADER` | `X-Forwarded-For` | A header token; `Forwarded` (RFC 7239) is refused |
| `RUMBU_PUBLIC__RATE_LIMIT__PER_SECOND` | `50` | A decimal above 0 |
| `RUMBU_PUBLIC__RATE_LIMIT__BURST` | `100` | At least 1 |
| `RUMBU_PUBLIC__RATE_LIMIT__CLIENTS` | `10000` | At least 1 |
| `RUMBU_PUBLIC__NEGATIVE_CACHE__TTL` | `5s` | At least 0; `0s` disables |
| `RUMBU_PUBLIC__NEGATIVE_CACHE__ENTRIES` | `10000` | At least 1 |

**Rule fields** (inside `stores.<name>.rules[N]`, where N counts from 1 as in ADR 0010): `match` (required); `visibility`; `classification`; `max_visibility`; `presign_direct` (a strict bool); `signed_url_max_ttl` (above 0); `public_cache_ttl` (0 to 1h); `max_bytes` (an integer, or a `KiB`, `MiB`, `GiB` or `TiB` suffix, above 0); `allowed_types` (a non-empty sequence of lowercase `type/subtype` or `type/*`). An unknown field, or a rule that sets nothing beyond `match`, refuses startup.

**New problem code (R159):** `write_conflict` | 409 | `Write conflict` | A content write lost a race: the object changed between Rumbu's read and its write, on a store that honours conditional writes. Nothing was stored.

**New metric:** `rumbu_public_negative_cache_hits_total`. The public route's statuses are counted by the existing HTTP metrics under the route pattern `/p/*`, never the path.

**Process (the owner's standing rules)**
- **Branch.** Work on `phase-3`.
- **Commits.** Sonnet implementers stage only. The controller commits with `git commit -s`, signed by the owner's SSH agent, using Conventional Commits and ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Signing.** If the signer refuses, keep the work staged, ask the owner and retry. Never bypass signing. To batch-sign, use `git -c commit.gpgsign=false commit -s`, never push those commits, and re-sign them with `git rebase -f -S <last signed>` before pushing.
- **Git network access.** Every fetch and push needs the owner's approval through the credential helper. Push only `phase-3`.
  - **Workflow changes.** A push that changes `.github/workflows/*` (Task 14) is held by SmartSort Pro, so the owner pushes it with `! git push -u origin phase-3`.
  - **PRs.** `gh` is not logged in, so the owner gets a compare URL and a PR body file.
- **Containers.** Run on OrbStack: `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock`, with a throwaway `DOCKER_CONFIG` in the scratchpad. Never modify `~/.docker`. Leave containers you did not start alone.
- **Credentials.** Never print, `cat` or echo them. `spikes/.env.spikes` and `test/backends/.env.backends` are sourced only, and variable names are listed with `sed 's/=.*//'`. Subagents never see real credentials, and real-provider runs are the controller's alone.
- **Pinning.** Every new Action is pinned to a 40-hex SHA from `git ls-remote`, and every image by `@sha256:`.
- **Decisions.** An ADR decision changes only with the owner. New rulings go into `docs/decisions/rulings.md`.
- **Usage budget.** Stop at each checkpoint so the owner can check `/usage`. The goal is under 50% of the weekly limit.

## Review Focus

These are the five input classes most likely to hurt a user that no single task's happy-path tests reach. Each one's test is pinned in the named task.

1. **Objects stamped `public` that must still 404.** The cases are:
   - a wrong-case `Public`;
   - class `PII` (which fails closed to `sensitive`);
   - `rumbu-v: 2`;
   - `pii` under a caller-chosen key stamped by hand;
   - a rule added later that makes the key `sensitive`, or sets `max_visibility: private`;
   - duplicate metadata names that differ only in case.
   
   What a user expects: the same 404 bytes as a missing object, on GET, Range and conditional requests.
   - Tests: `TestEffective` (Task 2), `TestIdentical404s` (Task 11), `TestPublicWire404Identical` (Task 12) and `HTTP-PUB-404` (Task 14).
2. **The object changes between the public route's HEAD and its ranged GET.** It is either flipped to private or overwritten.
   - What a user expects: private bytes are never served. A flip gives the 404, and a changed ETag gives the fixed 503.
   - Tests in Task 11: `TestRangeRaceFlippedPrivate` and `TestRangeRaceChanged`.
3. **Rule patterns at the edges.** The cases are:
   - `p/**` against the key `p`;
   - a leading or middle `**`;
   - empty segments in `a//b`;
   - keys with a trailing slash;
   - non-NFC literals;
   - a shuffled rule list.
   
   What a user expects: exactly ADR 0010 §1, and an order that never matters.
   - Tests: `TestMatch`, `TestParsePatternRefuses` and `FuzzOverlap` (Task 1); `TestShuffleInvariant` (Task 2).
4. **A spoofed `X-Forwarded-For`.** The cases are:
   - a header from a peer outside `trusted_proxies`;
   - several header lines;
   - every entry trusted;
   - a visitor rotating addresses inside one IPv6 `/64`.
   
   What a user expects: the limiter and the audit use the right client, and spoofing gains nothing.
   - Tests: `TestClientIPUntrustedIgnoresHeader`, `TestClientIPRightmostUntrusted`, `TestClientIPMultipleLines` and `TestLimiterIPv6Slash64` (Task 10).
5. **A state change cut short.** The cases are:
   - a client that leaves during a flip, copy or move;
   - a conditional `CompleteMultipartUpload` that loses its race after a long upload.
   
   What a user expects:
   - a server-side change that has started finishes and is audited;
   - a lost race stores nothing and leaves no open multipart upload.
   
   Tests: `TestFlipFinishesAfterClientGone` and `TestMoveFinishesAfterClientGone` (Task 7); `TestConditionalCompleteAbortsOnConflict` (Task 6).

## Calls made in this plan (open to the owner's veto)

Task 0 records C1–C18 as rulings R160–R177.

| # | Call |
| --- | --- |
| C1 | **Effective visibility.** An object is effectively `public` only while it is stamped `public` and public is legal for it now: the current `max_visibility` allows it, its class is not `sensitive`, and `pii` is under a generated key. Otherwise it is effectively `private`. The derived class follows the effective visibility. The public route, the authenticated headers, `include=access`, the access GET and the audit all read this one value. |
| C2 | **`classification_source`.** It is `object` when the stamped class is at least every matching rule's class. It is `rule` when a matching rule's class is higher, or when there is no stamp. It is `default` when neither a stamp nor a rule class exists. |
| C3 | **Copy and move carry the source's explicit class.** That includes the classes of rules that match the source key now (ADR 0010 §5 at decision time), so copying an unstamped `kyc/` object to `public/` cannot drop its rule class. The destination class is the highest of that class, the destination's existing stamp and the destination's rules. |
| C4 | **`**` matching.** A trailing `**` matches one or more segments, and any other `**` matches zero or more. This is how ADR 0010 §1's "`p/**` matches `p/` but not `p`" holds. |
| C5 | **Rule config.** Rules are set only in YAML; the env name refuses startup with a message saying so. A rule that sets nothing refuses startup. `allowed_types` entries are matched as the media type without parameters, lowercased. A type is allowed when every matching rule's list allows it, with `type/*` matching any subtype. A pair of overlapping rules with no common type logs a startup warning; only pairs are checked. Rule numbers and YAML paths count from 1. |
| C6 | **Ceilings enforced in alpha.3.** `max_visibility` applies to writes, flips and the public route. `public_cache_ttl` applies to the public route. `max_bytes` and `allowed_types` apply to the proxy PUT, `createObject`, the copy and move destination, and the metadata PATCH `content_type`. `presign_direct` and `signed_url_max_ttl` are parsed, validated and shown by `explain`, and take effect in beta.1. A rule refusal writes `policy.deny` with the returned code. |
| C7 | **Public serving headers.** They are as given in the Values table. Shared or CDN caching applies only to class `none`; a classified public object can be cached only `private`. |
| C8 | **Write checks.** The config-only checks run at step 8a, before any backend call. A chunked body that grows past `max_bytes` aborts with `413` and stores nothing. After the HEAD, the 409s are checked in this order: `class_cannot_be_lowered`, `sensitive_cannot_be_public`, `public_pii_needs_opaque_key`. |
| C9 | **Access PATCH.** It needs `server_side_copy` and `copy_replace_metadata`. A request that changes nothing makes no copy, but it is still answered 200 and audited as `access.change`. The resulting visibility and class are checked together, so raising a public object to `sensitive` without asking for `private` is `409 sensitive_cannot_be_public`. A key ending in `/` is `400 invalid_key`, as on `getObject`. The access GET needs `objects:read` and is not audited. |
| C10 | **Server-side work finishes.** Copy, move, the metadata PATCH and the access PATCH run on a context detached from the client once their backend work starts. That context keeps the route's deadline. A client that leaves no longer cuts a change short or loses its audit line. This closes the carried item "audit a move cut short". |
| C11 | **`include=access`.** `limit` defaults to 100, and a higher value is capped at 100. Files are HEADed with 8 workers. An entry whose HEAD finds nothing is dropped. Any other HEAD failure answers `503 backend_unavailable`. Folders get no `access` member. |
| C12 | **Public route flow.** It runs in the order given above.<br>• **Non-GET requests.** Every method other than GET, and every malformed `/p/` path, gets the fixed 404.<br>• **Ranged path.** HEAD, local checks, then a ranged GET. The GET's metadata must still be servable, or the answer is 404. Its ETag must equal the HEAD's, or the answer is the fixed 503.<br>• **Evaluation.** An `If-Modified-Since` later than now is ignored. A multi-range or malformed `Range` is served as a full `200`.<br>• **Answers.** `412` and `416` have empty bodies, and `416` carries `Content-Range: bytes */<size>`. `304` carries `ETag`, `Last-Modified` and `Cache-Control`.<br>• **Mid-stream failure.** It aborts the connection with `http.ErrAbortHandler`. |
| C13 | **Public audit.** A public read of an `internal` or `pii` object that returns a body (200 or 206) writes `object.read` with actor `{"type":"public"}` and no `id`, plus the hashed `client_ip`. Public 304, 412, 416, 404, 429 and 503 answers are not audited. |
| C14 | **Negative cache.** It is keyed by the key's HMAC ref (`key.Ref.HMAC()`, so no raw key is held) and holds missing, private and unservable objects, never errors. A replica forgets a key after its own PUT, create or flip leaves the object public. Other replicas see the change within the TTL (P-10). |
| C15 | **Client IP (U1).** The header is read only when the socket peer is in `trusted_proxies`. Rumbu reads every line of the header, splits on commas, walks right to left skipping trusted entries, and takes the first untrusted one, with or without a port. If no entry qualifies or one does not parse, it uses the socket address. The rate limiter and the audit `client_ip` use the result. |
| C16 | **Keys stay hashed for every class.** The overview's `access.LogKey` exception for class `none` is not built. |
| C17 | **Audit carry items (Phase 0, Phase 3 rows).** `actor.id` is absent for `public`. A 404 is never audited. `capability_not_supported` and `requires_index` are audited as `outcome: error` of the operation. `policy.deny` and `auth.fail` leave out `class` and `visibility` when the object was not read. |
| C18 | **`rumbu policy explain`.** The form is `rumbu policy explain [--config <path>] [--generated] <store> <key>`. It loads config the way `probe` does, with exit codes 0 for success, 1 when the config is refused, and 2 for a usage error, an unknown store, an invalid key or a reserved key. The line formats are in Task 13. |

---

## Part A: the rule engine (pure code)

### Task 0: Branch, records and rulings

**Files:**
- Create: `docs/superpowers/plans/2026-12-12-phase-3-access-privacy.md` (this plan)
- Commit: `docs/handover/2026-12-12-phase-3-commencement.md` (uncommitted on `main`)
- Modify: `docs/decisions/rulings.md`, `docs/delivery-plan.md`

- [ ] **Step 1:** `git switch -c phase-3` from `main` at `6f392be`. Copy this plan to the path above.
- [ ] **Step 2:** Append rulings R157–R159 (owner) and R160–R177 (C1–C18) to `rulings.md`. Use the table format of R80–R155, cite this plan, and add the date 2026-12-12.
- [ ] **Step 3:** In `rulings.md`, amend R40's row with "Amended 2026-12-12 (R157): B2 runs before beta.1, not alpha.3". In "Carried forward from Phase 0", mark the four Phase 3 rows with the task that closes them (C17 in Task 7, Range cases in Task 9).
- [ ] **Step 4:** In `delivery-plan.md`:
  - amend the alpha.3 exit gate to "On AWS and R2 (B2 moves to beta.1, R157)";
  - add "B2 (moved from alpha.3, R157)" to the beta.1 row's gate;
  - add a Status line.
- [ ] **Step 5:** Stage. The controller commits `docs: start phase 3 with the plan, handover and rulings R157-R177`.

### Task 1: Rule patterns

**Files:**
- Create: `internal/access/pattern.go`, `internal/access/pattern_test.go`, `internal/access/pattern_fuzz_test.go`
- Modify: `.golangci.yml` (allow `Key.Raw` in `internal/access/`)

**Interfaces:**
- Produces:
  - `type Pattern struct` (unexported fields);
  - `func ParsePattern(s string) (Pattern, error)`;
  - `func (p Pattern) Match(raw string) bool`;
  - `func (p Pattern) Specificity() int`;
  - `func (p Pattern) Exact() bool`;
  - `func (p Pattern) Prefix() string`;
  - `func (p Pattern) String() string`;
  - `func Overlap(a, b Pattern) (example string, ok bool)`.

- [ ] **Step 1: Write the failing tests**
  - **`TestParsePatternRefuses`.** Each of these is an error: `""`, `"/a"`, `"a/./b"`, `"a/../b"`, `"."`, `"**/**"`, `"a/**/**/b"`, `"img*"`, `"a**"`, `"a/*b/c"`, `"é"` (not NFC) and `"\xff"`.
  - **`TestMatch`.** A table of (pattern, key, want):
    - `p/**`: `p/` true, `p/a` true, `p/a/b` true, `p//` true, `p` false, `q/a` false;
    - `a/**/c`: `a/c` true, `a/x/c` true, `a/x/y/c` true, `a/c/d` false;
    - `**/c`: `c` true, `x/c` true;
    - `a/*/c`: `a/x/c` true, `a//c` true, `a/x/y/c` false;
    - `*`: `a` true, `a/b` false;
    - `a/b`: `a/b` true, `a/b/` false;
    - `**`: `a` true, `a/b/` true.
  - **`TestSpecificity`.** `public/**` is 7, `a/*/c` is 2, `a/b/**` is 4 and `**` is 0. `a/b/` is 4 with `Exact()` true.
  - **`TestOverlap`.**
    - `(a/*/c, a/**)` is ok with the example `"a/x/c"`;
    - `(a/*/x, a/*/y)` is not ok;
    - `(p/**, p)` is not ok;
    - `(a/b/**, a/*/c)` is ok with `"a/b/c"`;
    - `(**/x, y/**)` is ok, and both patterns match its example.
  - **`FuzzOverlap(a, b, k string)`.** Skip unparsable patterns. If both patterns match `k`, `Overlap` must be ok. If it is ok, both must match the example.
- [ ] **Step 2:** Run `go test ./internal/access/ -run 'Pattern|Match|Specificity|Overlap'`. It fails: undefined.
- [ ] **Step 3: Implement**
  - **Splitting.** `strings.Split` on `/` keeps empty segments.
  - **Matching** is a segment matcher with C4's rule for a trailing `**`.
  - **Overlap** is a memoised recursion over the segment indices `(i, j)`. It returns the example's segments. Wildcard-only positions become `x`, and `**` takes as few segments as it can. This exact choice gives the ADR text `"a/x/c"`.
  - **Literals** must be valid UTF-8 and NFC (`norm.NFC.IsNormalString`).
- [ ] **Step 4:** Run the same tests and `go test -fuzz=FuzzOverlap -fuzztime=30s ./internal/access/`. They pass.
- [ ] **Step 5:** Stage. Commit `feat(access): rule patterns with matching, specificity and overlap`.

### Task 2: Policy, evaluation and effective state

**Files:**
- Create: `internal/access/policy.go`, `internal/access/effective.go`, `internal/access/policy_test.go`, `internal/access/effective_test.go`

**Interfaces:**
- Consumes: Task 1's `Pattern` and `Overlap`.
- Produces:
  - **The default class.**
    - `type DefaultClass uint8`, with `DefaultAuto` (zero), `DefaultNone`, `DefaultInternal`, `DefaultPII` and `DefaultSensitive`;
    - `func ParseDefaultClass(s string) (DefaultClass, bool)`, which accepts exact lowercase only;
    - `String()`.
  - **Rules.**
    - `type Rule struct`, with fields:
      - `Match string`;
      - `Visibility, MaxVisibility *backend.Visibility`;
      - `Class backend.Class` (`ClassUnset` means not set);
      - `PresignDirect *bool`;
      - `SignedURLMaxTTL time.Duration` (0 means not set);
      - `PublicCacheTTL *time.Duration`;
      - `MaxBytes int64` (0 means not set);
      - `AllowedTypes []string` (nil means not set).
    - `type RuleError struct{ Rule int; Field, Msg string }`, with `Rule` counted from 1.
    - `type ConflictError struct{ A, B int; Prefix, Example string }`. Its `Error()` is exactly `rules 1 and 2 set visibility differently, are equally specific (prefix "a/") and both match "a/x/c"`.
  - **The policy.**
    - `func NewPolicy(def DefaultClass, rules []Rule) (*Policy, []string, error)`, where the `[]string` holds the warnings;
    - `func DefaultPolicy() *Policy` (auto, no rules).
  - **Evaluation.**
    - `type Matched struct{ Rule int; Pattern, Prefix string; Specificity int }`;
    - `type Setting[T any] struct{ Value T; Set bool; Rules []int }`. For `Visibility`, `Rules[0]` is the winner and the rest are the other setters in ascending order. For a ceiling, `Rules` lists every setter in ascending order;
    - `type TypeList struct{ Rule int; Types []string }`;
    - `type Eval struct` with fields:
      - `Matched []Matched`;
      - `Visibility Setting[backend.Visibility]`;
      - `Class Setting[backend.Class]`;
      - `MaxVisibility Setting[backend.Visibility]`;
      - `PresignDirect Setting[bool]`;
      - `SignedURLMaxTTL, PublicCacheTTL Setting[time.Duration]`;
      - `MaxBytes Setting[int64]`;
      - `AllowedTypes []TypeList`.
    - `func (e Eval) TypeAllowed(contentType string) bool`;
    - `func (p *Policy) Evaluate(k key.Key) Eval`.
  - **Effective state.**
    - `type Source uint8`, with `SourceDefault`, `SourceRule` and `SourceObject`, whose `String()` gives `default`, `rule` and `object`;
    - `type Effective struct{ Visibility backend.Visibility; Class backend.Class; Source Source }`;
    - `func (p *Policy) Effective(k key.Key, m backend.Meta) Effective` (C1, C2).

- [ ] **Step 1: Write the failing tests**
  - **`TestNewPolicyErrors`.** These are refused:
    - the ADR 0010 "refuses startup" config, as a `*ConflictError` with the exact message above;
    - `public_cache_ttl` of 2h, as a `RuleError` on field `public_cache_ttl`;
    - `PublicCacheTTL` of -1s;
    - a rule with only `Match`;
    - an invalid pattern, on field `match`;
    - `allowed_types` of `[]`;
    - `allowed_types` of `["Image/PNG"]`;
    - `allowed_types` of `["image/png; q=1"]`;
    - `SignedURLMaxTTL` of -1;
    - `MaxBytes` of -5.
    
    These load: `a/*/x` with `a/*/y`; two identical patterns with the same value; and exact `a/b/` against `a/b/**` with different visibilities.
  - **`TestNewPolicyWarnsDisjointTypes`.** `x/**` with `["image/*"]` and `x/y/**` with `["text/plain"]` give one warning that names both rules.
  - **`TestEvaluateExamples`.** Load ADR 0010 examples 1 to 3 and check each key's `Visibility`, `Class`, `MaxVisibility`, `SignedURLMaxTTL` and `MaxBytes` (value and `Rules`) as the ADR states. For example, `kyc/u1/scans/a.png` gives `Class{ClassSensitive, Rules [4 5]}`, `SignedURLMaxTTL 5m [4 5]` and `MaxBytes 5MiB [4 5]`.
  - **`TestShuffleInvariant`.** Shuffle example 3's rules 200 times with a seeded `math/rand/v2`. For the keys `public/drafts/x.txt`, `public/ids/a.png`, `kyc/u1/scans/a.png`, `a/b/c`, `a/x/c`, `a/b/z` and `notes/t`, the values (not the rule numbers) of every setting are unchanged.
  - **`TestEffective`.** A table of (policy, key, `backend.Meta`) to `Effective`:
    - auto, unstamped private gives `(private, pii, default)`;
    - unstamped public gives `(public, none, default)`;
    - stamped `pii`, public and generated gives `(public, pii, object)`;
    - stamped `pii`, public and caller-chosen gives `(private, pii, object)`;
    - stamped public under a `sensitive` rule gives `(private, sensitive, rule)`;
    - stamped `none` under a `pii` rule gives `(…, pii, rule)`;
    - stamped public under `max_visibility: private` gives `private`;
    - `DefaultPII` with an unstamped public object under a caller key gives `(private, pii, default)`;
    - `DefaultNone` with an unstamped private object gives `(private, none, default)`;
    - `DecodeMeta` of `rumbu-v: 2` with a public stamp gives `(private, sensitive, object)`.
- [ ] **Step 2:** Run `go test ./internal/access/`. It fails: undefined.
- [ ] **Step 3: Implement**
  - **The conflict check.** For every pair of rules that both set `visibility` to different values, with equal `Specificity()` and equal `Exact()`, call `Overlap`. The first hit, in rule order, is the error.
  - **The class** is the highest of the matching rules' classes.
  - **Ceilings** take the strictest value.
  - **`Effective`** follows C1 exactly: the explicit class is the highest of the stamp and the rule classes. If the object is stamped public and public is legal, it is public with that class, or with the default for public. Otherwise it is private with the explicit class, or the default for private.
- [ ] **Step 4:** Run `go test -race ./internal/access/`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(access): per-store policy with defaults, ceilings and effective state`.

### Task 3: Decisions and serving headers

**Files:**
- Create: `internal/access/decide.go`, `internal/access/serve.go`, `internal/access/decide_test.go`, `internal/access/serve_test.go`
- Modify: `internal/access/access.go`. It keeps the alpha.1 `DecideWrite`, `DecideCopy` and `Resolve` until Task 5 removes them; mark each `// Deprecated: removed in Task 5`.

**Interfaces:**
- Consumes: Task 2's `Policy`, `Eval` and `Effective`.
- Produces:
  - **Errors.** `ErrVisibilityAboveCeiling` and `ErrClassCannotBeLowered` already exist. New: `ErrPublicPIINeedsOpaqueKey`, `ErrSensitiveCannotBePublic`, `ErrAccessWriteNeeded`, `ErrAboveMaxBytes` and `ErrTypeNotAllowed`.
  - **Checks before the backend.**
    - `func (p *Policy) CheckWriteRequest(k key.Key, req WriteRequest, mayWriteAccess bool) error`, config-only;
    - `func (p *Policy) CheckContent(k key.Key, size int64, contentType string) error`, where `size` -1 means unknown.
  - **Decisions.**
    - `func (p *Policy) DecideWrite(k key.Key, existing *backend.Meta, req WriteRequest) (backend.Meta, Effective, error)`. The ID is left empty.
    - `func (p *Policy) DecideCopy(src key.Key, srcMeta backend.Meta, dst key.Key, dstExisting *backend.Meta) (backend.Meta, Effective)`. It returns private, no `KeyGenerated` and an empty ID.
    - `type AccessChange struct{ Visibility backend.Visibility; VisibilitySet bool; Class backend.Class }`.
    - `func (p *Policy) DecideFlip(k key.Key, existing backend.Meta, c AccessChange) (backend.Meta, Effective, error)`. It keeps `ID` and `KeyGenerated`.
  - **Serving headers.**
    - `func ServeHeaders(c backend.Class, contentType, filename string) (disposition, cacheControl string)`, moved unchanged into `serve.go`;
    - `type PublicServe struct{ Disposition, CacheControl string; Hardened bool }`;
    - `func (p *Policy) PublicHeaders(k key.Key, eff Effective, contentType, filename string) PublicServe`.

- [ ] **Step 1: Write the failing tests**
  - **`TestCheckWriteRequest`.**
    - with no rules, a public request without `access:write` gives `ErrAccessWriteNeeded`, and with it gives nil;
    - under a `public/**` default, a public request without `access:write` gives nil;
    - under `max_visibility: private`, a public request with `access:write` gives `ErrVisibilityAboveCeiling`;
    - a private request always gives nil.
  - **`TestCheckContent`.**
    - with `max_bytes` 5MiB, 5MiB+1 is `ErrAboveMaxBytes`, and size -1 is nil;
    - `["image/*"]` allows `"image/png; charset=x"` and `"IMAGE/PNG"`, and refuses `text/html` with `ErrTypeNotAllowed`;
    - two rules with `[image/*]` and `[image/png]` allow `image/png` and refuse `image/gif`.
  - **`TestDecideWrite`.** One table row each:
    1. no rules and no request: `Meta{Private, ClassUnset}`, effective `(private, pii)`;
    2. public request under a caller key: `Meta{Public, Unset}`, effective `none`;
    3. public plus class `pii` under a caller key: `ErrPublicPIINeedsOpaqueKey`;
    4. the same with `Generated`: `Meta{Public, PII, KeyGenerated}`;
    5. public under a `sensitive` rule: `ErrSensitiveCannotBePublic`;
    6. an existing `pii` stamp and request class `internal`: `ErrClassCannotBeLowered`;
    7. a `pii` rule and request class `none`: `ErrClassCannotBeLowered`;
    8. an existing `pii` public stamp and no request: `pii` inherited, `Private` (visibility is never inherited);
    9. example 3's `public/ids/a.png` with no request: clamped to `Private`, class `pii` stamped;
    10. a `public/**` default inside `max_visibility: private`: clamped to `Private`;
    11. the filename is kept for a public `none` object and dropped for a private derived `pii` one;
    12. `DefaultPII` with a public request under a caller key: `ErrPublicPIINeedsOpaqueKey`;
    13. a request that both lowers the class and asks for `sensitive` public: `ErrClassCannotBeLowered`, which is checked first.
  - **`TestDecideCopy`.**
    - a stamped `pii` source gives a private `pii` destination;
    - an unstamped source under `kyc/** sensitive` gives `sensitive` (C3);
    - an existing `sensitive` destination stamp and a `none` source give `sensitive`;
    - a destination rule `internal` with an unstamped source gives `internal`;
    - `KeyGenerated` is never set;
    - the filename is carried only for a destination class of `none` or `internal`.
  - **`TestDecideFlip`.**
    - unstamped private to public gives `Meta{Public, Unset}` with effective `none`, keeping `ID` and `KeyGenerated`;
    - a stamped `pii` under a caller key, made public, gives `ErrPublicPIINeedsOpaqueKey`; a generated key gives ok;
    - `sensitive` made public gives `ErrSensitiveCannotBePublic`;
    - raising a public object to `sensitive` without a visibility gives `ErrSensitiveCannotBePublic` (C9);
    - lowering gives `ErrClassCannotBeLowered`;
    - `max_visibility: private` gives `ErrVisibilityAboveCeiling`;
    - a public `none` object that has a filename, flipped to private, loses the filename;
    - matching rule classes are stamped on the flip.
  - **`TestPublicHeaders`.**
    - `none`, `image/png`, no TTL: `inline`, `no-store`, not hardened;
    - `none` with `public_cache_ttl` 10m: `public, max-age=600`;
    - `pii` with 10m: `private, max-age=600`, hardened;
    - `pii` with `image/svg+xml`: `attachment`;
    - `internal` with `text/html` and a filename: `attachment; filename*=UTF-8''…`;
    - a `pii` filename is never added;
    - TTL 0: `no-store`.
- [ ] **Step 2:** Run `go test ./internal/access/`. It fails.
- [ ] **Step 3:** Implement the decisions as the Global Constraints and C1, C3, C6, C8 and C9 state. Error precedence: lowered, then sensitive, then pii.
- [ ] **Step 4:** Run `go test -race ./internal/access/`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(access): write, copy and flip decisions and public serving headers`.

> **Usage checkpoint 1.** Stop. The owner checks `/usage` before Part B.

## Part B: config and the authenticated routes

### Task 4: Store policy config

**Files:**
- Create: `internal/config/rules.go`, `internal/config/rules_test.go`
- Modify: `internal/config/fields.go` (`DEFAULT_CLASSIFICATION`), `internal/config/yaml.go` (walk `stores.<name>.rules` as a sequence of mappings, with paths and lines), `internal/config/config.go` (`Store.Policy *access.Policy`, built after load; warnings returned with the other startup warnings)

**Interfaces:**
- Consumes: `access.NewPolicy`, `access.ParseDefaultClass`, `access.Rule`, `*access.RuleError`, `*access.ConflictError`.
- Produces: `config.Store.Policy *access.Policy`, never nil after `Load`.

- [ ] **Step 1: Write the failing tests**
  - **`TestRulesYAML`.** The `pii-and-visibility.md` §4 config loads, written with `preset: r2` in place of the doc's stale `provider: r2`. `Stores["media"].Policy.Evaluate(avatars/u1.png).Class.Value` is `ClassPII`.
  - **`TestRulesYAMLErrors`.** A table of YAML snippets and the error they give. Every error names the YAML path and line.
    - `stores.media.rules[1].colour`: unknown field;
    - `public_cache_ttl: 2h`: `stores.media.rules[1].public_cache_ttl`, with "at most 1h";
    - `rules: x`, which is not a sequence;
    - `- x`, a rule that is not a mapping;
    - `visibility: Public`;
    - `presign_direct: yes`;
    - `max_bytes: 20MB`;
    - `max_bytes: 0`;
    - `allowed_types: image/png`, which is not a sequence;
    - a rule with only `match`: "sets nothing";
    - the conflict example: `stores.media.rules: rules 1 and 2 set visibility differently, …`.
  - **`TestRulesMaxBytesUnits`.** `20MiB` is 20,971,520, `1GiB` is 1,073,741,824 and `512` is 512.
  - **`TestRulesEnvRefused`.** `RUMBU_STORES__MEDIA__RULES=x` refuses startup with `rules can only be set in the config file`.
  - **`TestDefaultClassification`.** It is `auto` when absent; the env value `pii` and the YAML `none` are accepted; `Auto` and `secret` are refused.
- [ ] **Step 2:** Run `go test ./internal/config/`. It fails.
- [ ] **Step 3: Implement.** `${VAR}` expansion applies to rule scalars, as to any YAML value.
- [ ] **Step 4:** Run `go test -race ./internal/config/`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(config): default_classification and YAML rules per store`.

### Task 5: Policy on every write and read

**Files:**
- Modify:
  - `internal/transfer/upload.go`, `copy.go`;
  - `internal/httpapi/server.go` (`Deps.Policies map[string]*access.Policy`, `objReq.pol`), `objects.go`, `create.go`, `copy.go`, `patch.go`, `batch.go`;
  - `cmd/rumbu/serve.go`;
  - `internal/access/access.go` (delete the deprecated alpha.1 functions);
  - `api/openapi.yaml`.
- Tests: `internal/transfer/upload_test.go`, `copy_test.go`; `internal/httpapi/policy_test.go` (new), `copy_test.go`, `patch_test.go`.

**Interfaces:**
- Consumes: Tasks 3 and 4.
- Produces:
  - `func (s *Service) Put(ctx, be backend.Backend, pol *access.Policy, k key.Key, body io.Reader, size int64, contentType string, req access.WriteRequest, rd ReadDeadliner) (PutResult, error)`;
  - `Copy(ctx, be, pol, src, dst)`, `Move(ctx, be, pol, src, dst)` and `PatchHeaders(ctx, be, pol, k, p)`, each with the policy added after `be`;
  - a body over `Evaluate(k).MaxBytes` aborts the upload and returns `access.ErrAboveMaxBytes`;
  - a missing policy entry in httpapi means `access.DefaultPolicy()`.

- [ ] **Step 1: Write the failing tests** (httpapi tests use `memfake` behind a call-counting wrapper)
  - **`TestPutPublicNeedsAccessWrite`.**
    - Setup: an `objects:write`-only key, `Rumbu-Visibility: public` and no rules.
    - Expect: `403 scope_missing`, `policy.deny` with reason `scope_missing`, and 0 backend calls.
  - **`TestPutPublicWithRuleDefault`.** Under `public/**: visibility: public`, a PUT without the header and a PUT with `public` both answer 201 for an `objects:write` key, and the object is stamped public.
  - **`TestPutPublicAccessWrite`.** With `objects:write` and `access:write`, the answer is 201, the object is stamped public and no class is stamped.
  - **`TestPutPublicPIICallerKey`.**
    - Setup: a PUT under a caller-chosen key asking for public `pii`.
    - Expect: `409 public_pii_needs_opaque_key`, with `policy.deny` and nothing stored.
  - **`TestCreatePublicPIIGenerated`.** `createObject` with `Rumbu-Classification: pii` and `Rumbu-Visibility: public` answers 201, stamped public, `pii` and generated.
  - **`TestPutSensitivePublic`.** The answer is `409 sensitive_cannot_be_public`.
  - **`TestPutAboveCeiling`.** Under `max_visibility: private`, the answer is `409 visibility_above_ceiling` with 0 backend calls.
  - **`TestPutRuleMaxBytes`.**
    - With `Content-Length` over the limit: 413 with 0 backend calls.
    - With a chunked body over the limit: 413, nothing stored and no open multipart upload.
  - **`TestPutRuleAllowedTypes`.** The answer is 415.
  - **`TestPutClientMetaIgnored`** (B1-3).
    - Setup: a PUT sending `X-Amz-Meta-Rumbu-Visibility: public` and `X-Amz-Meta-Rumbu-Classification: none`.
    - Expect: the object is private with no class stamp.
  - **`TestGetHeadersUseRules`.** An object stamped `none` under a `kyc/** sensitive` rule added later gets `attachment` on GET, and `object.read` is audited with class `sensitive`.
  - **`TestCopyNeedsReplaceMetadata`.** With caps `ServerSideCopy` true and `CopyReplaceMetadata` false, copy and move answer 501.
  - **`TestCopyCarriesRuleClass`.** An unstamped source under `kyc/**` (`sensitive`) gives a destination stamped `sensitive`.
  - **`TestCopyRuleLimits`.** A destination `max_bytes` gives 413 with `policy.deny`.
  - **`TestPatchContentTypeNotAllowed`.** The answer is 415.
  - **transfer.**
    - `TestPutStampsRuleClass`.
    - `TestPutMaxBytesChunkedAborts`.
    - Existing tests: pass `access.DefaultPolicy()`. Replace the old "public is refused" row with the decisions above.
- [ ] **Step 2:** Run `go test ./internal/transfer/ ./internal/httpapi/`. It fails.
- [ ] **Step 3: Implement**
  - **Steps 8a and 10.** Wire them in as tabled.
  - **`problemFor`** maps the new access errors.
  - **`fail`'s deny branch** covers:
    - `scope_missing`, from `ErrAccessWriteNeeded`, with detail `The API key lacks the access:write scope.`;
    - the three access 409s;
    - a rule 413 or 415.
    
    An `objReq` that was not read leaves out `class` and `visibility` (C17).
  - **The authenticated headers.** `objectHeaders`, the GET audit and the batch delete audit use `pol.Effective`.
  - **`serve.go`** builds `Deps.Policies` from `cfg.Stores[*].Policy`.
  - **OpenAPI.**
    - `putObject` and `createObject`: describe the 403 for `access:write`, replace the 409 text (a carried item) with the four 409 codes, and describe the 413 and 415 for rule limits;
    - copy and move: the 501 names `copy_replace_metadata`.
- [ ] **Step 4:** Run `go test -race ./...` and `go tool golangci-lint run`. Both pass.
- [ ] **Step 5:** Stage. Commit `feat: apply store rules on writes and reads, allow public under access rules`.

### Task 6: Conditional writes (R159)

**Files:**
- Modify:
  - `internal/backend/backend.go`, `caps.go`, `instrument.go` (the wrapper passes `cond` through), `s3/s3.go`, `s3/errors.go`, `memfake/memfake.go`, `backendtest/suite.go`. Every test double that implements `backend.Backend` gains the new `CompleteMultipart` parameter; the compiler lists them;
  - `internal/transfer/upload.go`;
  - `internal/httpapi/problem.go`, `objects.go`;
  - `cmd/rumbu/probe.go`, `probe_test.go`;
  - `api/openapi.yaml`;
  - `docs/decisions/0017-state-rule-and-errors.md` (append `write_conflict`), `0015-config-health-capabilities.md` §8 (preset column), `0011-overwrite-and-copy.md` §1 (adopted, R159).

**Interfaces:**
- Produces:
  - `Capabilities.ConditionalPut bool`, with the flag name `conditional_put` in `FlagNames()`;
  - `type WriteCondition struct{ IfMatch string; IfNoneMatch bool }`;
  - `PutOptions.Cond WriteCondition`;
  - `CompleteMultipart(ctx, k, uploadID string, parts []CompletedPart, cond WriteCondition) (ObjectInfo, error)`;
  - `transfer.ErrWriteConflict`;
  - `httpapi` `CodeWriteConflict` = `write_conflict`, 409, `Write conflict`.

- [ ] **Step 1: Write the failing tests**
  - **Conformance cases** (capability `conditional_put`):
    - `BE-PutIfNoneMatchExisting`: `ErrPreconditionFailed`, and the object is unchanged;
    - `BE-PutIfMatchStale`: `ErrPreconditionFailed`;
    - `BE-PutIfMatchCurrent`: succeeds;
    - `BE-CompleteIfNoneMatchExisting`: `ErrPreconditionFailed`.
    
    They run on `memfake.New()`, whose caps now include `ConditionalPut`.
  - **`s3` driver.**
    - `TestPutSendsConditions`: an `httptest` server records `If-Match` and `If-None-Match: *` on PutObject and on CompleteMultipartUpload;
    - `TestConditionalConflictMaps`: a 409 `ConditionalRequestConflict` maps to `ErrPreconditionFailed`.
  - **transfer.**
    - `TestPutConditionalSinglePart`: a wrapper writes the key between the HEAD and the Put, which gives `ErrWriteConflict` and leaves the racer's object in place;
    - `TestConditionalCompleteAbortsOnConflict`: on a multipart path, `AbortMultipart` is called and no upload is left;
    - `TestPutNoConditionWithoutFlag`: with the flag false, no condition is sent and the last writer wins;
    - `TestGeneratedKeySendsNoCondition`.
  - **httpapi.** `TestPutWriteConflict409`: `409 write_conflict`, with `object.write` audited as `outcome: error` and `reason: write_conflict`.
  - **probe.** `checkConditionalPut` is added, and `probe_test` expects `conditional_put true true`. On a store that ignores the condition, the verdict is `precondition_ignored`.
- [ ] **Step 2:** Run `go test ./internal/... ./cmd/...`. It fails.
- [ ] **Step 3:** Implement as R159 states. Update `contract_test` and the OpenAPI `Problem.code` enum and `x-rumbu-codes` (409 on `putObject` and `createObject`) so that the enum equals the catalogue.
- [ ] **Step 4:** Run `go test -race ./...` and lint. With Garage and SeaweedFS up (`test/backends/setup.sh`), also run `go test -tags compat ./test/compat/ -run Backend`. Garage reports the new cases as unsupported-as-declared, and SeaweedFS passes them.
- [ ] **Step 5:** Stage. Commit `feat(backend): conditional writes where the store honours them (R159)`.

### Task 7: Access routes and server-side completion

**Files:**
- Create: `internal/httpapi/access.go`, `internal/httpapi/access_test.go`, `internal/transfer/access.go`, `internal/transfer/access_test.go`
- Modify: `internal/httpapi/server.go` (routes), `copy.go`, `patch.go` (detached context), `internal/audit/record.go` (`EventAccessChange = "access.change"`), `api/openapi.yaml`, `docs/decisions/0016-audit-record.md` (C17 and the `access.change` details)

**Interfaces:**
- Consumes: `access.DecideFlip`, `transfer.copyOnce` and `retrying` (already in `copy.go`).
- Produces:
  - `type AccessResult struct{ Info backend.ObjectInfo; Meta backend.Meta; Eff access.Effective; Changed bool }`;
  - `func (s *Service) SetAccess(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, c access.AccessChange) (AccessResult, error)`. It HEADs, refuses a size over `MaxSingleCopy` with `ErrRequiresIndex`, and decides. An unchanged state makes no copy. Otherwise it copies to self with the foreign metadata plus the new `Encode()` and the six headers from the HEAD, and stamps a new ID only when the object had none;
  - the routes `GET` and `PATCH /v1/stores/{store}/access/*`, with timeouts Object and Copy respectively;
  - `func detached(r *http.Request) (context.Context, context.CancelFunc)`: `context.WithoutCancel` plus the request's deadline.

- [ ] **Step 1: Write the failing tests**
  - **`TestAccessGet`.**
    - an unstamped private object gives exactly `{"visibility":"private","classification":"pii","classification_source":"default"}`;
    - a stamped object and a rule each give their source;
    - without `objects:read`: 403;
    - a missing object: 404 and no audit line.
  - **`TestAccessPatchFlip`.** Flip an unstamped private object that carries foreign metadata and all six content headers to public.
    - The answer is 200 with the `AccessInfo` body.
    - The metadata is stamped public, and `rumbu-id`, `rumbu-key` and `rumbu-v` are byte-identical.
    - The foreign metadata and the six headers are kept.
    - `access.change` is audited with `outcome: allow`, `visibility: public` and `class: none`.
  - **`TestAccessPatchScope`.** An `objects:write` key gets 403.
  - **`TestAccessPatch409s`.** These are `policy.deny`:
    - `pii` under a caller key;
    - `sensitive`;
    - lowering the class;
    - a ceiling, with 0 backend calls.
  - **`TestAccessPatchNoop`.** The answer is 200 with no `Copy` call, and the request is audited.
  - **`TestAccessPatchPreexistingGetsID`.**
  - **`TestAccessPatchCaps`.** Without `copy_replace_metadata`, the answer is 501 and `access.change` is audited with `outcome: error`.
  - **`TestAccessPatchTooLarge`.** The answer is `501 requires_index`.
  - **`TestAccessPatchConflict`.** The ETag changes on every HEAD, which gives `409 copy_conflict`.
  - **`TestAccessPatchBody`.** `{}` gives 400; `{"visibility":"Public"}` gives 400; an unknown member gives 400; `text/plain` gives 415; a 17 KiB body gives 413.
  - **`TestFlipFinishesAfterClientGone`.** A wrapper cancels the request context when `Copy` starts. The copy still completes and the audit line is written.
  - **`TestMoveFinishesAfterClientGone`.** The same holds for a move, through the source delete.
- [ ] **Step 2:** Run `go test ./internal/httpapi/ ./internal/transfer/`. It fails.
- [ ] **Step 3: Implement.**
  - The check order is as tabled.
  - The negative-cache `Forget` hook is added in Task 12.
  - Update the ADR 0016 sections 2 and 5 to C17, and describe `access.change`.
- [ ] **Step 4:** Run `go test -race ./...` and lint. Both pass.
- [ ] **Step 5:** Stage. Commit `feat(httpapi): access GET and PATCH; server-side copy work finishes when the client leaves`.

### Task 8: `include=access` on list

**Files:**
- Modify: `internal/httpapi/list.go`, `list_test.go`, `api/openapi.yaml` (the `include` and `limit` notes, and `ListEntry.access`), `docs/decisions/0014-listing.md` (amend C12/R95 to C11)

**Interfaces:**
- Produces: `func (s *server) withAccess(ctx context.Context, o *objReq, entries []listEntry) ([]listEntry, error)`. It uses an `errgroup` limited to 8.

- [ ] **Step 1: Write the failing tests**
  - **`TestListIncludeAccess`.** Three files (unstamped private, public `none` and stamped `pii`) and one folder. Each file has the right `access` member, and the folder has none.
  - **`TestListIncludeAccessLimit`.** `limit=500` returns at most 100 entries plus a cursor, and no `limit` also caps at 100.
  - **`TestListIncludeAccessDropsVanished`.** An entry whose HEAD gives `ErrNotFound` is omitted.
  - **`TestListIncludeAccessHeadFails`.** The answer is 503.
  - **`TestListIncludeAccessConcurrency`.** At most 8 HEADs run at once.
  - **`TestListIncludeInvalid`.** `include=foo` and `include=access&include=access` are both 400.
- [ ] **Step 2:** Run `go test ./internal/httpapi/ -run ListInclude`. It fails.
- [ ] **Step 3:** Implement as C11 states.
- [ ] **Step 4:** Run `go test -race ./...`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(httpapi): include=access on list`.

> **Usage checkpoint 2.** Stop. The owner checks `/usage` before Part C.

## Part C: the public route

### Task 9: Local preconditions, ranges and path keys

**Files:**
- Create: `internal/transfer/precond.go`, `precond_test.go`; `internal/key/path.go`, `path_test.go`
- Modify: `internal/transfer/rangehdr.go` (`Resolve`), `rangehdr_fuzz_test.go`, `read.go` (use the exported `IfRangeMatches`); `internal/httpapi/objects.go` (`objectKey` calls `key.FromPath`)

**Interfaces:**
- Produces:
  - `type Precondition uint8`, with `PreconditionPass`, `PreconditionNotModified` and `PreconditionFailed`;
  - `func EvalPreconditions(h http.Header, etag string, lastModified, now time.Time) Precondition`, evaluated in RFC 9110 §13.2.2 order (C12 on a future `If-Modified-Since`);
  - `func IfRangeMatches(v, etag string, lastModified time.Time) bool`;
  - `func (r ByteRange) Resolve(size int64) (start, end int64, ok bool)`;
  - `func FromPath(wildcard string, rawPathSet bool) (Key, error)` in `internal/key`.

- [ ] **Step 1: Write the failing tests**
  - **`TestEvalPreconditions`.** The rows of `memfake_test.go`'s conditions table, plus:
    - an `If-Modified-Since` in the future is ignored (Pass);
    - an invalid date is ignored;
    - two `If-Modified-Since` lines are ignored;
    - `If-None-Match: W/"x"` matches `"x"`, which gives NotModified.
  - **`TestResolveRange`.** A zero-byte object is never ok (a carried Phase 0 row). These are not ok on a 10-byte object: `bytes=10-`, `bytes=-0` and `bytes=15-20`. A suffix longer than the size gives the whole object. `bytes=5-` on 10 bytes gives (5, 9).
  - **`FuzzResolve`.** No panic, and an ok result always has `0 <= start <= end < size`.
  - **`TestFromPath`.** The `objectKey` corpus: `a%2Fb` and `a/b` give one key; `%252F` gives the literal `%2F`; `%2E%2E` is invalid.
- [ ] **Step 2:** Run the tests. They fail.
- [ ] **Step 3:** Implement. `Get` keeps working through `IfRangeMatches`.
- [ ] **Step 4:** Run `go test -race ./internal/transfer/ ./internal/key/ ./internal/httpapi/`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(transfer): local precondition and range evaluation; key.FromPath`.

### Task 10: LRU, rate limiter, client IP and the public config

**Files:**
- Create: `internal/lru/lru.go`, `lru_test.go`; `internal/ratelimit/ratelimit.go`, `ratelimit_test.go`; `internal/clientip/clientip.go`, `clientip_test.go`
- Modify:
  - `internal/config/fields.go`, `config.go` (`Server.TrustedProxies []netip.Prefix`, `Server.ClientIPHeader`, `Public{RateLimit ratelimit.Config; NegativeTTL time.Duration; NegativeEntries int}`);
  - `internal/httpapi/middleware.go` and `server.go` (`Deps.ClientIP clientip.Resolver`, so the audit `client_ip` uses the resolved address);
  - `internal/archtest/arch_test.go`;
  - `go.mod`, `go.sum` (`golang.org/x/time`).

**Interfaces:**
- Produces:
  - `lru.New[K comparable, V any](capacity int) *Cache[K, V]`, with `Get(K) (V, bool)` (which refreshes), `Add(K, V)`, `Remove(K)` and `Len() int`. It is safe for concurrent use.
  - `ratelimit.Config{PerSecond float64; Burst, Clients int}`, `ratelimit.New(c Config, now func() time.Time) *Limiter` and `(*Limiter) Allow(a netip.Addr) bool`. IPv6 is masked to `/64`, and IPv4-mapped addresses are unmapped.
  - `clientip.New(trusted []netip.Prefix, header string) Resolver` and `(Resolver) Addr(r *http.Request) netip.Addr` (C15).

- [ ] **Step 1: Write the failing tests**
  - **lru.** `TestLRUEvictsOldest`, `TestLRUGetRefreshes`, `TestLRUConcurrent` (`-race`).
  - **ratelimit.**
    - `TestLimiterBurstThenRefuse`: burst 2 allows 2, then refuses;
    - `TestLimiterRefill`: on a fake clock, 1 s at 50/s refills 50;
    - `TestLimiterIPv6Slash64`: `2001:db8::1` and `2001:db8::2` share a bucket, and `2001:db8:0:1::1` does not;
    - `TestLimiterBounded`: with `Clients` 2 and three addresses, `Len` is 2.
  - **clientip.**
    - `TestClientIPUntrustedIgnoresHeader`;
    - `TestClientIPRightmostUntrusted`: peer `10.0.0.9`, trusted `10.0.0.0/8` and XFF `1.1.1.1, 2.2.2.2, 10.0.0.5` give `2.2.2.2`;
    - `TestClientIPMultipleLines`;
    - `TestClientIPAllTrustedFallsBack`;
    - `TestClientIPMalformedFallsBack`;
    - `TestClientIPWithPort`: `[2001:db8::1]:443` and `1.2.3.4:80`.
  - **config.** `TestPublicConfig` checks the defaults from the table. These are refused: `per_second: 0`, `burst: 0`, `ttl: -1s`, `client_ip_header: Forwarded` and `trusted_proxies: [nonsense]`.
  - **httpapi.** `TestAuditClientIPBehindProxy`.
- [ ] **Step 2:** Run the tests. They fail.
- [ ] **Step 3:** Implement. `go get golang.org/x/time@latest`, then `go mod tidy`.
- [ ] **Step 4:** Run `go test -race ./...` and lint. Both pass.
- [ ] **Step 5:** Stage. Commit `feat: bounded LRU, per-IP rate limiter and trusted-proxy client address`.

### Task 11: The `publicroute` package

**Files:**
- Create: `internal/publicroute/publicroute.go`, `answers.go`, `negcache.go`, `publicroute_test.go`, `negcache_test.go`
- Modify: `internal/obs/metrics.go` (`PublicNegativeHits`), `internal/archtest/arch_test.go` (the `publicroute` rule)

**Interfaces:**
- Consumes: `access.Policy.Effective` and `PublicHeaders`; `transfer.EvalPreconditions`, `ParseRange`, `ByteRange.Resolve` and `IfRangeMatches`; `key.FromPath`; `ratelimit.New`; `lru.Cache`; `clientip.Resolver`; `audit.Logger`.
- Produces:
  - `type Settings struct{ RateLimit ratelimit.Config; NegativeTTL time.Duration; NegativeEntries int }`. `serve.go` fills it from `config.Public`;
  - `type Deps struct`, with fields:
    - `Stores map[string]backend.Backend`;
    - `Policies map[string]*access.Policy`;
    - `Settings Settings` (`New` builds the limiter and the negative cache from it);
    - `ClientIP clientip.Resolver`;
    - `Audit *audit.Logger`;
    - `Log *slog.Logger`;
    - `Metrics *obs.Metrics`;
    - `WriteIdle time.Duration`;
    - `RequestID func(context.Context) string`;
    - `Now func() time.Time`.
  - `func New(d Deps) *Handler`;
  - `func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request)`, which takes the request path after `/p/` and splits the store at the first `/`;
  - `func (h *Handler) Forget(store string, k key.Key)`.

- [ ] **Step 1: Write the failing tests** (`memfake` behind a call-counting wrapper; `httptest.ResponseRecorder`)
  - **`TestIdentical404s`.** The objects are:
    - missing;
    - unstamped (a backend `Put` without metadata);
    - private;
    - stamped `Public`;
    - public with class `PII`;
    - public with `rumbu-v: 2`;
    - public `pii` under a caller key;
    - public under a `max_visibility: private` rule;
    - public under a `sensitive` rule;
    - invalid key `a/../b`;
    - an unknown store;
    - `.rumbu/x`;
    - method POST;
    - method HEAD.
    
    Each is requested plain, with `Range: bytes=0-0`, with `If-None-Match: *`, with `If-Match: "x"`, with `If-Range` and `Range`, and with `Range: bytes=x`. Every answer is status 404 with exactly the headers `Content-Type`, `Cache-Control` and `Content-Length` and the ADR 0017 §4 body bytes.
  - **`TestBackendCallsPerRequest`.** A private or missing object costs exactly 1 call: a GET plain, a HEAD with `Range`. A public object with `Range` costs a HEAD then a GET.
  - **`TestServePublicNone`.**
    - The answer is 200 with the body and the headers `ETag`, `Last-Modified`, `Accept-Ranges: bytes`, `Content-Type`, `Content-Length`, `nosniff`, `sandbox`, `inline` for PNG and `no-store`.
    - There is no `X-Robots-Tag`, and nothing is audited.
  - **`TestServePublicPII`.**
    - A generated-key `pii` PNG is served inline with `no-store`, `X-Robots-Tag: noindex, nofollow` and `Referrer-Policy: no-referrer`.
    - It is audited as `object.read` with `actor {"type":"public"}` and a hashed `client_ip`.
    - An SVG is served as `attachment`.
  - **`TestPublicCacheTTL`.** With `public_cache_ttl` 10m, `none` gets `public, max-age=600` and `pii` gets `private, max-age=600`.
  - **`TestPublicConditions`.**
    - a matching `If-None-Match` gives 304 with `ETag`, `Last-Modified`, `Cache-Control` and no body;
    - a stale `If-Match` gives 412 with an empty body;
    - an `If-Modified-Since` after `Last-Modified` gives 304;
    - a future `If-Modified-Since` gives 200.
  - **`TestPublicRange`.**
    - `bytes=0-3` gives 206 with `Content-Range: bytes 0-3/10`;
    - `bytes=100-` gives 416 with an empty body and `Content-Range: bytes */10`;
    - a zero-byte object with `bytes=0-0` gives 416;
    - a multi-range gives a full 200;
    - a stale `If-Range` with `Range` gives a full 200.
  - **`TestRangeRaceFlippedPrivate`.** A wrapper re-stamps the object private between the HEAD and the GET. The answer is 404 and no body bytes are written.
  - **`TestRangeRaceChanged`.** A wrapper overwrites the object between the HEAD and the GET. The answer is the fixed 503.
  - **`TestBackendFailure503`.**
    - A GET returning `ErrUnavailable` gives the fixed 503.
    - It is not cached, so the next request reaches the backend.
    - One ERROR log line is written, with `request_id`, `op`, `kind` and `cause`, and no key.
  - **`TestNegativeCache`.**
    - A second 404 makes no backend call.
    - After `Forget`, the next request reaches the backend.
    - The entry expires on a fake clock after the TTL.
    - A TTL of 0 disables the cache.
    - The hit counter increments.
  - **`TestRateLimited`.** With burst 1, the second request gets the fixed 429 with `Retry-After: 1` and makes no backend call.
  - **`TestMidStreamFailureAborts`.** A body read error after the headers makes the handler panic with `http.ErrAbortHandler`.
  - **`TestPanicBeforeHeaders503`.** A backend that panics gives the fixed 503.
- [ ] **Step 2:** Run `go test ./internal/publicroute/`. It fails.
- [ ] **Step 3:** Implement as C12 to C14 state. The handler's own `recover` turns a panic before the headers into the fixed 503, and re-panics `http.ErrAbortHandler`.
- [ ] **Step 4:** Run `go test -race ./internal/publicroute/`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(publicroute): public serving with identical 404s, rate limit and negative cache`.

### Task 12: Wiring, wire tests and the contract

**Files:**
- Modify:
  - `internal/httpapi/server.go`: `Deps.Public publicroute.Settings{RateLimit ratelimit.Config; NegativeTTL time.Duration; NegativeEntries int}`. `New` builds the handler with `RequestID: requestIDFrom` and mounts `r.Handle("/p/*", pub)` outside the auth group;
  - `objects.go`, `create.go`, `access.go`: call `pub.Forget` when a write or flip leaves the object public;
  - `cmd/rumbu/serve.go`;
  - `internal/httpapi/rawwire_test.go`, `canary_test.go`, `contract_test.go`;
  - `api/openapi.yaml`;
  - `api/README.md`.

- [ ] **Step 1: Write the failing tests**
  - **`TestPublicWire404Identical`.** On a real `httptest.Server` with raw TCP requests, compare the full response bytes, without the `Date` line, across:
    - a missing object;
    - a private object;
    - an unstamped object;
    - `/p/s/%2E%2E`;
    - `/p/nostore/x`;
    - `HEAD /p/s/x`;
    - `/p/s` (no key);
    - each of those with `Range` and with `If-None-Match`.
  - **`TestPublicAfterFlipSameReplica`.** A missing key is cached as 404. Then a PUT of a public object (with `access:write`) is followed at once by a public GET, which answers 200 because `Forget` ran.
  - **`TestPublicAccessLogNoPath`.** The access log line carries route `/p/*` and no key.
  - **`TestCanaryNeverEscapes`.** The test is extended with the canary key `kyc/canary-7f3a@example.com.pdf`. The canary goes through:
    - PUT, which is refused public with a 409;
    - a GET with Range;
    - the access GET and PATCH;
    - `include=access`;
    - public 404s;
    - a public 200 after a flip under a generated key.
    
    The canary never appears in logs, audit lines, problem bodies or `/metrics`.
  - **The contract test** validates every `/p/` and `/access/` answer against the spec.
- [ ] **Step 2:** Run `go test ./internal/httpapi/`. It fails.
- [ ] **Step 3: Implement the wiring**
  - **OpenAPI.**
    - The `getPublicObject` 200, 206 and 304 headers add `Content-Type`, `Content-Length`, `X-Content-Type-Options`, `Content-Security-Policy`, `X-Robots-Tag` and `Referrer-Policy`.
    - The 416 has `Content-Range`.
    - The 429 has `Retry-After`.
    - Carried item: the `getObject` and `headObject` 304 and 200 header lists match the code.
  - **`api/README.md`** gets an "alpha.3 contract additions" section listing the C-calls that change the wire.
- [ ] **Step 4:** Run `go test -race ./...`, lint and `npx @redocly/cli lint` (the CI `spec` job's command). All pass.
- [ ] **Step 5:** Stage. Commit `feat(httpapi): serve the public route; wire tests and contract`.

> **Usage checkpoint 3.** Stop. The owner checks `/usage` before Part D.

## Part D: the operator tool, evidence and docs

### Task 13: `rumbu policy explain` (R158)

**Files:**
- Create: `internal/access/explain.go`, `explain_test.go`, `internal/access/testdata/explain/*.golden`, `cmd/rumbu/policy.go`, `cmd/rumbu/policy_test.go`
- Modify: `cmd/rumbu/main.go` (dispatch and help), `docs/decisions/0010-rule-semantics.md` §7 ("Settled, R158"; examples kept identical to the goldens)

**Interfaces:**
- Produces: `func (p *Policy) Explain(k key.Key, generated bool) string`.

**Format** (from ADR 0010's examples):
- The label is padded to 16 columns, with at least one space after it. The value starts there, and the source starts at column 29, with at least one space before it.
- A matched-rule line is `<n>  <pattern padded to 21>prefix "<prefix>"`. The first such line follows the `rules matched   ` label, and the next ones are indented 16 spaces. No match gives `rules matched   (none)`.
- The lines in order:
  - `key`;
  - `rules matched`;
  - `visibility`;
  - `max_visibility` (if set);
  - `classification`;
  - `public_cache_ttl` (if set, or if visibility is public; when it is set but the key is not public, the source ends with `(applies only while public)`);
  - `signed_url_max_ttl` (if set);
  - `max_bytes` (if set);
  - `allowed_types` (if set);
  - `presign_direct` (if set, or if the class is `sensitive`, which gives `none` from `class sensitive`);
  - `public` (only for `never` with `class sensitive`; `refused` with `pii needs a generated key`; or, with `--generated`, `allowed` with `generated key; hardened serving`).
- Visibility sources:
  - `store default`;
  - `default, rule N`;
  - `rule W (sW) over rule L (sL)[, rule L2 (sL2)]`;
  - `rule N default "public", clamped: <reason>`, where the reason is `pii needs a generated key`, `class sensitive` or `max_visibility private (rule M)`.
- Class sources:
  - `derived (<visibility>, auto); not stamped`;
  - `store default (default_classification: <c>); not stamped`;
  - `rule N; stamped on write`;
  - `highest of rule A (c), rule B (c); stamped on write`.
- Ceiling sources: `rule N` for one setter, or `strictest of rule A (v), rule B (v)`.
- Value formats:
  - durations are compact (`10m`, `1h30m`, `45s`), and `0` is `no-store`;
  - sizes take the largest exact binary unit (`5MiB`, `1536KiB`), or plain bytes;
  - types are joined with `, `.

- [ ] **Step 1: Write the failing tests**
  - **`TestExplainGolden`.** There is one golden file per ADR 0010 example output: example 1 `public/logo.png` and `reports/q3.pdf`; example 2 `avatars/u1.png` and `kyc/passport.jpg`; example 3 `public/drafts/x.txt`, `public/ids/a.png`, `kyc/u1/scans/a.png` and `a/b/c`.
    - Each golden is the ADR text verbatim, without the `$` line and the `# proposed format` comments.
    - Also cover `avatars/<uuid>` with `--generated`, and a store with `default_classification: pii`.
    - `-update` rewrites the files.
  - **`TestPolicyExplainCLI`.**
    - A dev-mode env plus a YAML file with example 3's rules makes `policy explain docs a/b/c` print the golden and exit 0.
    - An unknown store exits 2 with `unknown store`.
    - An invalid key exits 2.
    - `.rumbu/x` exits 2.
    - Missing arguments exit 2.
    - A refused config exits 1.
- [ ] **Step 2:** Run `go test ./internal/access/ ./cmd/rumbu/`. It fails.
- [ ] **Step 3:** Implement. Where a golden must differ from the ADR text, change the ADR example so that the two stay identical, and note it in the commit.
- [ ] **Step 4:** Run `go test -race ./...`. It passes.
- [ ] **Step 5:** Stage. Commit `feat(cmd): rumbu policy explain (R158)`.

### Task 14: Compat cases, the exit-gate suite and CI

**Files:**
- Create: `test/compat/public_test.go`
- Modify:
  - `test/compat/http_test.go` (in the server config: rules under the run prefix, an `access:write` key, `public.negative_cache.ttl: 0s`, and a rate limit of 1000 per second with burst 1000);
  - `test/compat/report.go` or the `matrix` tool, if it lists capability names;
  - `docs/compat/README.md`;
  - `.github/workflows/ci.yml` and `test/gate/run.sh` (the gate baseline moves from `v0.1.0-alpha.1` to `v0.1.0-alpha.2`, and the baseline container gets a `PRESET`). **The owner pushes this workflow change.**

- [ ] **Step 1: Write the cases** (each with its capability ID, per target)
  - **`HTTP-PUB-404`** (no capability). The objects are missing, unstamped (an SDK put without metadata), private (a Rumbu PUT), stamped `Public` (SDK), and public with class `PII` (SDK). Each is requested plain, with `Range: bytes=0-0`, with `Range: bytes=999999-`, with `If-None-Match: *`, with `If-Match: "x"`, with `If-Modified-Since`, and with `If-Range` plus `Range`. Each answer is 404 and byte-identical to the missing-key baseline, without `Date`. This is the exit gate's first two clauses.
  - **`HTTP-PUB-SERVE`** (no capability). A public `none` object: 200, a 206 with the right bytes, a 304, an empty 412, and a 416 with `bytes */<size>`, plus the headers.
  - **`HTTP-PUB-PII`** (`copy_replace_metadata` for the flip steps). The ADR 0001 zero-rules cases 2, 3 and 4:
    - an unclassified private object flipped is served as `none`;
    - an explicit `pii` object under a caller key gives 409 on the flip;
    - a generated-key `pii` PNG is inline with `noindex` and `no-store`, and an SVG is `attachment`;
    - `sensitive` gives 409 on both PUT and flip.
  - **`HTTP-PUB-COPY`** (`server_side_copy`). Zero-rules case 5: copy and move carry an explicit class and never lower it, and a derived class is recomputed at the destination.
  - **`HTTP-ZERO-1`** (no capability). Zero-rules case 1:
    - there is no presign route (`/v1/stores/s/presign/get` answers 404);
    - a private read is audited (server log, `object.read` class `pii`);
    - the key is hashed.
  - **`HTTP-FLIP-KEEP`** (`copy_replace_metadata`). ADR 0009 verification 6: a flip keeps foreign metadata (SDK-written), the six content headers, and `rumbu-id`, `rumbu-key` and `rumbu-v`.
  - **`HTTP-LIST-ACCESS`** (`list_continuation`).
  - **`HTTP-CANARY`** (no capability). A canary key goes through every route above. The captured server output and every response body except the object content never contain it. This is the exit gate's last clause.
  - **`PUB-TIMING`** (observation, U7). 40 sequential public GETs each for a private and a missing key, with the negative cache off. Record the median and p90 of each in milliseconds.
- [ ] **Step 2:** Bring up Garage and SeaweedFS (`test/backends/setup.sh`). Run `go test -tags compat ./test/compat/ -run 'HTTP|PUB'` with `RUMBU_COMPAT_TARGETS=garage,seaweedfs`. All cases pass, or record unsupported-as-declared.
- [ ] **Step 3:** Update the gate baseline. Run `bash test/gate/run.sh` locally once against the alpha.2 baseline to check that it starts. CI's memory figure is the authority.
- [ ] **Step 4:** Stage. Commit `test(compat): public-route exit-gate cases, flip keep, canary and timing; gate baseline alpha.2`.

### Task 15: Docs and records

**Files:**
- Create: `docs/upgrade/0.1.0-alpha.3.md`
- Modify:
  - `docs/deployment.md`: rules, `default_classification`, the public route and its headers, rate limit, `trusted_proxies`, the negative-cache lag, conditional PUT per provider, `policy explain`, and "bucket write access equals access-admin" (U5);
  - `docs/quickstart.md`: a "publish a file" step with `PATCH /access` and a `curl` of `/p/`, plus the one-line opt-out `default_classification: none`. `test/quickstart/run.sh` must run the new step;
  - `docs/architecture/overview.md` §2 and §3.6, `docs/architecture/pii-and-visibility.md` (`preset:` in the example);
  - `docs/security/threat-model.md`: a new §13 mapping every alpha.3 row to its tests (as §12 does), plus U1 (closed, Task 10) and U7 (Task 16);
  - ADR amendments with date lines:
    - 0001: verification on AWS and R2 (R157), and C7;
    - 0010: C2, C4, C5, C6;
    - 0011: §6, C12;
    - 0015: §7 (U1 as built) and §8 (the config names);
    - 0016: C13, C17;
  - `README.md`, if it lists features.

- [ ] **Step 1:** Write the upgrade note. Behaviour changes from alpha.2:
  - public is allowed, under `access:write` or a rule default;
  - `409 write_conflict` on aws, r2 and seaweedfs;
  - copy and move need `copy_replace_metadata`;
  - the authenticated GET headers follow the current rules;
  - `include=access` caps at 100;
  - the new config names;
  - the `/p/` route sits behind TLS and the proxy.
- [ ] **Step 2:** Write the remaining docs. Run `bash test/quickstart/run.sh` against the CI backends; it passes. Run the markdown link check, if CI has one.
- [ ] **Step 3:** Stage. Commit `docs: alpha.3 deployment, quickstart, upgrade note, threat model section 13 and ADR amendments`.

### Task 16: Real-provider run (the controller only)

- [ ] **Step 1:** Ask the owner to approve the run. Then run `bash test/realprovider/run.sh` (AWS and R2, R157). It uses its own prefix and sweeps it, and the leak check must pass.
- [ ] **Step 2:** Run the matrix tool and commit `docs/compat/matrix.md` and the new `docs/compat/history/` file. A same-day rerun gets `-2`.
- [ ] **Step 3:** Record the `PUB-TIMING` medians and p90s in an ADR 0011 §6 amendment and in threat-model U7, and mark U7 measured. Update threat-model §13 and the ADR 0001 verification with the run date.
- [ ] **Step 4:** Stage. Commit `test(compat): alpha.3 real-provider run (aws, r2) and the U7 timing record`.

> **Usage checkpoint 4.** Stop. The owner checks `/usage` before the final review.

### Final: whole-branch review, fix wave and PR

- [ ] **Step 1: Split the review package.** One package each for production code (`internal/`, `cmd/`), docs and records, and tests. The reviewer (Sonnet) reads tests only to check specific behaviour. Focus on:
  - the five Review Focus items;
  - the check order;
  - the public route's fixed answers;
  - `request_id` on every new WARN and ERROR line;
  - wire-level status on every "client gone" path.
- [ ] **Step 2: One fix wave.** Findings that are deferred go to a "Carried to Phase 4" list in `rulings.md`.
- [ ] **Step 3: Release checks.**
  - `go test -race ./...`;
  - `go tool golangci-lint run`;
  - `govulncheck` against the offline DB: `curl` `https://vuln.go.dev/vulndb.zip` into the scratchpad, unzip it, then `go tool govulncheck -db file://<dir> ./...`;
  - gitleaks 8.30.1 and `goreleaser check` (v2.20.6), installed with `GOBIN=<scratchpad>`;
  - verify every commit's signature with the allowed-signers file. Strip `key::` from the key.
- [ ] **Step 4: Push.** The owner pushes `phase-3` with `! git push -u origin phase-3`, because the branch changes `.github/workflows/ci.yml`. Then give the owner the compare URL and a PR body file in the scratchpad. The owner merges, then tags `v0.1.0-alpha.3` once the gate on `main` is green.

## Verification (end to end)

1. `go test -race ./...` and lint are green after every task. `-fuzztime=30s` runs on `FuzzOverlap`, `FuzzResolve` and the existing fuzz targets.
2. In CI on Garage and SeaweedFS, the `compat` job runs every Task 14 case.
3. The exit gate (amended by R157), on AWS and R2 through Task 16:
   - no non-public object is served publicly, including conditional and Range requests (`HTTP-PUB-404`, `HTTP-PUB-SERVE`);
   - missing, unstamped and private objects return byte-identical 404s;
   - the six zero-rules cases pass (`HTTP-ZERO-1`, `HTTP-PUB-PII`, `HTTP-PUB-COPY`, `HTTP-PUB-404`);
   - the canary never appears (`HTTP-CANARY`, `TestCanaryNeverEscapes`).
4. Manual smoke check:
   - `rumbu serve` with a YAML file holding example 2's rules;
   - PUT `avatars/u1.png` and flip it, which gives 409;
   - `POST ?prefix=avatars/` with `pii`, flip it and `curl -i /p/media/avatars/<id>`, which gives `noindex` and `no-store`;
   - `rumbu policy explain media avatars/u1.png` matches the golden.
5. `/metrics` shows `rumbu_public_negative_cache_hits_total`. No metric label holds a key or an address.

## Owner to-dos during Phase 3

- **Approvals.** Approve this plan, the credential-helper prompts, the Task 16 run and the final push (a workflow change).
- **After merge.** Tag `v0.1.0-alpha.3` once CI on `main` is green, and decide on GHCR visibility.
- **Before beta.1 (R157).** Create a B2 account and add `SPIKE_B2_*` to `spikes/.env.spikes`.
- **Still open.**
  - The alpha.2 release checks.
  - The next weekly real-provider run date (R81).
  - The ADR 0006 name checks.
