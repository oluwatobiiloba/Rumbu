# ADR 0017: State rule and error catalogue

- **Status:** Accepted, 2026-12-09. The state rule table in section 1 was already approved with the delivery plan and is copied here unchanged.
- **Amended 2026-12-09 (fix round 1):** the public route (section 4) now has a third fixed answer, `503`, and answers 404 only for private and missing objects (R25, design call); new codes appended to section 3 (R29); `upload_mismatch`, `sort_requires_index`, `token_invalid` and `not_found` wording adjusted.
- **Amended 2026-12-11 (R41):** `invalid_request` (400) appended to section 3, for a malformed header, parameter or body that no more specific code covers.
- **Amended 2026-12-12 (R159):** `write_conflict` (409) appended to section 3, for a content write that lost a race on a store that honours conditional writes.
- **Amended 2026-12-12 (Phase 2, C26):** `Retry-After: 1` is also sent with a throttled `backend_unavailable` (section 2). The catalogue table in section 3 is unchanged.
- **Amended 2026-12-12 (Phase 2, final review):** the orphan sweeper in the state rule table is not in alpha.2; use a bucket lifecycle rule that aborts incomplete multipart uploads (see [deployment notes](../deployment.md), "Orphaned multipart uploads").
- **Amended 2026-12-22 (R209, R211):** `client_timeout` also covers a JSON body and a body on a request that takes none; `unsupported_media_type` and `upload_mismatch` at `complete` are worded as built. No code is added.
- **Amended 2026-12-24 (R223):** a client that gets a code it does not know goes by the HTTP status (section 3).
- **Amended 2026-12-26 (R239):** from v0.2 the public route may answer `302` (section 4).
- **Related:** [Delivery plan](../delivery-plan.md) (change 9, the state rule, Phase 0 decisions) · [ADR 0001](0001-classification-defaults-and-public-pii.md) (the 409 rules, byte-identical public 404s) · [ADR 0004](0004-compliance-readiness-and-audit-integrity.md) · [ADR 0016](0016-audit-record.md) (audit `reason` uses these codes) · [Architecture overview](../architecture/overview.md) (section 3 flows)

## Context

The source spec lists features that need durable state but does not say what happens with `index: none`. The delivery plan answers that with one state rule and asks Phase 0 for "stable `code` strings". The overview's flows already return some of them (`409 public_pii_needs_opaque_key`, `422` on a bad direct upload, `503 budget_exhausted`). Clients will branch on these strings, and the OpenAPI contract lists them as an enum, so they are a permanent format from v0.1.

## Decision

### 1. State rule (Accepted)

With `index: none` the service keeps nothing durable:

| Feature | Stateless mode | With SQLite or Postgres |
| --- | --- | --- |
| Async jobs, prefix operations, copy or flip over 5 GB | `501 requires_index` | Durable job runner |
| Webhooks | In memory, best effort, lost on restart | Outbox, at-least-once |
| `Idempotency-Key` | In memory, per replica, best effort | Durable |
| Share `max_downloads`, intake `max_uses`, quotas, visibility filters | `400 requires_index` | Enforced |
| Audit | Structured log lines, keys HMAC-hashed, no raw PII | Queryable table and export; hash-chained from v0.7 |
| Orphaned multipart uploads | Sweeper over `ListMultipartUploads` by age (from beta.1; before that, use a bucket lifecycle rule) | Same |
| Rate limit, negative cache | In memory, per replica, size-bounded | Same |

**Which status `requires_index` takes:**
- **501** when the operation itself cannot run in this deployment: async jobs, prefix operations, and copy or flip over 5 GB. The same request works once an index exists.
- **400** when the request asks for a parameter that needs an index: `max_downloads`, `max_uses`, quotas, visibility filters, and search with `q` (the listing record). The request works without that parameter.
- Clients branch on `code`, never on status. `detail` names the feature.

v0.1 has no index (it arrives in v0.3), so every `requires_index` case applies to every v0.1 deployment.

### 2. Problem responses
- **Format:** RFC 9457, `Content-Type: application/problem+json`, with `Cache-Control: no-store`.
- **Members:**

| Member | Value |
| --- | --- |
| `type` | `urn:rumbufs:problem:<code>`. Fixed per code, never dereferenced |
| `title` | Fixed per code (section 3). Never varies with the request |
| `status` | The HTTP status, as an integer |
| `code` | A code from section 3 |
| `detail` | Request-specific English text. Never contains raw keys, filenames, query strings, tokens or secrets; a key appears only as its `hmac:` form |
| `request_id` | A UUIDv7 that RumbuFS generates per request. Never taken from the client. The same value as in the audit record ([ADR 0016](0016-audit-record.md)) |

- **`instance` is never sent,** because it would echo the request path, and the path holds the key.
- **No other members in v0.1.** Clients ignore unknown members, so later releases can add optional ones.
- **`Retry-After`** is sent with `rate_limited` and with `budget_exhausted` (1 second, the streaming record). **Amended 2026-12-12 (Phase 2, C26):** it is also sent, as 1 second, with a `backend_unavailable` caused by backend throttling: HTTP 429, or the codes `SlowDown`, `Throttling`, `ThrottlingException`, `RequestLimitExceeded`, `TooManyRequests` and `TooManyRequestsException`. Any other `backend_unavailable` has no `Retry-After`.

### 3. The v0.1 code catalogue

| `code` | Status | `title` | When |
| --- | --- | --- | --- |
| `invalid_key` | 400 | Invalid key | The key breaks the key grammar, or the path is malformed (never a redirect) |
| `reserved_prefix` | 403 | Reserved prefix | The key is under RumbuFS's reserved internal prefix |
| `not_found` | 404 | Not found | The store or object does not exist. On the public route, every private or missing object (section 4) |
| `unauthenticated` | 401 | Unauthenticated | No credential, or an unknown or invalid API key or JWT |
| `scope_missing` | 403 | Scope missing | The credential lacks the scope, for example `access:write` |
| `prefix_not_allowed` | 403 | Prefix not allowed | The key is outside the credential's allowed prefixes |
| `capability_not_supported` | 501 | Capability not supported | The store's provider preset does not declare a capability the operation needs |
| `requires_index` | 400, or 501 for async features | Requires an index | The state rule (section 1) |
| `sort_requires_index` | 400 | Sorting requires an index | Sorting by name, size or date in a folder over the sorted-mode cap (the listing record) |
| `public_pii_needs_opaque_key` | 409 | Public PII needs an opaque key | A `pii` object made public under a key RumbuFS did not generate ([ADR 0001](0001-classification-defaults-and-public-pii.md) section 4) |
| `sensitive_cannot_be_public` | 409 | Sensitive objects cannot be public | Any attempt to make a `sensitive` object public |
| `class_cannot_be_lowered` | 409 | Class cannot be lowered | A request explicitly asks for a class below the object's explicit class or its rule's class |
| `precondition_failed` | 412 | Precondition failed | An `If-*` condition fails on the authenticated route |
| `range_not_satisfiable` | 416 | Range not satisfiable | The Range lies outside the object, on the authenticated route |
| `payload_too_large` | 413 | Payload too large | A body, part or batch exceeds its limit: rule, token `max_bytes` or a service limit |
| `unsupported_media_type` | 415 | Unsupported media type | The type is outside the rule's or token's allowed types, the file's first bytes do not agree with its type (at `complete` the object is then deleted), or the request body type is wrong |
| `rate_limited` | 429 | Too many requests | A rate limiter refused the request |
| `budget_exhausted` | 503 | Upload buffer budget exhausted | The global part-buffer budget is full (the streaming record) |
| `backend_unavailable` | 503 | Backend unavailable | The provider is unreachable, timed out, or failed after retries. On the public route it is the fixed 503 of section 4 |
| `token_invalid` | 401 | Invalid token | A signed URL or upload token is malformed, fails to verify, or does not match the request. Also a verified token that exceeds a class cap or rule ceiling now in force at redemption (design call; the token record) |
| `token_expired` | 401 | Token expired | A verified token is past its expiry |
| `token_revoked` | 401 | Token revoked | The token's key ID is not in the key ring |
| `upload_mismatch` | 422 | Upload does not match its token | At `complete`, the stored size differs from the declared size, or the stamped metadata differs from the token; the object is deleted or quarantined. An object that the token did not upload, or whose type was changed later, gives this code too and is left untouched (R188, R209). A size over the token's `max_bytes` is `payload_too_large` |
| `cursor_invalid` | 400 | Invalid cursor | A list cursor is malformed or bound to another store or prefix |
| `form_field_after_file` | 400 | Form field after file | A form field comes after the file part |
| `internal` | 500 | Internal error | Anything else. `detail` is generic; `request_id` finds the log line |
| `copy_conflict` | 409 | Copy conflict | A conditional copy during a visibility or class flip failed because the object changed (stale ETag) and the retry did not resolve it (the overwrite-and-copy record) |
| `client_timeout` | 408 | Client too slow | A proxied upload part did not arrive within the per-part read deadline (the streaming record), a JSON body within 30 seconds, or a body on a request that takes none within 5 seconds (R211) |
| `multiple_files` | 400 | Multiple files | A form upload has more than one file part (the streaming record) |
| `bound_meta_too_large` | 400 | Bound metadata too large | An upload token's `bound_meta` is over 1 KB at mint time (the token record) |
| `visibility_above_ceiling` | 409 | Visibility above ceiling | A request asks for a visibility above the matching rules' `max_visibility`, or `complete` finds it so (the rule record) |
| `presign_not_allowed` | 409 | Presign not allowed | A rule or class refuses a provider presign: `sensitive` in either direction, a matching rule with `presign_direct: false`, or a presign GET of any class but `none`, explicit or derived (R199). A provider preset that lacks presign is `capability_not_supported` (R33, owner) |
| `invalid_request` | 400 | Invalid request | A header, parameter or body is malformed and no more specific code applies (R41, owner) |
| `write_conflict` | 409 | Write conflict | A content write lost a race: the object changed between RumbuFS's read and its write, on a store that honours conditional writes. Nothing was stored (R159, owner) |
| `object_exists` | 409 | Object already exists | A direct upload was asked for a key that already holds an object (R179, owner; R185) |

- Rows from `copy_conflict` down were appended in fix round 1 (R29, N4); `presign_not_allowed` was appended by owner ruling R33. Missing signing or cursor keys outside development mode are a startup error, not an HTTP code (the config record).

- **Checks run in a fixed order:** a token's signature before its expiry, so `token_expired` never confirms a forged token; authentication before scope and prefix; scope and prefix before any backend call.
- **Codes are append-only.** A code never changes its status or meaning. **Amended 2026-12-24 (R223):** a client that gets a code it does not know goes by the HTTP status, so a new code in a later release is not a breaking change. Removing or renaming one is a breaking change. Codes from later releases, such as `audit_sink_unavailable` ([ADR 0004](0004-compliance-readiness-and-audit-integrity.md), v0.7), are added by amending this record.
- **The OpenAPI `Problem.code` enum equals this table exactly.** A contract test checks it.

### 4. The public route
The public route (fix round 1, R25, design call: the overwrite-and-copy record wins) answers 200 or 206 only for an object verified `public`, plus a locally built 304, 412 or 416 for such an object. Its only errors are three, each with a fixed body and no `detail` or `request_id`:

```json
{"type":"urn:rumbufs:problem:not_found","title":"Not found","status":404,"code":"not_found"}
```

```json
{"type":"urn:rumbufs:problem:rate_limited","title":"Too many requests","status":429,"code":"rate_limited"}
```

```json
{"type":"urn:rumbufs:problem:backend_unavailable","title":"Backend unavailable","status":503,"code":"backend_unavailable"}
```

- **404:** missing, unstamped or private objects, and invalid keys, return the same 404 bytes and headers. Conditions and Range are evaluated only after visibility is known, so an unsatisfiable Range or a failed condition on a private or missing object is that same 404. A visitor cannot tell a private object from a missing one ([ADR 0001](0001-classification-defaults-and-public-pii.md) section 4). The overwrite-and-copy record carries the spike S2 design that achieves this.
- **503:** any backend failure (unreachable, timeout, 5xx), and any internal error before the response starts, returns the same 503 bytes and headers. This is safe because it happens before visibility is known, so it is identical for public, private and missing objects. If the failure comes after the response has started, the connection is closed (design call).
- **429** applies to rate limiting.
- **302 (amended 2026-12-26, R239, v0.2):** under a rule with `public_redirect: true`, an object verified `public` and of class `none` is answered with a redirect to the store ([ADR 0018](0018-public-report-and-redirect.md) section 2). The three errors stay as they are.
- Backend and internal errors are not added to the negative cache. They are logged with a `request_id` and counted in metrics.

## Consequences

- **Positive:**
  - Every deployment mode behaves predictably, and the docs can state each feature's stateless behaviour.
  - Clients, SDKs and the contract share one list of codes, closed within a release (R223).
  - Error bodies cannot leak keys or the existence of private objects.
- **Negative:**
  - `requires_index` has two statuses, so clients must read `code`.
  - On the public route an outage is a 503 with no `request_id`, so operators rely on metrics and logs to find the cause.
  - `type` URNs do not resolve to a page; the docs list the codes instead.

## Alternatives considered

- **A custom error envelope such as `{"error":{...}}`:** rejected. RFC 9457 is standard, and client generators handle it.
- **Status codes alone:** rejected. Three different 409s and four different 401s need distinct codes.
- **`requires_index` always 501:** rejected. A 400 tells the caller to drop the parameter, which works now.
- **One code per stateful feature (`search_requires_index`, …):** rejected. `detail` names the feature. `sort_requires_index` stays separate because the same sort works without an index on a folder under the cap.
- **`403` for private objects on the public route:** rejected. It reveals that the object exists.
- **An `https` docs URL for `type`:** rejected for now. The domain is not yet confirmed, and `type` is permanent.

## My calls (open to the owner's veto)

Accepted by the owner on 2026-12-09 with no vetoes (R35).

1. The exact 400 versus 501 split for `requires_index` in section 1, including search with `q` as 400.
2. `type` is `urn:rumbufs:problem:<code>`, not a docs URL. It uses an unregistered URN namespace, which RFC 9457 tolerates because `type` need not resolve. Veto before v0.1 if a docs-site URL is preferred. **Settled 2026-12-24 (R220, owner):** it stays, and is permanent from v0.1.
3. The `title` strings in section 3.
4. `instance` is never sent.
5. `request_id` is a UUIDv7 generated by RumbuFS, never taken from the client.
6. `Cache-Control: no-store` on every problem response, including the public 404.
7. The public route's fixed bodies omit `detail` and `request_id`. Private and missing objects return the same 404, and any backend or internal failure returns the same 503 (R25: an outage is not hidden as "not found").
8. An unknown key ID in a token gives `token_revoked`, since removing a key from the ring is how v0.1 revokes. A forged token with an unknown key ID gets the same code; it is still refused.
9. `class_cannot_be_lowered` is returned only for an explicit request. Copy, move and overwrite silently keep the higher class, as [ADR 0001](0001-classification-defaults-and-public-pii.md) section 2 says.
10. The fixed check order in section 3.
