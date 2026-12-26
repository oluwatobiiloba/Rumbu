# ADR 0016: Audit record

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-12 (Phase 2, C29, C30):** the audit decisions for copy, move, batch delete, 501s, listings and a client that is gone (section 4, end).
- **Amended 2026-12-12 (R176; Phase 3, C17):** `access.change` (section 4, end) and its fields and outcomes (sections 2 and 5).
- **Amended 2026-12-13 (R172, R176; C13, C17):** the public read audit and the Phase 3 carry items (sections 3, 4 and 5).
- **Amended 2026-12-22 (R214, owner):** the optional field `token_id` (section 2). `v` stays 1.
- **Related:** [ADR 0004](0004-compliance-readiness-and-audit-integrity.md) (zero-PII audit, hash chain) · [ADR 0001](0001-classification-defaults-and-public-pii.md) (keyed HMAC, classes) · [ADR 0003](0003-write-only-intake-and-redacted-copies.md) (intake) · [ADR 0017](0017-state-rule-and-errors.md) (error codes used in `reason`) · [Delivery plan](../delivery-plan.md) · [Architecture overview](../architecture/overview.md) (section 3 flows)

## Context

[ADR 0004](0004-compliance-readiness-and-audit-integrity.md) fixes the rules: audit records hold no PII, name objects by object ID and keyed-HMAC key, and use one schema from the v0.1 log lines to the v0.7 table. From v0.7 each replica hash-chains the canonical JSON of every record. So the field names, value sets and encoding become permanent once v0.1 ships. Every flow in the overview's section 3 that changes state or reads a classified object writes one of these records.

## Decision

### 1. Format
- **One JSON object per event.** In v0.1 each record is written as one line on stdout. The v0.7 table stores the same object, and the hash chain hashes it in RFC 8785 canonical form.
- **No envelope.** The line is the record itself, with no logger `time`, `level` or `msg` around it. Log shippers pick audit lines by the top-level `event` field, which application log lines never use.
- **JSON escaping keeps every record on one line,** so no value can forge a second record.
- **Values** are strings, the integer `v`, or the `actor` object. There are no floats and no nulls: a field that does not apply is left out.
- **Readers ignore unknown fields.** A new optional field needs a later decision record and keeps `v` at 1. Renaming or removing a field, or changing its meaning, bumps `v`.

### 2. Fields

| Field | Present | Value |
| --- | --- | --- |
| `v` | Always | `1` |
| `ts` | Always | RFC 3339 in UTC with exactly nine fractional digits, for example `2026-12-07T14:03:22.123456789Z`. The moment the outcome was known |
| `event` | Always | One of the closed set in section 4 |
| `outcome` | Always | `allow`, `deny` or `error` (section 5) |
| `reason` | When `outcome` is `deny` or `error` | A `code` from [ADR 0017](0017-state-rule-and-errors.md) |
| `actor` | Always | `{type, id}` (section 3) |
| `store` | When the event concerns a store | The store name |
| `object_id` | When the object has one | The object ID that the metadata-format record defines. Objects written before RumbuFS managed them have none, and are audited by `key_hmac` only |
| `key_hmac` | When the event names a key or prefix | `hmac:<32 hex>`, the [ADR 0001](0001-classification-defaults-and-public-pii.md) section 5 HMAC of `store:key`. Used for every class, including `none`. A prefix (on token mints) is hashed the same way |
| `class` | When the event concerns an object | The effective class at decision time: `none`, `internal`, `pii` or `sensitive`, explicit or derived. For `access.change` with `outcome: allow` it is the class after the change |
| `visibility` | When the event concerns an object | `private` or `public`, after the event. For `access.change` with `outcome: allow` it is the visibility after the change |
| `request_id` | When a request caused the event | The same value as the problem body's `request_id` ([ADR 0017](0017-state-rule-and-errors.md)) |
| `replica` | Always | The replica's name: the host name by default, or `audit.replica` from config |
| `client_ip` | When a client made the request | `hmac:<32 hex>` of the client address by default (section 6) |
| `token_id` (R214) | On a `token.mint` or `url.mint` that gave out a link or token of RumbuFS's own | The `actor.id` that every use of it will have (section 3): the token's `jti`, or for a download link the keyed HMAC of the whole token. It joins a use to the actor that allowed it. A presigned GET has none, because the store answers it |

### 3. Actors

| `type` | `id` | From |
| --- | --- | --- |
| `api_key` | The key's public ID (the config record fixes the API key format). Never the secret | `0.1.0-alpha.1` |
| `jwt` | The keyed HMAC of the token's `sub` claim (section 6). `audit.raw_subject: true` records `sub` raw, for operators whose subjects are pseudonymous; a `sub` over 256 bytes is still hashed | `0.5.0-beta.1` |
| `signed_url` | The keyed HMAC of the whole token (section 6), so redemptions of one URL group together | `0.1.0-beta.1` |
| `upload_token` | The token's `jti` claim (the tokens record defines the claims) | `0.1.0-beta.1` |
| `intake_token` | The token's `jti` claim | `0.1.0-beta.1` |
| `public` | Left out: the visitor is anonymous, and `client_ip` identifies the source | `0.1.0-alpha.3` |
| `system` | The component: `startup`, `reload`, `sweeper`, `job-runner` or `reconcile` | `0.1.0-alpha.1` |

When a credential fails before its ID is known (an unparseable key or token), `id` is left out.

### 4. Events (closed set)

| `event` | Written when |
| --- | --- |
| `object.read` | A permitted read of an `internal`, `pii` or `sensitive` object, on the proxy or public route (a signed-URL read is `url.redeem`). Reads of class `none` are not audited. Also the source side of every copy and move, whatever its class |
| `object.write` | Proxy PUT, form upload, metadata `PATCH`, or `complete` of a direct upload |
| `object.delete` | A delete, one record per key in a batch, and erasure (v0.7) |
| `object.copy` | The destination of a copy. The source is the `object.read` with the same `request_id` |
| `object.move` | The destination of a move, likewise paired with an `object.read` of the source |
| `access.change` | A change of visibility or class through the access endpoint (`PATCH /v1/stores/{store}/access/{key}`). See the 2026-12-12 (Phase 3, C17) amendment below |
| `url.mint` | A download URL is minted: service-signed, or provider-presigned for class `none` |
| `url.redeem` | A signed download URL is used |
| `token.mint` | An upload token is minted, in direct or intake mode, including presigned PUT and multipart create |
| `intake.upload` | A file arrives with an intake token |
| `upload.abort` | A direct multipart upload is aborted by the holder of its token, or the sweeper aborts any old multipart upload in a bucket (R190, beta.1) |
| `auth.fail` | A credential is missing, unknown, invalid, expired or revoked |
| `policy.deny` | An authenticated caller is refused by scope, prefix or an access rule |
| `config.load` | The process starts with, or reloads, a valid config |

Not audited: public-route 404s and every 429, which metrics count; requests that fail with a 400 code; reads of objects that do not exist; a config that refuses startup, which goes to stderr.

**Amended 2026-12-12 (Phase 2, C29, C30).** alpha.2 operations are audited as follows.
- **Copy and move:** a success writes `object.read` for the source, then `object.copy` or `object.move` for the destination, with the same `request_id`. On failure only the destination event is written, with `outcome: error` and the code as `reason`. A move whose source delete fails writes `object.move` with `outcome: error` and no `object.read`.
- **Batch delete:** one `object.delete` per key. A key the backend could not confirm (the client left or the route timed out) is `outcome: error` with `reason: backend_unavailable`. A reserved key writes `policy.deny`. An invalid key gets a per-key error in the response and no audit record, like any other 400. A key outside the credential's prefixes rejects the whole request with `policy.deny` before any backend call.
- **Metadata PATCH** writes `object.write` with the object's existing id.
- **Uploads:** 408 and 413 stay `outcome: error` (settled earlier).
- **501:** a `501 capability_not_supported` on copy, move or PATCH writes the operation's event with `outcome: error`. The record carries no `object_id`, because no backend call ran.
- **Listings** write nothing, except denials (`policy.deny`, `auth.fail`).
- **Client gone:** an upload body that ends early or a reset connection is status 499 with no body and no audit record. On GET, a failed write to the client counts as client gone (499). **Amended 2026-12-12 (final review):** a classified read (`internal`, `pii`, `sensitive`, or a derived class) dropped part-way is still audited as `object.read`, because bytes had left the proxy; a read of class none is audited only on a mid-stream store failure, as `backend_unavailable`. **Amended 2026-12-12 (final review, R153):** an upload answered as client gone before any header is written, for example a client that half-closes after a short body, still gets a minimal `400 invalid_request` ("The request body ended early."); the access log keeps 499 and no audit record is written. A form whose body ends cleanly at its Content-Length without the closing boundary is a plain `400 invalid_request`, not client gone.

**Amended 2026-12-12 (R176; Phase 3, C17).** `access.change` is written once for every access PATCH that passed the scope, store, key and body checks:
- **Success, including a request that changes nothing** (no copy runs): `outcome: allow`, with `object_id`, `key_hmac`, `class` and `visibility` set to the object's effective values after the change.
- **A refusal by rule** (`visibility_above_ceiling` at step 8a, then `class_cannot_be_lowered`, `sensitive_cannot_be_public` and `public_pii_needs_opaque_key` from the backend step) writes `policy.deny` instead, with the code as `reason`. Step 8a makes no backend call, so that record has no `object_id`.
- **A permitted change that fails** writes `access.change` with `outcome: error` and the code as `reason`: `capability_not_supported` (no `object_id`, no backend call), `requires_index` (object over 5 GB), `copy_conflict` (the ETag changed twice) and `backend_unavailable`. Once the object was read, the record names it by `object_id`.
- **Not audited:** a `404` for a missing object, a 400, 413 or 415 on the body, and the access `GET`, which reads state only and writes no record.
- **Client gone:** a flip, a copy, a move and a metadata PATCH finish on the server when the client leaves, and their record is written as for any other request. **Amended 2026-12-13 (final review):** this holds when the change then fails: the failure is audited as `outcome: error` (or `policy.deny`) and logged as for a client that is there, and the access log records 499. On the public route a client that leaves is 499 too, with no audit line.

**Amended 2026-12-13 (R172, C13).** A public read of an `internal` or `pii` object that returns a body (`200` or `206`) writes `object.read` with actor `{"type":"public"}`, no actor `id`, and the hashed `client_ip`. Public `304`, `412`, `416`, `404`, `429` and `503` answers are not audited; metrics count them under the route pattern `/p/*`.

**Amended 2026-12-13 (R176, C17).** Carry items from Phases 0 to 2, settled:
- `actor.id` is absent for `public` (section 3).
- A `404` is never audited.
- `capability_not_supported` and `requires_index` are audited as `outcome: error` of the operation, not as `policy.deny`.
- `policy.deny` and `auth.fail` leave out `class` and `visibility` when the object was not read, so those fields appear only when a HEAD or GET had already read it.

**Amended 2026-12-22 (Phase 4, R199).** Direct transfers:
- **Mint:** a presigned PUT writes `token.mint` with the `object_id` it stamped and the class and visibility the object will have after `complete`. A key that already holds an object is `token.mint` with `outcome: error` and `reason: object_exists`. A presigned GET writes `url.mint`.
- **`complete`** writes one record per call, with actor `upload_token`: `object.write` when it finishes, also on a repeat; `policy.deny` for a file that is too large, of a wrong type, or whose visibility is no longer legal; `object.write` with `outcome: error` for `upload_mismatch`, `copy_conflict` and store failures; `auth.fail` for the token itself. The `object_id` is always the one the token names, never that of another writer's object.
- **Multipart:** `upload.abort` has actor `upload_token`; an abort that finds no upload is a `404` and is not audited. When `complete` aborts a wrong upload, its own record says why. A wrong part list is a `400` and is not audited. Part URLs are not recorded one by one: they are covered by the `token.mint` of their upload (R205).
- **Sweeper:** `upload.abort` with actor `system`, id `sweeper`, the `store` and the `key_hmac`. There is no `object_id`, because a listing does not show it. A failed abort is `outcome: error` with `reason: backend_unavailable`. An upload that is already gone is not audited.
- The PUT to the store and a read through a presigned GET pass RumbuFS by. Only `complete` and the mints are recorded.

### 5. Outcome and reason
- **One refused request, one record.** A failed credential writes `auth.fail`; a refusal by scope, prefix or rule writes `policy.deny`. Both always have `outcome: deny`, and `reason` is the code returned to the caller:
  - `auth.fail`: `unauthenticated`, `token_invalid`, `token_expired`, `token_revoked`.
  - `policy.deny`: `scope_missing`, `prefix_not_allowed`, `reserved_prefix`, `public_pii_needs_opaque_key`, `sensitive_cannot_be_public`, `class_cannot_be_lowered`, `visibility_above_ceiling`, `presign_not_allowed` (beta.1).
- **A permitted operation that fails** with any code other than a 400 one writes its own event with `outcome: error`, if that event would have been written on success. `reason` is the code returned, for example `upload_mismatch` or `backend_unavailable`.
- **`access.change`** (2026-12-12, Phase 3, C17) is `allow` or `error`. A refusal by rule is `policy.deny`, never `access.change` with `deny`. The `error` reasons are `capability_not_supported`, `requires_index`, `copy_conflict` and `backend_unavailable`.
- **`config.load`** is always `allow`.

### 6. Hashed values and client IP
Every hashed value is `hmac:` plus the first 32 hex characters (lowercase) of HMAC-SHA256(`RUMBUFS_LOG_HMAC_KEY`, input), the same key and form as [ADR 0001](0001-classification-defaults-and-public-pii.md) section 5. The input is fixed per use:

| Value | HMAC input |
| --- | --- |
| `key_hmac` | `store + ":" + key` ([ADR 0001](0001-classification-defaults-and-public-pii.md)); for a prefix, `store + ":" + prefix` |
| `client_ip` | `"ip\|" + address` |
| `signed_url` actor `id` | `"tok\|" + token`, the token string exactly as received |
| `jwt` actor `id` | `"sub\|" + subject`, the `sub` claim exactly as in the token |

- **No two uses can collide.** Store names cannot contain `|` or `:` (the config record's store-name grammar), so a `store:key` input has no `|` before its first `:`. Each prefixed input has `|` as its third or fourth character and no `:` before it. The prefixes `ip|`, `tok|` and `sub|` all differ, and none is a prefix of another.
- **Client IP:** hashed by default. `audit.raw_ip: true` records the plain address instead. IPv6 is in RFC 5952 form. The address is the one RumbuFS uses for rate limiting.
- **JWT subject:** hashed by default, because a `sub` is often an email or a user ID. `audit.raw_subject: true` records it raw.
- The hashes are pseudonymous, not anonymous: anyone holding the key can enumerate IPv4 space or test a guessed subject. The docs say so.

### 7. Never recorded
Raw keys, filenames, query strings and tokens, in any field and in any class. Also never request or response headers, bucket names or secrets. CI's canary PII key checks audit lines along with logs, problem bodies, metrics and spans.

### 8. One example per actor type

```json
{"v":1,"ts":"2026-12-07T14:03:22.123456789Z","event":"object.write","outcome":"allow","actor":{"type":"api_key","id":"k7q2m4x6p3va"},"store":"docs","object_id":"01a25291-14a7-779b-bf46-518475e2a1f2","key_hmac":"hmac:dcc8f0ab6ee79e4e5f9017ef890dde94","class":"pii","visibility":"private","request_id":"01a25291-1531-79d0-a9fd-0279f5addcc8","replica":"rumbufs-0","client_ip":"hmac:acf7125e0036964bc2ad80c2a2c6433c"}
{"v":1,"ts":"2026-12-07T14:05:10.000412300Z","event":"policy.deny","outcome":"deny","reason":"public_pii_needs_opaque_key","actor":{"type":"jwt","id":"hmac:7afce233899a8fba2d3ad08aad4f59b3"},"store":"docs","object_id":"01a25291-14a7-779b-bf46-518475e2a1f2","key_hmac":"hmac:dcc8f0ab6ee79e4e5f9017ef890dde94","class":"pii","visibility":"private","request_id":"01a25291-15ba-7a9e-870a-a88a57cae04f","replica":"rumbufs-1","client_ip":"hmac:a0074c3f3b7f48a8912529e9f7cc701c"}
{"v":1,"ts":"2026-12-07T14:06:41.731900004Z","event":"url.redeem","outcome":"allow","actor":{"type":"signed_url","id":"hmac:a74c8ebe7a51d2c02d22ef69c7b7911f"},"store":"docs","object_id":"01a25291-14a7-779b-bf46-518475e2a1f2","key_hmac":"hmac:dcc8f0ab6ee79e4e5f9017ef890dde94","class":"pii","visibility":"private","request_id":"01a25291-1643-703a-b987-90afa46b755a","replica":"rumbufs-0","client_ip":"hmac:c2d6a0a362beee9b03870761e8b79c4b"}
{"v":1,"ts":"2026-12-07T14:08:02.500000000Z","event":"object.write","outcome":"error","reason":"upload_mismatch","actor":{"type":"upload_token","id":"01a25291-16cc-7917-96c1-429c781551e0"},"store":"media","object_id":"01a25291-1a2b-7e04-a1c5-6d0e9f3b8a27","key_hmac":"hmac:3cef56534656bb452b69e442e9e69357","class":"none","visibility":"public","request_id":"01a25291-1755-7bcf-9c78-0c12b585ebd8","replica":"rumbufs-1","client_ip":"hmac:b7a6ef9bb1653a5244ddf5524404f533"}
{"v":1,"ts":"2026-12-07T14:09:33.018245671Z","event":"intake.upload","outcome":"allow","actor":{"type":"intake_token","id":"01a25291-17de-78d5-b08b-81268fa8b7ea"},"store":"kyc","object_id":"01a25291-1867-72f3-9a97-14fad7d41d03","key_hmac":"hmac:8ae420742ece9c0b69d5afcd25541d5a","class":"pii","visibility":"private","request_id":"01a25291-18f0-7683-bd3e-65f5817753f6","replica":"rumbufs-0","client_ip":"hmac:b047a400422dbb56f51f8af01b8b7902"}
{"v":1,"ts":"2026-12-07T14:10:05.900100200Z","event":"object.read","outcome":"allow","actor":{"type":"public"},"store":"avatars","object_id":"01a25291-1979-712d-87de-d56d67b777cf","key_hmac":"hmac:99ed44faf0671c568ad4e106b7bd90cc","class":"pii","visibility":"public","request_id":"01a25291-19a2-7c11-8e3d-4b7f0a9c2e61","replica":"rumbufs-1","client_ip":"hmac:53167b1f8c452094fb0b741a04b784a4"}
{"v":1,"ts":"2026-12-07T14:00:00.000000001Z","event":"config.load","outcome":"allow","actor":{"type":"system","id":"startup"},"replica":"rumbufs-0"}
```

## Consequences

- **Positive:**
  - One schema serves log lines now and the chained table later, so v0.7 needs no migration.
  - Records name who, what and why without a raw key, filename or plain IP.
  - The closed event and reason sets let operators alert on exact values.
- **Negative:**
  - A denied request's record does not name the operation it tried; the request log line with the same `request_id` does.
  - Rotating `RUMBUFS_LOG_HMAC_KEY` breaks correlation of key, IP, token and subject hashes across the rotation ([ADR 0001](0001-classification-defaults-and-public-pii.md) section 5).
  - Stateless mode keeps only log lines, which is why it is not HIPAA-ready ([ADR 0004](0004-compliance-readiness-and-audit-integrity.md)).

## Alternatives considered

- **Raw client IP by default:** rejected. IP addresses are personal data under GDPR and NDPA, and the operator can opt in.
- **Truncated IP (/24 or /48):** rejected. It is still personal data in many readings, and it loses the exact match that abuse investigation needs.
- **Logger-wrapped lines (slog `time`, `level`, `msg`):** rejected. The bytes would differ from the v0.7 table record that gets chained.
- **Operation events with `outcome: deny` instead of `auth.fail` and `policy.deny`:** rejected. Two shapes for one refusal make alerting queries miss cases.
- **OCSF or CEF formats:** rejected for the core record. Operators can map the JSON in their pipeline.

## My calls (open to the owner's veto)

Accepted by the owner on 2026-12-09 with no vetoes (R35).

1. Client IP recorded as a keyed HMAC by default; `audit.raw_ip: true` keeps it raw.
2. JWT `sub` recorded as a keyed HMAC by default; `audit.raw_subject: true` keeps it raw (a `sub` over 256 bytes is always hashed).
3. The HMAC inputs and domain-separation prefixes `ip|`, `tok|` and `sub|` in section 6.
4. The field name `client_ip`.
5. Records are bare JSON lines on stdout with no logger envelope; application logs never use a top-level `event` field.
6. RFC 8785 canonical JSON for the v0.7 chain; no floats or nulls; absent fields are left out.
7. `ts` always has nine fractional digits.
8. `key_hmac` is used for every class, including `none`.
9. Actor IDs: the token HMAC for `signed_url`, `jti` for upload and intake tokens, no `id` for `public`, and component names for `system`.
10. `replica` defaults to the host name, overridable by `audit.replica`.
11. Refusals are recorded only as `auth.fail` or `policy.deny`. Permitted operations that fail use their own event with `outcome: error`.
12. Copy and move write an `object.read` for the source plus the event for the destination.
13. Not audited: public-route 404s, 429s, requests that fail with a 400 code, reads of missing objects, and configs that refuse startup.
