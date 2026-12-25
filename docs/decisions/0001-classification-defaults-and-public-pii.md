# ADR 0001: Classification defaults, public PII and log redaction

- **Status:** Accepted, 2026-12-09 (accepted for scoping 2026-12-07). Locks in Phase 0.
- **Amended 2026-12-13 (R157, R160, R166):** the exit-gate verification runs on AWS and R2, and B2 moves to the beta.1 gate (R157); public serving headers are made exact in section 4 (R166, C7); "public" means effectively public (R160, C1).
- **Amended 2026-12-13 (alpha.3 compat run):** the exit-gate verification passed on AWS and R2 (Verification).
- **Amended 2026-12-13 (R172):** the public `pii` read audit covers a read that returns a body (section 4).
- **Related:** [Delivery plan](../delivery-plan.md) · [PII and visibility](../architecture/pii-and-visibility.md)

## Context

The source spec gives every object two independent properties:
- **visibility:** `private` (the default) or `public`;
- **classification:** `none`, `internal`, `pii` or `sensitive`.

PII controls apply only where the operator writes a prefix rule, so a fresh install classes everything `none`. The spec also forbids public PII outright with a 409, which blocks ordinary cases such as avatars.

The owner decided on 2026-12-07 that PII protection must work with no setup and that PII may be public under hardened rules. On-object metadata names become permanent formats once v0.1 ships, so this record must settle before Phase 3 code.

## Decision

### 1. Metadata
| Logical name | Values | When missing |
| --- | --- | --- |
| `rumbufs-visibility` | `private`, `public` | `private` |
| `rumbufs-classification` | `none`, `internal`, `pii`, `sensitive` | Derived (section 2) |
| `rumbufs-key` | `generated` | The key was chosen by the caller |

- Drivers map these logical names to provider metadata. The Azure driver maps `-` to `_`, because Azure metadata names cannot contain hyphens.
- An unknown or malformed value fails closed: `private`, and the strictest class that applies.
- Only the service writes these values. Proxy writes overwrite anything a client sends. Presigned PUTs sign them into the request (spike S1).

### 2. The default class follows visibility
- A per-store setting, `default_classification`, takes `auto` (the default), `none`, `internal`, `pii` or `sensitive`.
- **Under `auto`**, an object with no stamped class has an effective class of:
  - `pii` while it is private;
  - `none` while it is public.
- **The derived class is never stamped.** Only explicit classes, from a rule or from the caller, are written.
- **Explicit classes are carried on copy and move and are never lowered.** Overwrite, the access `PATCH`, copy and move can raise a class but never lower it. The destination gets the higher of the source's explicit class and the destination rule's class.
- **Derived classes are recomputed at the destination.**
- **Trade-off:** someone holding `access:write` can publish an unclassified private object, and it becomes class `none`. Explicitly classified data cannot be declassified that way. Stamping `pii` on every private upload would close that gap, but it would break "upload private, then publish", the most common flow.
- `?include=access` returns `classification` and `classification_source` (`default`, `rule` or `object`). One object's access state is also readable through `GET /v1/stores/{store}/access/{key}` (R36).
- `rumbufs policy explain <store> <key>` prints the effective policy and the rule that produced it.

### 3. What PII-grade handling means
For `pii` objects, explicit or derived:
- **Downloads:** no provider-presigned GETs. Reads go through the authenticated proxy or a service-signed URL capped by the class's maximum lifetime.
- **Uploads:** direct presigned PUT stays allowed, because an upload discloses nothing and the access headers are signed in. `presign_direct: false` turns it off per rule.
- **Audit:** every read is audited.
- **Serving:** `Content-Disposition: attachment` and `Cache-Control: private, no-store`.
- **Logs:** keys are hashed with a keyed HMAC (section 5).

`sensitive` adds two restrictions: no direct presign in either direction, and a shorter maximum link lifetime. A refused presign (this rule, `presign_direct: false`, or a presign GET of `pii`) returns `409 presign_not_allowed` ([ADR 0017](0017-state-rule-and-errors.md), R33).

**Amended 2026-12-22 (R199):** a presigned GET is issued only for class `none`. Reads of `internal` are audited ([ADR 0016](0016-audit-record.md) section 4), and a read that the store answers cannot be.

### 4. Public PII, hardened
- **The public route serves an object only if it is stamped `rumbufs-visibility: public`.** It never infers public access from a prefix. Missing, unstamped and private objects return byte-identical 404s.
- **A `pii` object may be public only under a generated key** (`rumbufs-key: generated`). Otherwise, writing it as public or flipping it to public returns `409 public_pii_needs_opaque_key`. There is no override setting; to publish PII under readable keys, reclassify the prefix.
- **A `sensitive` object can never be public.** Any attempt returns `409`.
- **Public `pii` responses carry:**
  - `X-Robots-Tag: noindex, nofollow` and `Referrer-Policy: no-referrer`;
  - `Cache-Control: no-store` by default. A per-rule `public_cache_ttl` can raise it to at most 1 hour. The docs state the revocation lag until the v0.7 CDN purge webhook exists;
  - inline display only for PNG, JPEG, WebP and GIF; everything else, and never SVG or HTML, downloads as an attachment.
- **Every public read of a `pii` object is audited.** Erasure, residency and the encryption check treat public `pii` exactly like private `pii`. **Amended 2026-12-13 (R172):** "every read" means every read that returns a body (`200` or `206`). A `304`, `412` or `416` returns no body and is not audited.

**Amended 2026-12-13 (R160, C1).** An object is effectively `public` only while it is stamped `public` and public is legal for it now: the current `max_visibility` allows it, its class is not `sensitive`, and a `pii` object is under a generated key. Otherwise it is effectively `private`, and the derived class follows. The public route, the authenticated headers, `include=access`, the access GET and the audit all read this one value.

**Amended 2026-12-13 (R166, C7).** The public serving headers, as built:
- `Cache-Control` is `no-store` when no rule sets `public_cache_ttl` (absent, `0`, or under one second). With a TTL, class `none` gets `public, max-age=<s>` and classes `internal` and `pii` get `private, max-age=<s>`. Shared or CDN caching therefore applies only to class `none`; a classified public object can be cached only privately.
- Inline display is for `image/png`, `image/jpeg`, `image/webp` and `image/gif` only, whatever the class. Everything else is an attachment.
- A public `pii` object adds `X-Robots-Tag: noindex, nofollow` and `Referrer-Policy: no-referrer`.
- Every public `200`, `206` and `304` carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`.

### 5. Keyed-HMAC log redaction
- For classified objects, logs, error bodies, metrics and spans show `hmac:<first 32 hex characters of HMAC-SHA256(RUMBUFS_LOG_HMAC_KEY, store + ":" + key)>` instead of the key.
- A plain SHA-256 of a predictable key such as `kyc/<user-id>.pdf` can be reversed by guessing; a keyed HMAC cannot.
- In development, a missing key is generated at startup with a warning.
- Rotating the key breaks correlation across the rotation; the docs say so.

### 6. Generated keys
- `POST /v1/stores/{store}/objects?prefix=...` ([ADR 0007](0007-url-shape.md)) without a key makes RumbuFS generate `<prefix><UUIDv7>`: no extension and no caller text.
- The original filename goes into metadata only for classes `none` and `internal`. For `pii` and `sensitive` the host application keeps the filename itself, keyed by the object ID.

## Consequences

- **Positive:**
  - A fresh install protects private files as PII.
  - Ordinary public assets behave as before.
  - Avatars and other deliberately public PII work under rules that limit their spread.
  - Pointing RumbuFS at an existing bucket exposes nothing.
- **Negative:** private files have no provider-presigned GET by default. Signed download URLs therefore move into `0.1.0-beta.1`, and the quickstart shows the one-line opt-out (`default_classification: none`).

## Alternatives considered

- **Built-in folders `public/`, `private/`, `pii/`, `phi/`:** rejected. PII stays opt-in, because a private file outside `pii/` gets no protection, and every bucket is forced into one layout.
- **Classes `standard` / `pii` / `phi`:** rejected. `phi` is a US health term; `sensitive` also covers GDPR special-category data and NDPA sensitive data.
- **Stamping the derived class:** rejected, because it breaks "upload private, then publish".
- **Keeping the 409 for all public PII:** rejected by the owner; it blocks avatars.

## Verification (`0.1.0-alpha.3` exit gate, on AWS, R2 and B2)

**Amended 2026-12-13 (R157, owner):** the alpha.3 gate runs on AWS and R2. B2 moves to the beta.1 gate; the b2 preset is unchanged. (**Amended 2026-12-24, R216:** v0.1.0 ships without a B2 run and lists it as untested.) The cases are `HTTP-ZERO-1` (1), `HTTP-PUB-PII` (2 to 4), `HTTP-PUB-COPY` (5) and `HTTP-PUB-404` (6) in the compat suite.

**Verified 2026-12-13 (alpha.3 compat run):** these four cases, with `HTTP-PUB-SERVE` and `HTTP-CANARY`, pass on AWS and R2 in both checksum modes, and on Garage and SeaweedFS. The results are in the [compat matrix](../compat/matrix.md).

1. With zero rules, a private object never gets a provider-presigned GET; its reads are audited; its key is hashed in logs.
2. With zero rules, an unclassified private object can be flipped to public and is then served as class `none`.
3. An explicit `pii` object under a caller-chosen key returns 409 when made public. Under a generated key it is served with `noindex` and `no-store`, and inline only for raster images.
4. `sensitive` returns 409 on any attempt to make it public.
5. Copy and move carry explicit classes and never lower them; derived classes are recomputed at the destination.
6. Missing, unstamped and private objects return byte-identical 404s on the public route, including Range and conditional requests.
