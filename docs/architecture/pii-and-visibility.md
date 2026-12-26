# PII and visibility: how RumbuFS behaves with no rules

- **Status:** The design up to v1.0, written on 2026-12-07 and amended since. The short version for v0.1 is the [access model](../access-model.md). Decisions: [ADR 0001](../decisions/0001-classification-defaults-and-public-pii.md), [ADR 0003](../decisions/0003-write-only-intake-and-redacted-copies.md).
- **Lands in:**
  - classes, defaults and public PII in `0.1.0-alpha.3`;
  - signed download URLs and write-only intake in `0.1.0-beta.1`.

A fresh RumbuFS install treats every private file as PII and every public file as ordinary content. Operators can loosen or tighten this per store or per prefix. Pointing RumbuFS at an existing bucket never makes anything public.

## 1. Two properties per object

| Property | Values | What it controls |
| --- | --- | --- |
| Visibility | `private` (default), `public` | Whether an unauthenticated URL exists |
| Classification | `none`, `internal`, `pii`, `sensitive` | Which handling applies, whatever the visibility |

- **How a class is set:**
  - **Rule:** a prefix rule in config.
  - **Object:** stamped by the caller at write time.
  - **Default:** derived from visibility under `default_classification: auto`, the default.
- **How classes behave:**
  - Derived classes are never written to the object.
  - Explicit classes travel with copy and move and can only go up.

## 2. Behaviour by visibility and class

| | `none` / `internal` | `pii` | `sensitive` |
| --- | --- | --- | --- |
| **Private** | Proxy GET or service-signed URL, and a provider-presigned GET for `none` only (R199); keys HMAC-hashed in logs for both; reads of `internal` audited | **The default for any unclassified private object.** Proxy GET or service-signed URL only; reads audited; keys HMAC-hashed in logs; `attachment`, `no-store`; presigned PUT allowed | As `pii`, plus no presigned PUT and a shorter maximum link lifetime |
| **Public** | **The default for any unclassified public object.** Served on the public route with safe-serving headers. `no-store` unless a rule sets `public_cache_ttl`; then `public, max-age` for class `none` (shared caches may keep it) and `private, max-age` for `internal`. Public `internal` reads are audited | Allowed **only under a generated key**, otherwise `409 public_pii_needs_opaque_key`. Served with `noindex`, `no-referrer`, `no-store` (or `private, max-age` from a `public_cache_ttl` of at most 1 hour); inline only for PNG, JPEG, WebP and GIF; every read that returns a body is audited (R172) | Never; returns `409` |

**The public route serves only objects stamped `rumbufs-visibility: public`.**
- Missing, unstamped and private objects all return the same byte-identical 404.
- HEAD is never served on `/p/`: it gets the same 404 whatever the object is. The identical 404 also holds for GET, Range and conditional requests.
- The route never infers "public" from a folder name.
- A stamp is not enough: the object is served only while public is legal for it now. If a rule's `max_visibility` later forbids public, or a rule later classifies the object `sensitive`, or it is `pii` under a key RumbuFS did not generate, the route answers 404 at once, without rewriting the object.

## 3. Common flows

| Flow | What happens |
| --- | --- |
| Upload a private file, no rules | Treated as `pii`; the browser downloads it through a service-signed URL |
| Upload private, then publish (blog image) | It had no explicit class, so it becomes `none` once public and is served normally |
| Avatar that is PII but meant to be public | Upload with a generated key and `classification: pii`, then publish; it is served with hardened headers |
| KYC passport from a public form | The app mints a write-only intake token. The browser uploads, and the file lands `private` under a generated key. The browser gets a receipt only |
| Folder of `kyc/**` with a rule `classification: pii` | Stamped `pii`. It cannot be declassified by moving it, and it can be public only under a generated key |
| Existing bucket with a `public/` folder | Nothing is public until stamped. `rumbufs audit-public` (v0.2) reports what is |

## 4. Configuration

```yaml
stores:
  media:
    preset: r2
    bucket: media
    default_classification: auto   # auto | none | internal | pii | sensitive
    rules:
      - match: "public/**"
        visibility: public          # a default, not a ceiling
      - match: "avatars/**"
        classification: pii
        public_cache_ttl: 10m       # at most 1h; default no-store
      - match: "kyc/**"
        classification: sensitive
        signed_url_max_ttl: 5m
```

**Ways to opt out:**
- **A whole store:** `default_classification: none` restores the spec's original behaviour, where only rules classify.
- **One prefix:** a rule with `classification: none`.
- **Checking the result:** `rumbufs policy explain <store> <key>` prints the effective policy and the rule behind it. Rules are set in the YAML config file only; see the [deployment notes](../deployment.md#access-rules-and-default-classification).

## 5. Keys, filenames and logs

- **Generated keys.** `POST /v1/stores/{store}/objects?prefix=...` ([ADR 0007](../decisions/0007-url-shape.md)) without a key makes RumbuFS generate `<prefix><UUIDv7>` and stamp `rumbufs-key: generated`.
- **Original filenames.**
  - For `none` and `internal` they are kept in metadata.
  - For `pii` and `sensitive` the host application stores them, keyed by object ID.
- **Keyed-HMAC log redaction.** For every class, `none` included (R175), logs, error bodies, metrics and spans show `hmac:<32 hex>` (HMAC-SHA256 with `RUMBUFS_LOG_HMAC_KEY`) instead of the key. A plain hash of a predictable key can be reversed by guessing.
- **Canary tests.** CI checks that a canary PII key never reaches logs, problem responses, metrics, spans or audit records.

## 6. Threat model summary

The full threat model, with STRIDE per trust boundary, is in [the threat model](../security/threat-model.md).

| Threat | Mitigation |
| --- | --- |
| Attaching RumbuFS to a bucket with a `public/` folder exposes it | The public route needs the stamped `rumbufs-visibility: public` value; unstamped objects return 404 |
| Telling missing, private and classified objects apart on the public route | One backend call (a HEAD first for Range requests, so private and missing cost the same) and byte-identical 404s across GET, HEAD, Range and conditional requests |
| Copying `kyc/id.jpg` to `public/id.jpg` to declassify it | Explicit classes travel with the object and never go down; public `pii` still needs a generated key |
| A client alters access headers on a presigned PUT | Access and class headers are signed in (spike S1); `sensitive` has no presigned PUT |
| PII in keys leaks through logs | Generated keys, keyed-HMAC redaction, canary tests |
| Public PII is guessed or crawled | Generated keys only, `noindex`, `no-referrer`, per-IP rate limit |
| A CDN copy of public PII outlives a flip to private | `no-store` by default; `public_cache_ttl` capped at 1 hour; v0.7 CDN purge webhook |
| A write-only intake token is abused | No read scope, generated keys, size and MIME limits, rate limits, short expiry, `max_uses` with an index (v0.3) |
| Someone with `access:write` publishes an unclassified private file | Accepted trade-off. Classify prefixes that must never be public; `audit-public` reports public objects |

## 7. Deferred

- **Redacted public copies** linked to private originals, with erasure deleting the copies too. These come after v1.0 and need the index ([ADR 0003](../decisions/0003-write-only-intake-and-redacted-copies.md)).
- **EXIF stripping.** Image processing stays delegated to imgproxy.
- **Automatic PII detection.** It stays out of scope, as the spec says. The v0.9 external-scanner hook covers it.
