# ADR 0003: Write-only intake uploads and redacted public copies

- **Status:** Accepted, 2026-12-09 (accepted for scoping 2026-12-07).
  - Amended 2026-12-09 (fix round 1): the intake expiry line now says how the 15-minute default and the class cap combine.
  - Write-only intake ships in `0.1.0-beta.1`, and `max_uses` in v0.3.
  - Redacted public copies are **deferred until after v1.0**.
- **Related:** [Delivery plan](../delivery-plan.md) · [ADR 0001](0001-classification-defaults-and-public-pii.md) · [PII and visibility](../architecture/pii-and-visibility.md)

## Context

PII applications need two flows that plain private storage does not cover:
1. **Intake.** A public or low-trust form, such as KYC or patient onboarding, uploads into private PII storage. The browser must gain no read, list or overwrite rights.
2. **Redacted public copy.** The original stays private, and a redacted version, such as a masked preview, is public.

The plan already builds a signed upload token in `0.1.0-beta.1`. A separate intake-token system would duplicate it.

## Decision

### 1. Write-only intake is a mode of the signed upload token (`beta.1`)
- **Who mints it:** an authenticated caller mints an upload token with `mode: intake`.
- **What the token locks in:**
  - store and prefix;
  - class, which can be raised but never set below the prefix's class;
  - `max_bytes` and allowed MIME types;
  - expiry: 15 minutes by default, never above the class's maximum lifetime (the lower applies; [ADR 0012](0012-tokens-and-key-ring.md) section 5);
  - optional `bound_meta`, which the host application uses to match the upload to its records;
  - optional `max_uses`, which needs an index. Without one the request returns `400 requires_index`.
- **What RumbuFS enforces on upload:**
  - visibility is always `private`;
  - the client's filename and path are ignored, and the key is generated (`<prefix><UUIDv7>`, `rumbufs-key: generated`);
  - the MIME type is sniffed from the file's bytes and the size is enforced while streaming;
  - uploads are rate-limited per IP and per token.
- **What the response contains:** a receipt only, `{object_id, sha256, size_bytes, classification}`. There is no key, bucket name or download URL.
- **Events:** the upload emits `object.created` with `intake: true` and `bound_meta`, and no raw PII.
- **Revoking tokens:** removing the signing key from the key ring revokes every outstanding token it signed ([ADR 0012](0012-tokens-and-key-ring.md)).
- **Stateless-mode risk:** without `max_uses`, a leaked token can be replayed until it expires, within its size limit and the rate limit. The docs state this.

### 2. Redacted public copies (after v1.0)
The design, kept for when it is built:
- The copy is a separate object. A dedicated scope is needed to create it.
- Source metadata, filenames and EXIF data are never copied to it.
- A one-way reference links it to the original.
- Erasing the original deletes its copies and triggers a CDN purge.

**Why it is deferred:**
- In stateless mode the link list would have to live in the original's metadata. Every new copy would rewrite that metadata, so concurrent writers would race, and provider metadata limits (2 KB on S3) cap the list.
- It needs the index, and it is not needed for launch.
- Until then, hardened public PII ([ADR 0001](0001-classification-defaults-and-public-pii.md)) or an application-managed copy covers the use case.

## Consequences

- **Positive:** browser KYC and onboarding uploads work in v0.1 with no database, through one token type.
- **Negative:** stateless intake tokens can be replayed within their expiry until v0.3, and redacted public copies wait until after v1.0.

## Alternatives considered

- **A separate intake-token system and route:** rejected. It duplicates the upload token.
- **Direct provider presigned PUT for intake:** rejected. It exposes storage URLs, accepts client-chosen keys and cannot sniff MIME types.
- **One object serving a redacted stream publicly and the original privately:** rejected. A single redactor bug leaks the original.

## Verification (`0.1.0-beta.1` exit gate)

- An intake upload lands `private` under a generated key.
- MIME-type and size mismatches are rejected.
- The response grants no read capability.
- Removing a signing key from the key ring revokes every token it signed. A plain rotation keeps the old key for verification, so it revokes nothing ([ADR 0012](0012-tokens-and-key-ring.md)).
