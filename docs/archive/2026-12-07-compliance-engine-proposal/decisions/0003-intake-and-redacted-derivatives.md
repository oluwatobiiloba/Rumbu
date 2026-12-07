# ADR 0003: Public Write-Only Intake ("Dropbox") & Attested Redacted Public Derivatives

- **Status:** Proposed (Scoping — ships in `v0.1`, indexed upgrades in `v0.3`, compliance guardrails in `v0.7`, pluggable redactor hook in `v0.9`)
- **Date:** 2026-12-07
- **Related:** [Delivery Plan](../delivery-plan.md) · [PII & Visibility Architecture](../architecture/pii-and-visibility.md) · [Compliance & HIPAA Architecture](../architecture/compliance-and-hipaa.md)

## Context

Real-world PII and PHI applications require two nuanced public/private interactions that naïve private-only storage cannot express cleanly:
1. **Public → Private PII Intake:** Unauthenticated or low-privilege browser forms (KYC passport upload, patient onboarding) need to upload files directly into private PII/PHI storage without gaining read, list, or overwrite permissions.
2. **Private PII → Public Redacted Derivative:** Applications frequently need to keep the original PII/PHI artifact strictly private while exposing a redacted or anonymised derivative publicly (e.g., masked preview, EXIF-stripped image, de-identified medical asset) without risking leakage or orphaned copies upon GDPR/HIPAA erasure.

## Decision

### 1. Stateless Signed Intake Tokens & Write-Only Upload Route (`v0.1`)
- Authenticated backends mint scoped tokens via `POST /v1/stores/{store}/intake-tokens`, signed by Rumbu's Signing Key Ring (`Ed25519` or `HMAC-SHA256`, revocable by `kid`).
- Claims locked into the token: `ver`, `kid`, `jti`, `store`, `prefix`, `classification` (cannot downgrade prefix floor), `max_bytes`, `allowed_mimes`, `max_uses` (optional; requires index `v0.3+`), `retention_ttl`, `bound_meta`, `exp` (clamped by classification TTL ceiling, default `15m`).
- Unauthenticated clients POST `multipart/form-data` to `POST /v1/intake/upload` with `Authorization: Bearer <intake_token>`.
- Rumbu enforces:
  1. `visibility` is **hardcoded `private`** (cannot be overridden).
  2. Client-supplied paths/filenames are ignored; Rumbu generates an opaque **UUIDv7** key under `prefix` (`<prefix><uuidv7>`).
  3. Magic-byte MIME sniffing, `max_bytes` streaming enforcement, and per-IP + per-`jti` rate limiting.
  4. Response returns **receipt metadata only**: `{ object_id, sha256, size_bytes, classification }` — never the storage key, bucket name, or any download URL.
  5. Emits `object.intake_received` audit/webhook event carrying `object_id` and `bound_meta` (zero raw PII).
- Under `index: none`, requesting `max_uses` returns `400 requires_index`; with SQLite/Postgres (`v0.3+`), atomic `intake_nonces` rows enforce single-use or bounded-count consumption.

### 2. Strict Object Separation & Attested Redacted Derivatives (`v0.1` / `v0.7` / `v0.9`)
- A `pii` or `phi` primary object NEVER becomes `public` and NEVER serves dual visibility.
- A redacted public view is created as a **separate object** via `POST /v1/stores/{store}/derivatives` (stamping `rumbu-role=derivative`, `rumbu-visibility=public`, `rumbu-classification=standard`, `rumbu-enc=none`, and a one-way `rumbu-source-ref=hmac:<hex>`).
- **Privilege Separation:** Calling `/derivatives` requires a dedicated elevated scope:
  - `object:publish_redacted` for `pii` sources.
  - `phi:deidentify` for `phi` sources, which under `compliance.profile: hipaa` additionally requires 45 CFR § 164.514(b) attestation fields (`deidentification_method: safe_harbor | expert_determination`, `attestation_ref`) recorded in the immutable audit log, and requires `target_store` to be a non-PHI store (since HIPAA stores disallow public routes).
- **Zero Source Metadata Leakage:** Source user metadata, original filenames, and EXIF/document headers are never copied to the derivative; `rumbu-source-ref` is stripped from all public HTTP responses.
- **Cascading Erasure:** Source objects maintain linked derivative references (bounded `rumbu-derivatives` metadata list in stateless mode; authoritative `object_derivatives` relational table in `v0.3+`). Deleting or erasing the source (`DELETE` or `POST /v1/erasure`) automatically deletes all `cascade_delete: true` linked derivatives and triggers CDN purge webhooks (`v0.7`).
- **Scope Boundary for Redaction Engines:** Rumbu ships a deterministic pure-Go EXIF/GPS/IPTC/XMP image sanitizer in `v0.7` and a pluggable external redactor/scanner processor hook in `v0.9` (e.g., Microsoft Presidio, DICOM/PDF de-identifiers). Rumbu intentionally does **not** embed probabilistic clinical NLP redaction inside its core binary.

## Consequences

- **Positive:** Day-1 browser KYC/patient intake works safely with zero database; public redacted previews cannot accidentally expose raw PII or survive GDPR/HIPAA source erasure; core binary stays lean (~30 MB) without brittle ML redaction dependencies.
- **Negative:** Stateless mode caps the number of tracked derivatives per source object (bounded by provider metadata size) until index mode (`v0.3+`) is enabled.

## Alternatives Considered

- **Allow direct browser presigned PUT for PII intake:** Rejected — exposes raw storage URLs, allows client-chosen filenames, cannot enforce magic-byte MIME sniffing, and breaks `RMBE` envelope encryption (`v0.2+`).
- **Dual-visibility flags on a single object (serving a dynamically redacted stream on `/public`):** Rejected — catastrophic blast radius if a redactor bug or config mistake leaks raw PII on the public route.
- **Built-in regex/NLP PII redaction engine in `v0.1`:** Rejected — false negatives in embedded regex/NLP create severe HIPAA legal exposure; external attested processors + deterministic EXIF stripping keep responsibility boundaries crisp.

## Verification Gate

- **`0.1.0-beta.1` Exit Gate:** Intake token uploads land as `private` + `pii`/`phi` with opaque keys, reject MIME/size mismatches, return zero read capability, and revoke instantly on key-version rotation; deleting a PII source cascades to its linked derivative.
- **`v0.7` Exit Gate:** `phi:deidentify` enforces § 164.514(b) attestation and non-PHI target store isolation under `compliance.profile: hipaa`.
