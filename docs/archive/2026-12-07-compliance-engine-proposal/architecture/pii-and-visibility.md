# Rumbu Architecture: Out-of-the-Box PII & Private/Public Behaviour

**Status:** Scoping Specification (Pre-Phase 0)  
**Target Releases:** Core model, namespaces, opaque keys, signed URLs, intake dropbox, and redacted derivatives in **`v0.1`**; `RMBE` envelope encryption in **`v0.2`**; indexed nonces & derivative relations in **`v0.3`**; compliance guardrails & EXIF sanitizer in **`v0.7`**; pluggable PII scanner/redactor hook in **`v0.9`**.  
**Related Docs:** [Delivery Plan](../delivery-plan.md) · [Compliance & HIPAA Architecture](compliance-and-hipaa.md) · [ADR 0001](../decisions/0001-visibility-classification-and-namespaces.md) · [ADR 0003](../decisions/0003-intake-and-redacted-derivatives.md)

---

## 1. Design Goals & Non-Negotiable Invariants

Rumbu treats **private/public visibility** and **PII/PHI data protection** as first-class, out-of-the-box primitives rather than optional bolted-on config:

1. **Fail-Closed Everywhere:** Missing, corrupt, or unrecognised object metadata ALWAYS evaluates to `visibility=private`. Missing or unrecognised config keys refuse startup.
2. **Write Defaults Never Grant Read Access:** Zero-config `public/**` ergonomics apply *only* when stamping new objects written through Rumbu. On the public read route, pre-existing unstamped objects in an attached bucket ALWAYS return a byte-identical `404 Not Found`.
3. **Hard Classification Ceiling:** Objects classified as `pii` or `phi` have an immutable `max_visibility: private` ceiling. No API call, prefix rule, `PATCH access`, copy, or move can ever make a `pii` or `phi` object public.
4. **One-Way Classification Ratchet:** Classification may only escalate (`standard → pii → phi`). Moving or copying `pii/kyc/doc.pdf` to `public/doc.pdf` either fails with `403 classification_ceiling_violation` or preserves `pii` + `private` (never downgrades).
5. **Day-1 End-to-End PII Without State (`index: none`):** A browser can upload PII via a public write-only intake dropbox and an authorised user can download PII via a short-TTL revocable service-signed URL in `v0.1` with zero database and zero direct provider presigned URLs (`presign_direct: false`).
6. **Zero Plaintext PII Leakage:** PII/PHI keys, original filenames, and tokens never appear plaintext in logs, error bodies, metrics labels, traces, or public HTTP headers.

---

## 2. Two-Dimensional Access Model (`visibility × classification`)

Every Rumbu-managed object carries logical metadata attributes (encoded per driver per [ADR 0001](../decisions/0001-visibility-classification-and-namespaces.md)):

| Logical Metadata Key | Closed Value Set | Missing Behaviour | Mutability |
| :--- | :--- | :--- | :--- |
| `rumbu-visibility` | `private` \| `public` | **`private`** | Mutable via `PATCH access` only when allowed by all ceilings |
| `rumbu-classification` | `standard` \| `pii` \| `phi` | **`standard`** (or store minimum floor) | Escalation-only (`standard → pii → phi`); sticky on copy/move/overwrite |
| `rumbu-role` | `primary` \| `derivative` | **`primary`** | Immutable after write |
| `rumbu-enc` | `none` \| `rmbe-v1` | **`none`** | Set by encryption layer (`v0.2+`); public route refuses `enc != none` |
| `rumbu-object-id` | UUIDv7 string | Synthesised if absent on legacy reads | Immutable per object version |
| `rumbu-source-ref` | `hmac:<hex>` (derivatives only) | Absent on primaries | One-way keyed HMAC of `store:source_key`; never returned on public routes |
| `rumbu-derivatives` | Bounded comma-separated list of derivative refs (stateless mode) | Empty | Updated on derivative creation/deletion; authoritative copy in `object_derivatives` table (`v0.3+`) |
| `rumbu-intake` | `true` \| absent | Absent | Immutable audit marker for objects uploaded via public write-only intake |

### Classification & Visibility State Machine

```mermaid
stateDiagram-v2
    [*] --> StandardPrivate: Default Write (unmatched or private/**)
    [*] --> StandardPublic: Write to public/** (or explicit public where allowed)
    [*] --> PIIPrivate: Write to pii/**, intake, or class=pii
    [*] --> PHIPrivate: Write to phi/**, PHI store, or class=phi

    StandardPrivate --> StandardPublic: PATCH access=public (if max_visibility=public)
    StandardPublic --> StandardPrivate: PATCH access=private
    StandardPrivate --> PIIPrivate: Escalate classification=pii
    StandardPublic --> PIIPrivate: Escalate classification=pii (auto-forces private)
    PIIPrivate --> PHIPrivate: Escalate classification=phi

    PIIPrivate --> RedactedDerivative: POST /derivatives (scope: object:publish_redacted)
    PHIPrivate --> RedactedDerivative: POST /derivatives (scope: phi:deidentify + HIPAA attestation)

    note right of PIIPrivate
        Hard lock: max_visibility = private
        presign_direct = false
        opaque_keys = true
        Never downgrades
    end note

    note right of RedactedDerivative
        Separate object (rumbu-role=derivative)
        visibility=public, class=standard, enc=none
        Zero source metadata copied
        Cascading delete when source erased
    end note
```

---

## 3. Built-In Zero-Config Namespace Conventions

Out of the box—even when launched with a single store via environment variables and zero YAML rule blocks—Rumbu applies `default_namespaces: standard`.

Operators can set `default_namespaces` globally or per store to:
- **`standard` (default):** Pre-wires `public/`, `private/`, `pii/`, `phi/` write conventions while keeping unmatched keys private-by-default.
- **`strict`:** Disables the `public/**` write default and caps unmatched keys `**` to `max_visibility: private`. Public objects require explicit operator prefix rules.
- **`none`:** Disables all built-in prefix conventions (every write defaults to `private`, `standard`, `max_visibility: private` until rules are declared). Ideal when wrapping pre-existing legacy buckets with custom layouts.

### `default_namespaces: standard` Policy Table

| Prefix Rule | Write Default Visibility | Max Visibility Ceiling | Classification Floor | `presign_direct` | `opaque_keys` | `scrub_filename` | Max Signed URL TTL | Log Key Mode | `Cache-Control` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `public/**` | `public` *(blocked if `public_route.enabled: false`)* | `public` | `standard` | `true` (headers signed) | `false` | `false` | N/A | `plain` | `public, max-age=3600` |
| `private/**` | `private` | `private` | `standard` | `true` (headers signed) | `false` | `false` | `15m` | `plain` | `private, no-store` |
| `pii/**` | `private` | **`private`** | `pii` | **`false`** | **`true`** | **`true`** | **`5m`** | **`hmac`** | `private, no-store, max-age=0` |
| `phi/**` | `private` | **`private`** | `phi` | **`false`** | **`true`** | **`true`** | **`2m`** | **`hmac`** | `private, no-store, max-age=0` |
| `**` | `private` | `public` | `standard` | `true` (headers signed) | `false` | `false` | `15m` | `plain` | `private, no-store` |

### Precedence & Ceiling Evaluation Order
When evaluating any write, copy, move, or `PATCH access` request, Rumbu computes the effective policy by taking the **most restrictive** value across all layers:

1. **Compliance Profile Ceiling** (e.g., `hipaa` locks entire store to `public_route: false`, `classification >= phi`, `enc: rmbe-v1`).
2. **Store-Level Ceiling** (e.g., `store.public_route.enabled: false`, `store.min_classification: pii`).
3. **Existing / Source Object Classification** (one-way ratchet on overwrite, copy, move, or `PATCH access`).
4. **Classification Intrinsic Ceiling** (`pii` and `phi` ALWAYS force `max_visibility: private`, `presign_direct: false`, `log_key_mode: hmac`, `cache_control: private, no-store, max-age=0`).
5. **Most-Specific Matching Prefix Rule** (longest static prefix match; exact match beats wildcard; explicit user YAML rules override built-in defaults only in the *more restrictive* direction unless `default_namespaces: none` is set).
6. **Caller Request Parameters** (`visibility`, `classification`, `ttl`): accepted only if within the computed effective ceiling; otherwise rejected with `403 policy_ceiling_violation`.

### Example Zero-Config vs. Multi-Store YAML

```yaml
# Zero-config equivalent (what you get out of the box with RUMBU_STORE_DEFAULT_*)
stores:
  default:
    preset: aws-s3
    bucket: my-app-files
    default_namespaces: standard # public/, private/, pii/, phi/ active immediately
    public_route:
      enabled: true

# Recommended production isolation (separate public assets from regulated PII/PHI)
stores:
  assets:
    preset: cloudflare-r2
    bucket: app-public-assets
    default_namespaces: standard
    public_route:
      enabled: true
      mode: redirect # v0.2+

  vault:
    preset: aws-s3
    bucket: app-sensitive-vault
    default_namespaces: strict
    min_classification: pii
    public_route:
      enabled: false # categorically impossible to serve anything publicly from this store
    encryption:
      mode: rmbe-v1 # v0.2+
      kms_key_id: arn:aws:kms:us-east-1:123456789012:key/...
```

---

## 4. Public vs. Private Serving Behaviour

### 4.1 Public Route (`GET /public/{store}/{key}`)
The public route serves intentionally public assets safely with **one backend call** (where supported per Spike S2):

- **Strict Read Gate:** Rumbu inspects the backend response headers before streaming a single body byte. It serves `200`/`206` **only if ALL four conditions hold**:
  1. `store.public_route.enabled == true`
  2. `rumbu-visibility == "public"`
  3. `rumbu-classification == "standard"`
  4. `rumbu-enc == "" || rumbu-enc == "none"`
- **Byte-Identical 404 on Any Failure:** Missing object, unstamped legacy object, `private` object, `pii`/`phi` object, or encrypted object ALL return the exact same `404 Not Found` body, status, and headers (preventing existence or classification oracle leaks across `GET`, `HEAD`, `Range`, `If-None-Match`, `If-Modified-Since`).
- **Safe-Serving Security Headers (Anti-XSS):**
  - `Content-Disposition: attachment` by default (inline allowed only for an explicit safe-MIME allowlist like `image/png`, `image/jpeg`, `image/webp`, `application/pdf`; **never** inline `text/html`, `image/svg+xml`, `application/xhtml+xml`, `text/javascript`).
  - `X-Content-Type-Options: nosniff`
  - `Content-Security-Policy: default-src 'none'; sandbox`
  - `Referrer-Policy: no-referrer`
- **Redirect Mode (`v0.2+`):** Optional `public_route.mode: redirect` issues a short-lived `302` to a provider URL *after* verifying the four read-gate conditions via cached/fresh `HEAD`. Hard-disabled for any non-public, `pii`, `phi`, or encrypted object.
- **Audit Command (`rumbu audit-public`):** CLI utility (ships in `v0.1`) that scans a store and reports: (a) every object stamped `rumbu-visibility=public`, (b) any object violating current prefix ceilings (e.g., after an operator tightened rules), and (c) zero-tolerance check confirming zero `pii`/`phi`/`rmbe-v1` objects carry `public`.

### 4.2 Private & PII/PHI Access (`GET /v1/stores/{store}/objects/...` & `GET /v1/s/{token}`)
- **Direct Authenticated Proxy:** Requires valid API key (or OIDC/JWT in `v0.5+`) with `object:read` scope and matching prefix/tenant claim.
- **Stateless Service-Signed Download URLs (`v0.1`):** Enables browsers to download private and PII/PHI files when `presign_direct: false`:
  - **Mint:** `POST /v1/stores/{store}/signed-urls`
    ```json
    {
      "key": "pii/kyc/0193f7a2-8c1d-7b3e-9a10-4f8c2d1e9b01",
      "ttl": "120s",
      "disposition": "attachment",
      "download_filename": "document.pdf"
    }
    ```
    *Note:* `ttl` is clamped to the effective classification ceiling (`15m` private standard, `5m` PII, `2m` PHI). Under `scrub_filename: true`, Rumbu ignores raw storage filenames and emits a neutral `Content-Disposition: attachment; filename="download.<ext>"` unless the authenticated minter explicitly supplies an authorised safe `download_filename` (validated against path/CRLF injection).
  - **Redeem:** `GET /v1/s/{token}`
    - Verifies token signature and `kid` against the Signing Key Ring (rotating/revoking a `kid` immediately kills all issued links with zero database!).
    - Streams bytes through Rumbu (transparently decrypting `RMBE` in `v0.2+`), emits a zero-PII read audit event, and enforces:
      - `Cache-Control: private, no-store, max-age=0`
      - `Pragma: no-cache`
      - `X-Content-Type-Options: nosniff`
      - `Content-Security-Policy: default-src 'none'; sandbox`
      - `Referrer-Policy: no-referrer`
      - `X-Robots-Tag: noindex, nofollow, noarchive`

---

## 5. Opaque Keys, Filename Scrubbing & Keyed-HMAC Log Redaction

Developers frequently pass raw PII into storage keys (`kyc/jane.doe@email.com/ssn-123-45-6789.pdf`). Left unchecked, that PII leaks into S3 access logs, CloudTrail, Rumbu logs, URLs, and Prometheus labels.

1. **Opaque Key Generation (`opaque_keys: true` — default on `pii/**` and `phi/**`):**
   - Callers upload to a prefix (e.g., `POST /v1/stores/{store}/objects?prefix=pii/kyc/`) or intake endpoint without supplying a human filename.
   - Rumbu generates a collision-free, time-sortable, non-enumerable key: `<prefix><uuidv7>` (e.g., `pii/kyc/0193f7a2-8c1d-7b3e-9a10-4f8c2d1e9b01`) — no extension or user-supplied text in the object key.
   - If a caller tries to PUT a caller-chosen key under an `opaque_keys: true` prefix when `enforce_opaque_keys: true` (default under `pii-strict`/`hipaa`), Rumbu rejects it with `400 opaque_key_required`.
2. **Filename Scrubbing (`scrub_filename: true`):**
   - Original multipart filenames are never written to S3/backend keys, logs, or unencrypted provider metadata.
   - If the host application needs to display an original filename in its own UI, it stores the mapping in its own database keyed by `object_id` (or inside Rumbu's encrypted `RMBE` header metadata in `v0.2+`).
3. **Keyed-HMAC Log & Error Redaction (`log_key_mode: hmac`):**
   - On startup, Rumbu loads `RUMBU_LOG_HMAC_KEY` (or generates an ephemeral CSPRNG key in dev with a warning).
   - For any `pii`/`phi` object, every log line, audit record, error message, and OpenTelemetry span replaces the key with `hmac:<first-32-hex-chars-of-HMAC-SHA256(salt, store + ":" + key)>` alongside the non-sensitive `object_id`.
   - Canary tests in CI assert that neither PII keys nor original filenames ever appear in stdout/stderr, HTTP problem responses, Prometheus metrics, or traces.

---

## 6. Public Write-Only Intake ("Dropbox") into Private PII/PHI

Enables public-facing browser or mobile flows (KYC ID upload, patient onboarding forms, tax/insurance document collection) to upload sensitive files directly into private PII/PHI storage **without granting any read, list, overwrite, or delete capability**.

### Sequence Flow

```mermaid
sequenceDiagram
    participant Browser as Public Browser Form
    participant App as Host App Backend
    participant Rumbu as Rumbu Service
    participant Storage as Object Storage (S3/R2/B2/GCS/Azure)

    App->>Rumbu: POST /v1/stores/{store}/intake-tokens (prefix=pii/kyc/, class=pii, max_bytes=10MB, mime=[image/jpeg,application/pdf], ttl=15m)
    Rumbu-->>App: 201 { intake_token, expires_at, upload_url: "/v1/intake/upload" }
    App-->>Browser: Render upload form with short-lived intake_token

    Browser->>Rumbu: POST /v1/intake/upload (Bearer intake_token, multipart file)
    Note over Rumbu: Verify token sig, kid, exp & IP rate limit
    Note over Rumbu: Sniff MIME magic bytes & enforce max_bytes
    Note over Rumbu: Generate opaque UUIDv7 key (ignore client filename)
    Note over Rumbu: Force visibility=private, class=pii/phi, intake=true
    Note over Rumbu: Encrypt via RMBE + KMS (v0.2+)
    Rumbu->>Storage: PutObject / MultipartUpload (opaque key, sealed headers)
    Storage-->>Rumbu: 200 OK
    Rumbu-->>Browser: 201 { object_id, sha256, size_bytes, classification } (NO key, NO download URL)
    Rumbu->>App: Webhook / Audit: object.intake_received { object_id, bound_metadata, sha256 }
```

### Intake Token Contract & Security Guardrails
- **Token Claims (signed via Signing Key Ring):** `ver`, `kid`, `jti`, `store`, `prefix`, `classification`, `max_bytes`, `allowed_mimes`, `max_uses` (optional; requires index `v0.3+`), `retention_ttl` (optional auto-expiry), `bound_meta` (non-PII correlation tags like `case_id` that the browser cannot tamper with), `exp`.
- **Hard Invariants:**
  - `visibility` is **always** `private` (cannot be requested as `public`).
  - `opaque_keys` is **always** `true` (prevents key guessing, path traversal, and overwriting existing uploads).
  - Browser response **never** returns the storage key, bucket name, provider URL, or any download token — only `{ object_id, sha256, size_bytes, classification }`.
  - Optional `retention_ttl` (e.g., `24h` for abandoned onboarding uploads) allows the `v0.7` retention sweeper to auto-purge unconfirmed intake files.
  - Strict CORS and per-IP + per-`jti` rate limiting prevent upload flooding.

---

## 7. Derived / Redacted Public Views of PII & PHI Objects

Some workflows require storing an untouched private PII/PHI source document (e.g., a passport scan, medical scan, or user-submitted photo with GPS EXIF) while publicly displaying a redacted or anonymised derivative (e.g., masked preview, blurred image, or EXIF-stripped photo).

### Core Design Rules
1. **Strict Object Separation:** A `pii`/`phi` primary object NEVER flips to `public` and NEVER serves dual visibility. The redacted public view is a **brand-new object** stamped `rumbu-role=derivative`, `rumbu-visibility=public`, `rumbu-classification=standard`, `rumbu-enc=none`.
2. **No Built-In Guesswork NLP Redaction:** Rumbu deliberately avoids shipping an embedded regex/ML medical redactor in its core binary, because a 98%-accurate built-in redactor is a catastrophic HIPAA liability. Instead, Rumbu provides:
   - **`v0.1` Attested Derivative Registration API:** Privileged application code or a dedicated redaction pipeline uploads the verified redacted artifact and links it to the private source.
   - **`v0.7` Built-In Pure-Go EXIF/Metadata Sanitizer:** Deterministic, lossless/re-encoded stripping of EXIF, GPS, IPTC, XMP, and camera serial metadata for JPEG/PNG/WebP images (eliminating hidden location/device PII).
   - **`v0.9` Pluggable External Redactor Hook:** Same processor seam as ClamAV — an external sidecar (e.g., Microsoft Presidio, DICOM de-identifier, PDF redaction service) consumes the private object over an internal channel and publishes the attested derivative.
3. **Privilege Separation (Dedicated Scopes):**
   - Publishing a public derivative from a `pii` object requires `object:publish_redacted` (distinct from `object:write` and `access:write`).
   - Publishing a public derivative from a `phi` object requires `phi:deidentify` AND—under `compliance.profile: hipaa`—mandatory 45 CFR § 164.514(b) attestation metadata:
     ```json
     {
       "source_store": "clinical-vault",
       "source_key": "phi/scans/0193f7a2-...",
       "target_store": "public-assets",
       "target_key": "public/previews/0193f7a2-redacted.png",
       "deidentification_method": "safe_harbor",
       "attestation_ref": "pipeline:dicom-deid:v2.4#run-8812",
       "cascade_delete": true
     }
     ```
   - Notice `target_store` crosses out of the `hipaa` store (which forbids all public routes) into a non-PHI store **only** through this audited, attested endpoint; direct cross-store copy from a `phi` store to a non-PHI store remains hard-blocked.
4. **Zero Leakage on Derivative:**
   - Source user metadata, original filename, and EXIF/header fields are **never** copied to the derivative.
   - The derivative stores only a one-way `rumbu-source-ref: hmac:<hex>` (stripped from all public HTTP responses) so an attacker holding the public derivative cannot infer the source store or key.
5. **Cascading Erasure:**
   - The source object records linked derivative references (bounded metadata list in `index: none`; full `object_derivatives` table in `v0.3+`).
   - Deleting or erasing the source (`DELETE` or `POST /v1/erasure`) automatically deletes all linked `cascade_delete: true` derivatives and emits CDN purge webhooks (`v0.7`), guaranteeing GDPR Art. 17 compliance.

---

## 8. Threat Model Summary (PII & Private/Public Surface)

| Threat | Attack Vector | Mitigation |
| :--- | :--- | :--- |
| **Unstamped Legacy Bucket Exposure** | Attaching Rumbu to an existing bucket containing `public/legacy.csv` | Public route requires explicit `rumbu-visibility=public` metadata; unstamped objects always return byte-identical `404` |
| **Existence / Visibility Oracle** | Comparing `404` vs `403`, `Range`, or `If-None-Match` on `/public/...` | Single backend call + byte-identical `404` for missing, unstamped, private, PII, PHI, and encrypted objects |
| **Classification Downgrade via Move/Copy** | Copying `pii/id.jpg` to `public/id.jpg` to bypass ceiling | One-way classification ratchet: destination inherits `max(source_class, dest_rule_floor)` and rejects `visibility=public` |
| **Presigned PUT Header Tampering** | Client alters `x-amz-meta-rumbu-visibility` to `public` on presigned PUT | Access & classification headers signed into SigV4 (verified per provider in Spike S1); `presign_direct: false` on all `pii`/`phi` prefixes |
| **PII Leakage via Keys & Logs** | Client uploads `ssn-123-45-6789.pdf`; key written to logs/metrics/S3 | Opaque UUIDv7 keys + filename scrubbing + keyed-HMAC log hashing + CI canary leak tests |
| **Public Intake Abuse / Read-Back** | Attacker uses intake token to read/overwrite victim uploads or flood storage | Intake tokens carry zero read scope, force opaque UUIDv7 keys, enforce `max_bytes` + magic-byte MIME sniff + rate limits + optional `max_uses: 1` (`v0.3+`) |
| **Unredacted File Published as Derivative** | Compromised standard API key publishes raw PII via derivative API | Separate elevated scopes (`object:publish_redacted` / `phi:deidentify`), mandatory audit + HIPAA § 164.514(b) attestation, optional dual-control policy |
| **Orphaned Public Derivative After Erasure** | Source PII erased under GDPR Art. 17, but redacted preview stays live on CDN | Bidirectional tracking (`object_derivatives` / metadata links) + automatic cascading delete + CDN purge webhook |
