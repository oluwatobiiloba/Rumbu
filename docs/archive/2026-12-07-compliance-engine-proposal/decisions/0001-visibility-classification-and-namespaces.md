# ADR 0001: Two-Dimensional Visibility, Classification & Zero-Config Namespaces

- **Status:** Proposed (Scoping — locks in Phase 0)
- **Date:** 2026-12-07
- **Related:** [Delivery Plan](../delivery-plan.md) · [PII & Visibility Architecture](../architecture/pii-and-visibility.md)

## Context

On-object metadata names and values become permanent wire formats as soon as `v0.1` ships. Rumbu must deliver:
1. Out-of-the-box public, private, PII, and PHI ergonomics with minimal configuration.
2. Zero risk of exposing pre-existing unstamped objects when attached to an existing bucket.
3. Strict non-downgradeable PII/PHI protection across proxy writes, presigned PUTs, `PATCH access`, copies, and moves across heterogeneous storage backends (S3, R2, B2, GCS, Azure Blob, Garage, SeaweedFS, local disk).

## Decision

### 1. Permanent Logical Metadata Schema & Driver Encoding
All Rumbu-managed objects store logical metadata keys with closed value sets:

| Logical Key | Azure Blob Encoding | Closed Value Set | Missing Behaviour |
| :--- | :--- | :--- | :--- |
| `rumbu-visibility` | `rumbu_visibility` | `private` \| `public` | **`private`** |
| `rumbu-classification` | `rumbu_classification` | `standard` \| `pii` \| `phi` | **`standard`** (or store `min_classification`) |
| `rumbu-role` | `rumbu_role` | `primary` \| `derivative` | **`primary`** |
| `rumbu-enc` | `rumbu_enc` | `none` \| `rmbe-v1` | **`none`** |
| `rumbu-object-id` | `rumbu_object_id` | UUIDv7 string | Synthesised if absent on legacy reads |
| `rumbu-source-ref` | `rumbu_source_ref` | `hmac:<hex>` (derivatives only) | Absent |
| `rumbu-derivatives` | `rumbu_derivatives` | Bounded CSV of derivative refs (stateless mode) | Absent |
| `rumbu-intake` | `rumbu_intake` | `true` \| absent | Absent |

*Encoding rule:* S3-compatible and GCS drivers serialize logical keys directly as user metadata (`x-amz-meta-rumbu-*` / `x-goog-meta-rumbu-*`). Azure Blob Storage forbids hyphens in metadata keys, so the Azure driver maps `-` ↔ `_` deterministically. Any unknown or malformed value fails closed (`private` + highest applicable classification).

### 2. Separation of Write Defaults from Read Authorization
- **Write Defaults (`default_namespaces: standard`):** Out of the box, Rumbu applies built-in prefix conventions (`public/**`, `private/**`, `pii/**`, `phi/**`, `**`) *only when writing new objects through Rumbu*. Operators may switch to `default_namespaces: strict` (disables `public/**` write default; locks `**` ceiling to `private`) or `default_namespaces: none` (for existing legacy buckets).
- **Read Authorization (Public Route):** `GET /public/{store}/{key}` NEVER infers public access from the key prefix. It serves an object ONLY when `store.public_route.enabled == true`, `rumbu-visibility == "public"`, `rumbu-classification == "standard"`, and `rumbu-enc` is absent or `"none"`. Every other case—missing, unstamped, private, `pii`, `phi`, or encrypted—returns a byte-identical `404 Not Found`.

### 3. One-Way Classification Ratchet & Hard Ceilings
- `pii` and `phi` ALWAYS impose `max_visibility: private`, `presign_direct: false`, `opaque_keys: true`, `scrub_filename: true`, `log_key_mode: hmac`, and `Cache-Control: private, no-store, max-age=0`.
- Classification can escalate (`standard → pii → phi`) but can **never** downgrade via `PATCH`, overwrite, copy, or move.
- Moving or copying an object inherits `max(source_classification, dest_rule_floor)`. Attempting to place a `pii`/`phi` object with `visibility=public` fails with `403 policy_ceiling_violation`.
- Changing `visibility` requires a dedicated `access:write` scope distinct from `object:write`.

### 4. Keyed-HMAC Log Redaction
For `log_key_mode: hmac`, keys are redacted using `HMAC-SHA256(RUMBU_LOG_HMAC_KEY, store + ":" + key)` rather than raw unsalted SHA-256, preventing dictionary reversal on predictable PII key structures while preserving log correlation.

## Consequences

- **Positive:** Developers get working public, private, PII, and PHI zones with zero YAML while pre-existing buckets stay 100% fail-closed. Metadata format survives Azure's naming rules and never collides with future releases.
- **Negative:** Objects pre-uploaded out-of-band under `public/` require explicit stamping (via proxy write or `PATCH access`) before Rumbu will serve them publicly.

## Alternatives Considered

- **Prefix-based public reads without metadata:** Rejected — catastrophic leak risk when pointing Rumbu at an existing bucket with a `public/` folder.
- **Single flat `tier` enum (`public|private|pii|phi`):** Rejected — conflating access visibility with data sensitivity complicates overwrites, redacted derivatives, and escalations; a 2D `visibility × classification` model keeps invariants orthogonal and explicit.

## Verification Gate

- Verified across AWS S3, Cloudflare R2, and Backblaze B2 in `0.1.0-alpha.3` (Spike S1–S3 + compat suite): unstamped, private, `pii`, and `phi` objects return byte-identical 404s across `GET`, `HEAD`, `Range`, and conditional headers; canary PII keys never appear plaintext in logs or error bodies.
