# ADR 0002: Streaming Envelope Encryption (`RMBE` v1), KMS & Native Go FIPS 140-3

- **Status:** Proposed (Scoping — verified in Phase 0 Spike S7, ships in `v0.2`)
- **Date:** 2026-12-07
- **Related:** [Delivery Plan](../delivery-plan.md) · [Compliance & HIPAA Architecture](../architecture/compliance-and-hipaa.md)

## Context

The original build plan deferred service-side envelope encryption until *after `v1.0`*. However, supporting HIPAA (45 CFR § 164.312(a)(2)(iv) and § 164.402 HITECH Breach Notification Safe Harbor), NIST SP 800-88 cryptographic erasure, and consistent PII encryption across heterogeneous storage providers (including Garage, SeaweedFS, R2, B2, and local disk) requires application-layer encryption managed with an external KMS separate from the storage access plane.

At the same time, Rumbu must preserve its `<= 128 MiB` memory ceiling on multi-gigabyte streams, remain compatible with stateless `index: none` deployments, support HTTP `Range` requests, and avoid hitting S3's 2 KiB user-metadata size limit.

## Decision

### 1. Self-Describing Binary Prefix Envelope (`RMBE` v1)
Encrypted objects carry logical metadata `rumbu-enc=rmbe-v1` and store a compact binary prefix ahead of fixed-size AES-256-GCM frames inside the object payload:

```text
Offset 0..3   : Magic "RMBE" (4 bytes)
Offset 4      : Format version 0x01 (1 byte)
Offset 5..8   : HeaderLen uint32 big-endian (4 bytes, max 16 KiB)
Offset 9..9+H : Deterministic CBOR Header (authenticated in every chunk AAD)
Offset 9+H..  : Chunk 0 .. Chunk N-1, each [Ciphertext (<=65536 B) | GCM Tag (16 B)]
```

- **Header fields:** `alg` (`"AES256-GCM-HKDF-SHA256"`), `chunk_size` (`65536`), `object_id` (UUIDv7), `kek_provider`, `kek_id`, `wrapped_dek`, `nonce_salt` (32 random bytes), `plaintext_size` (known length, or `0` with an authenticated final-chunk length/SHA-256 trailer for unknown-length streams).
- **Per-Chunk Key & Nonce Derivation:**
  - `chunk_key = HKDF-SHA256(DEK, nonce_salt, "rumbu-rmbe-v1-key", 32)`
  - `nonce_i = HKDF-SHA256(DEK, nonce_salt, "rumbu-rmbe-v1-nonce" || uint64BE(i), 12)`
- **Authenticated Associated Data (AAD) & KMS Encryption Context:**
  - `AAD_i = SHA256(header_bytes) || store_id || key_hmac || classification || uint64BE(i) || byte(is_final)`
  - KMS `WrapDEK` / `UnwrapDEK` receives Encryption Context `{ "rumbu_store": store_id, "rumbu_key_hmac": key_hmac, "rumbu_class": classification, "rumbu_object_id": object_id }`.
  - Binding `store_id + key_hmac + classification` prevents cross-object ciphertext substitution and classification tampering; moving/renaming an encrypted object performs a streaming re-encrypt or header re-wrap.

### 2. Constant-Memory HTTP `Range` Decryption
Because every chunk (except possibly the final chunk) has fixed plaintext length `C = 65536` and ciphertext frame length `C + 16 = 65552`, any requested plaintext byte range `[P_start, P_end]` maps directly to backend ciphertext byte offsets `[9 + HeaderLen + floor(P_start/C)*(C+16), 9 + HeaderLen + (floor(P_end/C)+1)*(C+16) - 1]`. Decryption holds O(1) memory (~128 KiB per stream).

### 3. KMS Seam, DEK Zeroization & Cryptographic Erasure
- Define a minimal `kms.Provider` interface (`WrapDEK`, `UnwrapDEK`, `HealthCheck`).
- `v0.2` ships `local` (dev only; blocked under `hipaa` and `pci`), `aws-kms`, and `vault-transit`. `v0.6` adds `gcp-kms` and `azure-keyvault`.
- Plaintext DEKs are wiped via `clear(dek)` immediately after use. In-memory DEK caching defaults to `30s` in standard mode and **`0s` (disabled)** under `compliance.profile: hipaa`.
- Cryptographic erasure deletes all provider object versions (removing every `wrapped_dek`) and supports per-tenant KEK destruction for bulk tenant offboarding.

### 4. Native Go FIPS 140-3 (`GOFIPS140`) Build Contract
- Rumbu targets Go 1.24+ and ships an official multi-arch `rumbu:<version>-fips` distroless image built with `CGO_ENABLED=0` and a pinned `GOFIPS140` module version (verified via `go version -m`).
- All Rumbu cryptographic primitives (`AES-256-GCM`, `SHA-256`, `HMAC-SHA256`, `HKDF-SHA256`, `Ed25519`, `ECDSA`, `TLS 1.3`) stay strictly within Go's native `crypto/internal/fips140` approved set.
- CI executes the test suite under `GODEBUG=fips140=only`; production `-fips` containers run `GODEBUG=fips140=on`, enforced at startup via `crypto/fips140.Enabled()` when `require_fips: true`.

## Consequences

- **Positive:** Works identically across all backends and in stateless (`index: none`) mode; achieves HITECH Safe Harbor encryption; zero C/OpenSSL dependencies for FIPS 140-3; supports `Range` requests with flat memory.
- **Negative:** Direct provider presigned GET/PUT cannot handle `RMBE` ciphertext (already disabled via `presign_direct: false` on PII/PHI); renaming an encrypted object cannot use zero-copy provider `CopyObject` because `key_hmac` is bound into AAD/KMS context (acceptable since PII/PHI uses opaque keys that are rarely renamed).

## Alternatives Considered

- **Store wrapped DEK in S3 user metadata (`x-amz-meta-rumbu-dek`):** Rejected — risks overflowing S3's 2 KiB total user-metadata limit, complicates multi-KEK rotation, and creates backend-specific encoding quirks.
- **Rely exclusively on provider SSE-KMS / CMEK:** Rejected — fails HITECH Safe Harbor separation when storage IAM and KMS share trust boundaries, varies wildly across Garage/SeaweedFS/R2/B2/local disk, and cannot provide uniform cryptographic erasure.
- **CGO + OpenSSL FIPS wrapper:** Rejected — breaks static cross-compilation, bloats distroless images well past 30 MB, and introduces C memory-safety risk.

## Verification Gate

- **Phase 0 Spike S7** proves 1 GiB streaming `RMBE` encryption + arbitrary `Range` reads stay `<= 128 MiB` RAM across S3, R2, B2, GCS, Garage, and SeaweedFS.
- **`v0.2` Exit Gate:** 1-bit flip, chunk swap, truncation, and cross-key ciphertext substitution all fail authentication; CI passes with `GODEBUG=fips140=only`.
