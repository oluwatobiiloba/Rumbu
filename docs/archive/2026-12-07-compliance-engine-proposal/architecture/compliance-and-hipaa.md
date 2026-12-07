# Rumbu Architecture: HIPAA Feasibility & Multi-Framework Compliance Engine

**Status:** Scoping Specification (Pre-Phase 0)  
**Target Releases:** `RMBE` Envelope Encryption, KMS & Go FIPS 140-3 (`-fips`) in **`v0.2`**; Index & Audit Schema in **`v0.3`**; OIDC/MFA & mTLS in **`v0.5`**; GCP/Azure KMS in **`v0.6`**; Fail-Closed Compliance Profiles, Tamper-Evident Audit, Break-Glass, Erasure Certificates & Shared Responsibility Pack in **`v0.7`**; Pluggable PII/PHI Redactor Hook & Hardened Helm/Terraform in **`v0.9`**.  
**Related Docs:** [Delivery Plan](../delivery-plan.md) · [PII & Visibility Architecture](pii-and-visibility.md) · [ADR 0002](../decisions/0002-envelope-encryption-and-key-management.md) · [ADR 0004](../decisions/0004-compliance-profiles-and-audit-integrity.md)

---

## 1. Executive Feasibility Verdict: Can Rumbu Support HIPAA Compliance?

**Short answer: Yes—as a "HIPAA-Ready Technical Safeguards" engine, NOT as a unilateral legal certification.**

HIPAA compliance (45 CFR Parts 160 and 164) spans three pillars under the **Shared Responsibility Model**:
1. **Technical Safeguards (45 CFR § 164.312)** + **Breach Notification Safe Harbor (§ 164.402)** + **Data-Handling Privacy Guardrails (§ 164.502(b), § 164.514(b))**: **Rumbu can enforce these comprehensively in software**, with fail-closed startup checks and verifiable audit artifacts.
2. **Infrastructure & Cloud BAA Layer**: Because Rumbu is self-hosted open-source software, Rumbu's maintainers never handle ePHI and do **not** sign Business Associate Agreements (BAAs). The operator signs BAAs with their hosting, object storage, KMS, and database providers (AWS, GCP, Azure, Backblaze B2) or hosts Rumbu inside a HIPAA-compliant self-hosted VPC/data center.
3. **Administrative & Physical Safeguards (45 CFR § 164.308, § 164.310)**: Workforce training, annual Risk Analysis, sanction policies, incident response, physical facility security, and formal BAA governance remain the Covered Entity / Business Associate's legal responsibility.

### 2026 Regulatory Horizon (2025 HIPAA Security Rule NPRM Readiness)
While the 2003/2013 HIPAA Security Rule remains the enforceable statutory text in 2026, HHS OCR's proposed modernization (*90 FR 898*, published January 2025, moved to Long-Term Actions targeting ~July 2027) is already treated by cyber insurers and healthcare auditors as the *de facto* technical baseline. Its major shifts—eliminating "addressable" loopholes, mandating universal encryption at rest & in transit, requiring MFA, requiring up-to-date technology/data-flow maps, and strict revocation—are designed directly into Rumbu's `hipaa` profile from Day 1.

---

## 2. HIPAA Citation-by-Citation Control Mapping

| HIPAA Citation | Statutory Requirement | Rumbu Coverage | Concrete Rumbu Mechanism | Operator Shared Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| **45 CFR § 164.312(a)(1)** | Access Control (technical policies restricting ePHI to authorised persons) | **Full** | Fail-closed visibility/classification engine, store-level public-route disablement, prefix & tenant RBAC, `presign_direct: false` | Define least-privilege roles and assign users in IdP |
| **45 CFR § 164.312(a)(2)(i)** | Unique User Identification | **Full** | `hipaa` profile requires OIDC/JWT unique `sub` claim (`v0.5+`); shared static API keys rejected on human PHI routes (service accounts require mTLS or unique principal ID + signed actor assertion) | Provision unique IdP identities; ban shared accounts |
| **45 CFR § 164.312(a)(2)(ii)** | Emergency Access Procedure ("Break-Glass") | **Full** | Dedicated `break_glass` scope with mandatory `X-Rumbu-Break-Glass-Reason` header, strict short TTL (`15m`–`60m`), immutable `emergency: true` audit flag, and immediate high-priority SIEM/webhook alert (`security.break_glass_used`) | Establish organizational emergency policy and post-incident review |
| **45 CFR § 164.312(a)(2)(iii)** | Automatic Logoff / Session Termination | **Full** | Enforced TTL ceilings: PHI signed download URLs max `120s` (default `60s`), intake tokens max `15m`, strict JWT `exp` window cap; instant revocation via Signing Key Ring `kid` rotation or JTI denylist | Enforce idle session timeouts in IdP & client apps |
| **45 CFR § 164.312(a)(2)(iv)** | Encryption and Decryption (At Rest) | **Full** | **`RMBE` v1** streaming AES-256-GCM envelope encryption (`v0.2`) with per-object random 256-bit DEK wrapped by external KMS, plus provider SSE-KMS/CMEK startup verification (`v0.7`) | Manage KMS IAM/HSM policies, key rotation schedule, and storage-vs-KMS separation of duties |
| **45 CFR § 164.312(b)** | Audit Controls | **Full** | Tamper-evident SHA-256 hash-chained audit log (`prev_hash` → `entry_hash`) with Ed25519 checkpoint signing, `rumbu audit verify`, zero raw PII/PHI in log payloads, real-time SIEM/WORM export, and **fail-closed audit mode** (refuses PHI access if audit sink fails) | Retain exported audit logs in immutable WORM storage for ≥6 years and actively monitor alerts |
| **45 CFR § 164.312(c)(1)-(2)** | Integrity & Mechanism to Authenticate ePHI | **Full** | End-to-end SHA-256 checksums + AES-256-GCM 128-bit authentication tags per 64 KiB chunk + KMS Encryption Context & AAD binding `(store_id, key_hmac, classification, chunk_idx, is_final)` preventing bit-flips, truncation, reordering, and ciphertext swapping | Enable bucket versioning and Object Lock where legal holds apply |
| **45 CFR § 164.312(d)** | Person or Entity Authentication (+ 2025 NPRM MFA) | **Full** | OIDC/JWT cryptographic validation + `require_mfa: true` enforcing IdP `amr` (`mfa`, `hwk`, `otp`, `webauthn`) or `acr` level + mTLS client certs for service-to-service callers | Enforce phishing-resistant MFA in IdP |
| **45 CFR § 164.312(e)(1)-(2)** | Transmission Security (Integrity & Encryption) | **Full** | Mandatory TLS 1.3 (or FIPS-approved TLS 1.2+) on inbound HTTP and all outbound backend/KMS/DB/webhook links; HSTS; startup refuses any `http://` endpoint under `hipaa`; `Cache-Control: private, no-store, max-age=0` | Terminate TLS cleanly without unencrypted internal hops |
| **45 CFR § 164.402** | HITECH Breach Notification Safe Harbor | **Technical Enabler** | `RMBE` AES-256-GCM encryption with keys managed in an external KMS separate from object storage renders stolen/misconfigured bucket ciphertext unusable/unreadable per NIST SP 800-111 | Keep KMS credentials isolated from storage admins; run legal breach assessment if keys are ever exposed |
| **45 CFR § 164.502(b)** | Minimum Necessary Standard | **Strong** | Tenant/prefix scoping, opaque keys (hiding patient names in listings/URLs), gated `?include=access`, and optional/mandatory `X-Rumbu-Purpose-Of-Use` (HL7/FHIR codes: `TREAT`, `HPAYMT`, `HOPERAT`, `ETREAT`) captured in audit logs | Enforce minimum-necessary workflow design in consuming applications |
| **45 CFR § 164.514(b)** | De-Identification (Safe Harbor / Expert Determination) | **Workflow Guardrails** | Dedicated `phi:deidentify` scope for redacted public derivatives, mandatory `deidentification_method` + `attestation_ref` logged immutably, store isolation (must target non-PHI store), EXIF stripping (`v0.7`), pluggable redactor hook (`v0.9`) | Execute validated de-identification pipeline or expert review before invoking `phi:deidentify` |
| **45 CFR § 164.316(b)(2)** & **§ 164.530(j)** | 6-Year Audit & Compliance Documentation Retention | **Full (Export)** | Scheduled WORM archive exporter (e.g. S3 Object Lock Compliance Mode / Azure Immutable Blob) + `rumbu compliance report` generating signed point-in-time config & data-flow snapshots | Configure 6-year WORM retention policy on archive bucket and retain organizational policies |
| **45 CFR § 164.310(d)(2)(i)** | Disposal / Media Sanitization (NIST SP 800-88) | **Full** | Version-aware physical deletion + **cryptographic erasure** (wrapped DEK destruction / KEK destruction) + cascading derivative deletion + signed **Erasure Certificate** | Dispose of underlying physical hardware / snapshots per cloud provider/DC procedures |
| **45 CFR § 164.308 & § 164.310** | Administrative & Physical Safeguards + BAA | **Operator Scope** | Documented in Rumbu's **Shared Responsibility & Attestation Pack** (`v0.7`); BAA-aware storage provider startup checks | Sign cloud/storage/KMS/DB BAAs; perform annual Risk Analysis, pen-testing, workforce training |

---

## 3. `RMBE` v1 Streaming Envelope Encryption & KMS Architecture (`v0.2`)

To satisfy HITECH Safe Harbor (§ 164.402), cryptographic erasure, and consistent encryption across S3, R2, B2, GCS, Azure, Garage, SeaweedFS, and local disk without exceeding S3's 2 KiB user-metadata limit, Rumbu stores a compact self-describing binary envelope prefix (`RMBE` — **R**u**mb**u **E**nvelope) ahead of fixed-size AES-256-GCM frames.

### 3.1 Binary Wire Format (`RMBE` v1)

```text
+------------+---------+------------+-----------------------------+------------------------------------+
| Magic      | Version | HeaderLen  | Deterministic CBOR Header   | Encrypted Chunks (0 .. N-1)        |
| "RMBE"     | 0x01    | uint32 BE  | (authenticated as AAD)      | Chunk i: [CT_i (<=64 KiB) | Tag16] |
| 4 bytes    | 1 byte  | 4 bytes    | HeaderLen bytes             | Total chunks = ceil(pt_size / 64K) |
+------------+---------+------------+-----------------------------+------------------------------------+
```

- **CBOR Header Fields:** `alg` (`"AES256-GCM-HKDF-SHA256"`), `chunk_size` (`65536`), `object_id` (UUIDv7), `kek_provider` (`"aws-kms"` | `"vault"` | `"gcp-kms"` | `"azure-kv"` | `"local"`), `kek_id` (ARN/URI + key version), `wrapped_dek` (bytes), `nonce_salt` (32 random bytes), `plaintext_size` (`uint64`, or `0` for unknown-length streams finalised via authenticated trailing footer — see ADR 0002), `plaintext_sha256` (optional/trailer).
- **Per-Chunk Nonce & AAD Derivation:**
  - `chunk_key = HKDF-SHA256(ikm=DEK, salt=nonce_salt, info="rumbu-rmbe-v1-key", len=32)`
  - `nonce_i = HKDF-SHA256(ikm=DEK, salt=nonce_salt, info="rumbu-rmbe-v1-nonce" || uint64BE(i), len=12)` (eliminating nonce reuse across chunks).
  - `AAD_i = SHA256(header_bytes) || store_id || key_hmac || classification || uint64BE(i) || byte(is_final)`
  - **Security Properties:**
    - Tampering with any header field or ciphertext bit fails GCM authentication immediately.
    - Truncating the stream fails because the last chunk must carry `is_final = 1`.
    - Reordering chunks fails because `i` is bound in both nonce and AAD.
    - Swapping ciphertext from `phi/patient-A` into `phi/patient-B` fails because `store_id + key_hmac + classification` are bound into both the KMS Encryption Context (`WrapDEK`/`UnwrapDEK`) and every chunk's AAD!
- **O(1) HTTP `Range` Translation:**
  - Given requested plaintext range `[P_start, P_end]` with `chunk_size = C (65536)` and `tag_size = 16`:
    - `first_chunk = P_start / C`, `last_chunk = P_end / C`
    - `ct_start = (9 + HeaderLen) + first_chunk * (C + 16)`
    - `ct_end = (9 + HeaderLen) + (last_chunk + 1) * (C + 16) - 1` (clamped to object size)
  - Rumbu fetches the small `RMBE` header once (or via single initial range read), unwraps the 32-byte DEK via KMS, fetches exact backend ciphertext byte range `[ct_start, ct_end]`, decrypts chunk-by-chunk with constant ~128 KiB buffer overhead, and slices exact plaintext bytes `[P_start % C ..]`.
- **Object Metadata Stamp:** The storage backend stores only tiny logical metadata (`rumbu-enc=rmbe-v1`, `rumbu-visibility=private`, `rumbu-classification=pii|phi`, `rumbu-object-id=<uuidv7>`).

### 3.2 KMS Seam & Key Hygiene
- **Go Interface (`internal/kms` → promoted in `v0.6`):**
  - `WrapDEK(ctx, kekID string, dek []byte, encCtx map[string]string) ([]byte, error)`
  - `UnwrapDEK(ctx, kekID string, wrapped []byte, encCtx map[string]string) ([]byte, error)`
  - `HealthCheck(ctx, kekID string) error`
- **Provider Rollout:**
  - `v0.2`: `local` (32-byte env/file KEK for dev/testing; **blocked** under `compliance.profile: hipaa` unless explicitly overridden for offline air-gapped HSM testing), `aws-kms`, `vault-transit`.
  - `v0.6`: `gcp-kms`, `azure-keyvault`.
- **Memory Zeroization & Caching:** Raw plaintext DEKs are zeroed (`clear(dek)`) immediately after stream completion. Optional short-TTL in-memory DEK cache defaults to `30s` in standard mode and **`0s` (disabled)** under `compliance.profile: hipaa` so KEK revocation takes effect instantaneously.
- **Cryptographic Erasure (NIST SP 800-88):** Deleting an encrypted object wipes all provider object versions (destroying every copy of `wrapped_dek`) and optionally supports per-tenant KEK destruction for bulk tenant offboarding.

---

## 4. Native Go FIPS 140-3 (`GOFIPS140`) Build & Runtime Contract (`v0.2`)

Using Go 1.24+'s pure-Go native Cryptographic Module (`GOFIPS140=v1.0.0`, CMVP Modules-in-Process #5247 — updated to the latest frozen CMVP tag at Phase 0):
- **Zero CGO / Zero OpenSSL:** Built with `CGO_ENABLED=0 GOFIPS140=<pinned-tag> go build`, keeping the multi-arch distroless `-fips` container image under ~30 MB.
- **100% FIPS-Approved Cryptographic Surface:** Every algorithm used by Rumbu—**AES-256-GCM**, **SHA-256/SHA-384**, **HMAC-SHA256**, **HKDF-SHA256**, **Ed25519**, **ECDSA (P-256/P-384)**, and **TLS 1.3 / FIPS TLS 1.2**—is natively implemented inside Go's `crypto/internal/fips140` module.
- **CI Verification:** Nightly CI runs the full test suite under `GODEBUG=fips140=only` (strict panic-on-non-FIPS mode) to guarantee no dependency ever sneaks in an unapproved primitive (e.g. ChaCha20-Poly1305 or BLAKE2b).
- **Runtime Gate:** Production `-fips` containers run with `GODEBUG=fips140=on`. When `compliance.require_fips: true` is set, Rumbu checks `crypto/fips140.Enabled()` at startup and **refuses to start** on a non-FIPS binary.

---

## 5. Multi-Framework Compliance Profiles (`v0.7`)

Rather than duplicating logic per regulation, Rumbu exposes a single declarative `compliance.profile` setting (configurable globally or per store) that locks fail-closed startup and runtime invariants across five major frameworks:

| Startup / Runtime Invariant | `standard` | `pii-strict` | `gdpr` | `hipaa` | `soc2` | `pci` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Default namespace mode | `standard` | `strict` | `strict` | `strict` (no `public/`) | `strict` | `strict` (no `public/`) |
| Store `public_route.enabled` allowed | Yes | Opt-in | Opt-in | **Refused (must be `false`)** | Opt-in | **Refused (must be `false`)** |
| Minimum classification floor | `standard` | `pii` | `pii` | **`phi`** | `standard` | `pii` |
| Mandatory `RMBE` envelope encryption + External KMS | Optional | **Required** | Recommended | **Required (no `local` KEK)** | **Required** | **Required (no `local` KEK)** |
| Mandatory TLS 1.3 / Refuse plaintext `http://` | Warn | **Refused** | **Refused** | **Refused** | **Refused** | **Refused** |
| `require_fips: true` (`GOFIPS140`) | `false` | Optional | Optional | **Default `true`** | Optional | **Default `true`** |
| Enforce `opaque_keys: true` & `scrub_filename: true` | On `pii`/`phi` | **Everywhere** | On `pii`/`phi` | **Everywhere** | On `pii`/`phi` | **Everywhere** |
| Max signed download URL TTL | `15m` (`5m` PII) | `5m` | `5m` | **`2m` (default `60s`)** | `5m` | **`2m`** |
| OIDC unique `sub` required (no shared static keys) | Optional | Recommended | Recommended | **Required** | **Required** | **Required** |
| Mandatory MFA claim (`amr`/`acr`) on human tokens | Optional | Optional | Optional | **Default `true`** | Recommended | **Default `true`** |
| Durable hash-chained audit + fail-closed audit sink | Optional | Recommended | **Required** | **Required (fail-closed)** | **Required** | **Required (fail-closed)** |
| WORM audit archive target (retention floor) | Optional | Optional | Recommended | **Required (6 years)** | Recommended (1 yr) | **Required (1 yr)** |
| BAA-eligible provider preset enforcement | Off | Off | Residency check | **Required** | Off | Off |
| Cross-region PII/PHI copy/move hard-blocked | Off | **On** | **On** | **On** | Optional | **On** |
| Break-glass emergency flow & Purpose-of-Use tracking | Off | Optional | Optional | **Enabled** | Optional | Optional |
| GDPR DSAR Subject Export + Erasure Certificates + Retention Sweeper | Optional | Optional | **Enabled** | **Enabled** | Optional | **Enabled** |

### CLI Preflight & Auditor Evidence (`v0.7`)
- **`rumbu compliance check`**: Evaluates the live config, binary FIPS state, TLS endpoints, KMS reachability, provider BAA preset status, encryption headers, and audit sink health; exits non-zero with exact failing control IDs (e.g., `HIPAA-164.312(e)(2)-PLAINTEXT-BACKEND`) before traffic is served.
- **`rumbu compliance report --format json|md`**: Generates a timestamped, signed point-in-time inventory of stores, encryption status, KMS key IDs, regions, auth/MFA enforcement, and data-flow boundaries (directly supporting the 2025 HIPAA NPRM asset & data-flow mapping requirement and SOC 2 evidence collection).

---

## 6. Tamper-Evident Zero-PII Audit Log (`v0.7`)

### Zero-PII Audit Record Schema
Audit records NEVER contain raw filenames, raw PII/PHI keys, query parameters, or bearer tokens:

```json
{
  "seq": 104892,
  "timestamp_utc": "2026-12-07T20:15:03.412Z",
  "event_id": "0193f7a2-991a-7e01-8c20-3d91b4c2e100",
  "action": "object.read_signed",
  "decision": "allow",
  "reason_code": "ok",
  "store": "clinical-vault",
  "object_id": "0193f7a2-8c1d-7b3e-9a10-4f8c2d1e9b01",
  "key_hmac": "hmac:8f3c1a904e2b7d11a60c91f4b2e83c10",
  "classification": "phi",
  "actor_id": "oidc:https://idp.hospital.org|user-88412",
  "actor_mfa": true,
  "tenant_id": "clinic-north",
  "purpose_of_use": "TREAT",
  "break_glass": false,
  "source_ip": "10.42.8.19",
  "request_id": "req_0193f7a29919",
  "prev_hash": "sha256:4a1e...",
  "entry_hash": "sha256:9f02..."
}
```

### Integrity & Retention Guarantees
1. **Hash Chaining:** `entry_hash = SHA256(prev_hash || canonical_json(record_without_entry_hash))`. Modifying, deleting, or inserting any historical row breaks the chain.
2. **Signed Checkpoints:** Every *N* records (or every 5 minutes), Rumbu signs `(seq, entry_hash, timestamp_utc)` with a dedicated Ed25519 audit signing key (or KMS asymmetric key) and writes the checkpoint to the WORM archive.
3. **Verification CLI (`rumbu audit verify`):** Independently replays hash chains and checkpoint signatures over exported JSONL archives or live Postgres tables.
4. **Fail-Closed Audit Mode (`audit.fail_closed: true`, default in `hipaa` & `pci`):** If the durable audit database or synchronous WORM/SIEM sink becomes unreachable, Rumbu immediately returns `503 audit_sink_unavailable` on all `pii`/`phi` reads and writes rather than serving unaudited access.
5. **6-Year WORM Export:** Built-in background shipper exports sealed hourly NDJSON batches + checkpoint signatures to an immutable WORM bucket (AWS S3 Object Lock Compliance Mode, GCS Bucket Lock, or Azure Immutable Blob Storage) and/or real-time SIEM (OTLP / HTTPS JSON webhook).

---

## 7. Storage Provider BAA Matrix & Hardened Reference Topology

### BAA-Aware Provider Presets
Provider presets carry declarative BAA metadata checked by `compliance.profile: hipaa`:

| Provider Preset | HIPAA BAA Availability | `hipaa` Profile Default Behaviour |
| :--- | :--- | :--- |
| `aws-s3` | **Yes** (self-service via AWS Artifact) | Allowed (requires HTTPS, `RMBE` + external KMS, SSE check) |
| `gcs` | **Yes** (GCP Console electronic acceptance) | Allowed (requires HTTPS, `RMBE` + external KMS, CMEK check) |
| `azure-blob` | **Yes** (automatic under Microsoft OST/DPA) | Allowed (requires HTTPS, `RMBE` + external KMS, CMK check) |
| `backblaze-b2` | **Yes** *(B2 Cloud Storage tier only; requires sales BAA)* | Allowed when `baa_acknowledged: true` |
| `cloudflare-r2` | **Conditional** *(Enterprise tier only + custom legal addendum)* | **Blocked at startup** unless `baa_acknowledged: true` AND `allow_conditional_baa_provider: true` |
| `garage` / `seaweedfs` / `local` | **Self-Hosted** *(operator owns physical/VPC compliance boundary)* | Allowed when `self_hosted_baa_boundary: true` + external KMS |

### Hardened HIPAA Deployment Topology (`v0.9` Helm/Terraform Reference)

```mermaid
flowchart TB
    subgraph VPC["Private HIPAA VPC / Cluster (TLS 1.3 + mTLS)"]
        IdP["OIDC IdP (MFA Enforced)"]
        App["Healthcare App / EHR (mTLS + JWT)"]
        Rumbu["Rumbu (-fips image, compliance.profile=hipaa, public_route=false)"]
        PG["Encrypted PostgreSQL (Index + Hash-Chained Audit)"]
    end

    subgraph CloudHIPAA["BAA-Covered Cloud Services"]
        KMS["External KMS / HSM (AWS KMS / GCP KMS / Azure KV / Vault)"]
        PHIStore["Private PHI Bucket (S3/GCS/Azure, SSE-KMS, Versioning, Block Public Access)"]
        WORM["Immutable WORM Audit Bucket (Object Lock, 6-Year Retention)"]
    end

    subgraph PublicZone["Separate Non-PHI Store (Optional)"]
        PubStore["Public Assets & Attested De-Identified Derivatives Only"]
    end

    App -->|"TLS 1.3 + JWT (sub + amr:mfa) + Purpose-of-Use"| Rumbu
    IdP -.->|"JWKS / OIDC"| Rumbu
    Rumbu -->|"WrapDEK / UnwrapDEK (separate IAM role)"| KMS
    Rumbu -->|"RMBE Ciphertext Only (no plaintext)"| PHIStore
    Rumbu -->|"Fail-closed audit writes"| PG
    Rumbu -->|"Hourly signed checkpoints + NDJSON"| WORM
    Rumbu -.->|"phi:deidentify scope + §164.514(b) attestation ONLY"| PubStore
```

---

## 8. Shared Responsibility & Attestation Pack (`v0.7` Deliverable)

Every `v0.7+` release ships a versioned `docs/compliance/` pack so engineering and GRC teams can hand clear evidence directly to auditors without guesswork:
- **HIPAA Shared Responsibility Matrix** (45 CFR § 164.308 / § 164.310 / § 164.312 / § 164.402 / § 164.502 / § 164.514) distinguishing Rumbu-enforced controls from operator responsibilities.
- **GDPR Control Mapping** (Art. 5 Minimization & Retention, Art. 15 DSAR Export, Art. 17 Erasure Certificates, Art. 25 Privacy by Design, Art. 32 Security, Ch. V Data Residency).
- **SOC 2 Type II (CC6/CC7/C1/A1) & ISO/IEC 27001:2022 Annex A Mapping** + **PCI-DSS v4.0.1 Mapping**.
- **Auditor Verification Runbook**: reproducible CLI commands (`rumbu compliance check`, `rumbu compliance report`, `rumbu audit verify`, `rumbu audit-public`, `go version -m rumbu` FIPS check, signed SBOM/SLSA provenance verification).
