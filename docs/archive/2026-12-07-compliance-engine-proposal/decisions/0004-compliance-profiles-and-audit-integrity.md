# ADR 0004: Fail-Closed Compliance Profiles & Tamper-Evident Zero-PII Audit Integrity

- **Status:** Proposed (Scoping — audit log format starts in `v0.1`, index schema in `v0.3`, MFA/OIDC in `v0.5`, full compliance engine & verification CLI in `v0.7`)
- **Date:** 2026-12-07
- **Related:** [Delivery Plan](../delivery-plan.md) · [Compliance & HIPAA Architecture](../architecture/compliance-and-hipaa.md)

## Context

Regulated teams deploying Rumbu under HIPAA, GDPR, SOC 2, ISO 27001, or PCI-DSS face two primary failure modes:
1. **Silent Misconfiguration Drift:** A single forgotten flag (e.g., leaving `public_route.enabled: true`, an `http://` backend URL, a static shared API key, a non-BAA provider, or unencrypted storage) invalidates compliance without raising an error at boot.
2. **Audit Integrity & Privacy Paradox:** Regulations require complete, tamper-evident, long-retention (6 years for HIPAA) access logs, yet logging raw object keys or filenames leaks PII/PHI directly into the audit log and SIEM.

## Decision

### 1. Declarative, Fail-Closed `compliance.profile` Engine (`v0.7`)
Rumbu defines six built-in compliance profiles applied globally or per store:
- `standard` (default): Safe public/private/PII defaults without blocking dev ergonomics.
- `pii-strict`: Strict namespaces, mandatory `RMBE` envelope encryption, mandatory TLS, opaque keys everywhere, residency enforcement.
- `gdpr`: `pii-strict` + durable audit, DSAR subject export, Erasure Certificates, retention auto-expiry sweeper, cross-region copy hard-block.
- `hipaa`: Hard locks `public_route.enabled: false`, `min_classification: phi`, mandatory `RMBE` + external KMS (no `local` KEK), `dek_cache_ttl: 0s`, mandatory TLS 1.3 / no plaintext endpoints, `require_fips: true` (`GOFIPS140`), OIDC unique `sub` + MFA claim (`amr`/`acr`), `max_signed_url_ttl <= 2m`, fail-closed hash-chained durable audit + 6-year WORM archive target, BAA-eligible provider preset enforcement, break-glass & purpose-of-use support.
- `soc2`: Strict namespaces, mandatory `RMBE` + TLS, unique OIDC identities, durable hash-chained audit.
- `pci`: Hard locks `public_route.enabled: false`, `min_classification: pii`, mandatory `RMBE` + external KMS, TLS 1.3, `require_fips: true`, OIDC + MFA, `max_signed_url_ttl <= 2m`, fail-closed durable audit + 1-year WORM archive.

**Startup Preflight Invariant:** On startup (and on demand via `rumbu compliance check`), every required invariant for the active profile is verified *before* binding the HTTP listener. Any violation aborts startup with a non-zero exit code and exact control ID (e.g., `HIPAA-164.312(e)(2)-PLAINTEXT-BACKEND`).

### 2. Zero-PII Hash-Chained Audit Log & Verification (`v0.7`)
- Every security-relevant event (read, write, failed auth/policy check, signed URL mint/redeem, intake upload, derivative publish, visibility/classification change, break-glass access, erasure, config change) writes a canonical JSON audit record.
- **Zero-PII Rule:** Audit records NEVER store raw PII/PHI object keys, original filenames, query strings, or raw tokens. Objects are referenced solely via `object_id` (UUIDv7) and `key_hmac` (keyed `HMAC-SHA256`).
- **Tamper Evidence:** Durable audit entries chain via `entry_hash = SHA256(prev_hash || canonical_json(record))` and emit periodic Ed25519-signed checkpoints archived alongside hourly NDJSON exports to WORM storage (S3 Object Lock Compliance Mode / GCS Bucket Lock / Azure Immutable Blob).
- **`rumbu audit verify`:** Standalone CLI subcommand validates hash chains and checkpoint signatures over exported archives or live Postgres tables.
- **Fail-Closed Audit Mode (`audit.fail_closed: true`):** Mandatory in `hipaa` and `pci`. If the durable audit sink fails, Rumbu refuses `pii`/`phi` operations (`503 audit_sink_unavailable`) rather than allowing unaudited access.
- **Stateless Boundary:** Under `compliance.profile: hipaa`, `index: none` is refused at startup unless a synchronous fail-closed external WORM/SIEM audit sink is explicitly configured; PostgreSQL over TLS is the recommended production store.

### 3. Break-Glass Emergency Access & Purpose-of-Use (`v0.7`)
- Emergency access (45 CFR § 164.312(a)(2)(ii)) uses a dedicated `break_glass` scope requiring `X-Rumbu-Break-Glass-Reason`, strict short TTL (`15m`–`60m`), `break_glass: true` audit marking, and an immediate outbox alert (`security.break_glass_used`).
- Minimum Necessary tracking (45 CFR § 164.502(b)) supports `X-Rumbu-Purpose-Of-Use` (configurable optional/mandatory; standard HL7/FHIR codes `TREAT`, `HPAYMT`, `HOPERAT`, `ETREAT`) captured in every audit record.

### 4. BAA-Aware Provider Presets & Honest Positioning
- Provider presets declare `hipaa_baa_status: eligible | sales_required | conditional_enterprise | self_hosted`.
- Under `hipaa`, `conditional_enterprise` presets (e.g., Cloudflare R2) fail startup unless both `baa_acknowledged: true` and `allow_conditional_baa_provider: true` are explicitly set.
- All documentation and CLI outputs explicitly state Rumbu enforces **HIPAA-Ready Technical Safeguards** under the Shared Responsibility Model, never claiming unilateral legal certification.

## Consequences

- **Positive:** Eliminates silent compliance drift; single unified primitive set serves HIPAA, GDPR, SOC 2, ISO 27001, and PCI-DSS without fragmented codepaths; audit logs themselves stay free of raw PII/PHI while remaining cryptographically verifiable.
- **Negative:** Fail-closed audit mode couples PHI availability to audit sink availability (requiring properly engineered Postgres HA or redundant WORM/SIEM sinks in production).

## Alternatives Considered

- **Advisory warnings only instead of startup refusal:** Rejected — regulated operators explicitly expect fail-closed boot checks so misconfigured containers never pass readiness probes in CI/CD or Kubernetes.
- **Separate compliance binaries or plugins per regulation:** Rejected — creates maintenance drift for a solo developer; declarative profiles over shared primitives keep testing and SemVer guarantees unified.

## Verification Gate

- **`v0.7` Exit Gate:** Every `hipaa` misconfiguration class (plaintext URL, missing KMS/RMBE, public route on PHI store, non-BAA preset without acknowledgement, non-FIPS binary when `require_fips: true`, unreachable fail-closed audit sink) is proven to fail closed in CI; mutating 1 byte of an audit log fails `rumbu audit verify`; `rumbu compliance report` emits a valid control manifest.
