# Rumbu docs

Rumbu is an open-source Go file service: a REST file API over S3-compatible buckets, stateless by default, with per-object visibility and classification. Nothing is built yet. Phase 0 starts on the owner's go-ahead.

| Document | What it answers |
| --- | --- |
| [Delivery plan](delivery-plan.md) | What gets built, in what order, and the gate each release must pass |
| [Architecture overview](architecture/overview.md) | How the parts fit: components, packages, request flows, deployment, performance and safety design |
| [PII and visibility](architecture/pii-and-visibility.md) | How classes, visibility and the public route behave, with and without rules |
| [Compliance and HIPAA readiness](architecture/compliance-and-hipaa.md) | What Rumbu does for HIPAA, GDPR, NDPA and SOC 2, and what the operator owns |

## Decision records

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](decisions/0001-classification-defaults-and-public-pii.md) | Class follows visibility by default; public PII only under generated keys; keyed-HMAC log redaction | Accepted for scoping |
| [0002](decisions/0002-envelope-encryption-and-key-management.md) | Service-side envelope encryption and FIPS image | Deferred until after v1.0 |
| [0003](decisions/0003-write-only-intake-and-redacted-copies.md) | Write-only intake as an upload-token mode; redacted copies later | Accepted for scoping |
| [0004](decisions/0004-compliance-readiness-and-audit-integrity.md) | Compliance as readiness docs; zero-PII, hash-chained audit | Accepted for scoping |
| [0005](decisions/0005-implementation-language.md) | Go, not Rust | Accepted |

## Archive

[`archive/2026-12-07-compliance-engine-proposal/`](archive/2026-12-07-compliance-engine-proposal/README.md) holds a superseded proposal, kept for reference. It is not the plan.
