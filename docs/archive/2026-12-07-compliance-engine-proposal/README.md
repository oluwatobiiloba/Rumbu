# Superseded: compliance-engine proposal (2026-12-07)

These files are the PII and HIPAA proposal another working session wrote on 2026-12-07, between 21:33 and 21:37. They are kept unchanged for reference. They are **not** the plan.

The owner chose a different direction the same day:
- private objects are treated as PII by default;
- PII may be public under an opaque key, with hardened serving;
- HIPAA and other frameworks are covered by readiness docs only.

The live documents are [`../../delivery-plan.md`](../../delivery-plan.md), [`../../decisions/`](../../decisions/) and [`../../architecture/`](../../architecture/).

## What was kept, and where it went

| Idea from this proposal | Where it lives now |
| --- | --- |
| The public route serves only objects stamped public; unstamped objects return 404 | ADR 0001, Phase 3 |
| Keyed HMAC, not plain SHA-256, for keys in logs | ADR 0001, Phase 3 |
| Classification only goes up | ADR 0001 (for explicit classes) |
| Write-only intake uploads for public forms | ADR 0003, merged into the signed upload token (beta.1) |
| No PII in audit records; tamper-evident audit chain | ADR 0004 (records in v0.1, chain in v0.7 with per-replica chains) |
| HIPAA §164.312 control mapping | `architecture/compliance-and-hipaa.md`, rewritten as readiness material |

## What was not kept, and why

| Idea | Decision | Why |
| --- | --- | --- |
| Built-in folders `public/`, `private/`, `pii/`, `phi/` | Rejected | Owner chose private-means-PII; folders keep PII opt-in |
| Classes `standard` / `pii` / `phi` | Rejected | `phi` is US-only; the spec's `none` / `internal` / `pii` / `sensitive` is general |
| PII never public, only through redacted copies | Rejected | Owner chose hardened public PII; redacted copies deferred until after v1.0 |
| Own encryption format `RMBE` in v0.2 | Deferred until after v1.0 (ADR 0002) | Custom crypto format; breaks provider copy, listings, checksums, presign; the Safe Harbor case was overstated |
| FIPS 140-3 image | Deferred until after v1.0 | HIPAA does not require it |
| Six enforced compliance profiles | Rejected | Owner chose docs only. SOC 2 and ISO 27001 certify organisations, not software settings, and several `hipaa` values are not legal requirements |
| Break-glass access, purpose-of-use, data-subject export, erasure certificates, EXIF stripping | Deferred or dropped | Mostly application concerns; no data-subject model exists |
| Provider presets encoding BAA status | Dropped | Legal terms go stale in code; a dated table in the docs replaces it |
