# ADR 0002: Service-side envelope encryption and FIPS 140-3 (deferred)

- **Status:** Deferred until after v1.0. Decided 2026-12-07.
- **Related:** [Delivery plan](../delivery-plan.md) · [Compliance and HIPAA readiness](../architecture/compliance-and-hipaa.md) · [Archived proposal](../archive/2026-12-07-compliance-engine-proposal/decisions/0002-envelope-encryption-and-key-management.md)

## Context

The source spec defers service-side envelope encryption until after v1.0, because it breaks presigned uploads and Range requests. A same-day proposal pulled a custom format (`RMBE`) and a FIPS 140-3 image into v0.2, for HIPAA reasons. This record says why both stay deferred, and what would change that.

## Decision

Both stay out of the v1.0 line.
- **Encryption at rest through v1.0** is the provider's own encryption, with a key service where the provider offers one. A v0.7 startup check confirms it is on for classified stores.
- **Classified stores on Garage, SeaweedFS or local disk** rely on disk-level encryption, which the deployment guide documents.

### Why
1. **A custom format is a permanent risk.** An encryption format becomes permanent the day it ships, and a solo project has no cryptographer to review it.
2. **It breaks core features:**
   - provider-side copy and move, because each move re-encrypts the whole object;
   - listing sizes, which show the encrypted size;
   - provider checksums and ETags, which cover the encrypted bytes;
   - direct presigned transfers;
   - resumable uploads, and copies over 5 GB.
3. **HIPAA does not require it.**
   - §164.312(a)(2)(iv) encryption is "addressable".
   - The breach-notification safe harbor rests on HHS guidance that points to NIST SP 800-111. Provider encryption with a key service, with keys not compromised, normally meets that guidance.
   - What service-side encryption really adds is protection when bucket credentials leak, plus encryption on backends that have none. That is real value, but not a v1.0 requirement.
4. **FIPS 140-3 is a US federal procurement need, not a HIPAA one.** The validation status of Go's native crypto module was not confirmed at the time of this decision.

## When to revisit

Revisit after v1.0 if adopters ask for any of these:
- protection against leaked bucket credentials;
- encryption on Garage, SeaweedFS or local disk;
- FIPS-validated builds.

If it is built:
- **Use a reviewed streaming design.** Tink's AES-GCM-HKDF streaming AEAD is close to what `RMBE` proposed and has been reviewed.
- **Keep it per prefix and opt-in.**
- **Have the format reviewed externally** before it ships.

The archived proposal's Range arithmetic and key-service seam are a useful starting point.

## Consequences

- **Positive:**
  - v0.2 stays small.
  - Presigned transfers, provider copy, listing sizes and checksums keep working as the spec describes.
  - There is no permanent crypto format to support.
- **Negative:**
  - At-rest protection depends on the provider or the disk.
  - A leaked bucket credential exposes classified objects in plaintext; the deployment guide says so.
