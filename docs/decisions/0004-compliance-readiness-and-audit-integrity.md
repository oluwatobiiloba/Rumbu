# ADR 0004: Compliance readiness and audit integrity

- **Status:** Accepted, 2026-12-09 (accepted for scoping 2026-12-07).
  - The audit record schema is fixed in Phase 0 and used by the v0.1 log lines.
  - The hash chain and the full compliance docs ship in v0.7.
- **Related:** [Delivery plan](../delivery-plan.md) · [Compliance and HIPAA readiness](../architecture/compliance-and-hipaa.md)

## Context

Teams under HIPAA, GDPR, NDPA or SOC 2 need to know what RumbuFS does for them and what they still own. No software can be HIPAA certified. The covered entity or business associate is compliant or not, and the operator signs the BAAs. The owner chose readiness documentation over enforced compliance profiles (2026-12-07).

## Decision

### 1. Documentation, not enforcement
- **`docs/compliance/` contains:**
  - **A shared-responsibility page.** RumbuFS is self-hosted software. Its maintainers never handle ePHI and sign no BAAs. The operator owns BAAs, risk analysis, retention periods, lawful basis, and the administrative and physical safeguards (§164.308, §164.310).
  - **A control mapping.** Each row gives a control, what RumbuFS does, the config needed, the release it lands in, and the test ID that proves it. It covers HIPAA §164.312, GDPR, NDPA, and SOC 2 CC6 and CC7.
  - **A HIPAA-ready deployment guide:**
    - an index is required;
    - TLS on every hop;
    - provider encryption on;
    - BAA-capable providers, from a dated table;
    - generated keys for PHI;
    - log-sink retention, backups and key rotation.
- **Wording:** "HIPAA-ready", never "HIPAA compliant" or "certified".
- **Timing:** a skeleton ships in v0.1 and says plainly what exists. The full set ships in v0.7 and is re-verified for v1.0.
- **Gaps the docs state:**
  - **Erasure versus retention.** GDPR and NDPA erasure can conflict with the years-long retention that HIPAA documentation rules and state laws require. RumbuFS enforces no retention; operators use provider Object Lock, and erasing a locked object returns a clear error code.
  - **Stateless mode.** It is not HIPAA-ready, because its audit trail is only log lines.
- **BAA status is documented, never coded.** Provider presets carry no BAA flags. Vendor terms change, and code would make the project assert legal facts.

### 2. Zero-PII audit records (schema in Phase 0)
- Records name objects by object ID and keyed-HMAC key ([ADR 0001](0001-classification-defaults-and-public-pii.md)).
- They never contain raw keys, filenames, query strings or tokens.
- The same schema is used for v0.1 log lines and the v0.7 table.
- The events recorded: reads of classified objects, writes, visibility and class changes, signed-URL mints and redemptions, intake uploads, failed auth and policy checks, erasure, and config changes.

### 3. Tamper-evident audit table (v0.7)
- **The chain:** each replica keeps its own hash chain, `entry_hash = SHA256(prev_hash || canonical_json(record))`. A single global chain would make every replica write in turn.
- **Checkpoints:** periodic checkpoints sign the head of every replica's chain with Ed25519.
- **Export:** to append-only storage the operator chooses, such as S3 Object Lock, GCS Bucket Lock or Azure immutable blobs.
- **Verification:** `rumbufs audit verify` checks the chains and checkpoints over an export or a live table.
- **An optional `audit.fail_closed` setting** refuses reads of classified objects with `503 audit_sink_unavailable` when the audit sink is down. It is off by default, because it ties availability to the sink.

## Consequences

- **Positive:**
  - The claims are honest.
  - Every claimed control is backed by a test.
  - There are no compliance profiles to maintain.
  - The audit trail can be checked by a third party.
- **Negative:** no startup check catches a misconfigured regulated deployment. An advisory `rumbufs doctor` command is a post-v1.0 candidate.

## Alternatives considered

- **Enforced profiles (`hipaa`, `gdpr`, `soc2`, `pci`, …) that refuse startup:** rejected by the owner.
  - SOC 2 and ISO 27001 certify organisations, not software settings.
  - PCI DSS covers card data, which a file service rarely holds.
  - Several proposed `hipaa` values (a 2-minute link cap, TLS 1.3 only, required FIPS, required MFA) are not legal requirements.
- **Break-glass access, purpose-of-use headers, data-subject export and erasure certificates:** not adopted. They are mostly application concerns, and RumbuFS has no model of which data subject owns a file.

## Verification (v0.7 exit gate)

- Changing one byte of an exported audit log fails `rumbufs audit verify`.
- Every "RumbuFS does" row in the mapping links a passing test.
- A canary PII key never appears in an audit record.
