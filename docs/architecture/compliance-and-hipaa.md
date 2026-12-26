# Compliance and HIPAA readiness

- **Status:** A plan up to v1.0, written on 2026-12-07. What exists today is in [Compliance](../compliance.md). Decision: [ADR 0004](../decisions/0004-compliance-readiness-and-audit-integrity.md).
- **Lands in:** a docs skeleton in v0.1; the full mapping and guide in v0.7; re-verified for v1.0.

**RumbuFS can be HIPAA-ready, never HIPAA compliant or certified.**
- **What RumbuFS provides:** technical safeguards for access, audit, integrity, authentication and transmission.
- **What the operator owns:**
  - the BAAs;
  - the risk analysis;
  - the administrative and physical safeguards;
  - retention periods and lawful basis.

This document is the material the v0.7 `docs/compliance/` pack is written from.

## 1. Shared responsibility

| Area | RumbuFS | Operator |
| --- | --- | --- |
| Software controls | Access model, audit, signed links, erasure, residency checks | Configuring them, and checking with `rumbufs policy explain` and `audit-public` |
| BAAs | None: maintainers never handle ePHI | Sign BAAs with storage, hosting, database and log-sink providers |
| Encryption at rest | Startup check that provider encryption is on for classified stores (v0.7) | Enable provider encryption with a key service, or disk encryption on self-hosted backends |
| Encryption in transit | TLS to backends, webhooks and database | Terminate TLS with no plaintext internal hops |
| Identity | API keys with scopes and prefixes; OIDC/JWT (`0.5.0-beta.1`) | Unique identities, MFA and session limits in the identity provider |
| Audit retention | Durable, tamper-evident audit with export (v0.7) | Keep exports in append-only storage for as long as the law requires |
| Administrative and physical safeguards (§164.308, §164.310) | None | Risk analysis, training, incident response, facilities |

## 2. HIPAA Security Rule technical safeguards (45 CFR §164.312)

| Citation | Requirement | What RumbuFS does | Lands in | Operator |
| --- | --- | --- | --- | --- |
| (a)(1) | Access control | Private by default; class-based handling; prefix-scoped keys; tenant prefixes | v0.1, v0.7 | Least-privilege roles |
| (a)(2)(i) | Unique user identification | OIDC/JWT subject recorded in audit; API keys per service | `0.5.0-beta.1` | One identity per person; no shared keys |
| (a)(2)(ii) | Emergency access | Not built in; an operator-held admin key with audit covers it | — | An emergency access procedure |
| (a)(2)(iii) | Automatic logoff | Short-lived signed links capped per class; revocation by key version | v0.1 | Session timeouts in apps and the identity provider |
| (a)(2)(iv) | Encryption and decryption (addressable) | Startup check that provider encryption is on; service-side encryption deferred ([ADR 0002](../decisions/0002-envelope-encryption-and-key-management.md)) | v0.7 | Provider encryption with a key service |
| (b) | Audit controls | Zero-PII audit records; durable table; hash chain per replica, signed checkpoints, `rumbufs audit verify` | v0.1 (log lines), v0.7 | Retain and monitor exports |
| (c)(1)–(2) | Integrity | End-to-end checksums; conditional writes; explicit classes cannot be lowered | v0.1 | Versioning and Object Lock where holds apply |
| (d) | Person or entity authentication | API key and JWT validation | v0.1, `0.5.0-beta.1` | MFA in the identity provider |
| (e)(1)–(2) | Transmission security | TLS to all outbound links; `no-store` on classified responses | v0.1 | TLS termination |

**Other provisions:**
- **Breach safe harbor (§164.402, HHS guidance):** rests on encryption consistent with NIST SP 800-111, with keys not compromised. Provider encryption with a key service normally meets it. The guide says a leaked bucket credential can still read objects through the provider's API.
- **De-identification (§164.514(b)):** out of scope; it is the operator's process.
- **Documentation retention (§164.316(b)(2)):** six years for policies and documentation. Many teams apply the same period to audit logs; the guide presents that as common practice, not a quoted rule.

## 3. GDPR and NDPA

| Requirement | What RumbuFS does | Lands in |
| --- | --- | --- |
| Security of processing (GDPR Art. 32) | Private-means-PII default, signed links, audit, keyed-HMAC logs | v0.1 |
| Data protection by default (Art. 25) | `default_classification: auto`; hardened public PII | v0.1 |
| Erasure (Art. 17; NDPA equivalent) | Erasure removes all versions, the index row and multipart leftovers, and emits a proof event | v0.7 |
| Transfers and residency (Ch. V) | Per-store region tag; copy and move of `pii` across regions blocked | v0.7 |
| Minimisation | Generated keys; filenames kept out of keys for `pii` | v0.1 |
| Data-subject access | Not built in; the application maps subjects to object IDs (for example through intake `bound_meta`) | — |

## 4. SOC 2 (CC6, CC7)

SOC 2 reports cover an organisation, not software. The mapping only shows how RumbuFS's controls support an operator's audit:
- **CC6 (logical access):** scoped keys, OIDC, tenant prefixes, signed links.
- **CC7 (monitoring):** audit log, `rumbufs audit verify`, metrics.

## 5. HIPAA-ready deployment guide (outline, v0.7)

1. **Use an index (SQLite or Postgres).** Stateless mode is not HIPAA-ready, because its audit trail is only log lines.
2. **Use BAA-capable storage.** Pick providers that sign a BAA on your plan, from the dated table below.
3. **Encrypt at rest.** Turn on provider encryption with a key service; use disk encryption on self-hosted backends.
4. **Use TLS everywhere,** including to the database and the log sink.
5. **Configure classes.** Classify PHI prefixes `sensitive`, use generated keys, and keep filenames in the application.
6. **Set up audit.** Export the audit trail to append-only storage, run `rumbufs audit verify` on a schedule, and consider `audit.fail_closed`.
7. **Handle known gaps:**
   - Erasure can conflict with retention; use Object Lock for records under a hold.
   - Leaked bucket credentials bypass RumbuFS.
8. **Before going live,** run `rumbufs policy explain` and `rumbufs audit-public`.

## 6. Storage providers and BAAs (to verify when v0.7 docs are written)

| Provider | BAA | Note |
| --- | --- | --- |
| AWS S3 | Offered (AWS BAA) | Long-standing |
| Google Cloud Storage | Offered (Google Cloud BAA) | Long-standing |
| Azure Blob | Offered (Microsoft BAA in product terms) | Long-standing |
| Backblaze B2 | To verify | Check plan and terms at writing time |
| Cloudflare R2 | To verify | Check plan and terms at writing time |
| Wasabi, DigitalOcean Spaces | To verify | Check at writing time |
| Garage, SeaweedFS, local disk | Not applicable | The operator's own infrastructure and its hosting BAA apply |

The table is dated and lives only in the docs. Provider presets carry no BAA flags.

## 7. Regulatory watch

- HHS published a proposed update to the HIPAA Security Rule in January 2025. Among other changes, it would make encryption and MFA required rather than addressable.
- Its status must be checked when the v0.7 docs are written. If it is final by then, the mapping and guide are updated to match.
