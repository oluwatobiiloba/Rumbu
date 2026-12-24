# Rumbu docs

Rumbu is an open-source Go file service: a REST file API over S3-compatible buckets, stateless by default, with per-object visibility and classification. Phase 0 decisions are accepted. Phases 1 to 3 (the walking skeleton, object operations, and access, privacy and the public route) are merged and tagged (`v0.1.0-alpha.1` to `v0.1.0-alpha.3`). Phase 4 (0.1.0-beta.1: direct transfers, signed URLs and intake) is complete on its branch and awaits its merge. Phase 5 (hardening and the v0.1.0 release) is in progress. Run the current one with the [quickstart](quickstart.md).

| Document | What it answers |
| --- | --- |
| [Delivery plan](delivery-plan.md) | What gets built, in what order, and the gate each release must pass |
| [Architecture overview](architecture/overview.md) | How the parts fit: components, packages, request flows, deployment, performance and safety design |
| [PII and visibility](architecture/pii-and-visibility.md) | How classes, visibility and the public route behave, with and without rules |
| [Compliance and HIPAA readiness](architecture/compliance-and-hipaa.md) | What Rumbu does for HIPAA, GDPR, NDPA and SOC 2, and what the operator owns |
| [Threat model v1](security/threat-model.md) | Assets, trust boundaries, STRIDE, and the risks accepted or still open |
| [Quickstart](quickstart.md) | Run Rumbu against a bucket and store, read and delete a file |
| [Uploads and downloads](uploads-and-downloads.md) | How a PUT, a form upload and a GET move bytes, and how a browser uploads and downloads without an API key |
| [Deployment notes](deployment.md) | Config, rules and default classification, the public route, trusted proxies, TLS, memory, shutdown sizing and backend limits |
| [Verify a release](verify-a-release.md) | How to check the signature, checksum and SBOM of a binary or the image |
| [Upgrading to 0.1.0-rc.1](upgrade/0.1.0-rc.1.md) | Draft: what changes from beta.1 |
| [Upgrading to 0.1.0-beta.1](upgrade/0.1.0-beta.1.md) | What changes from alpha.3, what to check first, and the new settings (older: [alpha.3](upgrade/0.1.0-alpha.3.md), [alpha.2](upgrade/0.1.0-alpha.2.md)) |
| [API contract](../api/README.md) | The v0.1 OpenAPI operations, scopes and design calls |
| [Rulings map](decisions/rulings.md) | What the R1 to R230 and N1 to N6 labels in the docs refer to, and what Phase 0 carries forward |

## Decision records

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](decisions/0001-classification-defaults-and-public-pii.md) | Class follows visibility by default; public PII only under generated keys; keyed-HMAC log redaction | Accepted |
| [0002](decisions/0002-envelope-encryption-and-key-management.md) | Service-side envelope encryption and FIPS image | Deferred until after v1.0 |
| [0003](decisions/0003-write-only-intake-and-redacted-copies.md) | Write-only intake as an upload-token mode; redacted copies later | Accepted |
| [0004](decisions/0004-compliance-readiness-and-audit-integrity.md) | Compliance as readiness docs; zero-PII, hash-chained audit | Accepted |
| [0005](decisions/0005-implementation-language.md) | Go, not Rust | Accepted |
| [0006](decisions/0006-project-name.md) | Project name is Rumbu; `RUMBU_`, `rumbu-*` and `rumbu` are permanent | Accepted |
| [0007](decisions/0007-url-shape.md) | Key in the path under `/v1/stores/{store}/objects/{key}`; `/p/` and `/v1/d/` routes; encoded-slash policy | Accepted |
| [0008](decisions/0008-key-grammar.md) | Valid keys, NFC only, no dot segments, reserved `.rumbu/` prefix | Accepted |
| [0009](decisions/0009-metadata-format.md) | On-object metadata names, encoding, fail-closed reading and object identity | Accepted |
| [0010](decisions/0010-rule-semantics.md) | Rule matching, defaults versus ceilings, class never lowered, `access:write` scope | Accepted |
| [0011](decisions/0011-overwrite-and-copy.md) | PUT resets visibility; copy-to-self resends six headers; size checked at `complete`; public route strips `If-*` | Accepted |
| [0012](decisions/0012-tokens-and-key-ring.md) | PASETO v4.local tokens, key ring in `RUMBU_SIGNING_KEYS`, TTL caps per class | Accepted |
| [0013](decisions/0013-streaming.md) | Own multipart, 8 MiB parts, 64 MiB budget, slow-client deadline | Accepted |
| [0014](decisions/0014-listing.md) | Listing: no global byte-order promise, HMAC-signed cursor, sorted mode capped at 10,000 | Accepted |
| [0015](decisions/0015-config-health-capabilities.md) | Store-name grammar and env mapping, dev mode, API key format, health, probe | Accepted |
| [0016](decisions/0016-audit-record.md) | Zero-PII audit record schema, stable from the v0.1 log lines to the v0.7 table | Accepted |
| [0017](decisions/0017-state-rule-and-errors.md) | State rule for `index: none`; RFC 9457 problem responses and the error code catalogue | Accepted |

## Archive

[`archive/2026-12-07-compliance-engine-proposal/`](archive/2026-12-07-compliance-engine-proposal/README.md) holds a superseded proposal, kept for reference. It is not the plan.
