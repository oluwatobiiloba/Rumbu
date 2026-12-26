# RumbuFS docs

RumbuFS is a file service that you run in front of your own S3-compatible bucket. The [README](../README.md) says what it is, what it does not do, and how to store a first file in a few minutes.

**Status:** `v0.1.0-rc.1` is the first public release and the candidate for v0.1.0. It contains beta.1, which was never released on its own. The [delivery plan](delivery-plan.md) says what comes when.

## Use it

| Document | What it answers |
| --- | --- |
| [Quickstart](quickstart.md) | How to run RumbuFS with your own bucket, then store, share, publish and delete a file |
| [Uploads and downloads](uploads-and-downloads.md) | Every way to move a file, from a server or a browser, and what happens inside |
| [Access model](access-model.md) | Who can read a file, what the classes mean, what an API key may do |
| [API reference](../api/openapi.yaml) | Every operation, as OpenAPI 3.1, with [notes on its design](../api/README.md) |

## Run it

| Document | What it answers |
| --- | --- |
| [Deployment](deployment.md) | What to do before you go live, the known limits, and how each part behaves |
| [Configuration](configuration.md) | Every setting with its default |
| [Stores](stores/README.md) | AWS S3, Cloudflare R2, Garage and SeaweedFS, with the smallest permissions |
| [Compatibility suite](compat/README.md) and [matrix](compat/matrix.md) | What was tested on which store, and when |
| [Compliance: what exists today](compliance.md) | Which controls v0.1 has, which it lacks, and your part |
| [Verify a release](verify-a-release.md) | How to check the signature, checksum and SBOM of a binary or the image |
| Upgrading | To [0.2.0](upgrade/0.2.0.md) (not released yet), [0.1.0](upgrade/0.1.0.md) (not released yet), [rc.1](upgrade/0.1.0-rc.1.md), [beta.1](upgrade/0.1.0-beta.1.md) (never released, part of rc.1), [alpha.3](upgrade/0.1.0-alpha.3.md), [alpha.2](upgrade/0.1.0-alpha.2.md) |

## How it works

| Document | What it answers |
| --- | --- |
| [Architecture](architecture/overview.md) | How the parts fit: components, request flows, performance and safety design |
| [PII and visibility](architecture/pii-and-visibility.md) | How classes, visibility and the public route behave, with and without rules |
| [Threat model](security/threat-model.md) | What we protect against, and the risks accepted or still open |
| [Compliance plan](architecture/compliance-and-hipaa.md) | Which release brings what for HIPAA, GDPR, NDPA and SOC 2 |
| [Rulings map](decisions/rulings.md) | What the labels R1 to R246 and N1 to N6 in the docs refer to |

## Decision records

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](decisions/0001-classification-defaults-and-public-pii.md) | Class follows visibility by default; public PII only under generated keys; keyed-HMAC log redaction | Accepted |
| [0002](decisions/0002-envelope-encryption-and-key-management.md) | Service-side envelope encryption and FIPS image | Deferred until after v1.0 |
| [0003](decisions/0003-write-only-intake-and-redacted-copies.md) | Write-only intake as an upload-token mode; redacted copies later | Accepted |
| [0004](decisions/0004-compliance-readiness-and-audit-integrity.md) | Compliance as readiness docs; zero-PII, hash-chained audit | Accepted |
| [0005](decisions/0005-implementation-language.md) | Go, not Rust | Accepted |
| [0006](decisions/0006-project-name.md) | Project name is RumbuFS; `RUMBUFS_`, `rumbufs-*` and `rumbufs` are permanent | Accepted |
| [0007](decisions/0007-url-shape.md) | Key in the path under `/v1/stores/{store}/objects/{key}`; `/p/` and `/v1/d/` routes; encoded-slash policy | Accepted |
| [0008](decisions/0008-key-grammar.md) | Valid keys, NFC only, no dot segments, reserved `.rumbufs/` prefix | Accepted |
| [0009](decisions/0009-metadata-format.md) | On-object metadata names, encoding, fail-closed reading and object identity | Accepted |
| [0010](decisions/0010-rule-semantics.md) | Rule matching, defaults versus ceilings, class never lowered, `access:write` scope | Accepted |
| [0011](decisions/0011-overwrite-and-copy.md) | PUT resets visibility; copy-to-self resends six headers; size checked at `complete`; public route strips `If-*` | Accepted |
| [0012](decisions/0012-tokens-and-key-ring.md) | PASETO v4.local tokens, key ring in `RUMBUFS_SIGNING_KEYS`, TTL caps per class | Accepted |
| [0013](decisions/0013-streaming.md) | Own multipart, 8 MiB parts, 64 MiB budget, slow-client deadline | Accepted |
| [0014](decisions/0014-listing.md) | Listing: no global byte-order promise, HMAC-signed cursor, sorted mode capped at 10,000 | Accepted |
| [0015](decisions/0015-config-health-capabilities.md) | Store-name grammar and env mapping, dev mode, API key format, health, probe | Accepted |
| [0016](decisions/0016-audit-record.md) | Zero-PII audit record schema, stable from the v0.1 log lines to the v0.7 table | Accepted |
| [0017](decisions/0017-state-rule-and-errors.md) | State rule for `index: none`; RFC 9457 problem responses and the error code catalogue | Accepted |
| [0018](decisions/0018-public-report-and-redirect.md) | `rumbufs audit-public`; redirects to the store on the public route, per rule and for class `none` only | Accepted |

## Archive

[`archive/2026-12-07-compliance-engine-proposal/`](archive/2026-12-07-compliance-engine-proposal/README.md) holds a superseded proposal, kept for reference. It is not the plan.
