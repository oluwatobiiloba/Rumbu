# Rumbu: end-to-end delivery plan, empty folder to v1.0

## Context

- **Source:** the doc [File service build plan: a Gotenberg for file management](https://claude.ai/artifact/HAfvvAiHpGwbEccKnfPoEA). It says what to build and names three release lines (v0.1, v0.5, v1.0). It does not give the order of work, the gates, or the release mechanics.
- **This plan:** every phase from the empty `/Users/oluwatobilobaaremu/Rumbu` folder to a released v1.0 ("full version" = the doc's v1.0 column, expanded with out-of-the-box PII/visibility ergonomics, pre-1.0 envelope encryption, and HIPAA/GDPR/SOC 2/PCI-DSS technical safeguards). Scoping and planning only: nothing is built until you start Phase 0.
- **Companion scoping specs:**
  - [PII & Visibility Architecture](architecture/pii-and-visibility.md) — 2D `visibility × classification` model, zero-config default zones, public write-only intake ("dropbox"), and attested redacted public derivatives.
  - [Compliance & HIPAA Feasibility Architecture](architecture/compliance-and-hipaa.md) — HIPAA 45 CFR § 164.312 mapping, HITECH Safe Harbor `RMBE` envelope encryption, native Go FIPS 140-3, tamper-evident audit logs, BAA provider matrix, and GDPR/SOC 2/ISO 27001/PCI-DSS profiles.
  - Phase 0 scoping ADRs: [0001](decisions/0001-visibility-classification-and-namespaces.md), [0002](decisions/0002-envelope-encryption-and-key-management.md), [0003](decisions/0003-intake-and-redacted-derivatives.md), [0004](decisions/0004-compliance-profiles-and-audit-integrity.md).
- **Shaped by your answers:** open-source launch first with no app waiting, so every release is public and docs ship with the code; solo and full-time, so phases run one after another; PII with clear private/public behaviour works out of the box on Day 1, and HIPAA-ready technical safeguards ship inside the v1.0 line.
- **Size:** about 55 focused weeks, roughly 13 months, give or take 30%. That is 14 weeks to v0.1, 21 more to v0.5, and 20 more to v1.0 (revised up by 8 weeks from the initial 47-week baseline to absorb day-1 PII flows, v0.2 envelope encryption/FIPS 140-3, and the v0.7 compliance engine). These are judgement, not sourced figures.
- **How it was checked:** two independent design reviews (build order and gaps; release, test and security gates) ran against the original doc, followed by a PII/HIPAA compliance architecture review. All findings are folded in below.

## Changes to the doc (my calls; veto any)

| # | Change | Why |
| --- | --- | --- |
| 1 | Name is **Rumbu**: `RUMBU_` env prefix, `rumbu` binary | From the folder name. It must be final before v0.1, because the env prefix and on-object metadata names are permanent formats |
| 2 | Sub-resource goes before the key (`/v1/stores/{store}/access/{key...}`); a spike decides whether the key travels in the path or a query parameter | Keys contain slashes, OpenAPI has no multi-segment path parameter, and generated clients send `%2F`, which many proxies reject or decode |
| 3 | The access and sensitivity model is built **before** presigned transfers | A presigned PUT must sign the access and classification headers, so the model has to exist first |
| 4 | Signing key ring, TTL-only service-signed download URLs, opaque generated keys, public write-only intake tokens, and attested redacted derivative linking ship in **v0.1** | Without signed download URLs, opaque keys, and intake tokens in v0.1, PII does not work out of the box on Day 1 when `presign_direct: false` is set |
| 5 | Real-provider test runs start in Phase 0 (manual, weekly); three real providers gate v0.1; nightly runs on six providers start in v0.4 (doc: v1.0) | The doc's own caveat says the access design is untested on real providers, and Garage lacks versioning and tagging, so CI backends cannot prove it |
| 6 | Code starts under `internal/`, not `pkg/` | Everything exported from `pkg/` becomes a SemVer promise at v1.0. Promote packages when the second driver exists |
| 7 | Public releases between the doc's three lines (v0.2–v0.4, two v0.5 betas, v0.6–v0.9) | Smaller steps and earlier feedback |
| 8 | Launch ladder: v0.1 is a developer preview with a soft launch; the main launch is v0.5; v1.0 is the stability announcement | v0.1 needs provider-quirk reports more than attention; the SDK and browser story arrive at v0.5 |
| 9 | One rule for state in `index: none` (table below) | The doc lists features that need durable state without saying what happens in stateless mode |
| 10 | **Service-side streaming envelope encryption (`RMBE`) + external KMS + native Go FIPS 140-3 (`GOFIPS140`)** move from *After v1.0* into **v0.2** | Required for HITECH Breach Notification Safe Harbor (45 CFR § 164.402), cryptographic erasure, and consistent encryption across heterogeneous storage backends — and works statelessly because the wrapped DEK lives in the object's binary header |
| 11 | **Fail-closed Compliance Profiles** (`standard`, `pii-strict`, `gdpr`, `hipaa`, `soc2`, `pci`), tamper-evident hash-chained audit logs, break-glass access, and a Shared Responsibility Pack land in **v0.7** | Replaces "controls only" with verifiable **HIPAA-Ready Technical Safeguards (45 CFR § 164.312)** while staying legally honest that organizational policies and cloud BAAs belong to the operator |

**State rule (confirmed in Phase 0).** With `index: none` the service keeps nothing durable:

| Feature | Stateless mode | With SQLite or Postgres |
| --- | --- | --- |
| Async jobs, prefix operations, copy or flip over 5 GB | `501 requires_index` | Durable job runner |
| Webhooks & break-glass alerts | In memory, best effort, lost on restart | Outbox, at-least-once |
| `Idempotency-Key` | In memory, per replica, best effort | Durable |
| Share `max_downloads`, intake `max_uses`, quotas, visibility filters | `400 requires_index` | Enforced (atomic nonce/counter) |
| Redacted derivative cascading erasure | Bounded metadata link list on source object | `object_derivatives` relational index |
| Audit | Keyed-HMAC zero-PII structured JSON log lines (stdout / external sink) | Hash-chained tamper-evident table, `audit verify`, and 6-year WORM/SIEM export |
| `compliance.profile: hipaa` | Refused at startup unless a synchronous fail-closed external WORM/SIEM audit sink is explicitly configured | Supported (Postgres with TLS recommended for production) |
| Orphaned multipart uploads | Sweeper over `ListMultipartUploads` by age | Same |
| Rate limit, negative cache | In memory, per replica, size-bounded | Same |

**Items the doc leaves unassigned (and new PII/compliance items), now placed:**

| Item | Lands in |
| --- | --- |
| Built-in zero-config namespaces (`public/`, `private/`, `pii/`, `phi/`), keyed-HMAC key redaction in logs, opaque generated keys, filename scrubbing, public write-only intake tokens, attested redacted derivative registration, `rumbu audit-public`, bucket CORS guides | v0.1 |
| Streaming `RMBE` AEAD envelope encryption, external KMS wrappers (local/env, AWS KMS, Vault Transit), cryptographic erasure, Go native `GOFIPS140` `-fips` image, redirect mode on the public route | v0.2 |
| `object_derivatives` & `intake_nonces` schema, audit table readiness | v0.3 |
| MFA claim checks (`amr`/`acr`), mTLS service auth, bucket CORS helper command, Coolify and Dokploy templates | v0.5 |
| GCP KMS and Azure Key Vault wrappers (alongside Azure Blob & local-disk drivers) | v0.6 |
| Fail-closed compliance profiles (`pii-strict`, `gdpr`, `hipaa`, `soc2`, `pci`), `rumbu compliance check`, tamper-evident hash-chained audit + `rumbu audit verify` + 6-year WORM export, break-glass emergency access, purpose-of-use, BAA provider preset validation, DSAR export, Erasure Certificates, retention auto-expiry sweeper, pure-Go EXIF/metadata sanitizer, CDN purge webhook, provider-encryption startup check, Shared Responsibility Pack | v0.7 |
| Quarantine prefix, external-scanner hook (ClamAV + pluggable PII/PHI scanner & redactor processor), HIPAA-hardened Helm & Terraform overlays, Python and Go SDKs, Laravel and Django guides, Unraid template | v0.9 |
| Import-from-URL, zip extraction (and zip-bomb limits), built-in clinical NLP / OCR redaction | After v1.0 |

## Timeline at a glance

| Release | Focus | Weeks | Proves |
| --- | --- | --- | --- |
| Phase 0 | Bootstrap, decisions (incl. ADRs 0001–0004), spikes (S1–S7) | 2 | The access and streaming-encryption designs survive real providers |
| `0.1.0-alpha.1` | Walking skeleton | 1.5 | `docker run` works and the pipeline ships |
| `0.1.0-alpha.2` | Object operations | 2 | The capability model holds on two backends |
| `0.1.0-alpha.3` | Access, PII & visibility | 3 | Private/public/PII/PHI cannot leak, with zero config and no state |
| `0.1.0-beta.1` | Direct transfers, signed URLs & intake | 3 | Visibility cannot be forged; browsers upload & download PII end-to-end |
| **`v0.1.0`** | Hardening, docs, soft launch | 2.5 | A stranger can run private, public, and PII flows safely on Day 1 |
| **`v0.2.0`** | Envelope encryption (`RMBE`), KMS, FIPS 140-3, redirect mode | 3.5 | HITECH Safe Harbor encryption & `Range` reads hold across providers with flat memory |
| `v0.3.0` | Index and job table | 4.5 | State is optional and rebuildable (incl. derivatives & intake nonces) |
| `v0.4.0` | Webhooks, prefix jobs, large objects | 3.5 | Long work and events survive crashes |
| `0.5.0-beta.1` | OIDC/JWT + MFA, mTLS, rate limits, tracing, zip | 4.5 | Fits enterprise & healthcare identity setups |
| `0.5.0-beta.2` | tus resumable uploads | 2.5 | Large uploads resume (including encrypted/PII prefixes) |
| **`v0.5.0`** | TypeScript SDK, Uppy signing, main launch | 2.5 | Front-end developers can adopt public, private, and intake PII flows |
| `v0.6.0` | Local-disk & Azure Blob drivers, GCP/Azure KMS | 4 | The backend and KMS interfaces are not AWS-shaped |
| **`v0.7.0`** | Compliance engine (HIPAA/GDPR/SOC 2/PCI), audit, tenancy | 6 | Fail-closed compliance profiles, tamper-evident audit, and erasure hold |
| `v0.8.0` | Dynamic stores, bucket-event ingestion | 3.5 | Non-rebuildable state is handled safely with KMS-wrapped credentials |
| `v0.9.0` | ClamAV, PII/redactor hook, imgproxy, hardened Helm/Terraform, SDKs | 3.5 | Feature freeze |
| **`v1.0.0`** | Release candidates and soak | 3 | Stable contract |

## Phase 0: bootstrap, decisions, spikes (no release)

**Bootstrap**
- You confirm the name and check availability: GitHub organisation, container registry, Docker Hub, domain, npm name and scope, PyPI, same-named software, trademarks. (The reviewers did not run these, to keep the name private.)
- Repository: `git init`, Go module (targeting Go 1.24+ for native `GOFIPS140` support), `LICENSE` (Apache-2.0), `NOTICE`, `CONTRIBUTING` (DCO, Conventional Commits), `CODE_OF_CONDUCT`, `SECURITY.md` with private reporting, short `GOVERNANCE`, `CODEOWNERS`. You sign off agent-authored commits.
- CI skeleton: lint, unit tests with the race detector, vulnerability scan, standard + `-fips` image build checks, Garage and SeaweedFS containers pinned by digest. Actions pinned to commit hashes, read-only default token, no `pull_request_target`, so fork PRs need no secrets.
- Accounts: AWS (incl. AWS KMS), R2, B2 and GCS for the weekly manual run.

**Decisions to record** (short records in `docs/decisions/`; each one blocks code that depends on it)

| Decision | What must be settled |
| --- | --- |
| URL shape | Path or query for the key; encoded-slash policy; a bad path returns 400, never a redirect |
| Key grammar | Validate without rewriting, so existing bucket keys (non-NFC names, `//`, folder markers) stay addressable; a reserved internal prefix for tus sidecars and quarantine |
| Metadata format ([ADR 0001](decisions/0001-visibility-classification-and-namespaces.md)) | Logical names (`rumbu-visibility`, `rumbu-classification`, `rumbu-role`, `rumbu-enc`, `rumbu-object-id`, `rumbu-source-ref`) plus per-driver encoding (Azure names cannot contain hyphens); closed value set; missing ALWAYS fails closed (`private`) |
| Rule & namespace semantics ([ADR 0001](decisions/0001-visibility-classification-and-namespaces.md)) | Write defaults vs. hard ceilings (`public/**` is a write default only, never overrides unstamped read fail-closed); built-in zero-config zones (`public/`, `private/`, `pii/`, `phi/`); overlap precedence; one-way classification ratchet carried on copy and move (`standard → pii → phi`, never downgrade); separate scopes for access changes and redacted publication |
| Envelope encryption & FIPS ([ADR 0002](decisions/0002-envelope-encryption-and-key-management.md)) | `RMBE` v1 binary prefix header layout; 64 KiB AES-256-GCM chunked framing; `Range` translation; KMS Encryption Context / AAD binding (`store_id + key_hmac + classification`); cryptographic erasure; pinned `GOFIPS140` version contract |
| Intake & redacted derivatives ([ADR 0003](decisions/0003-intake-and-redacted-derivatives.md)) | Signed intake token claims; opaque UUIDv7 key generation; filename scrubbing; `object:publish_redacted` & `phi:deidentify` scopes; HIPAA § 164.514(b) attestation fields; one-way hashed source reference; cascading erasure |
| Compliance profiles & audit ([ADR 0004](decisions/0004-compliance-profiles-and-audit-integrity.md)) | Fail-closed startup matrix for `standard`, `pii-strict`, `gdpr`, `hipaa`, `soc2`, `pci`; zero-PII keyed-HMAC hash-chained audit record schema; break-glass & purpose-of-use headers; BAA provider checks |
| Overwrite and copy | Whether PUT over an existing key resets or inherits flags (never downgrades classification); copy-to-self resends content headers; old versions on versioned buckets; last-writer-wins where conditional copy is missing; encrypted move re-encrypts/re-wraps |
| Tokens | Signed upload, download, and intake token contents; key ring, key version revocation, and rotation |
| Streaming | Unknown-length bodies go through multipart with bounded part buffers; form fields precede file parts |
| Listing | Cursor format; sorted-mode cap; how folders sort; `q` without an index |
| Config | Env names for store names with underscores; `${VAR}` expansion; unknown keys refuse startup; hashed API key format |
| Health | `/health` never calls backends; `/ready` reports degraded backends and KMS/audit-sink health |
| Capabilities | Presets are the declared truth (including BAA eligibility metadata); an explicit `rumbu probe` command, no write probes at startup |
| State rule, error catalogue | As tabled above; stable `code` strings |

**Contract:** hand-written OpenAPI 3.1 for the whole v0.1 surface (including signed download URLs, intake tokens, and redacted derivatives), reviewed before any handler exists, and fed through every downstream tool in CI.

**Spikes** (throwaway code on Garage, SeaweedFS, AWS, R2, B2, GCS; results go into the decisions and become compat tests)

| # | Question | If it fails |
| --- | --- | --- |
| S1 | Do signed access and classification headers round-trip on presigned PUT, and is every tampering case rejected? | Presigned PUT lands in a quarantine prefix and the service sets metadata at complete |
| S2 | What do 304, 412, 416 and 206 expose on the public route for private versus missing objects? | HEAD then GET with a short cache; document the revocation lag |
| S3 | Does copy-to-self with replaced metadata keep content headers and honour the ETag condition? | Per-provider flag; visibility is write-once there |
| S4 | Does every valid key round-trip as `/` and `%2F` through the router and a generated TypeScript client? | Key moves to a query parameter |
| S5 | Is memory bounded for unknown-length bodies under `when_required` checksums? | Require `Content-Length` on raw PUT; cap form uploads |
| S6 | Are list cursors correct with delimiters across 25,000 nested keys? | Cursor wraps the provider token and is store-specific |
| S7 | Does streaming `RMBE` 64 KiB chunked AES-256-GCM encryption + byte-range `Range` decryption stay under 128 MiB RAM on 1 GiB files and round-trip `rumbu-enc` metadata cleanly across S3, R2, B2, GCS, Garage, and SeaweedFS? | Fall back to buffered part encryption on non-Range routes or disable `Range` on encrypted objects for broken providers |

**Exit gate:** decisions recorded (including ADRs 0001–0004); S1–S4 and S7 pass or the design is changed and recorded; CI green; spec lints; threat model v1 written (assets, trust boundaries, public route, intake dropbox, redacted derivatives, envelope encryption boundary).

## v0.1: phases 1 to 5

| Phase | Scope | Exit gate |
| --- | --- | --- |
| **1. Walking skeleton** (`alpha.1`) | One-store env config; backend interface, S3 driver and an in-memory fake; one fuzzed `Key` constructor; API keys with scopes and prefix limits; proxy PUT, GET (Range, conditional), HEAD, DELETE; problem responses; `/health`, `/ready`, `/version`, `/metrics`; JSON logs; graceful shutdown; `healthcheck` subcommand; release pipeline | The quickstart `docker run` passes in CI against Garage; 1 GiB proxied under a 128 MiB memory limit; multi-arch non-root image at or under 30 MB |
| **2. Object operations** (`alpha.2`) | YAML multi-store; provider presets (incl. BAA metadata), capability flags, `501 capability_not_supported`; checksum defaults; list with delimiter, cursor and folder-level sort; same-store copy and move; batch delete by keys; metadata PATCH; form upload; per-route timeouts and body limits | Compat suite green on both CI backends; first weekly real-provider run recorded |
| **3. Access, PII & visibility** (`alpha.3`) | 2D `visibility × classification` rule engine; built-in zero-config namespaces (`public/`, `private/`, `pii/`, `phi/`, configurable `standard\|strict\|none`); fail-closed unstamped reads; metadata stamped on proxy writes; one-way classification ratchet (no downgrade on PATCH/copy/move); `PATCH access` up to 5 GB; public route with one backend call, identical 404, rate limit, bounded negative cache, safe-serving headers; `?include=access`; opaque UUIDv7 key generation; filename scrubbing; keyed-HMAC key redaction in logs/errors/metrics; attested redacted derivative registration (`object:publish_redacted` scope, one-way `rumbu-source-ref`, cascading metadata-linked delete); `rumbu audit-public`; audit as zero-PII log lines | On AWS, R2 and B2, no non-public, unstamped, `pii`, or `phi` object is ever served publicly, including conditional and Range requests; missing and private return byte-identical 404s; deleting a PII source cascades to linked derivatives; canary PII key/filename never appears plaintext in logs or error bodies |
| **4. Direct transfers, signed URLs & intake** (`beta.1`) | Signing key ring with key-version revocation; signed upload tokens; presigned GET and PUT with access & classification headers signed in; presigned multipart with validating complete step that emits `object.created`; TTL-only service-signed download URLs (`POST .../signed-urls`, `GET /v1/s/{token}`) capped by classification TTL (`5m` PII / `2m` PHI) with `Cache-Control: no-store, private` and read audit logs; public write-only intake tokens (`POST .../intake-tokens`, `POST /v1/intake/upload`) forcing `private` + `pii`/`phi` + opaque keys + MIME sniffing + receipt-only response; size and type limits, checksums; orphan sweeper; `presign_direct: false` enforced on PII/PHI | A tampered presigned PUT cannot change visibility or downgrade classification on each real provider; rotating the signing key version kills old download & intake links immediately; a browser uploads via intake token and downloads a PII file via signed URL with zero provider-presigned URLs; a 6 GB multipart upload finalises; a disconnect leaves no orphaned parts |
| **5. Hardening and release** (`rc.1`, `v0.1.0`) | Spec frozen for 0.1; security blockers closed with tests; docs site (quickstart, private/public/PII mental model, intake dropbox & redacted derivative guides, clear "PII-ready controls; HIPAA compliance lands in v0.2+v0.7" notice); published compatibility matrix; signed provenance and SBOM; soft launch | Every spec operation exercised and no unspecced route; key, token, and rule fuzzers clean for 14 nightly runs; canary PII & API secrets never reach logs or error bodies; a fresh machine reaches a working public + private + PII intake/download flow in five minutes from the docs alone |

**v0.1 security blockers:** one `Key` type required by the backend interface; visibility, classification, and config all fail closed; unstamped objects never served publicly even under `public/**`; signed visibility/classification verified per real provider; download XSS (attachment by default, `nosniff`, sandboxing CSP, never inline HTML or SVG); intake route returns zero read capability; proof that no request can influence an outbound URL; secrets & PII keyed-HMAC redaction; body, header and fan-out limits.

**Not before v0.1:** Show HN or Product Hunt, published SDKs, comparison tables (the doc says the Uppy and rclone claims are unverified), Helm or Terraform, paid audits, claims of HIPAA compliance (until `v0.7` ships and passes its compliance gates), claims about providers never run.

## v0.2 to v0.5

| Release | Scope | Exit gate |
| --- | --- | --- |
| **`v0.2.0` Encryption & FIPS** | `RMBE` v1 chunked streaming AES-256-GCM envelope encryption (64 KiB chunks, AAD + KMS Encryption Context binding `store_id + key_hmac + classification`, `Range` decryption); KMS interface with local/env KEK (dev), AWS KMS, and HashiCorp Vault Transit wrappers; KEK rotation/re-wrap command; cryptographic erasure (DEK destruction + provider delete); native Go FIPS 140-3 (`GOFIPS140`) `-fips` multi-arch distroless image + `crypto/fips140.Enabled()` startup check; redirect mode on the public route (hard-blocked on encrypted/PII/PHI objects) | 1 GiB encrypted upload & random-offset `Range` download stays under 128 MiB RAM; flipping 1 ciphertext bit or swapping ciphertext between two keys fails authentication; raw bucket download reveals zero plaintext; `-fips` image starts with `fips140=on` verified in CI |
| **`v0.3.0` Index** | Database layer with forward-only embedded migrations (pure-Go SQLite, Postgres); leased-row job table; index write-through; `object_derivatives` relation table and atomic `intake_nonces` table (`max_uses: 1`); durable audit table foundation; reconcile and `reindex` as resumable jobs; index-mode listing (sort, filter, search, folder sizes); `max_downloads` | Drop the database, reindex, get identical listings; out-of-band writes appear after reconcile; `max_uses: 1` intake token rejects concurrent replay; compat suite passes in all three index modes; upgrade test from the previous release |
| **`v0.4.0` Jobs and events** | SSRF-safe dialer; outbox and signed webhooks (operator-configured URLs only; carries `object.intake_received` and security alerts); prefix copy, move, delete; copy, encrypted re-wrap, and visibility flips over 5 GB; durable `Idempotency-Key`; backup guidance, because the database stops being a pure cache; nightly six-provider matrix switched on | SSRF suite green, one test class per Gotenberg 2026 advisory (mixed-case scheme, redirect re-check, IPv6 transition ranges, DNS rebinding, deny-list bypass, header-supplied webhook URL, pattern ReDoS); a job survives `kill -9` and resumes; webhooks are at-least-once under receiver failure |
| **`0.5.0-beta.1`** | Threat-model pass first; OIDC/JWT with unique `sub` mapped to policies; optional mandatory MFA claim enforcement (`amr`/`acr`) and strict JWT `exp` window caps; mTLS client certificate authentication for service-to-service callers; rate limiting; OpenTelemetry tracing (zero-PII span attributes); streaming zip | Tokens from a real identity provider enforce prefix limits and MFA claims in CI; a 10,000-object zip streams with flat memory; zero PII keys appear in OTel spans |
| **`0.5.0-beta.2`** | tusd spike, then embed: sidecars under the reserved prefix, service overwrites client-supplied access/classification metadata, streams through `RMBE` envelope encryption when required by prefix, writable temp volume, single replica or sticky sessions | An interrupted encrypted PII upload resumes end to end; a client cannot inject access or downgrade classification metadata |
| **`v0.5.0`** | Uppy 6 signing spike (its `signRequest` mode can bypass the finalise step); TypeScript SDK on npm (first-class helpers for public, private, signed URLs, intake dropbox, and redacted derivatives); Uppy-compatible signing; bucket CORS helper; Next.js guide and example; Wasabi, Spaces and GCS guides; Coolify and Dokploy templates; main launch | Example app uploads through Uppy (and intake dropbox) to R2 in CI; 30 nights of published matrix history |

## v0.6 to v1.0

| Release | Scope | Exit gate |
| --- | --- | --- |
| **`v0.6.0` Drivers & Cloud KMS** | Local-disk and Azure Blob drivers; GCP Cloud KMS and Azure Key Vault wrappers on the v0.2 KMS seam; backend interface audited for S3 assumptions; stable packages promoted out of `internal/` | Full compat suite (including `RMBE` encryption and `Range` decryption) passes on local disk, the Azure emulator, and a real Azure account; GCP KMS & Azure KV integration tests green |
| **`v0.7.0` Compliance & Tenancy** | Fail-closed `compliance.profile` engine (`standard`, `pii-strict`, `gdpr`, `hipaa`, `soc2`, `pci`); `rumbu compliance check` & `rumbu compliance report` (machine-readable data-flow/control manifest for 2025 HIPAA NPRM readiness); store-level public-route hard isolation for regulated stores; TLS 1.3 + plaintext endpoint startup refusal; BAA-aware provider preset checks; tamper-evident hash-chained durable audit log (`prev_hash` + Ed25519 checkpoints + `rumbu audit verify` + 6-year S3 Object Lock WORM / SIEM export + fail-closed audit mode); break-glass emergency access (`break_glass` scope, mandatory justification, immediate alert); `X-Rumbu-Purpose-Of-Use` tracking; `phi:deidentify` attested derivative guardrails (§ 164.514(b)); tenant prefixes & quotas; GDPR DSAR subject export; version-aware physical + cryptographic erasure with cascading derivative purge, CDN purge webhook, and signed **Erasure Certificate**; retention TTL auto-expiry sweeper; cross-region PII/PHI residency checks; pure-Go EXIF/GPS/IPTC/XMP metadata stripper for image derivatives; provider-encryption startup check; **Compliance & Shared Responsibility Attestation Pack** (HIPAA, GDPR, SOC 2, ISO 27001, PCI-DSS) | `hipaa` profile refuses startup on any misconfiguration (plaintext URL, missing KMS/RMBE, public route on PHI store, non-BAA provider without acknowledgement, missing MFA/unique-sub or audit sink, non-FIPS binary when `require_fips: true`); tampering 1 byte in audit log fails `rumbu audit verify`; no route crosses a tenant boundary under property tests; erasure on a versioned bucket leaves zero readable versions or derivatives and emits a valid Erasure Certificate; cross-region PII/PHI copy is blocked; break-glass triggers immediate alert |
| **`v0.8.0` Dynamic config** | Threat-model pass first (endpoints become API-supplied); dynamic stores through an admin API reusing v0.2 KMS envelope encryption for credentials (restricted/audit-logged under `hipaa`); bucket-event ingestion modules | A database dump holds no plaintext credentials; key rotation tested; API-supplied endpoints pass the SSRF suite |
| **`v0.9.0` Processing and deployment** | ClamAV module with quarantine flow; pluggable external PII/PHI content scanner & redactor processor hook (e.g. Presidio / custom DICOM/PDF redactor writing back attested derivatives); imgproxy signed URLs (hard-blocked on raw `pii`/`phi`, allowed on `standard` and attested redacted derivatives); Helm chart + **HIPAA-hardened Helm/Terraform overlays** (VPC-only, TLS 1.3, AWS KMS, S3 Object Lock WORM audit bucket, `-fips` image); generated Python and Go SDKs; Laravel and Django guides; Unraid template; feature freeze | Helm install smoke test passes in CI; the EICAR test file is quarantined; mock PII scanner hook blocks unredacted PII written to `public/**` and routes redacted output through the derivative API |
| **`v1.0.0`** | `rc.1` freezes the API; at least two release candidates; versioned docs; deprecation policy; full security & compliance control review; stability announcement | Final candidate soaks 14 days with no blocker; 14 consecutive green nights; upgrade tests from v0.5 for config, index, `RMBE` headers, and metadata; no breaking spec change from `rc.1` |

**Stable surface at v1.0:** HTTP paths, fields and `code` strings; config and env names (including `compliance.profile` names); metadata names and values; `RMBE` v1 envelope format; audit record and Erasure Certificate schemas; event payloads; signed-token formats; CLI exit codes. After v1.0 changes are additive, with deprecation headers and removal no sooner than the next major.

## Tracks that run through every phase

- **Compat suite (`test/compat`):** two layers, backend-level and black-box HTTP against the built image. Each case carries a capability ID and reports pass, fail or unsupported-as-declared into one JSON file per target. A small command merges the files into the published matrix, with history kept and failures shown.
- **Tests:** fuzzing on keys, rule matching, Range parsing, `RMBE` header parsing, and token parsing (short on PRs, ten minutes nightly); every integration test validated against the OpenAPI spec, with a two-way drift check; an end-to-end test that runs the published quickstart (including public, private, and PII intake/download flows).
- **Real providers:** secrets live in a main-only GitHub Environment; AWS uses OIDC with no static key (plus scoped KMS test key); unique prefix per run with a one-day lifecycle rule.
- **Release:** goreleaser builds binaries, changelog, standard multi-arch distroless image, and `-fips` multi-arch distroless image (`GOFIPS140`); provenance and SBOM as GitHub attestations; Docker tags `X`, `X.Y`, `X.Y.Z` (and `-fips` variants); a hand-written upgrade note per minor. Pre-1.0 docs pin `0.1`-style tags, because `0` will cross breaking minors.
- **Docs:** every release ships its docs. v0.1 ships the quickstart, generated API and config reference, the 2D visibility/PII model, intake & redacted derivative guides, and guides for Garage, SeaweedFS, AWS, R2 and B2. v0.2 adds encryption/KMS/FIPS ops guides. v0.7 ships the full HIPAA/GDPR/SOC 2/PCI-DSS Shared Responsibility & Attestation Pack.
- **Module seams:** each gets a second implementation that proves it: KMS providers (v0.2), event sinks (v0.4), auth providers (`0.5.0-beta.1`), drivers (v0.6), processors — AV + PII/redactor (v0.9).

**Technology calls (the doc left these open):** Go 1.24+ (for native `GOFIPS140`); chi v5 on `net/http` (the standard mux redirects repeated slashes before a handler can answer); koanf v2; hand-written spec and handlers validated with libopenapi-validator; `modernc.org/sqlite`; goose v3; own leased-row job table shared with the outbox; `golang.org/x/time/rate` with a size-bounded LRU; CBOR (`fxamacker/cbor`) for compact deterministic `RMBE` headers; stdlib `crypto/aes`, `crypto/cipher`, `crypto/hkdf`, `crypto/hmac`, `crypto/sha256`, `crypto/ed25519` (all routed through Go's FIPS 140-3 module in `-fips` builds). Tool versions get re-checked in Phase 0.

## Risks

| Risk | Mitigation |
| --- | --- |
| Access or classification metadata fails on some provider (S1–S3) | Spikes run before the design is committed; capability flags; quarantine-and-stamp fallback |
| `RMBE` chunked AEAD + `Range` translation hits edge cases or blows memory budget (S7) | Spike S7 validates 1 GiB streaming + Range math in Phase 0; fixed 64 KiB frames keep per-stream buffers tiny |
| External KMS latency or outage stalls PHI reads/writes | Bounded short-TTL in-memory DEK cache with explicit memory zeroization (configurable `0s` / disabled under strict HIPAA mode); `/ready` surfaces KMS health separately |
| Zero-config `public/**` confuses operators attaching existing buckets | Strict separation of Write Defaults vs. Read Authorization: unstamped objects ALWAYS return 404 on the public route; `default_namespaces: none` option documented prominently |
| HIPAA scope creep or misleading compliance claims | Strict Shared Responsibility boundary documented from Day 1; Rumbu enforces technical safeguards only (no legal certification claims, no built-in clinical NLP redaction) |
| Index release overruns (dual writes, two SQL dialects, reconcile cost, replica leadership) | Index is always rebuildable; rebuild-and-compare test; SQLite means one replica, Postgres reconcile takes a leader lock |
| tusd does not fit (sidecar objects, key placement, metadata injection, encryption, locking) | One-day spike before `0.5.0-beta.2`; fallback is single-replica tus or a documented sidecar |
| Real-provider quirks stretch phases 3 and 4 | Weekly real runs from Phase 2, so the tail shows early |
| v1.0 breadth is large for one person | **Cut-line:** GCP KMS & Azure KV can ship in `v0.6` (after local + AWS KMS + Vault Transit in `v0.2`); SOC 2 & PCI-DSS profile overlays and pure-Go EXIF stripping can trail HIPAA + GDPR; Terraform module, Unraid template, Python and Go SDKs, and imgproxy URLs can follow v1.0 |
| Lost updates across replicas on metadata and access changes | Conditional copy where the provider has it; documented last-writer-wins elsewhere |

**Unverified, to check in Phase 0:** SeaweedFS versioning and conditional-header support; whether any provider rejects unsigned metadata headers; whether Uppy 6 kept Companion's S3 routes; the router's raw-path matching; latest CMVP-validated `GOFIPS140` frozen module tag at Phase 0 start.

## Prerequisites and costs

| Item | Needed by | Monthly (approximate) |
| --- | --- | --- |
| GitHub organisation, registry namespace, docs domain | Phase 0 | Domain only, about $1–4 |
| AWS S3 + AWS KMS (1 test CMK), Cloudflare R2, Backblaze B2, GCS accounts | Phase 0 | ~$1 for AWS KMS key + cents for test storage; free tiers cover R2 and B2 |
| Wasabi, DigitalOcean Spaces | v0.4 | About $8 and $5 flat |
| Azure (+ Azure Key Vault) & GCP KMS | v0.6 | Cents |

About $2–6 a month until v0.4 and $16–22 at the full matrix.

## Verification

- A phase is done only when its exit gate passes in CI, not by inspection.
- Coverage of this plan was checked against the original doc and the PII/HIPAA architecture specs: every row of the original roadmap, API surface, security checklist, and compliance control matrix is assigned to a release.
- Each phase gets its own detailed implementation plan when it starts.

## Status

- Initial roadmap approved on 2026-11-28; expanded with out-of-the-box PII, private/public behaviour, envelope encryption, and HIPAA/multi-framework compliance scoping on 2026-12-07. Nothing is built yet.
- Phase 0 starts only on the owner's go-ahead.
