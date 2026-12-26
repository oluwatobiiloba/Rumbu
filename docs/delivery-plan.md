# RumbuFS: end-to-end delivery plan, empty folder to v1.0

## Context

- **Source:** the doc [File service build plan: a Gotenberg for file management](https://claude.ai/artifact/HAfvvAiHpGwbEccKnfPoEA). It says what to build and names three release lines (v0.1, v0.5, v1.0). It does not give the order of work, the gates, or the release mechanics.
- **This plan:** every phase from an empty folder to a released v1.0. "Full version" means the doc's v1.0 column, plus PII protection that works with no setup and HIPAA-readiness documentation; the doc's out-of-scope list is unchanged. Planning only: nothing is built until you start Phase 0.
- **Companion documents:**
  - [Architecture overview](architecture/overview.md): components, packages, request flows, deployment, and the performance and safety design.
  - [PII and visibility](architecture/pii-and-visibility.md): how classes, visibility and the public route behave with and without rules.
  - [Compliance and HIPAA readiness](architecture/compliance-and-hipaa.md): what RumbuFS does for HIPAA, GDPR, NDPA and SOC 2, and what the operator owns.
  - Decision records [0001](decisions/0001-classification-defaults-and-public-pii.md), [0002](decisions/0002-envelope-encryption-and-key-management.md) (deferred), [0003](decisions/0003-write-only-intake-and-redacted-copies.md), [0004](decisions/0004-compliance-readiness-and-audit-integrity.md), [0005](decisions/0005-implementation-language.md) (Go, not Rust).
- **Shaped by your answers:**
  - Open-source launch first with no app waiting, so every release is public and docs ship with the code.
  - Solo and full-time, so phases run one after another.
  - Private objects get PII-grade handling by default, and PII may be public under hardened rules (2026-12-07).
  - HIPAA and other frameworks are covered by readiness docs, not enforced profiles (2026-12-07).
- **Size:** about 50 focused weeks, roughly 11.5 months, give or take 30%.
  - That is 14.5 weeks to v0.1, 17 more to v0.5, and 18.5 more to v1.0.
  - The PII and compliance changes of 2026-12-07 added about 3 weeks to the 47-week baseline.
  - The doc's 6–8 weeks for v0.1 predates access control moving into it.
  - These are judgement, not sourced figures.
- **How it was checked:** two independent design reviews (build order and gaps; release, test and security gates) ran against the doc. Their findings are folded in below. A same-day compliance-engine proposal was reviewed and partly adopted; see [the archive note](archive/2026-12-07-compliance-engine-proposal/README.md).

## Changes to the doc (my calls; veto any)

| # | Change | Why |
| --- | --- | --- |
| 1 | Name is **RumbuFS**: `RUMBUFS_` env prefix, `rumbufs` binary | First Rumbu, from the folder name; renamed on 2026-12-25 because another product has that name ([ADR 0006](decisions/0006-project-name.md)). It must be final before v0.1, because the env prefix and on-object metadata names are permanent formats |
| 2 | Sub-resource goes before the key (`/v1/stores/{store}/access/{key...}`); a spike decides whether the key travels in the path or a query parameter | Keys contain slashes, OpenAPI has no multi-segment path parameter, and generated clients send `%2F`, which many proxies reject or decode |
| 3 | The access model is built **before** presigned transfers | A presigned PUT must sign the access headers, so the model has to exist first |
| 4 | A signing key ring is built in v0.1, and TTL-only service-signed download URLs ship in **v0.1** (`beta.1`), not v0.5 | Stateless multipart needs a signed upload token anyway. With private-means-PII on by default (row 10) there are no provider-presigned GETs for private files, so without signed URLs a browser cannot fetch any private file |
| 5 | Real-provider test runs start in Phase 0 (manual, weekly); three real providers gate v0.1; nightly runs on six providers start in v0.4 (doc: v1.0) | The doc's own caveat says the access design is untested on real providers, and Garage lacks versioning and tagging, so CI backends cannot prove it |
| 6 | Code starts under `internal/`, not `pkg/` | Everything exported from `pkg/` becomes a SemVer promise at v1.0. Promote packages when the second driver exists |
| 7 | Public releases between the doc's three lines (v0.2–v0.4, two v0.5 betas, v0.6–v0.9) | Smaller steps and earlier feedback |
| 8 | Launch ladder: v0.1 is a developer preview with a soft launch; the main launch is v0.5; v1.0 is the stability announcement | v0.1 needs provider-quirk reports more than attention; the SDK and browser story arrive at v0.5 |
| 9 | One rule for state in `index: none` (table below) | The doc lists features that need durable state without saying what happens in stateless mode |
| 10 | **Class follows visibility by default.** Store setting `default_classification: auto` treats private objects as `pii` and public ones as `none`. The derived class is computed on each request, never stamped; only explicit classes are written, carried on copy and move, and only ever raised ([ADR 0001](decisions/0001-classification-defaults-and-public-pii.md)) | PII protection works on a fresh install with no rules. Stamping `pii` on every private upload would break "upload private, then publish" |
| 11 | **Public `pii` is allowed under an opaque generated key**, with hardened serving (`noindex`, `no-store` by default, inline only for raster images, every read audited). Any other key returns `409 public_pii_needs_opaque_key`. `sensitive` is never public | The doc's blanket 409 blocks ordinary cases such as avatars |
| 12 | Opaque generated keys move from v0.7 to `0.1.0-alpha.3` | Public PII depends on them |
| 13 | The signed upload token gains a **write-only intake mode** in `0.1.0-beta.1`: forced `private`, opaque key, receipt-only response ([ADR 0003](decisions/0003-write-only-intake-and-redacted-copies.md)) | Public forms (KYC, patient onboarding) can upload into private PII storage without gaining read access. One token type, not two |
| 14 | **Compliance readiness ships as docs:** shared-responsibility page, control mapping (HIPAA §164.312, GDPR and NDPA, SOC 2 CC6 and CC7), HIPAA-ready deployment guide. Wording is "HIPAA-ready", never "compliant" or "certified". No enforced compliance profiles ([ADR 0004](decisions/0004-compliance-readiness-and-audit-integrity.md)) | No software can be HIPAA certified; the operator owns compliance and the BAA |
| 15 | Keys in logs are hashed with a keyed HMAC, not plain SHA-256; audit records never hold raw keys or filenames; the v0.7 audit table is hash-chained per replica with signed checkpoints | Predictable keys such as `kyc/<user-id>.pdf` can be reversed from a plain hash by guessing |

**State rule (confirmed in Phase 0).** With `index: none` the service keeps nothing durable:

| Feature | Stateless mode | With SQLite or Postgres |
| --- | --- | --- |
| Async jobs, prefix operations, copy or flip over 5 GB | `501 requires_index` | Durable job runner |
| Webhooks | In memory, best effort, lost on restart | Outbox, at-least-once |
| `Idempotency-Key` | In memory, per replica, best effort | Durable |
| Share `max_downloads`, intake `max_uses`, quotas, visibility filters | `400 requires_index` | Enforced |
| Audit | Structured log lines, keys HMAC-hashed, no raw PII | Queryable table and export; hash-chained from v0.7 |
| Orphaned multipart uploads | Sweeper over `ListMultipartUploads` by age | Same |
| Rate limit, negative cache | In memory, per replica, size-bounded | Same |

**Items the doc leaves unassigned, now placed:**

| Item | Lands in |
| --- | --- |
| Keyed-HMAC key hashing in logs for classified objects; opaque generated keys; bucket CORS guides; compliance docs skeleton | v0.1 |
| Redirect mode on the public route | v0.2 |
| Bucket CORS helper command; Coolify and Dokploy templates | v0.5 |
| CDN purge webhook, provider-encryption startup check, hash-chained audit, full compliance mapping and HIPAA-ready guide | v0.7 |
| Quarantine prefix, external-scanner hook, Python and Go SDKs, Laravel and Django guides, Unraid template | v0.9 |
| Import-from-URL, zip extraction (and zip-bomb limits), service-side envelope encryption ([ADR 0002](decisions/0002-envelope-encryption-and-key-management.md)), FIPS 140-3 image, redacted public copies linked to private originals ([ADR 0003](decisions/0003-write-only-intake-and-redacted-copies.md)), an advisory `rumbufs doctor` configuration check | After v1.0 |

## Timeline at a glance

| Release | Focus | Weeks | Proves |
| --- | --- | --- | --- |
| Phase 0 | Bootstrap, decisions, spikes | 1.5 | The design survives real providers |
| `0.1.0-alpha.1` | Walking skeleton | 1.5 | `docker run` works and the pipeline ships |
| `0.1.0-alpha.2` | Object operations | 2 | The capability model holds on two backends |
| `0.1.0-alpha.3` | Access, privacy and PII defaults | 3.5 | Visibility cannot leak, with no state and no rules |
| `0.1.0-beta.1` | Direct transfers, signed URLs, intake | 4 | Visibility cannot be forged; a browser uploads and downloads private files with zero config |
| **`v0.1.0`** | Hardening, docs, soft launch | 2 | A stranger can run it |
| v0.2 | `audit-public`, redirect mode | 0.5 | Operators can see everything that is public |
| v0.3 | Index and job table | 4 | State is optional and rebuildable |
| v0.4 | Webhooks, prefix jobs, large objects | 3.5 | Long work and events survive crashes |
| `0.5.0-beta.1` | OIDC/JWT, rate limits, tracing, zip | 4 | Fits real auth setups |
| `0.5.0-beta.2` | tus resumable uploads | 2.5 | Large uploads resume |
| **`v0.5.0`** | TypeScript SDK, Uppy signing, main launch | 2.5 | Front-end developers can adopt it |
| v0.6 | Local-disk and Azure drivers | 4 | The backend interface is not S3-shaped |
| v0.7 | Tenancy, quotas, audit chain, erasure, residency, compliance docs | 5 | Compliance controls hold and are documented honestly |
| v0.8 | Dynamic stores, bucket-event ingestion | 3.5 | Non-rebuildable state is handled safely |
| v0.9 | ClamAV, imgproxy URLs, Helm, Terraform, SDKs | 3 | Feature freeze |
| **`v1.0.0`** | Release candidates and soak | 3 | Stable contract |

## Phase 0: bootstrap, decisions, spikes (no release)

**Bootstrap**
- You confirm the name and check availability: GitHub organisation, container registry, Docker Hub, domain, npm name and scope, PyPI, same-named software, trademarks. (The reviewers did not run these, to keep the name private.)
- Repository: `git init`, Go module, `LICENSE` (Apache-2.0), `NOTICE`, `CONTRIBUTING` (DCO, Conventional Commits), `CODE_OF_CONDUCT`, `SECURITY.md` with private reporting, short `GOVERNANCE`, `CODEOWNERS`. You sign off agent-authored commits.
- CI skeleton: lint, unit tests with the race detector, vulnerability scan, image build, Garage and SeaweedFS containers pinned by digest. Actions pinned to commit hashes, read-only default token, no `pull_request_target`, so fork PRs need no secrets.
- Accounts: AWS, R2, B2 and GCS for the weekly manual run.

**Decisions to record** (short records in `docs/decisions/`; each one blocks code that depends on it)

| Decision | What must be settled |
| --- | --- |
| URL shape | Path or query for the key; encoded-slash policy; a bad path returns 400, never a redirect |
| Key grammar | Validate without rewriting, so existing bucket keys (non-NFC names, `//`, folder markers) stay addressable (superseded by [ADR 0008](decisions/0008-key-grammar.md): keys must be NFC and have no dot segments, and non-conforming existing keys become unaddressable; `//` and a leading or trailing `/` are still kept as given); a reserved internal prefix for tus sidecars and quarantine; opaque generated key format |
| Metadata format | Logical names plus a per-driver encoding (Azure names cannot contain hyphens); closed value set; missing visibility means private; missing class means derived ([ADR 0001](decisions/0001-classification-defaults-and-public-pii.md)) |
| Rule semantics | Defaults versus ceilings (the doc's `public/**: visibility: public` is a default, `max_visibility` a ceiling); overlap precedence; explicit classification stamped at write, carried on copy and move and never lowered, so moving `kyc/x` cannot declassify it; a scope for access changes |
| Classification defaults and public PII | `default_classification: auto`; derived versus explicit classes; public `pii` only under opaque keys; hardened public headers; `sensitive` never public ([ADR 0001](decisions/0001-classification-defaults-and-public-pii.md)) |
| Overwrite and copy | Whether PUT over an existing key resets or inherits flags (an explicit class is never lowered); copy-to-self resends content headers; old versions on versioned buckets; last-writer-wins where conditional copy is missing |
| Tokens | Signed upload-token contents, including the write-only intake mode ([ADR 0003](decisions/0003-write-only-intake-and-redacted-copies.md)); download-token contents; key ring, key versions and rotation |
| Audit record | Zero-PII record schema (object ID and keyed-HMAC key, never raw keys or filenames), stable from the v0.1 log lines to the v0.7 table ([ADR 0004](decisions/0004-compliance-readiness-and-audit-integrity.md)) |
| Streaming | Unknown-length bodies go through multipart with bounded part buffers; form fields precede file parts |
| Listing | Cursor format; sorted-mode cap; how folders sort; `q` without an index (superseded by [ADR 0014](decisions/0014-listing.md): an HMAC-signed cursor wrapping the provider token, no global byte-order promise, `sort=name` capped at 10,000) |
| Config | Env names for store names with underscores (superseded by [ADR 0015](decisions/0015-config-health-capabilities.md): the store-name grammar forbids underscores and doubled hyphens); `${VAR}` expansion; unknown keys refuse startup; hashed API key format |
| Health | `/health` never calls backends; `/ready` reports degraded backends |
| Capabilities | Presets are the declared truth; an explicit `rumbufs probe` command, no write probes at startup |
| State rule, error catalogue | As tabled above; stable `code` strings |

**Contract:** hand-written OpenAPI 3.1 for the whole v0.1 surface, reviewed before any handler exists, and fed through every downstream tool in CI.

**Spikes** (throwaway code on Garage, SeaweedFS, AWS, R2, B2, GCS; results go into the decisions and become compat tests)

| # | Question | If it fails |
| --- | --- | --- |
| S1 | Do signed access headers round-trip on presigned PUT, and is every tampering case rejected? | Presigned PUT lands in a quarantine prefix and the service sets metadata at complete |
| S2 | What do 304, 412, 416 and 206 expose on the public route for private versus missing objects? | HEAD then GET with a short cache; document the revocation lag |
| S3 | Does copy-to-self with replaced metadata keep content headers and honour the ETag condition? | Per-provider flag; visibility is write-once there |
| S4 | Does every valid key round-trip as `/` and `%2F` through the router and a generated TypeScript client? | Key moves to a query parameter |
| S5 | Is memory bounded for unknown-length bodies under `when_required` checksums? | Require `Content-Length` on raw PUT; cap form uploads |
| S6 | Are list cursors correct with delimiters across 25,000 nested keys? | Cursor wraps the provider token and is store-specific (superseded by [ADR 0014](decisions/0014-listing.md) for the final shape: signed, bound to store, prefix, delimiter and sort) |

**Exit gate:** decisions recorded; S1–S4 pass or the design is changed and recorded; CI green; spec lints; threat model v1 written (assets, trust boundaries, public route including public PII, write-only intake).

## v0.1: phases 1 to 5

| Phase | Scope | Exit gate |
| --- | --- | --- |
| **1. Walking skeleton** (`alpha.1`) | One-store env config; backend interface, S3 driver and an in-memory fake; one fuzzed `Key` constructor; API keys with scopes and prefix limits; proxy PUT, GET (Range, conditional), HEAD, DELETE; problem responses; `/health`, `/ready`, `/version`, `/metrics`; JSON logs; graceful shutdown; `healthcheck` subcommand; release pipeline | The quickstart `docker run` passes in CI against Garage; 1 GiB proxied under a 128 MiB memory limit (the container limit stays; the part-buffer budget is 64 MiB, superseded by [ADR 0013](decisions/0013-streaming.md)); multi-arch non-root image at or under 30 MB |
| **2. Object operations** (`alpha.2`) | YAML multi-store; provider presets, capability flags, `501 capability_not_supported`; checksum defaults; list with delimiter, cursor and folder-level sort; same-store copy and move; batch delete by keys; metadata PATCH; form upload; per-route timeouts and body limits | Compat suite green on both CI backends; first weekly real-provider run recorded |
| **3. Access, privacy and PII defaults** (`alpha.3`) | Rule engine; `default_classification: auto` (private → `pii`, public → `none`, derived and never stamped); explicit classes stamped, carried on copy and move, never lowered; metadata stamped on proxy writes; `PATCH access` up to 5 GB; public route with one backend call that serves only objects stamped public, identical 404, rate limit, bounded negative cache, safe-serving headers; opaque generated keys; hardened public `pii` (opaque key required, `noindex`, `no-store` by default, `public_cache_ttl` at most 1 hour, inline only for raster images); `sensitive` never public; `?include=access` with `classification` and `classification_source`; `rumbufs policy explain`; classification rules (per-class TTL, no CDN caching, keyed-HMAC key hashing in logs); audit as zero-PII log lines | On AWS and R2 (B2 moves to beta.1, R157), no non-public object is ever served publicly, including conditional and Range requests; missing, unstamped and private return byte-identical 404s; the six zero-rules cases in [ADR 0001](decisions/0001-classification-defaults-and-public-pii.md) pass; a canary PII key never appears in logs or error bodies |
| **4. Direct transfers, signed URLs and intake** (`beta.1`) | Signing key ring with key versions; signed upload tokens with a write-only intake mode (forced `private`, opaque key, MIME sniffing, receipt-only response); TTL-only service-signed download URLs capped by class TTL; presigned GET (never for `pii` or `sensitive`) and PUT (never for `sensitive`) with access headers signed in; presigned multipart with a validating complete step that emits `object.created`; size and type limits, MIME sniffing, checksums; orphan sweeper; `presign_direct: false` | A tampered presigned PUT cannot change visibility or class on each real provider, or that preset disables direct presign for classified prefixes; a browser uploads through an intake token and downloads a private file through a signed URL with zero config; an intake upload returns no read capability; rotating the key version kills old links; a 6 GB multipart upload finalises; a disconnect leaves no orphaned parts. **Amended 2026-12-24 (R216):** B2 is not part of this gate; v0.1.0 lists it as untested |
| **5. Hardening and release** (`rc.1`, `v0.1.0`) | Spec frozen for 0.1; security blockers closed with tests; docs site; published compatibility matrix; signed provenance and SBOM; soft launch | Every spec operation exercised and no unspecced route; every fuzzer clean for 14 nightly runs, counted from `rc.1` (R221); a canary secret never reaches logs or error bodies; a fresh machine reaches a first upload in five minutes from the docs alone |

**v0.1 security blockers:** one `Key` type required by the backend interface; visibility, classification and config all fail closed; a private object with no class gets PII-grade handling; unstamped objects are never served publicly; signed visibility verified per real provider; download XSS (attachment by default, `nosniff`, sandboxing CSP, never inline HTML or SVG); intake uploads grant no read access; proof that no request can influence an outbound URL; secrets and keyed-HMAC key redaction; body, header and fan-out limits.

**Not before v0.1:** Show HN or Product Hunt, published SDKs, comparison tables (the doc says the Uppy and rclone claims are unverified), Helm or Terraform, paid audits, claims about providers never run. **Never:** any claim that RumbuFS is "HIPAA compliant" or "certified"; from v0.7 the wording is "HIPAA-ready".

## v0.2 to v0.5

| Release | Scope | Exit gate |
| --- | --- | --- |
| **v0.2** | `rumbufs audit-public` (every public object, and the key type of every public `pii` object); redirect mode on the public route (never for `pii` or `sensitive`) | `audit-public` finds every public object in a 10,000-object test store; redirect mode is never issued for a classified object |
| **v0.3 Index** | Database layer with forward-only embedded migrations (pure-Go SQLite, Postgres); leased-row job table; index write-through; reconcile and `reindex` as resumable jobs; index-mode listing (sort, filter, search, folder sizes); `max_downloads`; intake `max_uses` | Drop the database, reindex, get identical listings; out-of-band writes appear after reconcile; a `max_uses: 1` intake token rejects a concurrent replay; compat suite passes in all three index modes; upgrade test from the previous release |
| **v0.4 Jobs and events** | SSRF-safe dialer; outbox and signed webhooks (operator-configured URLs only; classified objects carry opaque or hashed keys); prefix copy, move, delete; copy and visibility flips over 5 GB; durable `Idempotency-Key`; backup guidance, because the database stops being a pure cache; nightly six-provider matrix switched on | SSRF suite green, one test class per Gotenberg 2026 advisory (mixed-case scheme, redirect re-check, IPv6 transition ranges, DNS rebinding, deny-list bypass, header-supplied webhook URL, pattern ReDoS); a job survives `kill -9` and resumes; webhooks are at-least-once under receiver failure |
| **`0.5.0-beta.1`** | Threat-model pass first; OIDC/JWT with claims mapped to policies; rate limiting; OpenTelemetry tracing (no raw keys in spans); streaming zip | Tokens from a real identity provider enforce prefix limits in CI; a 10,000-object zip streams with flat memory; no canary PII key appears in spans |
| **`0.5.0-beta.2`** | tusd spike, then embed: sidecars under the reserved prefix, service overwrites client-supplied access and class metadata, writable temp volume, single replica or sticky sessions | An interrupted upload resumes end to end; a client cannot inject access metadata or lower a class |
| **`v0.5.0`** | Uppy 6 signing spike (its `signRequest` mode can bypass the finalise step); TypeScript SDK on npm (helpers for signed URLs and intake tokens); Uppy-compatible signing; bucket CORS helper; Next.js guide and example; Wasabi, Spaces and GCS guides; Coolify and Dokploy templates; main launch | Example app uploads through Uppy to R2 in CI; 30 nights of published matrix history |

## v0.6 to v1.0

| Release | Scope | Exit gate |
| --- | --- | --- |
| **v0.6 Drivers** | Local-disk and Azure Blob drivers; backend interface audited for S3 assumptions; stable packages promoted out of `internal/` | Full compat suite passes on local disk, the Azure emulator and a real Azure account |
| **v0.7 Compliance and tenancy** | Tenant prefixes; quotas; durable audit log with export, hash-chained per replica with signed checkpoints and `rumbufs audit verify`; erasure with proof events; residency checks; CDN purge webhook; provider-encryption startup check; full compliance mapping and HIPAA-ready deployment guide ([ADR 0004](decisions/0004-compliance-readiness-and-audit-integrity.md)) | No route crosses a tenant boundary under property tests; erasure on a versioned bucket leaves nothing; cross-region PII copy is blocked; every read, share and visibility change is in the audit log; changing one byte of an exported audit log fails `rumbufs audit verify`; every "RumbuFS does" row in the compliance mapping links a passing test |
| **v0.8 Dynamic config** | Threat-model pass first (endpoints become API-supplied); dynamic stores through an admin API with envelope-encrypted credentials; bucket-event ingestion modules | A database dump holds no plaintext credentials; key rotation tested; API-supplied endpoints pass the SSRF suite |
| **v0.9 Processing and deployment** | ClamAV module with quarantine flow and scanner hook; imgproxy signed URLs; Helm chart; Terraform module (bucket, key and CORS provisioning); generated Python and Go SDKs; Laravel and Django guides; Unraid template; feature freeze | Helm install smoke test passes in CI; the EICAR test file is quarantined |
| **`v1.0.0`** | `rc.1` freezes the API; at least two release candidates; versioned docs; deprecation policy; full security review; compliance docs re-verified against shipped behaviour; stability announcement | Final candidate soaks 14 days with no blocker; 14 consecutive green nights; upgrade tests from v0.5 for config, index and metadata; no breaking spec change from `rc.1` |

**Stable surface at v1.0:** HTTP paths, fields and `code` strings (including `public_pii_needs_opaque_key`); config and env names (including `default_classification`); metadata names and values; `classification_source` values; audit record schema; event payloads; signed-token format; CLI exit codes. After v1.0 changes are additive, with deprecation headers and removal no sooner than the next major.

## Tracks that run through every phase

- **Compat suite (`test/compat`):** two layers, backend-level and black-box HTTP against the built image. Each case carries a capability ID and reports pass, fail or unsupported-as-declared into one JSON file per target. A small command merges the files into the published matrix, with history kept and failures shown.
- **Tests:** fuzzing on keys, rule matching, Range parsing and token parsing (short on PRs, ten minutes nightly); every integration test validated against the OpenAPI spec, with a two-way drift check; an end-to-end test that runs the published quickstart; canary PII keys checked against logs, error bodies, metrics and spans.
- **Real providers:** secrets live in a main-only GitHub Environment; AWS uses OIDC with no static key; unique prefix per run with a one-day lifecycle rule.
- **Release:** goreleaser builds binaries, changelog and the multi-arch distroless image; provenance and SBOM as GitHub attestations; Docker tags `X`, `X.Y`, `X.Y.Z`; a hand-written upgrade note per minor. Pre-1.0 docs pin `0.1`-style tags, because `0` will cross breaking minors.
- **Docs:** every release ships its docs.
  - v0.1 ships the quickstart (with the one-line opt-out, `default_classification: none`), generated API and config reference, the access model ("controls, not compliance"), the compliance skeleton (what exists so far, said plainly), and guides for Garage, SeaweedFS, AWS and R2 (B2 follows once it is tested, R216).
  - v0.7 ships the full compliance mapping and the HIPAA-ready guide.
- **Module seams:** each gets a second implementation that proves it: event sinks (v0.4), auth providers (`0.5.0-beta.1`), drivers (v0.6), processors (v0.9).

**Technology calls (the doc left these open):** Go, re-confirmed against Rust on 2026-12-07 ([ADR 0005](decisions/0005-implementation-language.md)); chi v5 on `net/http` (the standard mux redirects repeated slashes before a handler can answer); koanf v2; hand-written spec and handlers validated with libopenapi-validator; `modernc.org/sqlite`; goose v3; own leased-row job table shared with the outbox; `golang.org/x/time/rate` with a size-bounded LRU. Tool versions were checked by the reviewers on 2026-11-28 and get re-checked in Phase 0.

## Risks

| Risk | Mitigation |
| --- | --- |
| Access metadata fails on some provider (S1–S3) | Spikes run before the design is committed; capability flags; quarantine-and-stamp fallback |
| Private-means-PII surprises developers (no provider-presigned GETs for private files) | Signed download URLs ship in the same release; `rumbufs policy explain`; a one-line opt-out in the quickstart |
| Compliance wording misleads adopters | "HIPAA-ready" only; a shared-responsibility page from v0.1; every mapping row links a passing test from v0.7 |
| Index release overruns (dual writes, two SQL dialects, reconcile cost, replica leadership) | Index is always rebuildable; rebuild-and-compare test; SQLite means one replica, Postgres reconcile takes a leader lock |
| tusd does not fit (sidecar objects, key placement, metadata injection, locking) | One-day spike before `0.5.0-beta.2`; fallback is single-replica tus or a documented sidecar |
| Real-provider quirks stretch phases 3 and 4 | Weekly real runs from Phase 2, so the tail shows early |
| v1.0 breadth is large for one person | Cut-line: Terraform module, Unraid template, Python and Go SDKs and imgproxy URLs can follow v1.0 |
| Lost updates across replicas on metadata and access changes | Conditional copy where the provider has it; documented last-writer-wins elsewhere |

**Unverified, to check in Phase 0:** SeaweedFS versioning and conditional-header support; whether any provider rejects unsigned metadata headers; whether Uppy 6 kept Companion's S3 routes; the router's raw-path matching. **To check when the v0.7 docs are written:** which storage providers sign a BAA, and on which plans; the status of the January 2025 HIPAA Security Rule proposal.

## Prerequisites and costs

| Item | Needed by | Monthly (approximate) |
| --- | --- | --- |
| GitHub organisation, registry namespace, docs domain | Phase 0 | Domain only, about $1–4 |
| AWS S3, Cloudflare R2, Backblaze B2, GCS accounts | Phase 0 | Cents; free tiers cover R2 and B2 |
| Wasabi, DigitalOcean Spaces | v0.4 | About $8 and $5 flat |
| Azure | v0.6 | Cents |

About $1–5 a month until v0.4 and $15–20 at the full matrix.

## Verification

- A phase is done only when its exit gate passes in CI, not by inspection.
- Coverage of this plan was checked against the doc: every row of its roadmap table, API table, security checklist and config example is assigned to a release, and the items it left unassigned are placed near the top.
- Each phase gets its own detailed implementation plan when it starts.

## Status

- Approved on 2026-11-28. Nothing is built yet.
- Amended on 2026-12-07 with PII defaults, hardened public PII, write-only intake and compliance readiness (rows 4 and 10–15). A same-day compliance-engine proposal was partly adopted and is archived in `docs/archive/2026-12-07-compliance-engine-proposal/`.
- Phase 0 starts only on the owner's go-ahead.
- 2026-12-09: Phase 0 decisions accepted (ADRs 0001 and 0003–0017; 0002 deferred), threat model v1 and the v0.1 OpenAPI contract written. B2 and GCS not tested; design unchanged (R40). Phase 0 closes when `phase-0` merges to `main` with CI green. Phase 1 starts on the owner's go-ahead.
- 2026-12-12: Phase 1 (0.1.0-alpha.1, the walking skeleton) is implemented on branch `phase-1` and awaits the owner's merge and the tag `v0.1.0-alpha.1`. The exit gates pass locally: the quickstart, the memory gate (4 of 4 cases under 128 MiB) and the image (amd64 5.99 MB, arm64 5.50 MB). The CI-only checks run on the PR. Rulings R43 onward record the calls made (C1 to C17) and the controller rulings during execution.
- 2026-12-12: Phase 2 (0.1.0-alpha.2, object operations) is built on branch `phase-2`: several stores and YAML config, presets and `rumbu probe`, listing with signed cursors, copy, move, metadata PATCH, batch delete, `createObject`, per-route timeouts and the [compat matrix](compat/matrix.md). The ADRs, threat model (section 12), deployment notes and [upgrade note](upgrade/0.1.0-alpha.2.md) are updated. Status: complete on branch `phase-2` and awaiting PR merge; first weekly real-provider run (aws, r2) recorded 2026-12-12 in the [compat matrix](compat/matrix.md). The owner merges and tags `v0.1.0-alpha.2`. Rulings R84 onward record the calls (C1 to C34) and the controller rulings during execution.
- 2026-12-12: Phase 3 (0.1.0-alpha.3, access, privacy and PII defaults) starts on branch `phase-3` with the [Phase 3 plan](superpowers/plans/2026-12-12-phase-3-access-privacy.md). Owner rulings R157 (B2 moves to the beta.1 gate), R158 (`policy explain` text format) and R159 (conditional writes, `409 write_conflict`); R160 onward record the plan's calls (C1 to C18).
- 2026-12-13: Phase 3 is merged to `main` (PR #11, `13f3059`) and tagged `v0.1.0-alpha.3`.
- 2026-12-22: Phase 4 (0.1.0-beta.1, direct transfers, signed URLs and intake) starts on branch `phase-4` with the [Phase 4 plan](superpowers/plans/2026-12-22-phase-4-direct-transfers.md). Owner rulings R178 (the sweeper covers multipart uploads only), R179 (presigned PUT for new keys only), R180 (opt-in cross-origin access on the token routes) and R181 (48-hour sweeper age); R182 onward record the plan's calls. The exit gate needs the owner's B2 account (R157).
- 2026-12-24: Phase 4 is complete on branch `phase-4` (PR #27) and awaits the owner's merge and the tag `v0.1.0-beta.1`. Every CI job has passed on a Mac, the container jobs through OrbStack; the runs on AWS and R2 and a green run in GitHub Actions are still to come. Rulings R182 to R215.
- 2026-12-24: Phase 5 (hardening and release) starts on branch `phase-5` with the [Phase 5 plan](superpowers/plans/2026-12-24-phase-5-hardening-release.md). Owner rulings R216 (no B2 in v0.1), R217 (public at `rc.1`), R218 to R222.
- 2026-12-25: The project is renamed from Rumbu to RumbuFS (R232). `beta.1` is not released on its own (R233): Phases 4 and 5 are merged together, and `rc.1` is the first public release. The repository becomes public before that merge (R231).
- 2026-12-26: The name is settled (R237) and the repository is public. Phases 4 and 5 are merged to `main` (PR #28, with PR #27 in it). Every CI job passes in GitHub Actions, the 128 MiB memory gate included. Next: the tag `v0.1.0-rc.1`, then 14 clean fuzz nights before `v0.1.0`.
- 2026-12-26: `v0.1.0-rc.1` is released: signed binaries and image, and the [docs site](https://oluwatobiiloba.github.io/Rumbu/). The 14 fuzz nights start on 2026-12-27. Before `v0.1.0`: those nights, and one person who follows the docs without help.
- 2026-12-26: v0.2 starts on branch `v0.2` with the [v0.2 plan](superpowers/plans/2026-12-26-v0.2-public-report-and-redirect.md) and [ADR 0018](decisions/0018-public-report-and-redirect.md). It is merged after `v0.1.0` (R243).
