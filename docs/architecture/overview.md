# RumbuFS architecture overview

- **Status:** The design up to v1.0, written on 2026-12-07 and amended since. v0.1 has the parts marked alpha.1 to beta.1; a part marked with a later release does not exist yet.
- **Related:**
  - [Delivery plan](../delivery-plan.md): order of work and gates;
  - [ADR 0005](../decisions/0005-implementation-language.md): why Go;
  - [PII and visibility](pii-and-visibility.md);
  - [Compliance and HIPAA readiness](compliance-and-hipaa.md).

RumbuFS is one stateless Go binary that puts a REST file API in front of S3-compatible buckets.

**The bucket is the source of truth.** Access state lives on each object as metadata: `rumbufs-visibility`, `rumbufs-classification`, `rumbufs-key`. With `index: none`, the default, RumbuFS keeps nothing durable, and any number of identical replicas can run behind a load balancer.

**State that cannot be rebuilt from the bucket arrives in stages.** It has to be backed up, and its release gates say how it is handled.

| State | Release |
| --- | --- |
| `max_downloads` and intake `max_uses` counters | v0.3 |
| Outbox, job table, durable `Idempotency-Key` | v0.4 |
| Quotas; hash-chained audit table and its checkpoints | v0.7 |
| Dynamic stores with envelope-encrypted credentials | v0.8 |

The objects table itself (v0.3) is a cache: drop it, run `reindex`, and the listings come back identical.

## 1. Components

```mermaid
flowchart LR
  subgraph Clients
    S[Server app<br/>API key / JWT]
    B[Browser<br/>signed tokens and URLs]
    P[Public visitor<br/>no credentials]
  end

  subgraph RumbuFS["rumbufs serve"]
    H[HTTP layer<br/>router, limits, problem errors]
    A[auth<br/>API keys, scopes, prefixes]
    AC[access<br/>rules, visibility, class]
    T[transfer<br/>proxy, presign, multipart, finalise]
    PR[publicroute<br/>stamped-public only]
    TK[token<br/>key ring, upload and download tokens]
    AU[audit + obs<br/>zero-PII records, logs, metrics]
    BI[Backend interface<br/>capabilities, error model]
  end

  subgraph Optional["Optional, v0.3+"]
    IX[(index + jobs<br/>SQLite or Postgres)]
    EV[webhooks + outbox<br/>v0.4]
  end

  subgraph Stores
    S3[S3 driver<br/>AWS, R2, B2, GCS, Garage, SeaweedFS]
    LD[local disk driver v0.6]
    AZ[Azure driver v0.6]
  end

  S --> H
  B --> H
  P --> PR
  H --> A --> AC
  H --> T
  H --> TK
  T --> AC
  TK --> AC
  PR --> AC
  T --> BI
  TK --> BI
  PR --> BI
  BI --> S3
  BI --> LD
  BI --> AZ
  T -.-> IX
  T -.-> EV
  H -.-> AU
  PR -.-> AU
```

- **`access` decides before any byte or header reaches the client, and before any write or mint.** Where the decision needs the object's metadata, RumbuFS reads it from the backend first. On reads, the metadata arrives with the GET itself, and the body is released only after the decision.
- **`access` is pure:** it takes the request, the store config and the object's metadata, and returns a decision. It never does I/O, so it can be tested and fuzzed with no backend.
- **Direct transfers bypass RumbuFS for the bytes only.** Presigned URLs carry the access headers signed in (spike S1), and the finalise step checks what landed.

## 2. Packages and dependency rule

One Go module. Everything starts under `internal/` and is promoted to `pkg/` only when a second implementation proves the interface (v0.6; delivery plan row 6). Releases follow the [delivery plan](../delivery-plan.md#v01-phases-1-to-5).

| Package | Owns | First release |
| --- | --- | --- |
| `cmd/rumbufs` | Subcommands: `serve`, `healthcheck` (alpha.1); `probe` (alpha.2); `policy explain` (alpha.3); `audit-public` (v0.2); `reindex` (v0.3); `audit verify` (v0.7) | alpha.1 |
| `internal/key` | The only `Key` type and `Ref` (store plus key), the fuzzed constructor, the reserved internal prefix, the generated-key format (`<prefix><UUIDv7>`), log redaction (section 8) | alpha.1; generated keys alpha.3 |
| `internal/config` | koanf: flags and `RUMBUFS_*` env with one store (alpha.1); YAML and multiple stores (alpha.2); per-store rules (YAML only), `default_classification`, `trusted_proxies`, `client_ip_header` and the `public` settings (alpha.3). `${VAR}`, `*_FILE`; unknown keys refuse startup | alpha.1 |
| `internal/backend` | `Backend` interface, one error model, logical-to-provider metadata codec (alpha.1); capability flags and provider presets (alpha.2) | alpha.1 |
| `internal/backend/s3`, `…/memfake` | AWS SDK for Go v2 driver; an in-memory fake for unit tests | alpha.1 |
| `internal/backend/local`, `…/azure` | Drivers that prove the interface is not S3-shaped | v0.6 |
| `internal/auth` | Hashed API keys, scopes, store and prefix limits; OIDC/JWT later | alpha.1; OIDC 0.5.0-beta.1 |
| `internal/access` | Rule engine (defaults versus ceilings), visibility, derived and explicit class, "only raise" checks, the 409 rules, `policy explain` output | alpha.3 |
| `internal/lru` | The size-bounded LRU that the rate limiter and the negative cache share. Imports nothing internal | alpha.3 |
| `internal/clientip` | Finds the client address: the socket address, or the configured header read from a trusted proxy, walked right to left (section 3.6). Imports nothing internal | alpha.3 |
| `internal/ratelimit` | Per-IP and per-token limiters with size-bounded LRUs: public route (alpha.3), intake (beta.1), all routes (0.5.0-beta.1). IPv6 is keyed by `/64` | alpha.3 |
| `internal/token` | Signing key ring with versions; upload tokens including intake mode; download tokens | beta.1 |
| `internal/sniff` | Compares a declared type with a file's first 512 bytes (R191) | beta.1 |
| `internal/transfer` | Proxy streaming, Range and conditional handling, part sizing, multipart, finalise step | alpha.1; direct transfers beta.1 |
| `internal/sweeper` | Aborts multipart uploads that are older than 48 hours, per store (R178, R206) | beta.1 |
| `internal/publicroute` | Public serving, identical 404s, the negative cache (keyed by the key's HMAC ref), hardened headers, local conditions and Range | alpha.3 |
| `internal/httpapi` | chi router, handlers, problem responses (alpha.1); per-route timeouts and body limits (alpha.2) | alpha.1 |
| `internal/audit` | Zero-PII audit records: log lines (alpha.1), table (v0.7), hash chain and checkpoints (v0.7) | alpha.1 |
| `internal/events` | Event-sink interface, outbox and signed webhooks (v0.4); bucket-event ingestion modules (v0.8). In beta.1 `internal/httpapi` writes `object.created` as a log line (R198) | v0.4 |
| `internal/obs` | `log/slog` JSON logging, Prometheus metrics; OpenTelemetry tracing later | alpha.1; tracing 0.5.0-beta.1 |
| `internal/index`, `internal/jobs` | Optional objects table, migrations, reconcile, leased-row job table; prefix jobs and large copies (v0.4) | v0.3 |
| `internal/netguard` | SSRF-safe dialer for every outbound URL | v0.4 |
| `internal/zip` | Streaming zip of many objects | 0.5.0-beta.1 |
| `internal/tus` | Embedded tusd: sidecars under the reserved prefix, access metadata overwritten by the service | 0.5.0-beta.2 |
| `internal/tenancy` | Tenant prefixes, quotas, erasure with proof events, residency checks | v0.7 |
| `internal/admin` | Admin API for dynamic stores, envelope-encrypted credentials | v0.8 |
| `internal/processor` | Processor seam: ClamAV module with quarantine flow, external-scanner hook; imgproxy signed URLs | v0.9 |
| `api/openapi.yaml` | Hand-written OpenAPI 3.1 contract, the source for docs, tests and SDKs | Phase 0 |
| `test/compat` | Backend-level and black-box HTTP compatibility suites | Phase 0 onward |

Package names after v0.5 are placeholders; each phase's implementation plan settles them.

**Dependency rules.** CI checks these with an import-boundary test.
- `httpapi` → services (`auth`, `access`, `transfer`, `publicroute`, `token`, and so on) → `backend` interface. Never the reverse.
- `key` and `access` import nothing that does I/O.
- Drivers never import `access`. They receive metadata already encoded as logical names and map them to provider names (for example, Azure turns `-` into `_`).
- Only `backend/*` imports a provider SDK.
- `access` imports only `backend`, `key`, the standard library and `x/text`. `lru` imports nothing internal. `ratelimit` imports only `lru`. `clientip` imports nothing internal. `publicroute` imports neither `httpapi`, `config` nor `listing`. `access`, `key`, `lru` and `ratelimit` import neither `net/http`, `net` nor `os`.

**The backend interface, sketched.** The final shape is settled in Phase 1.

```go
type Backend interface {
    Capabilities() Capabilities
    Head(ctx context.Context, k key.Key) (ObjectInfo, error)
    Get(ctx context.Context, k key.Key, o GetOptions) (io.ReadCloser, ObjectInfo, error)
    Put(ctx context.Context, k key.Key, body io.Reader, o PutOptions) (ObjectInfo, error) // streams; never buffers whole
    Copy(ctx context.Context, src, dst key.Key, o CopyOptions) (ObjectInfo, error)        // copy-with-replace updates metadata
    Delete(ctx context.Context, k key.Key) error
    List(ctx context.Context, o ListOptions) (ListPage, error)
    Multipart() MultipartBackend  // create, upload part, complete, abort, list orphans
    Presigner() (Presigner, bool) // false when the provider cannot presign
}
```

The interface takes `key.Key`, never `string`. This is security blocker 1 from the plan: no path can reach a provider without going through the one validated constructor.

**Object ID.** Audit records, intake receipts and the host application's filename lookup all name objects by an `object_id` ([ADR 0001](../decisions/0001-classification-defaults-and-public-pii.md), [ADR 0004](../decisions/0004-compliance-readiness-and-audit-integrity.md)). What it is with no index, especially for caller-chosen keys, is open. It becomes a permanent format, so the Phase 0 metadata-format record settles it. My proposal: a UUIDv7 stamped as one more `rumbufs-*` metadata value on every RumbuFS write.

## 3. Request flows

The URL shape (key in the path or in a query parameter) is a Phase 0 decision (spike S4). The flows don't depend on it. Every flow that changes state or reads a classified object writes an audit record ([ADR 0004](../decisions/0004-compliance-readiness-and-audit-integrity.md)).

### 3.1 Proxy upload (alpha.1; access rules alpha.3)

```mermaid
sequenceDiagram
  participant C as Server app
  participant R as RumbuFS
  participant B as Bucket
  C->>R: PUT object (API key)
  R->>R: auth: scope objects:write, prefix allowed
  R->>B: HeadObject of the target key (existing explicit class, ETag)
  R->>R: access.DecideWrite: rule and existing class, never lower
  alt public pii without generated key, or public sensitive
    R-->>C: 409 public_pii_needs_opaque_key or 409
  else allowed
    R->>B: PutObject streaming, rumbufs-* set by RumbuFS, If-Match ETag where supported
    B-->>R: ETag
    R->>R: audit write (object id, HMAC key)
    R-->>C: 201 + object info
  end
```

Where the provider lacks conditional writes, the last writer wins, as documented in the plan's risks. Whether an overwrite resets or inherits visibility is the Phase 0 "overwrite and copy" record.

### 3.2 Proxy download (alpha.1; access rules alpha.3)

```mermaid
sequenceDiagram
  participant C as Server app
  participant R as RumbuFS
  participant B as Bucket
  C->>R: GET object (API key, Range, If-None-Match)
  R->>R: auth: scope objects:read, prefix allowed
  R->>B: GetObject with Range and conditions
  B-->>R: 200 or 206 stream + metadata, or 304, 412, 416
  R->>R: access.DecideRead: headers (attachment, no-store for pii), audit if classified
  R-->>C: stream
```

On the authenticated route, a 304, 412 or 416 reveals nothing the caller is not already allowed to know, so conditions pass through.

### 3.3 Presigned upload, then finalise (beta.1)

```mermaid
sequenceDiagram
  participant A as Server app
  participant W as Browser
  participant R as RumbuFS
  participant B as Bucket
  A->>R: POST presign PUT (API key, scope objects:write)
  R->>R: access: refuse for sensitive or presign_direct false
  R->>B: HeadObject: the key must be new (409 object_exists)
  R->>R: presign PutObject with rumbufs-* headers signed in, always private
  R-->>A: URL, required headers, signed upload token for complete
  A-->>W: URL and token
  W->>B: PUT bytes (tampered headers fail the signature, spike S1)
  W->>R: POST complete with the upload token
  R->>R: verify token (signature, expiry, key version)
  R->>B: HeadObject, then a ranged GET of the first bytes where the rules limit types
  R->>R: check size, sniffed MIME type and stamped metadata
  alt not the object this token uploaded
    R-->>W: 422, nothing touched
  else mismatch
    R->>B: delete the object
    R-->>W: 413 over max_bytes, 415 bytes do not match the type, 422 size or metadata mismatch
  else valid
    R->>B: only for public: copy onto itself, if the ETag is still the checked one
    R->>R: audit, emit object.created
    R-->>W: 200
  end
```

Presigned multipart works the same way: the upload token carries the upload ID and limits, and `complete` validates before it calls CompleteMultipartUpload.

### 3.4 Signed download URL (beta.1)

```mermaid
sequenceDiagram
  participant A as Server app
  participant W as Browser
  participant R as RumbuFS
  participant B as Bucket
  A->>R: POST download URL (API key, objects:read, prefix allowed)
  R->>B: HeadObject (class, visibility)
  R->>R: access: max TTL for this class, audit the mint
  R->>R: token: sign store, key, expiry, key version
  R-->>A: RumbuFS URL, never a provider URL for pii or sensitive
  W->>R: GET signed URL
  R->>R: rate limit, verify signature, expiry, key version not revoked, current rules
  R->>B: HeadObject, then GetObject
  R->>R: check the class cap on both answers (class may have changed since mint), audit the redemption
  R-->>W: stream, attachment and no-store
```

### 3.5 Write-only intake (beta.1; [ADR 0003](../decisions/0003-write-only-intake-and-redacted-copies.md))

```mermaid
sequenceDiagram
  participant A as Server app
  participant W as Public form
  participant R as RumbuFS
  participant B as Bucket
  A->>R: mint intake token (prefix, class, max_bytes, MIME, expiry, bound_meta)
  R->>R: access: class not below the prefix class, expiry within class cap
  R-->>A: token
  A-->>W: token
  W->>R: POST file with token
  R->>R: rate limit per IP and per token, verify token
  R->>R: generate key (prefix plus UUIDv7), force private
  R->>B: PutObject streaming, MIME sniffed from first bytes, size capped while streaming
  R->>R: audit the intake upload, emit object.created (intake true, bound_meta)
  R-->>W: receipt object_id, sha256, size_bytes, classification
```

Before v0.4 the only event sink is the log line, which is for operators. To match an upload to its records, the host application gets the receipt from its own front end. From v0.4 the signed webhook delivers `object.created` with `bound_meta`.

### 3.6 Public route (alpha.3)

```mermaid
sequenceDiagram
  participant P as Visitor
  participant R as RumbuFS
  participant B as Bucket
  P->>R: GET /p/store/key
  R->>R: client address, rate limit (429), GET only, store, key, reserved prefix, negative cache (404)
  R->>B: GetObject, or HEAD first for Range and If-Range (no If-* sent, ADR 0011)
  alt backend failure
    R-->>P: identical 503 (before visibility is known)
  else effectively public
    R->>R: evaluate conditions and Range locally, safe-serving headers
    R->>B: ranged GET only, verified again (same ETag, still servable)
    R->>R: audit if internal or pii and a body is sent
    R-->>P: 200, 206, or local 304, 412 or 416
  else missing, unstamped, private or not legal now
    R->>R: close body, add to the negative cache
    R-->>P: byte-identical 404
  end
```

**Effective visibility.** An object is public only while it is stamped `public` and public is legal for it now: the current `max_visibility` allows it, its class is not `sensitive`, and a `pii` object is under a generated key. Otherwise it is private. The public route, the authenticated headers, `include=access`, the access GET and the audit all read this one value ([ADR 0001](../decisions/0001-classification-defaults-and-public-pii.md), R160).

**The order of the route.**
1. Client address and rate limit: `429` with `Retry-After: 1`. The address is the socket address, or the configured header read only when the socket peer is in `trusted_proxies`, walked right to left past trusted entries (R174).
2. Any method other than GET, an unknown store, an invalid key or a reserved prefix: the fixed `404`.
3. A negative cache hit: `404`. The cache is keyed by the key's HMAC ref, so it holds no raw key, and it stores missing, private and unservable objects, never errors (R173).
4. The backend call: a HEAD for a Range or `If-Range` request, a GET otherwise. A failure is the fixed `503`; a missing object is `404` and is cached.
5. Not effectively public: `404`, cached.
6. Preconditions, evaluated locally: `412` or `304`. A future `If-Modified-Since` is ignored.
7. Range, evaluated locally: `416`, or a ranged GET whose metadata must still be servable and whose ETag must equal the HEAD's (else the fixed `503`). A multi-range or malformed `Range` is a full `200`.
8. Serve, with `nosniff`, `Content-Security-Policy: sandbox`, and the hardened `pii` headers. A failure after the first byte aborts the connection with `http.ErrAbortHandler`.

**Conditions are settled by spike S2 ([ADR 0011](../decisions/0011-overwrite-and-copy.md) section 6, [ADR 0017](../decisions/0017-state-rule-and-errors.md) section 4).**
- The AWS SDK for Go v2 returns 304, 412 and 416 as errors with no `x-amz-meta-*`, so visibility cannot be checked on those responses.
- A 412 or 416 on a private object would also reveal that it exists.
- RumbuFS sends no `If-*` header to the backend, and evaluates them against the returned ETag and Last-Modified once visibility is known.
- Range handling is settled by the same spike: an out-of-range request must look the same as a missing object.

## 4. State and deployment

The state rule in the [delivery plan](../delivery-plan.md#phase-0-bootstrap-decisions-spikes-no-release) says what each feature does without an index. The table below covers topology only.

| Mode | Replicas | Holds durable state | Notes |
| --- | --- | --- | --- |
| `index: none` (default) | Any number | Nothing | In-memory caches per replica; webhooks best effort |
| `index: sqlite` | Exactly one | SQLite file on a volume | Simplest durable setup; back up the file |
| `index: postgres` | Any number | Postgres | Leased-row jobs; reconcile takes a leader lock |

- **Process model:** one binary. `rumbufs serve` runs the API, the public route, the orphan sweeper and, with an index, the job runner.
- **Health:** `/health` never calls backends; `/ready` reports degraded backends. A `healthcheck` subcommand exists because the distroless image has no curl.
- **Image:** multi-arch distroless, non-root, `CGO_ENABLED=0`; signed provenance and SBOM. The Phase 1 gate is "30 MB or less". My call for the measure is the compressed size per architecture, as the registry reports it. The Phase 1 implementation plan confirms it.

## 5. Module seams

Each seam is an interface in `internal/`. A second implementation proves it before it is promoted.

| Seam | First implementation | Second, proving it | Release |
| --- | --- | --- | --- |
| Storage driver (`backend.Backend`) | S3, plus the in-memory fake | Local disk, Azure Blob | v0.6 |
| Auth provider | Hashed static API keys | OIDC/JWT | 0.5.0-beta.1 |
| Event sink (`internal/events`, v0.4) | Structured log line (beta.1) | Signed webhook through the outbox | v0.4 |
| Processor (`internal/processor`) | — | ClamAV scan with a quarantine flow; external-scanner hook | v0.9 |

## 6. Configuration

- **Sources, in order of precedence:** flags, then `RUMBUFS_*` env, then YAML (YAML from alpha.2). `*_FILE` reads secrets from mounted files.
- **Validation is strict.** An unknown key, a bad value or a missing required secret refuses startup.
- **One exception, in development mode only:** `RUMBUFS_DEV=true` lets RumbuFS generate a missing `RUMBUFS_LOG_HMAC_KEY`, `RUMBUFS_SIGNING_KEYS` or `RUMBUFS_CURSOR_KEY` at startup, for the life of the process, with a loud warning, and accept a plain-HTTP backend endpoint ([ADR 0015](../decisions/0015-config-health-capabilities.md) section 3; [ADR 0001](../decisions/0001-classification-defaults-and-public-pii.md), section 5). Outside dev mode a missing secret refuses startup, and every replica must share all three. It is never set in the published image.
- **Per store:** provider preset, bucket, `default_classification` (`auto` by default), rules (defaults and ceilings), limits.
- **Checking the result:** `rumbufs policy explain <store> <key>` prints the effective policy and the rule behind it.

## 7. Performance and memory design

RumbuFS is network-bound ([ADR 0005](../decisions/0005-implementation-language.md)), so memory and latency depend on these rules more than on the language.

1. **Stream, never buffer whole bodies.** CI fails on `io.ReadAll` of a request or backend body, except small JSON bodies read through `http.MaxBytesReader`. Memory per proxied stream is one copy buffer: `net/http` and `io.Copy` already use pooled 32 KiB buffers when writing to an `http.ResponseWriter`, so RumbuFS adds no pool of its own there.
2. **A global part-buffer budget.**
   - Multipart uploads need a buffer per part in flight. Each part buffer takes from a process-wide budget, a weighted semaphore.
   - When the budget is used up, the request waits briefly, then gets `503` with `Retry-After`. Memory never grows to absorb load.
3. **Part size.**
   - With a known length, the part size is computed from the object size and the provider's limit (10,000 parts on S3).
   - With an unknown length, it starts at 8 MiB (my call), which allows objects up to about 78 GiB on S3. Callers who need more send `Content-Length` or use presigned multipart.
   - RumbuFS's own multipart code holds at most 2 parts in flight per upload. The default budget is **64 MiB**, set per deployment, inside a container of at least budget + 64 MiB; at most 16 concurrent part-uploading requests ([ADR 0013](../decisions/0013-streaming.md) section 3; the earlier 128 MiB proposal, sized on the SDK's concurrency of 5, did not fit a 128 MiB container).
   - RumbuFS uses its own multipart code, not the SDK's transfer manager, which failed the four-upload gate and has no shared budget (ADR 0013 section 1). It counts against the budget.
4. **Plain HTTP backends in CI.** On a non-TLS endpoint, the AWS SDK for Go v2 refuses an unseekable `PutObject` body unless the payload is unsigned with a trailing checksum. CI's Garage and SeaweedFS run over plain HTTP. Decided in [ADR 0013](../decisions/0013-streaming.md) section 6 from spike S5: RumbuFS's own multipart path needs neither TLS nor a trailing checksum, so CI stays on HTTP, and the unsigned-payload option is unusable even over TLS (aws and r2 refuse it).
5. **`GOMEMLIMIT`.** The image docs set it to about 80% of the container limit, so the garbage collector works harder before the container is killed.
6. **Backend connections.** One shared HTTP client per store, with tuned idle connections per host, dial, TLS and response-header timeouts, and per-route deadlines.
7. **Bounded caches.** The negative cache, rate-limit buckets and in-memory idempotency are size-bounded LRUs.
8. **Measured, not assumed.**
   - The Phase 1 exit gate already requires 1 GiB proxied under a 128 MiB container limit.
   - New: a CI load test on Garage that records peak RSS, throughput and p99 overhead against direct S3, and publishes them per release.
   - In Phase 1 it only records a baseline. From alpha.2 it fails on a regression of more than 15% (my call).
   - These numbers are the revisit trigger in ADR 0005.

## 8. Safety design

Most of RumbuFS's risks are logic bugs, so the code is shaped to make the unsafe state hard to write.

1. **Fail-closed enums.**
   - `Visibility` and `Class` are integer enums whose zero value is the safe one. The [`exhaustive`](https://github.com/nishanths/exhaustive) linter checks every `switch` over them, so a new value cannot be left unhandled.
   - A class that is missing on the object is `Unset`, and `access` resolves it to the derived class ([ADR 0001](../decisions/0001-classification-defaults-and-public-pii.md)). Only `access` may do that, and it must.
   - An unknown or malformed value is not `Unset`: it fails closed to `private` and `sensitive`. That is my reading of ADR 0001's "strictest class that applies", and the Phase 0 metadata-format record confirms it.

   ```go
   type Visibility uint8
   const (
       Private Visibility = iota // zero value
       Public
   )
   func ParseVisibility(s string) Visibility {
       if s == "public" {
           return Public
       }
       return Private // missing, unknown or malformed
   }

   type Class uint8
   const (
       ClassUnset Class = iota // missing: access derives it from visibility
       ClassNone
       ClassInternal
       ClassPII
       ClassSensitive
   )
   func ParseClass(s string, present bool) Class {
       if !present {
           return ClassUnset
       }
       switch s {
       case "none":
           return ClassNone
       case "internal":
           return ClassInternal
       case "pii":
           return ClassPII
       case "sensitive":
           return ClassSensitive
       }
       return ClassSensitive // unknown or malformed: strictest
   }
   ```

2. **Keys that redact themselves.**
   - `key.Ref` (store plus `key.Key`) implements `slog.LogValuer`, `fmt.Stringer` and `fmt.GoStringer`. All three print `hmac:<32 hex>`, the HMAC of `store:key` with `RUMBUFS_LOG_HMAC_KEY`, as [ADR 0001](../decisions/0001-classification-defaults-and-public-pii.md) specifies.
   - `key.Init(secret)` is called once at startup. Until then, the three methods print `redacted`.
   - Drivers get the raw string through `Key.Raw()`. A `forbidigo` lint rule allows `Raw()` only in `internal/backend/...` and `internal/key`.
   - Keys stay hashed for every class, class `none` included. The `access.LogKey` exception that this overview once proposed for class `none` is not built (R175).
   - Leaking a key therefore takes extra code, not a missed step. Canary PII keys in CI check logs, problem bodies, metrics, spans and audit records.
3. **One decision point.** Every read, write, presign, mint, flip and public serve asks `access` for a decision. Handlers never read `rumbufs-*` metadata directly (enforced by the import-boundary test).
4. **Small shared state.** Shared mutable state lives in a few owned types: the key ring, caches, rate limiters and the budget semaphore. Everything else is per request. `go test -race` runs on every CI job, which narrows Go's main gap against Rust.
5. **Toolchain rules.** `CGO_ENABLED=0`; no `unsafe` (linter); `govulncheck` and `gosec` in CI; dependencies pinned and reviewed.
6. **Fuzzing.** The key constructor, rule matching, Range parsing and token parsing are fuzzed: briefly on every PR, ten minutes nightly.
7. **Outbound requests.** In v0.1, no request input can influence an outbound URL (a security blocker in the plan). From v0.4, every outbound URL goes through `netguard`'s SSRF-safe dialer.
8. **Threat model.** Version 1 is a Phase 0 exit gate. It is revisited before `0.5.0-beta.1` and v0.8. The [PII and visibility threat summary](pii-and-visibility.md#6-threat-model-summary) is its starting point.

## 9. Decided elsewhere

This overview does not pre-empt the Phase 0 decision records in the [delivery plan](../delivery-plan.md#phase-0-bootstrap-decisions-spikes-no-release). Those cover:
- URL shape and key grammar;
- metadata format, including `object_id` and unknown values;
- rule semantics, and overwrite and copy;
- token contents and the audit record;
- streaming and listing;
- config, including development mode;
- health, capabilities and the error catalogue.

Where a flow above depends on one of them, the flow names it. Calls marked "my call" or "my proposal" are open to the owner's veto.
