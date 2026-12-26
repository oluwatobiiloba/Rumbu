# RumbuFS threat model v1

- **Status:** Accepted by the owner on 2026-12-09 (R35, R39). Phase 0 exit-gate item; revisited before `0.5.0-beta.1` and v0.8 ([overview](../architecture/overview.md) section 8, item 8).
- **Starts from:** [PII and visibility, section 6](../architecture/pii-and-visibility.md#6-threat-model-summary). Every row there is carried into the tables below.
- **Sources of truth:** [ADRs 0001 to 0018](../decisions/), the [API contract](../../api/README.md), spikes [S1](../spikes/S1-presign-signed-headers.md) to [S6](../spikes/S6-list-cursors.md), the [overview](../architecture/overview.md) and the [delivery plan](../delivery-plan.md).
- **Scope:** RumbuFS v0.1 (a stateless Go REST API in front of S3-compatible buckets). Later releases are named only where a mitigation ships there. Nothing here is a mitigation that no record contains; gaps are listed in section 9 as "unmitigated in v0.1".

**How to read it.** Each threat has an ID, a STRIDE letter (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege), its mitigation with the record that settles it, and the release that ships it. Release names are the delivery plan's: `alpha.1` is `0.1.0-alpha.1`, `alpha.2`, `alpha.3`, `beta.1` is `0.1.0-beta.1`, then `v0.1.0` and later. "ADR 0010 s6" means section 6.

## 1. Assets

| Asset | Where it lives | If lost, leaked or forged | Protection |
| --- | --- | --- | --- |
| Object bytes, class `none` | Bucket | Low. They are meant to be served | Safe-serving headers; `attachment` unless an allowed inline type (ADR 0012 s3; plan v0.1 blockers) |
| Object bytes, class `internal` | Bucket | Moderate: internal documents | Keys hashed in logs; reads audited (ADR 0016 s4) |
| Object bytes, class `pii` (the default for any private object) | Bucket | High: personal data | Proxy or service-signed URL only; `no-store`; reads audited; keys HMAC-hashed (ADR 0001 s3) |
| Object bytes, class `sensitive` | Bucket | Highest | As `pii`, no direct presign either way, 5 minute link cap, never public (ADR 0001 s3, s4; ADR 0012 s5) |
| Access metadata (`rumbufs-visibility`, `-classification`, `-key`, `-id`, `-filename`, `-v`) | The object's own user metadata | A forged `public` exposes the object; a lowered class removes protections | Written only by the service; read fail-closed; signed into presigned PUTs (ADR 0009; S1) |
| Signing keys (`RUMBUFS_SIGNING_KEYS`) | Environment or `*_FILE` | Anyone holding one can mint any upload or download token | Key ring, first key signs, removal revokes (ADR 0012 s2); refuse startup if missing (ADR 0015 s3) |
| Log HMAC key (`RUMBUFS_LOG_HMAC_KEY`) | Environment or `*_FILE` | Keys, client IPs and token hashes in logs become guessable (pseudonymous, not anonymous; ADR 0016 s6) | Required outside dev mode; kept out of logs and spans |
| Cursor key (`RUMBUFS_CURSOR_KEY`) | Environment or `*_FILE` | Forged list cursors reach the provider as raw continuation tokens (ADR 0014 s2) | Ring format, same rules as the signing keys (ADR 0015 s3) |
| API keys (`rmb_<id>_<secret>`) | Held by callers; stored as `id:sha256:hex` in config | Scope-wide access | 256-bit secret, constant-time compare, dummy hash for unknown ids, `rmb_` prefix for secret scanners (ADR 0015 s4) |
| Provider credentials | Config or environment | Direct read and write of every object, bypassing RumbuFS | Secrets via `*_FILE`; TLS to the provider outside dev mode (ADR 0015 s2, s3). Least privilege is not specified (U9) |
| Audit records | Stdout lines in v0.1; chained table in v0.7 | Loss hides who read what; content leaks if they hold PII | Zero-PII schema (ADR 0016 s7); tamper-evident only from v0.7 (ADR 0004 s3) |
| Signed tokens in flight | URLs, browser history, referrers | Bearer capability until expiry | PASETO `v4.local`, claims encrypted, TTL caps by class (ADR 0012) |

## 2. Actors

| Actor | Trust |
| --- | --- |
| Operator | Trusted. Owns config, secrets, bucket credentials and the network in front of RumbuFS |
| API-key caller (a host application) | Authenticated, limited by scope and prefix. May be compromised |
| Browser of an end user | Untrusted. Holds only tokens, never API keys |
| Public visitor | Untrusted and anonymous |
| Provider (AWS, R2, B2, GCS, Garage, SeaweedFS) | Trusted for storage, not for behaviour. S1 to S6 show four providers disagree on edge cases |
| Anyone with bucket credentials outside RumbuFS | Outside RumbuFS's control (U5) |

## 3. Trust boundaries

| ID | Boundary | Crosses it |
| --- | --- | --- |
| B1 | Client (API-key caller) and RumbuFS | Authenticated REST on `/v1/stores/...`, list cursors |
| B2 | Browser and bucket (provider presigned URLs) | Presigned PUT and multipart parts, presigned GET for class `none` only |
| B3 | RumbuFS and provider | S3 API calls with the operator's credentials |
| B4 | Operator config and RumbuFS | YAML, env, `*_FILE`, flags, rules |
| B5 | Public visitor and the public route | Unauthenticated `GET /p/{store}/{key}`. From v0.2, under a rule with `public_redirect`, a presigned GET for class `none` leads the visitor on to B2 (ADR 0018) |
| B6 | Intake form and RumbuFS | `POST /v1/u/{token}` from a public page |
| B7 | Token holders and RumbuFS | `/v1/u/{token}`, `/parts`, `/complete`, `/v1/d/{token}` |

Proxies and CDNs in front of RumbuFS sit on B1, B5 and B7. Their effect on keys is covered in section 7 (SP8, SP9).

## 4. STRIDE per boundary

### 4.1 B1: client and RumbuFS

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| B1-1 | S | Stolen, guessed or forged API key | 256-bit random secret; constant-time compare; unknown ids hash a dummy so work is equal; one 401 body for every failure (ADR 0015 s4) | alpha.1 |
| B1-2 | S | Credential checks reveal what was wrong | Fixed order: signature before expiry, authentication before scope and prefix, scope and prefix before any backend call (ADR 0017 s3) | alpha.1 |
| B1-3 | T | Client sets visibility or class by sending `x-amz-meta-*` on a proxy write | RumbuFS forwards no client metadata and stamps its own six names over anything sent (ADR 0009 s6) | alpha.3 |
| B1-4 | T | Client lowers a class by overwrite, copy, move or PATCH | Class is the highest of rules, request and existing explicit class; never lowered; explicit request to lower is `409 class_cannot_be_lowered` (ADR 0001 s2; ADR 0010 s5) | alpha.3 |
| B1-5 | T | Request-side visibility or class leaks through URLs and access logs | They travel as `Rumbufs-Visibility` and `Rumbufs-Classification` headers, not query parameters (R34; ADR 0010 s6) | alpha.3 |
| B1-6 | T | Forged or edited list cursor sends client-chosen bytes to the provider | `base64url(payload).base64url(mac)`, HMAC-SHA256 under `RUMBUFS_CURSOR_KEY`, 4 KiB cap, bound to store, prefix, delimiter and sort; every failure is one `400 cursor_invalid` (ADR 0014 s2) | alpha.2 |
| B1-7 | R | A caller denies a read, write or access change | One audit record per state change or classified read, with actor, `object_id`, `key_hmac`, `request_id`; refusals written as `auth.fail` or `policy.deny` (ADR 0016 s4, s5). Stateless mode keeps log lines only (ADR 0004 s1) | alpha.3 (actor `api_key` ids from alpha.1) |
| B1-8 | I | Raw PII key in logs, errors, metrics, spans or audit | Keyed-HMAC redaction in `key.Ref`; `Raw()` limited by lint; problem `detail` never holds a key; no `instance`; canary tests in CI (ADR 0001 s5; ADR 0017 s2; overview s8 item 2) | alpha.3 |
| B1-9 | I | Download XSS from an uploaded file | `attachment` by default, `nosniff`, sandboxing CSP, never inline HTML or SVG (plan v0.1 blockers; ADR 0001 s3) | alpha.3 |
| B1-10 | I | Caller who cannot read an object copies it somewhere readable (publishing what it cannot read) | Copy and move need `objects:read` on the source (owner decision 2026-12-09; API README call 1). Copy and move do not carry `rumbufs-key: generated`, so a copy cannot unlock public PII under a readable key (ADR 0009 s5) | alpha.2 (flow); class rules alpha.3 |
| B1-11 | I | Access state of an object is read without `objects:read` | `include=access` and every read operation need `objects:read` (API README call 1) | alpha.3 |
| B1-12 | D | Large or slow uploads exhaust memory | 8 MiB parts, 64 MiB shared budget, at most 16 concurrent part-uploading requests, `503 budget_exhausted` after 1 s, per-part read deadline of 60 s with `408 client_timeout`, broken body aborts the multipart upload (ADR 0013; S5). From beta.1 also 30 s for a JSON body and 5 s for a body that no route reads (R211) | alpha.1 |
| B1-13 | D | Fan-out and bodies: batch delete, form fields, `bound_meta`, cursor | 1,000 keys per batch; form fields 64 KiB total; one file per form; `bound_meta` 1 KB; cursor 4 KiB (API README call 12; ADR 0013 s5; ADR 0012 s4; ADR 0014 s2) | alpha.2 |
| B1-14 | D | Request flood on authenticated routes | Not mitigated before `0.5.0-beta.1` (U2) | 0.5.0-beta.1 |
| B1-15 | E | Key with `objects:write` publishes a file | Asking `public` above the rule default needs `access:write` (ADR 0010 s6, R26); `max_visibility` ceiling (`visibility_above_ceiling`); `pii` public only under a generated key, `sensitive` never | alpha.3 |
| B1-16 | E | Key with `access:write` publishes an unclassified private file | Accepted trade-off (ADR 0001 s2). Classify prefixes that must never be public; `audit-public` reports public objects (v0.2) | v0.2 (report) |
| B1-17 | E | Client reaches RumbuFS's internal prefix | `.rumbufs/` is reserved: `403 reserved_prefix`, never listed (ADR 0008; ADR 0014 s4) | alpha.1 |
| B1-18 | E | Key outside the credential's prefixes, reached through an encoded path | Prefix check runs on the decoded key after one decode; `%2E`-style dot segments are `400 invalid_key`; the cursor's store and prefix are re-checked against the request on every page (ADR 0007 s5, s8; ADR 0014 s2) | alpha.1 |

### 4.2 B2: browser and bucket (presigned URLs)

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| B2-1 | S | A presigned URL is stolen and used by someone else | Short lifetimes capped by class (24 h `none`, 15 min `pii`, 5 min `sensitive`); presigned GET only for class `none`; any holder can use a bearer URL until expiry (accepted, section 8) | beta.1 |
| B2-2 | T | Browser forges `rumbufs-visibility: public`, changes class, or adds ACL or grant headers | Access names are signed in; S1 T1 to T4, T6 to T9, T11, T12 all rejected and nothing stored on garage, seaweedfs, aws and r2. A direct upload is always stamped `private`; requested visibility is the token's `vis`, applied at `complete` (S1; ADR 0011 s4, s5) | beta.1 |
| B2-3 | T | Browser alters `Content-Type` to serve active content | `Content-Type` is signed; changing it is rejected (S1 T8). Serve-time headers still apply (B1-9) | beta.1 |
| B2-4 | T | Browser uploads more than declared | See SP1: `Content-Length` is unsigned, so size is enforced at `complete` | beta.1 |
| B2-11 | T | Browser swaps the file while `complete` runs, so that an unchecked one is published | The copy that publishes is conditional on the ETag that was checked; a swapped file is checked from the start (R201). A store without `conditional_copy` gets no `public` presigned PUT | beta.1 |
| B2-12 | T | Holder of a multipart token stores more, fewer or other parts than declared | `complete` compares every stored part with the plan made at mint and aborts the upload before it becomes an object (R203). Part URLs stop with the token and are refused once the rules forbid direct uploads (R205) | beta.1 |
| B2-5 | R | Direct transfers bypass RumbuFS's request path | `token.mint` and `url.mint` are audited at mint; the write is audited at `complete` (`object.write`); reads through a provider-presigned GET exist only for class `none`, which is not audited (ADR 0016 s4) | beta.1 |
| B2-6 | I | Presigned GET exposes classified bytes outside RumbuFS | Issued only for class `none`; otherwise `409 presign_not_allowed` (ADR 0001 s3, R33, R199). A class raised later is U12. Download goes through a service-signed URL (ADR 0012) | beta.1 |
| B2-7 | I | Provider whose presign behaviour is untested (b2, gcs) lets forgery through | Any target that fails T1, T2, T3, T4, T6 or T7 gets the quarantine path, or its preset disables direct presign for classified prefixes (S1 conclusion; plan Phase 4 gate). b2 and gcs have not been run (section 8; owner ruling R40) | beta.1 |
| B2-8 | D | Oversized or abandoned direct uploads fill the bucket | `complete` deletes an object over `max_bytes`; the orphan sweeper aborts multipart uploads that never complete. An uncompleted single PUT stays, `private` (R178) (ADR 0011 s5; ADR 0017 s1). No quota in v0.1 (U3) | beta.1 |
| B2-9 | E | Token minted earlier outlives a tightened rule or raised class | Redemption and `complete` re-check class cap, `signed_url_max_ttl`, `max_bytes` and allowed types; a token over any of them is `token_invalid`, never trimmed (ADR 0012 s3, s5) | beta.1 |
| B2-10 | E | Visibility requested at mint is no longer legal at `complete` | Re-evaluated at `complete`; if now illegal the object stays `private` and `complete` returns the matching 409 (ADR 0011 s5) | beta.1 |

### 4.3 B3: RumbuFS and provider

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| B3-1 | S | Traffic to the provider is intercepted or the endpoint is spoofed | Plain-HTTP endpoints are refused outside `RUMBUFS_DEV=true`; the published image never sets dev mode (a release check greps the Dockerfile and image env) (ADR 0015 s3) | alpha.1 |
| B3-2 | T | Provider answers with missing, odd or foreign metadata | Fail closed: unknown visibility is `private`, unknown class is `sensitive`, `rumbufs-v` other than 1 is private and sensitive; only the six `rumbufs-*` names are read (ADR 0009 s3, s6) | alpha.3 |
| B3-3 | T | Provider behaviour differs on conditions, ranges and 304 | See SP4 to SP7: RumbuFS strips `If-*`, evaluates locally and never relays a backend status other than 200 or 206 for a verified public object (ADR 0011 s6) | alpha.3 |
| B3-4 | T | A flip loses content headers or overwrites a concurrent writer | Copy-to-self resends the six content headers read from a HEAD; `CopySourceIfMatch`; one retry then `409 copy_conflict` (S3; ADR 0011 s2). Untested attributes in U6 | alpha.3 |
| B3-5 | I | Backend error bodies or headers (`x-amz-request-id`, ETag on 304) reach the client | Never copied; every error is built locally (ADR 0011 s6, R19; ADR 0017 s2) | alpha.1 (public route alpha.3) |
| B3-6 | I | Provider credentials in logs or errors | Secrets handled as secrets and redacted (plan v0.1 blockers); `*_FILE` supported; a value and its `_FILE` together refuse startup (ADR 0015 s2) | alpha.1 |
| B3-7 | D | Provider outage, hang or list loop | Per-route timeouts; backend failure is `503 backend_unavailable`, never 404; list walks have a repeat-token guard, page cap and per-request timeout (ADR 0017 s4; ADR 0014 s3; S6) | alpha.1, list alpha.2 |
| B3-8 | D | One bad store drains every replica | `/ready` returns 200 with a `degraded` list; 503 only while starting or draining (ADR 0015 s5) | alpha.1 |
| B3-9 | E | A request influences an outbound URL (SSRF) | In v0.1 no request input can reach an outbound URL (security blocker, overview s8 item 7); the endpoint is operator config. SSRF-safe dialer and test suite from v0.4 | alpha.1 (guard); v0.4 (dialer) |
| B3-10 | E | RumbuFS's provider credential is wider than it needs | Not specified (U9) | n/a |
| B3-11 | I | Bucket credentials leak, so classified objects are read in plaintext | Accepted. Service-side encryption is deferred (ADR 0002); at-rest protection is the provider's | after v1.0 |
| B3-12 | D | The sweeper aborts an upload that is still wanted: another tool's, or a young one when a clock is wrong | It never touches a finished object. The age is 48 h, at least 25 h, above the longest token life; an upload without a date is left alone (R181, R206). It cannot tell another tool's upload from its own: a startup log line and the deployment notes say so, and `sweep_multipart: false` turns it off per store. A clock that runs more than 24 h ahead is not detected | beta.1 |

### 4.4 B4: operator config

The operator is trusted. The threats here are mistakes and a compromised config channel.

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| B4-1 | T | Typo or unknown key silently weakens policy | Strict config: unknown key refuses startup, naming the key; `${VAR}` expanded in values only, unset variable refuses startup (ADR 0015 s2) | alpha.1 |
| B4-2 | T | Rule combinations weaken protection | Ceilings: every matching rule applies, strictest wins; class is the highest of all matching rules; `public_cache_ttl` over 1 h and `tokens.ttl_cap.*` above defaults refuse startup (ADR 0010 s4, s5; ADR 0012 s5) | alpha.3 |
| B4-3 | T | Dev mode in production | Generated keys and plain HTTP only with exactly `RUMBUFS_DEV=true`; loud warning; image check (ADR 0015 s3) | alpha.1 |
| B4-4 | R | Config changes cannot be attributed | `config.load` audit event at start and reload (ADR 0016 s4) | alpha.1 |
| B4-5 | I | Operator cannot see the effective policy of a key | `rumbufs policy explain <store> <key>` (ADR 0001 s2; ADR 0010 s7, settled by R158) | alpha.3 |
| B4-6 | I | A secret is committed or exposed in a config file | `*_FILE` secrets; API keys stored hashed; `rmb_` prefix for scanners (ADR 0015 s2, s4) | alpha.1 |
| B4-7 | D | Missing secret leaves a half-working service | Any of the three secrets missing refuses startup outside dev mode (ADR 0015 s3) | alpha.1 |
| B4-8 | E | A wrong provider preset claims a capability the provider lacks | Presets are declared truth; `rumbufs probe` checks them; `501 capability_not_supported` at use; b2 and gcs flags unset until run (ADR 0015 s6; owner ruling R40) | alpha.2 |
| B4-9 | E | `default_classification: none` or a `classification: none` rule removes PII handling | Deliberate opt-out; docs state it (ADR 0001 s2; PII and visibility s4). There is no startup advisory (ADR 0004 consequences) | alpha.3 |

### 4.5 B5: public visitor and the public route

Covered in full in section 5.

### 4.6 B6: intake form and RumbuFS

Covered in full in section 6.

### 4.7 B7: token holders (`/v1/u/{token}`, `/v1/d/{token}`)

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| B7-1 | S | Forged or hand-built token | PASETO `v4.local` (authenticated encryption); key chosen from the `kid` footer, which is authenticated once decryption succeeds (ADR 0012 s1) | beta.1 |
| B7-2 | S | Upload token replayed as a download token or the reverse | Purpose string `rumbufs/upload/v1` or `rumbufs/download/v1` bound as the PASETO implicit assertion (ADR 0012 s1) | beta.1 |
| B7-3 | T | Token claims edited (class, key, limits) | Claims are encrypted and authenticated; any edit fails verification as `token_invalid` (ADR 0012 s1) | beta.1 |
| B7-4 | R | A token redemption cannot be attributed | `url.redeem` and `intake.upload` records; actor `id` is the keyed HMAC of the whole token (download) or the `jti` (upload, intake); raw tokens never recorded (ADR 0016 s3, s7). The mint's record has the same value as `token_id`, so a use leads to the API key that allowed it (R214) | beta.1 |
| B7-5 | I | Token reveals key, class or limits in URLs, history or referrers | Claims encrypted; the `kid` is the only clear field (ADR 0012 s1) | beta.1 |
| B7-6 | I | Error order confirms a forged token | Signature is checked before expiry, so `token_expired` never confirms a forgery (ADR 0017 s3) | beta.1 |
| B7-7 | I | Download token for a now-higher class keeps a long link alive | Redemption HEADs the object and rejects if the current class cap or `signed_url_max_ttl` is shorter than `exp - iat`; the object about to be sent is judged again on its own metadata (ADR 0012 s3; R193) | beta.1 |
| B7-8 | D | Replay of a leaked token until it expires | Accepted in stateless mode; bounded by TTL caps (`pii` 15 min, `sensitive` 5 min), `max_bytes` and rate limits. `max_uses` and `max_downloads` need the index and give `400 requires_index` (ADR 0003; ADR 0012 s4) | v0.3 (`max_uses`, `max_downloads`) |
| B7-9 | D | Rotation or key leak | Removing a key revokes every token it signed; a leaked key exposes every token it ever signed until removed (ADR 0012 s2, consequences). Unknown `kid` is `token_revoked` | beta.1 |
| B7-10 | E | A part-URL token holder completes or aborts the upload | Open. Parts, `complete` and abort share one upload token (API README calls 4 and 22). Abort by a holder is harmless (the holder could stop sending anyway); `complete` runs the same checks as for the intended client, so the effect is limited to finishing the holder's own upload. Listed under my calls | beta.1 |

## 5. The public route

`GET /p/{store}/{key}` has no credential. It is the only unauthenticated data path, so it gets its own table. Read with [ADR 0001 s4](../decisions/0001-classification-defaults-and-public-pii.md), [ADR 0011 s6](../decisions/0011-overwrite-and-copy.md), [ADR 0017 s4](../decisions/0017-state-rule-and-errors.md) and [S2](../spikes/S2-conditional-responses.md).

**What the route guarantees**
- It serves an object only if it is stamped `rumbufs-visibility: public`. It never infers public from a prefix, so attaching RumbuFS to an existing bucket exposes nothing.
- Missing, unstamped and private objects, and invalid keys, return the same 404 bytes and headers, on GET, Range and conditional requests. The 404 body is fixed and has no `detail` or `request_id`.
- Any backend failure (unreachable, timeout, 5xx) or internal error before the response starts returns the same fixed 503. This is identical for public, private and missing objects because it happens before visibility is known. A failure after the response starts closes the connection.
- The only other answers are 200, 206, 429 and a locally built 304, 412 or 416 for an object already verified public. No backend status other than 200 and 206 is ever relayed (R19).
- **Amended 2026-12-26 (R239, v0.2):** and a 302 to the store, for an object already verified public, of class `none`, under a rule with `public_redirect: true` ([ADR 0018 s2](../decisions/0018-public-report-and-redirect.md)).

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| P-1 | S | Visitor passes for someone with access | No identity exists on the route; nothing it serves depends on identity | alpha.3 |
| P-2 | T | Unstamped or hand-edited metadata makes an object public | Only the exact value `public` counts; unknown, mixed-case or malformed values are `private`; an object stamped `public` with an unknown class is `sensitive` and gets the 404 (ADR 0009 s3) | alpha.3 |
| P-3 | T | A client-supplied `If-*` or Range header drives backend behaviour | Never forwarded. Conditions are evaluated in RumbuFS after visibility is known (SP5, SP6) | alpha.3 |
| P-4 | R | Public reads of `pii` cannot be traced | Every public read of a `pii` object is audited; actor type `public` with a hashed `client_ip`. Public 404s and 429s are counted in metrics, not audited (ADR 0001 s4; ADR 0016 s3, s4) | alpha.3 |
| P-5 | I | Telling private from missing (existence oracle) | One backend call each (HEAD first for Range and `If-Range`), byte-identical 404s, `Cache-Control: no-store` on problem bodies, 412 and 416 only after visibility is known (ADR 0011 s6; S2). Latency of an existing versus a missing object was measured on AWS and R2 on 2026-12-13, and a small gap remains (U7) | alpha.3 |
| P-6 | I | **Public PII**: a `pii` object that is public is crawled, guessed, cached or embedded | Only under a generated key (`rumbufs-key: generated`), else `409 public_pii_needs_opaque_key`; `X-Robots-Tag: noindex, nofollow`; `Referrer-Policy: no-referrer`; `Cache-Control: no-store` unless a rule sets `public_cache_ttl` of at most 1 h; inline only for PNG, JPEG, WebP and GIF, attachment otherwise, never SVG or HTML; every read that returns a body audited (R172); per-IP rate limit (ADR 0001 s4; PII and visibility s6) | alpha.3 |
| P-7 | I | `sensitive` object served publicly | Never: `409 sensitive_cannot_be_public` on any attempt; the route returns 404 for it even if the stamp says `public` (ADR 0001 s4; ADR 0009 s3) | alpha.3 |
| P-8 | I | A CDN copy of public PII outlives a flip to private | `no-store` by default, TTL capped at 1 h; the docs state the lag; CDN purge webhook in v0.7 (ADR 0001 s4) | alpha.3 (default); v0.7 (purge) |
| P-9 | I | Backend headers or bodies reach the visitor | Never relayed (R19). After a redirect the store answers itself: see P-19 and P-21 (v0.2); a 304 from aws or r2 carries visibility metadata and is still discarded (SP4) | alpha.3 |
| P-10 | I | A flip to private is not seen by a replica | Visibility is read from the object on every request; only a size-bounded negative cache (private or missing) is held, so a flip to private takes effect at once. A flip to public may stay a 404 on another replica for the negative-cache TTL (5 s by default, `public.negative_cache.ttl`; fail-closed direction). The replica that performed the write, create or flip forgets the key at once. The cache is keyed by the key's HMAC ref, holds no raw key and never holds an error (R173). A CDN in front adds its own lag up to `public_cache_ttl` | alpha.3 |
| P-11 | D | Flood on the public route | Per-IP limiter with size-bounded LRU; bounded negative cache; backend and internal errors are not cached (ADR 0017 s4; overview s7). The limiter is per replica and keyed by the address the trusted-proxy resolver returns (U1, closed). It bounds RumbuFS's memory (10,000 clients, IPv6 by `/64`), not an adversary who controls more than 10,000 `/64` prefixes: an evicted bucket refills, so that attacker is the CDN's or proxy's to stop | alpha.3 |
| P-12 | D | Every public hit costs a backend call | Accepted: a ranged GET costs HEAD plus GET; a conditional request may start a transfer RumbuFS discards (ADR 0011 consequences). Caching in front is the operator's | alpha.3 |
| P-13 | E | A file's own content attacks the visitor's browser | Attachment by default, `nosniff`, sandboxing CSP, no inline HTML or SVG (plan v0.1 blockers) | alpha.3 |
| P-14 | E | Visibility changes through the public route | None: `GET` only (API README call 13); no `HEAD`, no `versionId` accepted or forwarded (ADR 0011 s3) | alpha.3 |
| P-15 | I | A redirect hands a classified object to a visitor without an audit line | The stamp, the class and the rules are judged on every request, and only class `none` gets a link. Everything else is streamed, or is the 404 (ADR 0018 s2) | v0.2 |
| P-16 | I | A redirect shows that a private object exists | One HEAD first for every name under the rule, whatever is stored; same 404 bytes. U7 stays as it is | v0.2 |
| P-17 | S | A visitor steers the redirect to a host of their choice | The host comes from `presign_endpoint` or `endpoint` only; no request header and no key changes it | v0.2 |
| P-18 | I | A redirect link is passed on, cached or logged | 5 minutes at most (R240), `Cache-Control: no-store`, `Referrer-Policy: no-referrer`; RumbuFS writes it to no log, metric or error. A copy works until it expires (U12, accepted for class `none`, R242) | v0.2 |
| P-19 | E | A redirected file attacks the visitor's browser | The type and `attachment` are signed into the link, inline only for PNG, JPEG, WebP and GIF. The store's answer has no `nosniff` and no `sandbox`, but its host is not the host of RumbuFS (accepted, R242). Do not put `presign_endpoint` on the site of an application | v0.2 |
| P-20 | D | Downloads after a redirect pass the per-visitor limit | Accepted (R242): the limit counts redirects. The store carries the traffic, and the operator pays for it | v0.2 |
| P-21 | I | The store shows a redirected visitor the metadata of the object | An object with metadata that RumbuFS did not write is streamed (R245). The entries of RumbuFS are shown: ID, visibility, class, key mark and file name | v0.2 |

## 6. Write-only intake

An intake token lets a public form put a file into private PII storage with no read, list, overwrite or delete rights ([ADR 0003](../decisions/0003-write-only-intake-and-redacted-copies.md), [ADR 0012](../decisions/0012-tokens-and-key-ring.md), overview 3.5).

**What the mode guarantees**
- The token is minted by an authenticated caller (`objects:write`) and locks store, prefix, class, `max_bytes`, MIME types and expiry. It has no `key` and no `vis`.
- Visibility is forced `private`. The client's filename and path are ignored: the key is `<prefix><UUIDv7>`, stamped `rumbufs-key: generated`.
- MIME type is sniffed from the file's bytes and size is enforced while streaming. The class cannot be below the prefix's class.
- The response is a receipt only: `{object_id, sha256, size_bytes, classification}`. No key, bucket name or download URL, so the holder gets no read capability.
- Rotating (removing) the signing key revokes every outstanding token.

| ID | | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| I-1 | S | Someone else's token used to upload | Bearer token with encrypted claims; short default life: 15 minutes, never above the class cap (the lower applies) (ADR 0003; ADR 0012 s5) | beta.1 |
| I-2 | T | Form field or header picks the key, visibility or class | Intake tokens carry `prefix` only; key generated; visibility forced `private`; class can be raised, never lowered below the prefix's (ADR 0003; ADR 0012 s4) | beta.1 |
| I-3 | T | A disguised file type (script as image) | The declared type must be in `types` and agree with the first 512 bytes (R191, R196); mismatch is `415 unsupported_media_type`. A file sent as `application/octet-stream` claims no type and is not checked. Serving is still attachment-only for non-images (ADR 0003; ADR 0011 s5) | beta.1 |
| I-4 | R | Intake cannot be matched to the host application's records | `intake.upload` audit record with the token `jti`; `object.created` carries `intake: true` and `bound_meta` (log line before v0.4, signed webhook after) (ADR 0003; ADR 0016 s4) | beta.1 |
| I-5 | I | The uploader reads back, lists or learns the key | Receipt only; no read scope; the token cannot list or GET; responses expose no key (ADR 0003) | beta.1 |
| I-6 | I | PII in the audit record or events | Records name `object_id` and `key_hmac`; `bound_meta` is at most 1 KB and is the host's choice; no raw PII in events (ADR 0003; ADR 0016 s7) | beta.1 |
| I-7 | I | Existence of other objects revealed by overwrite errors | A generated key cannot collide with another caller's key in practice (UUIDv7), and the token cannot name a key | beta.1 |
| I-8 | D | A leaked or abused token fills storage or spams | Per-IP and per-token rate limits; `max_bytes` enforced while streaming; one file per request; expiry. Without an index there is no `max_uses`, so a leaked token can be replayed until expiry within its limits; the docs say so (ADR 0003 s1). Client-IP source is U1 | beta.1; `max_uses` v0.3 |
| I-9 | D | Slow-upload attack through the intake route | Same budget, per-part read deadline and `408 client_timeout` as other proxied uploads (ADR 0013 s4) | beta.1 |
| I-10 | E | An intake token is used to overwrite or delete | No key claim and a generated key: it can only create new objects | beta.1 |
| I-11 | E | Intake upload lands in a prefix with a weaker class | Class stamped is the highest of the token's `cls` and the matching rules; redemption re-checks current rules (ADR 0012 s5; ADR 0010 s5) | beta.1 |

## 7. Spike-derived threats

| ID | Spike | Threat | Mitigation | Ships |
| --- | --- | --- | --- | --- |
| SP1 | S1 T10 | **`Content-Length` is unsigned.** A presigned PUT accepts a body longer than declared and keeps the first bytes (200 on garage, seaweedfs, aws and r2), so the URL does not bound object size | Size is enforced at `complete`: HEAD (multipart: sum `ListParts`), compare with `max_bytes` and the declared size and check the first bytes against the type. Over `max_bytes` is `413`, a differing size `422 upload_mismatch`, bytes of another type `415`; the object is deleted and no `object.created` is emitted. Until `complete`, the oversized object exists but is stamped `private` (ADR 0011 s5). Signing `Content-Length` was not tried | beta.1 |
| SP2 | S1 T1 to T12 | Forged `public`, ACL or grant headers on a presigned PUT | All rejected, nothing stored, on four targets; quarantine fallback for any target that fails T1 to T4, T6 or T7 (ADR 0011 s4). b2 and gcs not run | beta.1 |
| SP3 | S1 T5 | Unsigned extra metadata riding on a presigned PUT | Rejected on all four targets; RumbuFS additionally reads only its six names and ignores every other, including unknown `rumbufs-*` (ADR 0009 s6) | alpha.3 |
| SP4 | S2 C1 | **A provider puts visibility metadata on a 304** (aws and r2 do; garage and seaweedfs do not), so a relayed 304 would confirm an object exists and reveal its stamp | RumbuFS never forwards `If-*`, so it never gets a backend 304 to relay, never reads metadata from a 304, and builds its own 304 only for a verified public object (ADR 0011 s6; ADR 0009 s6) | alpha.3 |
| SP5 | S2 C3, C6 | **Providers differ on conditions.** aws returns 200 for a future `If-Modified-Since`, r2 returns 304; with a wrong `If-Range` aws returns the full body, r2 a 206 | RumbuFS strips `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` and `If-Range`, and evaluates them itself against the returned ETag and Last-Modified once visibility is known (ADR 0011 s6) | alpha.3 |
| SP6 | S2 Range | Range and 416 as an existence oracle | HEAD first for every Range or `If-Range`; private and missing each cost one backend call and give the same 404; 416 only after visibility is known and validated against the HEAD length (ADR 0011 s6) | alpha.3 |
| SP7 | S2 C8, C9 | r2 answers 400 to multi-range and malformed Range, even for a missing key | General rule R19: no backend status except 200 or 206 is forwarded; RumbuFS validates the Range itself and sends only a valid one (ADR 0011 s6) | alpha.3 |
| SP8 | S4 | **Proxy rewriting of keys.** nginx `proxy_pass` with a URI part rewrote 16 corpus cells and moved 6 out of the route (`a//b`, `/a`, `a/./b`, `a/../b` become other objects) | Deployment requirement: nginx `proxy_pass http://upstream;` with no URI and no `rewrite`; Caddy default; the router does no path cleaning, no slash merging or trimming (ADR 0007 s5, s6, s7). A deployment test should fail on any rewriting proxy (S4 conclusion 6). Cloud load balancers and CDNs untested | alpha.1 (router); v0.1.0 (deploy docs and test) |
| SP9 | S4 | **Router and client rewriting.** The generated TypeScript client turns key `.` into `/objects/` and `..` into `/v1/stores/s/`, so an object delete could hit the store route | Keys that are `.`, `..` or contain a `.` or `..` segment are `400 invalid_key` everywhere (ADR 0008, R23); `%2E` forms are `400`; `%252E` is the literal key (ADR 0007 s8). The contract has no operation on the store resource | alpha.1 |
| SP10 | S4 | **Encoded slashes** read as separators or decoded twice, so one key is checked and another acted on | `%2F` means the byte `/`, never a separator; percent-decoding happens once after routing on the raw path (branch on `RawPath`); `a%2Fb` and `a%252Fb` are different keys (ADR 0007 s5) | alpha.1 |
| SP11 | S4 B2 | **r2 collapses NFC and NFD** spellings into one key (a second put overwrote the first), so two callers' keys can collide | Keys must be NFC; a non-NFC key is `400 invalid_key`; RumbuFS never normalises (ADR 0008, R24). Existing non-NFC objects become unaddressable and are omitted from listings (ADR 0008 existing buckets) | alpha.1 |
| SP12 | S4 | r2 refuses all dot-segment keys while aws stores them, so one key set behaves differently by provider | Rejected on every provider (ADR 0008 rule 3). Proven with the Go SDK only | alpha.1 |
| SP13 | S6 | **r2 cursor loops.** A `StartAfter` walk returned a key twice; a token walk made 75,458 pages for 50 listings; `IsTruncated=true` was followed by an empty page; one prefix hung at `MaxKeys=5` | Loop guards are mandatory: stop on a repeated token and on a page cap, per-request timeout, never `StartAfter` with a token, empty truncated page handled with a hop limit; on a trip the request fails with the backend-failure response, never a silent end (ADR 0014 s3). Cursor is a MAC-wrapped provider token, not a `StartAfter` key (ADR 0014 s2) | alpha.2 |
| SP14 | S6 | An incomplete or reordered r2 listing leads a caller to miss objects (for example in a cleanup or an audit) | RumbuFS promises only "each entry once, in the provider's order" for a store whose compat run is green, and documents the r2 deviation (ADR 0014 s1). Matters again for `audit-public` (v0.2) and erasure (v0.7) | alpha.2 |
| SP15 | S5 | Truncated body stored as a complete object; memory exhaustion by many or slow uploads | Any read error other than `io.EOF`, including `ErrUnexpectedEOF`, aborts the multipart upload and never completes (S5 M3-abort, local only); budget, concurrency cap and read deadline (ADR 0013) | alpha.1 |
| SP16 | S3 C1 | **A flip without the content headers drops them.** `MetadataDirective: REPLACE` empties all six; losing `Content-Disposition` would silently remove `attachment` handling | Resend all six headers, read from a HEAD just before the copy; compat test for a flip on every provider (S3; ADR 0011 s2; ADR 0009 verification 6) | alpha.3 |
| SP17 | S3 C4 | A concurrent write during a flip is overwritten, or a flip is lost | `CopySourceIfMatch` returns 412 on all four targets with the writer's object untouched; one retry then `409 copy_conflict`; where `conditional_copy` is false, HEAD-compare and last writer wins (ADR 0011 s2) | alpha.3 |
| SP18 | API | **Copy and move on a source the caller cannot read** would publish it (copy a private object into a public prefix) | Copy and move need `objects:read` on the source (and move needs `objects:delete`); the source side is written as `object.read` in the audit; explicit class travels and never goes down (API README call 1; ADR 0016 s4; ADR 0001 s2) | alpha.2 |

## 8. Accepted risks

These are decided or documented by a record, or are properties of the design, and are not open.

| ID | Risk | Why accepted | Source |
| --- | --- | --- | --- |
| A1 | `/metrics` has no authentication | Owner decision R38 (2026-12-09); operators restrict it at the network. Labels use hashed keys | API README call 14; ADR 0015 s7 |
| A2 | `/health`, `/ready` and `/version` are unauthenticated and disclose the version and degraded store names | Needed by orchestrators; operators restrict at the network if wanted | API README call 15; ADR 0015 s5 |
| A3 | `@redocly/cli` is pinned at the top level only; its transitive npm dependencies are fetched unpinned in CI. **Closed 2026-12-25:** it also builds the API page of the docs site now, so it comes from a lockfile with checksums, and the job that runs it cannot publish | The tool only lints the contract and runs in CI, not in the image | API README call 24 |
| A4 | B2 and GCS have not been tested (S1 to S6); Phase 0 closes with them untested and the design unchanged, and S1 to S4 run on them before either is listed as supported (owner ruling R40, 2026-12-09); their presets leave capability flags unset | Direct presign for classified prefixes is disabled where a provider fails S1, or the quarantine path is used. No claim for providers never run | S1; ADR 0015 s6; plan v0.1 not-before list |
| A5 | `Idempotency-Key` is in memory, per replica and best effort; a retry that lands on another replica, or after a restart, repeats the action | State rule; durable from v0.4 with an index | ADR 0017 s1; API README call 20 |
| A6 | Service-side envelope encryption and FIPS 140-3 are deferred; a leaked bucket credential exposes classified objects in plaintext | A custom format is a permanent risk and breaks presign, Range and copy. The deployment guide says so | ADR 0002 |
| A7 | Redacted public copies are deferred to after v1.0; use hardened public PII or an application-managed copy | Needs the index | ADR 0003 s2 |
| A8 | Stateless tokens are replayable until expiry; no per-token revocation without an index; a leaked signing key exposes every token it signed until removed | No database in v0.1; TTL caps and key removal limit the damage | ADR 0003; ADR 0012 |
| A9 | Stateless mode is not HIPAA-ready: the audit trail is log lines, with no tamper evidence until v0.7 and no `audit.fail_closed` | Honest limit, documented | ADR 0004 s1, s3 |
| A10 | No startup check catches a misconfigured regulated deployment; `rumbufs doctor` is a post-v1.0 candidate | Owner chose documentation over enforced profiles | ADR 0004 |
| A11 | Erasure versus retention conflicts are left to the operator (Object Lock) | RumbuFS enforces no retention | ADR 0004 s1 |
| A12 | Someone with `access:write` can publish an unclassified private file, and it becomes class `none` | Keeping "upload private, then publish" | ADR 0001 s2 |
| A13 | HEAD-then-write: a concurrent writer can win a class raise. Last writer wins only where `conditional_put` is false (garage, b2, gcs, custom) and in a race with a writer outside RumbuFS. On aws, r2 and seaweedfs a lost race is `409 write_conflict` and nothing is stored (amended 2026-12-13, R159) | Conditional writes are adopted where the store honours them (`CPUT-OBS`) | ADR 0011 s1, as amended |
| A14 | Hashed values in logs are pseudonymous: anyone with `RUMBUFS_LOG_HMAC_KEY` can test guessed keys, IPs and subjects; rotating the key breaks correlation | Stated in the docs | ADR 0001 s5; ADR 0016 s6 |
| A15 | A list cursor is not bound to the API key: another key with the same scope may continue it | Every request is authorised on its own | ADR 0014 s2 |
| A16 | r2 listings may be incomplete or out of order; no `ordered_listing` flag | Documented deviation in the [compat matrix](../compat/matrix.md) | ADR 0014 s1 |
| A17 | Reads of class `none` are not audited, and public-route 404s and 429s are only counted | Volume; zero-PII design | ADR 0016 s4 |
| A18 | Evidence limits: S5 concurrency and abort were not run on a real provider; dot-segment rejection proven with the Go SDK only; S2 untested for `If-Unmodified-Since`, several validators and zero-byte objects | Become Phase 1 and 2 compat tests | S5; ADR 0008 not verified; ADR 0011 s6 |
| A19 | PASETO library and version are not chosen; parser defaults and `govulncheck` are to be verified at Phase 4. **Closed 2026-12-22 (R182):** `go-paseto` v1.6.0, with `exp` checked by RumbuFS after decryption | Checked on pkg.go.dev only | ADR 0012 s1 |
| A20 | A bearer URL (`/v1/d/{token}`, presigned) can be used by whoever holds it until expiry | TTL caps by class; `max_downloads` needs the index (v0.3) | ADR 0012; ADR 0017 s1 |
| A21 | `include=access` is available on list only | One object's access state is read with `GET /v1/stores/{store}/access/{key}` (owner ruling R36, 2026-12-09) | API README call 21 |
| A22 | Rate limiter and negative cache are in memory, per replica | State rule; with N replicas the effective limit is N times the setting | ADR 0017 s1 |

## 9. Unmitigated before Phase 0: decisions adopted (R39, owner, 2026-12-09)

No record contained a mitigation for these when the model was drafted. The owner adopted all ten suggested decisions (R39, 2026-12-09); the last column is now the adopted decision. Severity is my view.

| ID | Threat | Boundary | Severity | Release | Adopted decision |
| --- | --- | --- | --- | --- | --- |
| U1 | **Client IP source behind proxies.** Per-IP limits (public route, intake) and the audit `client_ip` need an address, and ADR 0016 says "the one RumbuFS uses for rate limiting", but no record says how it is found. Trusting `X-Forwarded-For` blindly lets a client pick any address, so it dodges the limiter; ignoring it makes every visitor behind a CDN share one bucket | B5, B6, B1 | Medium | alpha.3 | Use the socket address by default; add an opt-in `trusted_proxies` list of CIDRs from which one forwarding header is read, rightmost untrusted entry; decide before alpha.3. Recorded in [ADR 0015](../decisions/0015-config-health-capabilities.md) section 7. **Closed 2026-12-13 (alpha.3, Task 10):** the header is read only when the socket peer is in `trusted_proxies`, every line is read and split on commas, and RumbuFS walks right to left skipping trusted entries and takes the first untrusted one (R174). With no trusted proxy the socket address is used. See section 13 |
| U2 | **No rate limit on authenticated routes until `0.5.0-beta.1`** (overview: all-routes limiter lands then), although the contract declares 429 | B1 | Medium | v0.1 guide | State in the v0.1 deployment guide that operators rate-limit at the proxy; or add a simple per-key limiter in alpha.2. **Settled 2026-12-24 (R219):** the guide, no limiter in v0.1 |
| U3 | **Storage cost of an unbounded presigned PUT.** Size is bounded only at `complete`; a holder can upload up to the provider's maximum (and repeat the PUT within the token's life) before `complete` deletes it. No quota until v0.7 | B2, B7 | Medium | beta.1 | Set the sweeper's default age; try signing `Content-Length` when the client knows it (ADR 0011 s5 allows it as an extra); cap direct-upload token lifetimes. The sweeper default age and the token-lifetime cap are set when presign ships. **Decided 2026-12-22 (beta.1):** the sweeper aborts multipart uploads after 48 hours (R178, R181), and the token and its URL live as long as the class cap at most (R202). Signing `Content-Length` was not tried. **Still open:** a single PUT that is never completed keeps its storage, up to 5 GiB, until someone deletes it |
| U4 | **A direct upload's type is the client's declared (signed) `Content-Type`.** MIME sniffing is specified for intake only (ADR 0011 s5), so a script can be stored as `image/png` in a prefix whose `types` allow images. Serving stays attachment-only for non-raster types, so impact is bounded | B2, B7 | Low | beta.1 | Sniff the first bytes at `complete` for every direct upload that sets `types`. Recorded in [ADR 0011](../decisions/0011-overwrite-and-copy.md) section 5. **Closed 2026-12-22 (beta.1):** the mint sets `types` wherever a rule sets `allowed_types`, and `complete` compares the first 512 bytes with the type (R191, R200). A prefix with no `allowed_types` is not sniffed, as for a proxy PUT |
| U5 | **Out-of-band writers.** Anyone with bucket credentials can stamp `rumbufs-visibility: public` or alter classes without RumbuFS; v0.1 has no detection (`audit-public` is v0.2) | B3 | Medium | v0.1 guide | Move a minimal `audit-public` earlier, or state in the v0.1 guide that bucket write access equals access-admin. **Stated 2026-12-13 (alpha.3):** the [deployment notes](../deployment.md#bucket-write-access-equals-access-admin-u5) say it. Detection stays v0.2. **Detected 2026-12-26 (v0.2):** `rumbufs audit-public` lists every object that is stamped public, and flags the ones whose stamp RumbuFS would not have written (ADR 0018 s1). It detects when it is run; it does not prevent, and a stamp that RumbuFS could have written looks normal |
| U6 | **Flip side effects on untested attributes.** REPLACE may reset storage class, SSE, tagging, website redirect and checksums; untested on every provider (ADR 0011 s2; S3 untested). A flip could silently drop encryption or tags | B3 | Medium | Phase 2 compat test; document until then | Phase 2 compat test per provider; until it passes, refuse flips on objects that carry those attributes, or document |
| U7 | **Public-route timing oracle.** HEAD-first equalises call counts, but backend latency for an existing versus a missing object may differ (S2 Range rule 5). The negative cache also answers faster on a hit | B5 | Low | alpha.3 measurement | Measure in the alpha.3 compat run; record the result in an ADR amendment. **Measured 2026-12-13** on AWS and R2 (`PUB-TIMING`, n=40 each, negative cache off). A private key answered more slowly than a missing one in all four samples, by 7 to 58 ms at the median, so the oracle is not ruled out. It stays open, rated Low: it shows only whether a key the caller already guessed exists. The figures are in section 13 and ADR 0011 section 6. |
| U8 | **Versioned buckets.** A flip rewrites only the current version; old versions keep their old metadata and may stay reachable outside RumbuFS; erasure on versioned buckets is v0.7 work. Nothing was run (S3 C5) | B3 | Medium | "unsupported" in the v0.1 guide until CP6 runs | Run CP6 on a versioned AWS bucket; until then say "unsupported" in the guide |
| U9 | **Provider credential scope.** No record says which permissions RumbuFS's credential needs, and `HeadBucket` under minimal permissions was not tested (ADR 0015 open question 2). An over-privileged credential widens B3-11 | B3 | Medium | v0.1 guide, with a minimal policy per provider, tested with `rumbufs probe` | Publish a minimal policy per provider in the v0.1 guide and test `/ready` and `rumbufs probe` under it. **Partly closed 2026-12-25:** the [store guides](../stores/README.md#the-smallest-permissions) name the permissions. Garage (`--read --write`) and SeaweedFS (`Read`, `Write`, `List` on the bucket) pass `/ready`, `rumbufs probe`, multipart, copy, publish, presigned uploads and the sweeper, and `rumbufs probe` fails with fewer. The compat case `MIN-PERM` repeats this. **Still open:** AWS and R2, not run yet |
| U10 | **Transport from client to RumbuFS.** No record requires TLS on RumbuFS's listener, though API keys and tokens travel in headers and URLs. ADR 0004 asks for TLS on every hop only in the v0.7 HIPAA guide | B1, B5, B7 | Medium | v0.1 guide plus the alpha.1 startup warning | Document "terminate TLS in front of RumbuFS" in v0.1; add a startup warning for a non-loopback plain-HTTP listener without an explicit setting (`server.allow_plain_http`). Recorded in [ADR 0015](../decisions/0015-config-health-capabilities.md) section 7 |
| U11 | **A repeated `complete` can publish again.** `complete` is retryable and applies the token's `vis` each time (ADR 0011 s5). If someone sets a completed upload back to `private`, the holder of a token minted with `vis: public` can make it public again until the token expires. The reverse holds too: a repeat with a `private` token makes a file private that someone published since. Without stored state RumbuFS cannot tell a retry from a replay. Found while planning Phase 4 (2026-12-22) | B2, B7 | Low | beta.1 | **Accepted for v0.1 (R218, owner, 2026-12-24).** The effect is limited to an object that token uploaded, to a visibility its minter was allowed to ask for, and to the token's life. To revoke sooner, delete the object, or remove the signing key |
| U12 | **A presigned GET outlives a change to its object.** The store answers it, so RumbuFS cannot check the class again. If a file of a higher class replaces the object, or its class is raised, a URL minted while it was class `none` keeps reading that key until it expires (24 hours at most). A signed download URL does not have this gap: it is checked on every use (B2-9). Found while building Phase 4 (2026-12-22) | B2 | Medium | beta.1 | **Accepted for v0.1 (R218, owner, 2026-12-24).** Use `mintDownloadUrl` where a key may later hold classified data, keep `ttl_seconds` short, set `presign_direct: false` on such prefixes, or lower the cap with `tokens.ttl_cap.none`. Deleting the object stops the URL; replacing it does not. **From v0.2** this also holds for anonymous visitors under a rule with `public_redirect`, for 5 minutes at most (R240, R242) |
| U13 | **A presigned PUT URL can be used again on a store without `conditional_put`** (garage; b2, gcs and custom have no presign by default). Without `If-None-Match` in the signature, the store takes a second upload through the same URL until it expires, also after `complete`. It replaces the object at the key, including a newer version the owner wrote. The replacement is stamped `private`, so unchecked bytes are never public, but the earlier file is lost. Found in the whole-branch review and reproduced on the in-memory store (2026-12-22) | B2 | Medium | beta.1 | **Adopted 2026-12-22 (R213, owner):** such a store gives out no presigned PUT (`501`), and clients use a multipart upload, whose part URLs end with it. What is left: an operator who sets `allow_reusable_upload_urls: true` accepts the risk |
| U14 | **Two access changes at the same moment: the last one wins.** A visibility or class change is a HEAD and a copy onto itself, conditional on the ETag (ADR 0011 s2). Changing metadata does not change the ETag of a single PUT on the providers tested, so a change that lands between the two is overwritten. A class raised in that moment can be lost, and with `complete` or an access PATCH the file can become public. In the same gap `complete` can delete a file that another writer just put at the key, because the store has no conditional delete. The gap is one round trip. The access PATCH has had it since alpha.3. Found in the whole-branch review (2026-12-22) | B2, B3 | Medium | beta.1 | **Accepted for v0.1 (R218, owner, 2026-12-24).** `complete` looks again after it has read the file (R209), which closed the longer gap. Read the access state back after raising a class while uploads are in progress. Closing it for good needs stored state |

Count: 14. U1 to U10 were adopted on 2026-12-09; U11 to U14 were added on 2026-12-22. U13 has an adopted decision (R213). U11, U12 and U14 are accepted for v0.1 (R218).

## 10. My calls (open to the owner's veto)

Accepted by the owner on 2026-12-09 with no vetoes (R35).

1. **Seven boundaries.** The brief names six; I added B7 (token holders) as the instructions asked, and treated list cursors as part of B1.
2. **Public route and intake get their own sections**, with their STRIDE tables there, and B5 and B6 point to them.
3. **Release for a mitigation** is the delivery plan's phase table where a record gives none (for example the cursor MAC ships `alpha.2` because listing does; log redaction and audit lines `alpha.3`). Where a record names a different release, the record wins.
4. **Open items are not accepted risks.** I put only threats a record explicitly accepts in section 8, and everything else without a mitigation in section 9, even where the plan hints at a later release (U2).
5. **Severity labels** in section 9 (Medium, Low) are mine and have no scoring method behind them.
6. **U10 (no TLS requirement for RumbuFS's listener) and U1 (client IP source)** are my findings. No ADR, spike or the plan raises either; they follow from the contract and ADR 0016 s6.
7. **Counting A2 (`/health`, `/version` unauthenticated) as accepted** is my call; ADR 0015 says only that `/health` never calls a backend.
8. **B7-10** (a holder of a part-URL token can call `complete` or abort) is judged low-impact and left open under API README calls 4 and 22, not escalated to section 9.
9. **P-10** (flip to public may stay 404 for the negative-cache lifetime) is my inference from "bounded negative cache" and the fail-closed rule; the lifetime is not set in any record.
10. **I-7** (UUIDv7 collisions) is my reading, not a stated guarantee.
11. **Suggested decisions** in section 9 were proposals for the owner; the owner adopted all ten (R39).
12. **Revisit points** are the overview's (before `0.5.0-beta.1` and v0.8). I add: before v0.7 (audit chain and erasure rely on listing completeness, SP14), and when b2 or gcs are first run (R40).

## 11. alpha.1 evidence

Section 10 is the earlier "My calls" list, so this section follows it. Each alpha.1 mitigation maps to the tests that prove it. Test names are `package.TestName`; scripts are named by path. Mitigations that ship later are marked.

| ID | Test(s) |
| --- | --- |
| B1-1 | `auth.TestVerify`, `auth.TestVerifyAlwaysHashesOnce`; `httpapi.TestUnauthenticatedIdentical` |
| B1-2 | `httpapi.TestCheckOrder` |
| B1-12 | `transfer.TestBudgetExhausted`, `transfer.TestConcurrencyCap`, `transfer.TestTrickleClientTimesOut`, `transfer.TestBrokenBodyAborts`, `transfer.TestCancelWhileWaitingReleasesNothing`; `httpapi.TestSlowClient408`; gate `TestS5MP1GiB`, `TestS5MP4x256MiB`, `TestS5MP16x64MiB`, `TestS5Abort` (`test/gate`) |
| B1-17 | `key.TestIsReserved`; `httpapi.TestCheckOrder` (reserved row) |
| B1-18 | `httpapi.TestPrefixOnDecodedKey`, `httpapi.TestRawWire` (the list-cursor part is alpha.2) |
| B3-1 | `config.TestPlainHTTPEndpointRefusedOutsideDev`; `scripts/image-check.sh` |
| B3-5 | `httpapi.TestBackendErrorsNotRelayed`; `s3.TestErrorMapping` |
| B3-6 | `config.TestSecretsNeverPrinted`, `config.TestValueAndFileRefused`; `s3.TestErrorStringRedactsURL` |
| B3-7 | `httpapi.TestBackendErrorsNotRelayed` (503, never 404); `s3.TestErrorMappingTimeoutAndNetwork` (timeout and network errors map to unavailable); per-route timeouts are alpha.2 |
| B3-8 | `httpapi.TestReady` |
| B4-1 | `config.TestUnknownKeyRefused`, `config.TestEnvValuesNotExpanded` |
| B4-3 | `config.TestDevValue`; `scripts/image-check.sh` |
| B4-4 | `cmd.TestServeEndToEnd` (`config.load` line); `audit.TestConfigLoadLineExact` |
| B4-6 | `config.TestAPIKeyEntries` (a raw `rmb_` key is refused), `config.TestFileSecretRead`; the gitleaks `rumbufs-api-key` rule |
| B4-7 | `config.TestMissingSecretRefusedOutsideDev` |
| U10 | `config.TestPlainHTTPListenerWarning`; `cmd.TestServeEndToEnd` (warning line) |

## 12. alpha.2 evidence

Section 11 covers alpha.1, so this section follows it. Each alpha.2 mitigation maps to the tests that prove it. Names are `package.TestName`; `cmd` is `cmd/rumbufs`, `compat` is `test/compat` (a real-store run, build tag `compat`). A mitigation with no dedicated test says so.

| ID | Test(s) |
| --- | --- |
| B1-6 | `listing.TestCursorTamper`, `listing.TestCursorLengthCheckedBeforeHMAC`, `listing.TestCursorBoundToRequest`, `listing.TestCursorRotation`, `listing.TestProviderInvalidTokenIsCursorInvalid`; `httpapi.TestListCursorInvalidIdentical` (every failure is one `400 cursor_invalid`) |
| B1-10 | `httpapi.TestCopyNeedsReadOnSource`, `httpapi.TestMoveNeedsDeleteOnSource`; `transfer.TestCopyStampsDestination` (`rumbufs-key` is not copied), `transfer.TestCopyClassIsHigher` |
| B1-13 | `httpapi.TestBatchDelete1001Is413`, `httpapi.TestBatchDeleteBodyOver4MiB413`; `transfer.TestFormFieldsLimit`, `transfer.TestFormSecondFile`; `listing.TestCursorLengthCheckedBeforeHMAC` (the 4 KiB cursor cap). `bound_meta` is not built in alpha.2: no dedicated test |
| B1-18 | The cursor part: `httpapi.TestListCursorRecheckedPerPage`, `listing.TestCursorBoundToRequest`. The path part is in section 11 |
| B3-7 | The list part: `listing.TestRepeatedTokenTrips`, `listing.TestTruncatedWithoutToken`, `listing.TestSortedCallCap`, `listing.TestEmptyTruncatedPageHops`; `httpapi.TestListGuard503`. Route timeouts: `httpapi.TestRouteTimeoutIs503`, `httpapi.TestListRouteTimeout503`, `httpapi.TestGetWriteIdleDeadline` (R78 closed), `httpapi.TestBatchDeleteRouteTimeoutAuditsEveryKey`. Throttling: `httpapi.TestThrottledHasRetryAfter`, `httpapi.TestListThrottled503`. Patch backend failure: `httpapi.TestPatchBackendFailure503` |
| B4-8 | `cmd.TestProbeAllMatch`, `cmd.TestProbeReportsDifference`, `cmd.TestProbeComparesAgainstEffectiveCaps`, `cmd.TestProbeOutputHasNoSecrets`; `backend.TestPresets`, `config.TestCapabilityOverride`; `httpapi.TestListCapability501`, `httpapi.TestCopyCapability501`, `httpapi.TestPatchCapability501` |
| SP13 | `listing.TestRepeatedTokenTrips`, `listing.TestTruncatedWithoutToken`, `listing.TestEmptyTruncatedPageHops`, `listing.TestNeverEmptyPageWithCursor`, `listing.TestSortedCallCap`, `httpapi.TestListGuard503`. The backend contract has no `StartAfter` input, so the driver cannot send one: no dedicated test |
| SP14 | No dedicated unit test: the promise is checked per store by the compat listing cases (`compat.TestListing`: `LC-WALK`, `LC-REPLAY`, `LC-MUT`), whose results are in the [compat matrix](../compat/matrix.md). The R2 deviation is stated in the deployment notes (ADR 0014 s1) |
| SP18 | `httpapi.TestCopyNeedsReadOnSource`, `httpapi.TestMoveNeedsDeleteOnSource`; `httpapi.TestCopyCreatesDestination` (the source side is written as `object.read`); `transfer.TestCopyClassIsHigher` (class never goes down) |

**U6 (flip side effects on untested attributes).** Observed in the [compat matrix](../compat/matrix.md). The `CP-ATTRS` case (`compat.TestCopyCases`) records, per provider, whether a header PATCH keeps storage class, SSE, tags, website redirect and checksum. The row stays Medium until each provider shows `kept`. **Amended 2026-12-12 (alpha.2 compat run):** aws keeps all five attributes. On garage, seaweedfs and r2 every attribute was `kept` or reported `unsupported` (`unsupported` means the case could not test the attribute: the store refused to set it or did not report it back before the PATCH); no store showed `dropped`. Per-store detail is in ADR 0011 section 7.

**U8 (versioned buckets).** CP6 is not run unless a versioned bucket is configured; unsupported in the guide.

**Names that XML cannot carry (listing).** Until 2026-12-25 one such name made a store's whole answer unreadable on Garage, AWS and R2: the folder's listing failed, and with an open upload of that name the sweeper could not list any upload of the bucket. Other tools can write such names with a control character. RumbuFS's own grammar accepted two characters of this kind, U+FFFE and U+FFFF, so a caller with a write scope could do it too. Impact was availability, not disclosure. Fixed by asking for encoded names (ADR 0014 s5, R235); proved by `s3.TestListNames` and `s3.TestListMultipartUploadsPaging`, and on all four stores by `LC-CTRLKEY`, `LC-URLENC` and `LC-UPLOADS`. Since 2026-12-26 the grammar refuses both characters (ADR 0008 rule 2, R236); proved by `key.TestParseFitsXML`.

## 13. alpha.3 evidence

Section 12 covers alpha.2, so this section follows it. Each alpha.3 mitigation maps to the tests that prove it. Names are `package.TestName`; `cmd` is `cmd/rumbufs`; `HTTP-*` and `PUB-TIMING` are cases of the compat suite (`test/compat`, build tag `compat`, a real-store run described in the [compat README](../compat/README.md)). A mitigation with no dedicated test says so.

### Client and RumbuFS (B1)

| ID | Test(s) |
| --- | --- |
| B1-3 | `httpapi.TestPutClientMetaIgnored`, `httpapi.TestPutIgnoresClientMetadata`; `transfer.TestPutStampsMetadata`; `backend.TestForeign` |
| B1-4 | `access.TestDecideWriteRules`, `access.TestDecideCopy`, `access.TestDecideFlip`; `transfer.TestPutKeepsExistingExplicitClass`, `transfer.TestCopyClassIsHigher`, `transfer.TestCopyCarriesRuleClass`; `httpapi.TestAccessPatch409s`; `HTTP-PUB-COPY` |
| B1-5 | `httpapi.TestPutAccessHeaders`, `httpapi.TestPutPublicAccessWrite` |
| B1-7 | `httpapi.TestAudit`, `httpapi.TestAuditPolicyDeny`, `httpapi.TestAuditBackendErrors`, `httpapi.TestAccessPatchNoop`, `httpapi.TestPutWriteConflict409` (audited as `error`, not `policy.deny`); `httpapi.TestFlipFinishesAfterClientGone`, `httpapi.TestMoveFinishesAfterClientGone` (the audit line survives a client that leaves); `publicroute.TestServePublicPII` (actor `public`, no `id`, hashed `client_ip`) |
| B1-8 | `httpapi.TestCanaryNeverEscapes`, `httpapi.TestCanaryMailKeyNeverEscapes`, `httpapi.TestPublicAccessLogNoPath`, `httpapi.TestCopyLogsCarryNoKey`, `httpapi.TestCreateLogsCarryNoKeyOrFilename`, `httpapi.TestRecovererLogsOnlyPanicType`; `publicroute.TestNegativeCacheWithoutSecret`; `HTTP-CANARY`, `HTTP-ZERO-1` (the key appears only as its HMAC, for every class) |
| B1-9 | `access.TestServeHeaders`, `access.TestPublicHeaders`; `httpapi.TestGetHeadersUseRules`; `publicroute.TestServePublicNone` |
| B1-10 | The class rules: `httpapi.TestCopyCarriesRuleClass`, `httpapi.TestCopyNeedsReplaceMetadata`, `httpapi.TestCopyRuleLimits`; `HTTP-PUB-COPY`. The flow part is in section 12 |
| B1-11 | `httpapi.TestAccessGet`, `httpapi.TestListIncludeAccess`, `httpapi.TestListScopeAndStore` |
| B1-15 | `httpapi.TestPutPublicNeedsAccessWrite`, `httpapi.TestPutPublicWithRuleDefault`, `httpapi.TestPutPublicAccessWrite`, `httpapi.TestPutAboveCeiling`, `httpapi.TestPutPublicPIICallerKey`, `httpapi.TestCreatePublicPIIGenerated`, `httpapi.TestPutSensitivePublic`, `httpapi.TestAccessPatchScope`, `httpapi.TestAccessPatch409s`; `HTTP-PUB-PII` |

### Provider (B3)

| ID | Test(s) |
| --- | --- |
| B3-2 | `backend.TestDecodeMeta`, `access.TestEffective`; `publicroute.TestIdentical404s` (unknown `rumbufs-v`, a `public` stamp with class `sensitive`) |
| B3-3 | `publicroute.TestPublicConditions`, `publicroute.TestPublicRange`, `publicroute.TestStaleIfRangeBeforeUnsatisfiable`, `publicroute.TestIfRangeWithoutRange`, `publicroute.TestRangeMismatchFromBackend503`; `transfer.TestEvalPreconditions` |
| B3-4 | `transfer.TestSetAccessFlipKeepsEverything`, `transfer.TestSetAccessStaleRetriesOnceThenConflict`; `httpapi.TestAccessPatchFlip`, `httpapi.TestAccessPatchConflict`; `HTTP-FLIP-KEEP` |
| B3-5 | The public route part: `publicroute.TestBackendFailure503`, `httpapi.TestPublicWire404Identical`, `httpapi.TestPublicContract`. The rest is in section 11 |

### Operator config (B4)

| ID | Test(s) |
| --- | --- |
| B4-2 | `access.TestCeilingsAndTypes`, `access.TestEvaluateRuleLists`, `access.TestShuffleInvariant`, `access.TestOverlap`, `access.TestNewPolicyErrors`, `access.TestNewPolicyWarnsDisjointTypes`; `config.TestRulesYAMLErrors`, `config.TestRulesConflictText`, `config.TestRulesPublicCacheTTLZero` |
| B4-5 | `cmd.TestPolicyExplainCLI`, `cmd.TestPolicyExplainRefusedConfig`, `cmd.TestPolicyUsage`; `access.TestExplainGolden`, `access.TestExplainAgreesWithEngine`, `access.TestExplainADRExamplesMatchGoldens`, `access.TestExplainSubSecondTTL` |
| B4-9 | `config.TestDefaultClassification`, `access.TestParseDefaultClass`; the [quickstart](../quickstart.md) (run by `test/quickstart/run.sh`) states the opt-out. There is no startup advisory |
| Rules are YAML only | `config.TestRulesEnvRefused`, `config.TestRulesYAML`, `config.TestRulesEnvExpansion`, `config.TestRulesMaxBytesUnits` |

### Public route (P)

| ID | Test(s) |
| --- | --- |
| P-1 | `httpapi.TestPublicContract`, `publicroute.TestServePublicNone` (no credential is read) |
| P-2 | `access.TestEffective`, `backend.TestDecodeMeta`, `publicroute.TestIdentical404s`; `HTTP-PUB-404` (a wrong-case `Public` and a `public` object with class `PII` both get the 404) |
| P-3 | `publicroute.TestPublicConditions`, `publicroute.TestBackendCallsPerRequest` (no `If-*` or Range reaches the store on the first call) |
| P-4 | `publicroute.TestServePublicPII`; `httpapi.TestPublicAccessLogNoPath`. The 404 and 429 counts are metrics: no dedicated test |
| P-5 | `publicroute.TestIdentical404s`, `publicroute.TestBackendCallsPerRequest`, `httpapi.TestPublicWire404Identical`; `HTTP-PUB-404` (byte-identical, bar the `Date` line, for a plain, Range, `If-None-Match`, `If-Match`, `If-Modified-Since` and `If-Range` request). The timing part is U7, below |
| P-6 | `publicroute.TestServePublicPII`, `publicroute.TestPublicCacheTTL`, `access.TestPublicHeaders`, `httpapi.TestPutPublicPIICallerKey`, `httpapi.TestCreatePublicPIIGenerated`; `HTTP-PUB-PII` (a generated-key PNG inline, an SVG as an attachment, both `noindex` and `no-store`) |
| P-7 | `httpapi.TestPutSensitivePublic`, `httpapi.TestAccessPatch409s`, `publicroute.TestIdentical404s`; `HTTP-PUB-PII` |
| P-8 | `publicroute.TestPublicCacheTTL`, `access.TestPublicHeaders`, `config.TestRulesPublicCacheTTLZero`, `access.TestExplainSubSecondTTL`. The CDN lag is the operator's, and is stated in the deployment notes |
| P-9 | `publicroute.TestBackendFailure503`, `publicroute.TestRangeMismatchFromBackend503`, `httpapi.TestPublicContract`; `HTTP-PUB-SERVE` |
| P-10 | `publicroute.TestNegCacheUnit`, `publicroute.TestNegativeCache`, `publicroute.TestRangeRaceFlippedPrivate`, `publicroute.TestRangeRaceChanged`, `httpapi.TestPublicAfterFlipSameReplica`, `httpapi.TestPublicAfterCreateSameReplica`. Another replica's lag is not tested: it needs two processes |
| P-11 | `ratelimit.TestLimiterBurstThenRefuse`, `ratelimit.TestLimiterRefill`, `ratelimit.TestLimiterIPv6Slash64`, `ratelimit.TestLimiterUnmapsIPv4`, `ratelimit.TestLimiterBounded`; `lru.TestLRUEvictsOldest`, `lru.TestLRUConcurrent`; `publicroute.TestRateLimited`, `publicroute.TestBackendFailure503` (errors are not cached); `config.TestPublicConfig`, `config.TestPublicConfigRefused`. No test attacks the limiter with more than 10,000 `/64` prefixes: it is accepted, as the row says |
| P-12 | Accepted. `publicroute.TestBackendCallsPerRequest` records the calls per request |
| P-13 | `access.TestPublicHeaders`, `publicroute.TestServePublicNone`; `HTTP-PUB-SERVE` |
| P-14 | `publicroute.TestIdentical404s` (every method but GET is the fixed 404), `httpapi.TestPublicContract` |

### Spike-derived (SP)

| ID | Test(s) |
| --- | --- |
| SP3 | `backend.TestDecodeMeta`, `backend.TestForeign` |
| SP4 | `publicroute.TestPublicConditions`, `publicroute.TestBackendCallsPerRequest`; `HTTP-PUB-SERVE` (an empty 304 built locally) |
| SP5 | `publicroute.TestPublicConditions`, `transfer.TestEvalPreconditions`, `transfer.TestIfRangeMatches` |
| SP6 | `publicroute.TestPublicRange`, `publicroute.TestBackendCallsPerRequest`, `publicroute.TestStaleIfRangeBeforeUnsatisfiable`; `HTTP-PUB-SERVE` (a local 416 with `bytes */<size>`) |
| SP7 | `publicroute.TestPublicRange` (multi-range and malformed Range are a full 200), `transfer.TestParseRange`, `transfer.TestResolveRange` |
| SP16 | `transfer.TestSetAccessFlipKeepsEverything`, `transfer.TestPatchHeadersMergesAndPreservesMeta`; `HTTP-FLIP-KEEP` |
| SP17 | `transfer.TestSetAccessStaleRetriesOnceThenConflict`, `transfer.TestCopyHeadCompareWithoutConditionalCopy`; `httpapi.TestAccessPatchConflict` |

### Conditional writes (R159)

`transfer.TestPutConditionalSinglePart`, `transfer.TestPutConditionalNoRaceSucceeds`, `transfer.TestConditionalCompleteAbortsOnConflict`, `transfer.TestPutNoConditionWithoutFlag`, `transfer.TestGeneratedKeySendsNoCondition`, `transfer.TestRetriedConditionalWriteIsOurs`, `transfer.TestPreconditionFailedWithForeignIDIsConflict`; `httpapi.TestPutWriteConflict409`; `backend.TestPresets`, `backend.TestFlags`, `config.TestCapabilityOverride`; `cmd.TestProbeReportsIgnoredPutCondition`; compat `CPUT-OBS`.

### U1: client address behind proxies (closed)

Closed by the resolver: the header is read only from a trusted peer, and RumbuFS walks it right to left. The decision is [ADR 0015](../decisions/0015-config-health-capabilities.md) section 7 and R174.

`clientip.TestClientIPUntrustedIgnoresHeader` (a client that is not a trusted peer cannot pick its address), `clientip.TestClientIPRightmostUntrusted`, `clientip.TestClientIPMultipleLines`, `clientip.TestClientIPAllTrustedFallsBack`, `clientip.TestClientIPMalformedFallsBack`, `clientip.TestClientIPWithPort`, `clientip.TestClientIPUnmaps`, `clientip.TestClientIPBadRemote`; `config.TestPublicConfig`, `config.TestPublicConfigRefused` (the names and defaults, `Forwarded` refused, a malformed trusted-proxy element refused); `archtest.TestImportBoundaries` (`clientip` imports nothing internal).

What stays open: an operator who lists a proxy that does not append the visitor's address lets a client choose its address, and the limiter is per replica. Both are in the deployment notes.

### U5: out-of-band writers

Stated, not detected. The [deployment notes](../deployment.md#bucket-write-access-equals-access-admin-u5) say that bucket write access equals access-admin. `audit-public` is v0.2 (section 16).

### U7: timing difference on the public route

**Measured 2026-12-13** on AWS and R2 with `PUB-TIMING`: 40 sequential public GETs each of a private and a missing key, negative cache off, giving the median and the 90th percentile of each in milliseconds. RumbuFS and the client ran on one workstation, so every figure includes the round trip from it to the provider. Run 1 used the default checksum setting and run 2 used `when_supported`. Both are in the [compat matrix](../compat/matrix.md). The result is recorded in ADR 0011 section 6.

| Store | Run | Private median | Private p90 | Missing median | Missing p90 | Gap at the median |
| --- | --- | --- | --- | --- | --- | --- |
| aws | 1 | 280.40 | 305.12 | 221.91 | 297.11 | +58.49 |
| aws | 2 | 229.90 | 302.15 | 212.26 | 278.61 | +17.64 |
| r2 | 1 | 238.84 | 299.10 | 231.42 | 291.80 | +7.42 |
| r2 | 2 | 264.05 | 303.67 | 232.71 | 294.64 | +31.34 |

A private key answered more slowly than a missing one in all four samples, both at the median and at the 90th percentile. The size of the gap is not established: one class moved by about 50 ms (50.50) between runs (the aws private median), which is about as large as the largest gap. The cause was not isolated either. So the oracle is not ruled out: a client that can guess a key and take many samples may be able to tell an existing private key from a missing one. What it learns is existence only, never content or metadata, because the 404 bytes are identical. A generated key is `<prefix><UUIDv7>` (ADR 0001 section 6, from `newV7`, which calls `uuid.NewV7()`) and cannot practically be guessed. A key the caller chose can be guessed, and that is the case U7 is about. The per-client rate limit (50 requests a second by default) slows sampling. U7 stays open, rated Low (section 9).

Local Garage and SeaweedFS runs (n=40, negative cache off; median and p90 in milliseconds; not a result for any real provider). Run 3 is the same code as the AWS and R2 run:

| Store | Run | Private median | Private p90 | Missing median | Missing p90 |
| --- | --- | --- | --- | --- | --- |
| garage | 1 | 0.56 | 0.91 | 0.59 | 0.91 |
| garage | 2 | 0.39 | 0.54 | 0.42 | 0.59 |
| garage | 3 | 0.38 | 0.55 | 0.36 | 0.54 |
| seaweedfs | 1 | 0.89 | 1.05 | 0.60 | 1.03 |
| seaweedfs | 2 | 0.49 | 0.61 | 0.44 | 0.50 |
| seaweedfs | 3 | 0.52 | 0.60 | 0.41 | 0.45 |

The local figures vary between runs by more than the gap between private and missing. A negative cache hit should answer faster than either (not measured), which is a second way to tell a repeat probe from a first one; set `public.negative_cache.ttl` to `0s` if that matters more to you than the backend load.

## 14. beta.1 evidence

Each beta.1 mitigation maps to the tests that prove it, named as in section 13. `browser.*` is the browser test (`cmd/rumbufs`, build tag `browser`), which runs a real Chrome against RumbuFS on its in-memory store.

> **Proven on all four stores.** The compat cases marked † passed on Garage and SeaweedFS on 2026-12-24 (commit `8785bc3`, in containers on the developer's machine), and on AWS and R2 on 2026-12-25 (commit `eae6efe`, [compat matrix](../compat/matrix.md)). B2 is untested in v0.1 (R216).

### Presigned URLs (B2)

| ID | Test(s) |
| --- | --- |
| B2-1 | `token.TestCapsFor`, `token.TestGrant`; `httpapi.TestPresignPutLifetime`, `httpapi.TestPresignGetRefusals` |
| B2-2, B2-3, SP2 | `s3.TestPresignPutSignsEverything` (every access header and the type are signed as headers, none moves to the query); `httpapi.TestPresignPutDefaultVisibility` (the stamp is always `private`), `httpapi.TestCompleteTamperedStore`; `cmd.TestProbePresignTampering`; `HTTP-DIRECT` † |
| B2-4, SP1 | `httpapi.TestCompleteChecks`; `HTTP-DIRECT` † |
| B2-5 | `httpapi.TestPresignPut`, `httpapi.TestPresignGet`, `httpapi.TestComplete` (the audit lines) |
| B2-6 | `httpapi.TestPresignGetRefusals`. A class raised after the mint is U12, open |
| B2-7 | `backend.TestPresets` (`presign` is false for b2, gcs and custom), `httpapi.TestPresignPutCapabilities`; `cmd.TestProbePresignTampering` |
| U13 | `httpapi.TestReusableUploadURLs` (refused by default, and a part URL is dead after `complete`), `cmd.TestServeDirectTransferSettings`. `BE-PresignPart` † checks at the store itself that a part URL is dead after `complete` |
| B2-8 | `httpapi.TestCompleteChecks` (an oversized file is deleted); `sweeper.TestSweepByAge`, `cmd.TestServeSweeps`. An uncompleted single PUT is U3, open |
| B2-9 | `token.TestAllows`; `httpapi.TestCompleteAfterRuleTightened`, `httpapi.TestCompleteAfterClassRaised`, `httpapi.TestRedeemAfterClassRaised`, `httpapi.TestRedeemAfterRuleTightened`, `httpapi.TestIntakeAfterRuleTightened`, `httpapi.TestMultipartAfterRuleChange` |
| B2-10 | `httpapi.TestCompleteVisibilityNowIllegal` |
| B2-11 | `httpapi.TestCompleteSwappedFile`, `httpapi.TestCompleteKeepsChanging`, `httpapi.TestCompleteSeesChangeDuringRead` (a class raised, or another writer's file, while `complete` reads), `httpapi.TestCompleteAfterTypeChanged` (a repeat does not delete a file whose type was corrected). The last round trip is U14, open |
| B2-12 | `httpapi.TestCompleteMultipartWrongParts`, `httpapi.TestCompleteMultipartList`, `httpapi.TestCompleteMultipartForeignObject`; `HTTP-MULTIPART` † |

### Provider (B3)

| ID | Test(s) |
| --- | --- |
| B3-12 | `sweeper.TestSweepByAge`, `sweeper.TestSweepSkips` (no date, a key RumbuFS does not accept), `sweeper.TestSweepGivesUp`, `sweeper.TestSweepPassesStuckUploads`, `sweeper.TestSweepAlreadyGone`, `sweeper.TestSweepEndlessListing`; `cmd.TestServeSweeps`. Another tool's old upload is aborted by design; the [upgrade note](../upgrade/0.1.0-beta.1.md) says so first |
| B1-12, B5 (slow bodies) | `httpapi.TestUnsentBody` (no route waits longer than its limit, and none holds a store connection meanwhile), `httpapi.TestBodyLimitIsLifted` (a long download is not cut off), `httpapi.TestStrayBodyTooLarge` |
| B3-6, B4-6 | `config.TestExpandedValuesNeverShown`, `config.TestExpandedFilePathNotShown`, `config.TestExpandedValueInWarning` (a secret that `${VAR}` brings into any setting appears in no error or warning) |

### Token holders (B7)

| ID | Test(s) |
| --- | --- |
| B7-1, B7-3 | `token.TestVerifyRefusesStrings`, `token.TestVerifyRefusesClaims`, `token.TestCanonical`, `token.FuzzVerify`; `httpapi.TestTokenErrorsHTTP` |
| B7-2 | `token.TestPurposeIsBound` |
| B7-4 | `httpapi.TestRedeemDownload`, `httpapi.TestIntakeRaw`, `httpapi.TestComplete`; `httpapi.TestMintNamesItsToken` |
| B7-5 | `token.TestErrorsHoldNoClaims`; `httpapi.TestTokenNeverLogged`, `httpapi.TestIntakeTokenNeverLogged`, `httpapi.TestDirectNeverLogged`, `httpapi.TestMultipartNeverLogged`. A proxy's own access log is the operator's; the [deployment notes](../deployment.md#keep-tokens-out-of-access-logs) say how to keep tokens out |
| B7-6 | `token.TestExpiryAfterSignature`; `httpapi.TestTokenInvalidIsOneAnswer` |
| B7-7 | `httpapi.TestRedeemAfterClassRaised`, `httpapi.TestRedeemObjectChangesMidway` |
| B7-8 | Accepted. The limits: `httpapi.TestTokenRateLimit`, `httpapi.TestIntakeRateLimits`, `httpapi.TestCompleteRateLimits` |
| B7-9 | `token.TestRotation`; `httpapi.TestRotatedKeyStillRedeems`, `httpapi.TestIntakeRemovedKey` |
| B7-10 | Open, low. `httpapi.TestAbortMultipart` (a finished object is not touched) |

### Write-only intake (I)

| ID | Test(s) |
| --- | --- |
| I-1 | `httpapi.TestMintUploadTokenLifetime`, `httpapi.TestIntakeTokenErrors` |
| I-2, I-10, I-11 | `httpapi.TestIntakeForm`, `httpapi.TestIntakeClass`, `httpapi.TestIntakeAfterRuleTightened`; `browser.TestBrowser` (a form that asks for `public` and another prefix gets neither) |
| I-3 | `httpapi.TestIntakeContentChecks`; `sniff.TestAgrees` |
| I-4, I-6 | `httpapi.TestIntakeRaw` |
| I-5, I-7 | `httpapi.TestReceiptGrantsNothing`; `browser.TestBrowser` (the page that uploaded cannot open the file with the token or the receipt); `HTTP-INTAKE` † |
| I-8 | `httpapi.TestIntakeRateLimits`, `httpapi.TestIntakeMultipartAborts` |
| I-9 | `httpapi.TestIntakeSlowClient408`, `httpapi.TestIntakeDisconnect`; `HTTP-DISCONNECT` † |

### Cross-origin access (R180, R192)

`httpapi.TestCORS`, `httpapi.TestIntakeCORS`, `httpapi.TestCompleteCORS`, `httpapi.TestMultipartCORS`; `browser.TestBrowserOtherOrigin` (a real browser keeps the answer from a page that is not on the list). The CORS rule of a bucket is the operator's and is not tested.

### Open after beta.1

U2 (no limit on the API-key routes), U3 (an uncompleted single PUT), U6, U7, U8, U9, U11 (a repeated `complete` publishes again), U12 (a presigned GET outlives a change to its object) and U14 (two access changes at the same moment). U13 (a presigned PUT works more than once on garage) is closed unless a store sets `allow_reusable_upload_urls` (R213). The owner accepted U11, U12 and U14 for v0.1 (R218), and U2 stays with the reverse proxy (R219).

## 15. The ten v0.1 blockers

The delivery plan names ten blockers that must be closed with tests before v0.1. Test names are as in section 13; † is a compat case, and each one passes on all four stores (section 14).

| # | Blocker | Test(s) |
| --- | --- | --- |
| 1 | One `Key` type required by the backend interface | `backend.TestKeyTypeRequired` (every operation takes a `key.Key`, and nothing outside package `key` can build one), `key.TestParse`, `key.FuzzParse`, `archtest.TestImportBoundaries` |
| 2 | Visibility, classification and config fail closed | Visibility and class: `backend.TestDecodeMeta`, `backend.TestParseAndLookup`, `transfer.TestPutHeadErrorFailsClosed`, `transfer.TestCopyDestinationHeadErrorFailsClosed`, `transfer.TestDeleteFailsClosedOnHeadError`. Config: `config.TestUnknownKeyRefused`, `config.TestYAMLStrict`, `config.TestRulesYAMLErrors`, `config.TestMissingSecretRefusedOutsideDev`, `config.TestDevValue` |
| 3 | A private object with no class gets PII-grade handling | `access.TestDecideWriteRules` and `access.TestEffective` (private without a class is `pii`), `access.TestServeHeaders`, `httpapi.TestPresignGetRefusals` |
| 4 | Unstamped objects are never served publicly | `publicroute.TestIdentical404s`, `httpapi.TestPublicWire404Identical`; compat `HTTP-PUB-404` |
| 5 | Signed visibility verified per real provider | `s3.TestPresignPutSignsEverything`, `httpapi.TestCompleteTamperedStore`, `cmd.TestProbePresignTampering`; `HTTP-DIRECT` †. **Open until that case has run on AWS and R2** |
| 6 | Download XSS | `access.TestServeHeaders`, `access.TestPublicHeaders`, `publicroute.TestServePublicNone`, `httpapi.TestRedeemDisposition`, `httpapi.TestObjectHeadersDeclared`; `browser.TestBrowser` |
| 7 | Intake uploads grant no read access | `httpapi.TestReceiptGrantsNothing`, `token.TestPurposeIsBound`; `browser.TestBrowser`; `HTTP-INTAKE` † |
| 8 | No request can influence an outbound URL | `s3.TestOutboundAddress` (every call and presigned URL, with hostile keys, tokens and upload IDs), `s3.TestRedirectsNotFollowed`, `cmd.TestCanarySecrets` (hostile `Host` and forwarding headers against a running server), `archtest.TestWhoConnects` (no other code opens a connection) |
| 9 | Secrets and keyed-HMAC key redaction | `cmd.TestCanarySecrets` (27 operations, a failing store, misplaced secrets), `cmd.TestCanaryStartup`, `httpapi.TestCanaryNeverEscapes`, `config.TestSecretsNeverPrinted`, `config.TestLongValuesNotShown`, `config.TestMisplacedSecretsNotShown`, `config.TestExpandedValuesNeverShown`, `key.TestRefRedaction`, `key.TestPrefixRedaction` |
| 10 | Body, header and fan-out limits | Bodies: `httpapi.TestDecodeJSON`, `httpapi.TestStrayBodyTooLarge`, `httpapi.TestUnsentBody`, `transfer.TestFormFieldsLimit`, `transfer.TestPutMaxBytesChunkedAborts`. Headers: `cmd.TestServeHeaderLimit`. Fan-out: `httpapi.TestBatchDelete1001Is413`, `transfer.TestDeleteManyOrderAndConcurrency`, `httpapi.TestListIncludeAccessLimit`, `httpapi.TestListIncludeAccessConcurrency`, `listing.TestSortedCallCap`, `transfer.TestConcurrencyCap` |

The server also gives a client 10 seconds to send its headers (`ReadHeaderTimeout`). That limit has no test of its own.

## 16. v0.2 evidence

| ID | Proof |
| --- | --- |
| U5 | `publicaudit.TestScanTenThousand`, `publicaudit.TestScanNeverQuietlyIncomplete`, `s3.TestListRefusesWhatIsNoListing`, `main.TestAuditPublicBrokenListing`, `access.TestExplainStampAgrees`; the compat case `PUB-AUDIT` over 10,000 objects |
| P-15 | `publicroute.TestRedirectOnlyUnclassified` (every combination of stamp, class, key type and rules), `publicroute.TestRedirectJudgesEachRequest`; the compat case `HTTP-PUB-REDIRECT` |
| P-16 | `publicroute.TestRedirectHidesWhatExists` |
| P-17, P-18 | `main.TestRedirectLink` with the real driver, `httpapi.TestPublicRedirectContract`, `publicroute.TestRedirectAnswer` |
| P-19 | `publicroute.TestRedirectAnswer`; `HTTP-PUB-REDIRECT` changes the signed type, the disposition and the lifetime, and expects a refusal from the store |
| P-21 | `publicroute.TestRedirectKeepsForeignMetadata`; `HTTP-PUB-REDIRECT` |
