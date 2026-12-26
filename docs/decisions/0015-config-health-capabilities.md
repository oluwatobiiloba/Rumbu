# ADR 0015: Configuration, health and capabilities

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** dev mode generates all three secrets (R30); the three secrets are shared by every replica; `.rumbufs/` listing question closed by ADR 0014 (R31); stale 0016 example-id text removed.
- **Amended 2026-12-12 (Phase 2, C1 to C5, C7, C24, C32; R83):** YAML config with `RUMBUFS_CONFIG` and `--config`; every store names a preset, with a presets table; capability overrides, `checksums` and `max_connections` per store; store-scoped API keys; per-route timeouts; `rumbufs probe` exits 3 on a difference (new section 8, section 6).
- **Amended 2026-12-12 (R159):** the `conditional_put` flag is appended to the section 8 presets table (true for aws, r2 and seaweedfs; false for garage, b2, gcs and custom).
- **Amended 2026-12-22 (R187):** the `presign` flag is appended to the section 8 presets table (true for garage, seaweedfs, aws and r2; false for b2, gcs and custom).
- **Amended 2026-12-13 (R174; Phase 3 config names):** client IP as built (section 7); the alpha.3 config names (section 8).
- **Amended 2026-12-22 (Phase 4; R212 and R213, owner):** the beta.1 config names (section 8).
- **Amended 2026-12-24 (R226):** open question 1 answered.
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 0 decisions: config, health, capabilities) · [Architecture overview](../architecture/overview.md) (section 6, configuration) · [ADR 0001](0001-classification-defaults-and-public-pii.md) (`RUMBUFS_LOG_HMAC_KEY`) · [ADR 0014](0014-listing.md) (`RUMBUFS_CURSOR_KEY`, hidden `.rumbufs/`) · [ADR 0012](0012-tokens-and-key-ring.md) (`RUMBUFS_SIGNING_KEYS`) · [ADR 0016](0016-audit-record.md) (store names and API key IDs in the audit record) · [ADR 0017](0017-state-rule-and-errors.md) (`unauthenticated`) · [S5 streaming memory](../spikes/S5-streaming-memory.md) · [S3 copy to self](../spikes/S3-copy-to-self.md)

## Context

The plan lists five things to fix before code: how store names with underscores map to env names, `${VAR}` expansion, unknown keys, the hashed API key format, and how health, readiness and capabilities behave. It also left open how development mode is switched on (overview, section 6).

## Decision

### 1. Store names and env layout

**Grammar (departure from the plan):** `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, at most 63 characters. Lowercase letters and digits, single hyphens between them, a letter first, no underscore, no leading, trailing or doubled hyphen.

The plan's `[a-z][a-z0-9-]{0,62}` allowed `a--b` and `a-`. With `-` becoming `_`, those give `A__B` and `A_`, and `__` is the level separator, so `RUMBUFS_STORES__A__B__BUCKET` could not be parsed. The new grammar is a strict subset of the plan's, so nothing the plan allowed that still works is lost.

**Env layout:** `RUMBUFS_STORES__<NAME>__<FIELD>`, for example `RUMBUFS_STORES__MY_DOCS__BUCKET` for store `my-docs`.
- `<NAME>` is the store name uppercased with `-` replaced by `_`.
- `<FIELD>` is the YAML field path uppercased, with nested levels joined by `__` (`LIMITS__MAX_SIZE`). Field names use single underscores only, never start or end with one, and never contain `__` (rule for the config schema, checked by a test).

**Why the mapping is unambiguous:**
1. Name to env is injective: each allowed character maps to a distinct env character (`a-z` to `A-Z`, digits to themselves, `-` to `_`), and `_` is not an allowed name character, so no two names give the same env name.
2. Parsing: strip `RUMBUFS_STORES__`; the first `__` ends `<NAME>`. A valid `<NAME>` in env form contains no `__` (no doubled hyphen) and does not end with `_` (no trailing hyphen) and does not start with `_` or a digit, so that first `__` is the real separator.
3. Env to name: lowercase, `_` to `-`. The result must match the grammar or startup is refused (for example `RUMBUFS_STORES__A___B__BUCKET`, or a name starting with a digit).

Phase 1 carries a property test: for generated valid names the mapping round-trips and no two names collide. An env store with no YAML entry creates that store; a field set in both YAML and env follows the precedence in the overview (flags, then env, then YAML).

**ADR 0016 cross-check:** it relies on store names not containing `|` or `:`. This grammar excludes both.

### 2. Expansion and unknown keys

- `${VAR}` is expanded in YAML **values** only, after the YAML is parsed (so a value cannot inject structure). Not in env, flags or keys.
- `$${` is the escape and gives a literal `${`.
- A `${VAR}` naming an unset variable refuses startup (design call). There is no `${VAR:-default}` form (design call).
- `*_FILE` reads a secret from a file (overview). Setting both a value and its `_FILE` refuses startup (design call).
- An unknown key, in YAML or env, refuses startup, with the key named in the error.
- **Amended 2026-12-25 (R229).** An error or a warning repeats a value only when it has at most 16 bytes, and otherwise gives its length. A value from `${VAR}` is shown as `${VAR}`.

### 3. Development mode

`RUMBUFS_DEV=true` (exactly that string). It is never set in the published image; a Phase 1 release check greps the Dockerfile and the image's env for it. It does two things only:
1. A missing `RUMBUFS_LOG_HMAC_KEY`, `RUMBUFS_SIGNING_KEYS` or `RUMBUFS_CURSOR_KEY` is generated at startup, for the life of the process, with a loud warning (ADR 0001 section 5; R30, design call). Outside dev mode any one of the three missing refuses startup. That is a startup error, not an HTTP code. Generated keys do not survive a restart, so signed tokens and cursors stop working then, which is fine in dev, and dev mode is single-replica.
2. A backend `endpoint` of `http://` is accepted. Outside dev mode a plain-HTTP endpoint refuses startup.

The second exists because CI and local quickstarts use garage and seaweedfs, which were run over HTTP only (S5 Setup). RumbuFS's upload path (own multipart, S5 M3) needs neither TLS nor a trailing checksum, so HTTP backends lose nothing and CI stays on HTTP (S5 "CI over HTTP"; M1b is unusable even over TLS: aws 411, r2 400, S5 real-provider findings). Dev mode logs a warning at startup.

**The three secrets.** `RUMBUFS_LOG_HMAC_KEY` (ADR 0001), `RUMBUFS_SIGNING_KEYS` (ADR 0012) and `RUMBUFS_CURSOR_KEY` (ADR 0014) are required outside dev mode. `RUMBUFS_SIGNING_KEYS` and `RUMBUFS_CURSOR_KEY` both use the ring format `kid:base64(32 bytes)`, comma-separated: the first key signs, and any listed key verifies. The `kid` namespaces of the two rings are separate, the cursor wire form carries no `kid` (the verifier tries each key, [ADR 0014](0014-listing.md)), and a duplicate `kid` or malformed entry in either ring refuses startup. **All replicas must share all three secrets.** With different keys a token or cursor made by one replica fails on another, and log hashes would not correlate.

### 4. API key format

- **Shown once:** `rmb_<id>_<secret>`. `<id>` is 12 characters and `<secret>` is 52 characters, both RFC 4648 base32, lowercase, no padding (alphabet `a-z2-7`). The id is 60 random bits. The secret is 32 random bytes (256 bits) from the OS CSPRNG, which is 52 characters. Total length 69.
- **Stored:** `<id>:sha256:<hex>`, where `<hex>` is the lowercase SHA-256 of the 52-character secret string as presented (design call: hashing the text avoids a decode step). A 256-bit random secret needs no slow hash; a bcrypt-style cost would only slow every request.
- **The `rmb_` prefix** lets secret scanners match leaked keys. The underscores are unambiguous because base32 has none.
- **Verification (design call):** check shape (`rmb_`, lengths, alphabet), look up the id, hash the presented secret, compare with `subtle.ConstantTimeCompare`. An unknown id hashes against a dummy value so the work is the same. Every failure is `401 unauthenticated` with one body (ADR 0017). The audit record gets the id only, never the secret (ADR 0016).
- The id is the public identifier used in audit and logs. A loaded config with two entries of the same id refuses startup.

### 5. Health and readiness

- **`/health`:** 200 whenever the process is serving. It never calls a backend. The `healthcheck` subcommand (container HEALTHCHECK) uses it, so a backend outage never restarts the container (design call).
- **`/ready`:** a background `HeadBucket` check per store every 15 s (timeout and jitter are Phase 1 settings). `/ready` reads the cached result and never calls a backend itself. It returns **200 with a `degraded: [store, …]` list**, and **503 only while starting or draining** (design call). Starting ends when the first check round has finished or timed out; a store that fails it counts as degraded, not as a reason to wait. Draining begins at SIGTERM.
- **Why not 503 on a bad store (design call):** with several stores, one failing bucket would drain every replica and break the healthy stores too. Requests to a degraded store fail with the standard backend-failure response; operators alert on the `degraded` list (and a metric, named in Phase 1).
- Not verified: that `HeadBucket` works with the minimal permissions of every provider's scoped keys. It was not part of any spike.

### 6. Capabilities

- **Presets are the declared truth, and config overrides them.** A preset (garage, seaweedfs, aws, r2; b2, gcs and `custom` declare no flag, section 8) sets the capability flags. Evidence-backed values so far: `conditional_copy=true` on all four (S3 C3 and C4b, CP4); unset for b2 and gcs. **Amended 2026-12-26 (R248):** `double_slash` and `leading_slash` say which names a store keeps apart. With one false, such a name is `400 invalid_key`, not a 501 ([ADR 0008](0008-key-grammar.md#names-a-store-reads-as-another)).
- **`rumbufs probe <store>`** is an explicit command. It writes only under `.rumbufs/probe/` in the store, removes what it wrote (including any multipart it started), and prints the differences between the probed result and the preset. It does not edit config. Exit status is non-zero when a difference exists (design call). **Amended 2026-12-12 (Phase 2, C24):** the exit status is 3 for a difference; see section 8.
- **No write probes at startup.** Startup reads config only. A wrong preset is found by `rumbufs probe`, or by `501 capability_not_supported` at use.
- `.rumbufs/probe/` is a reserved prefix: ADR 0008 defines it and refuses client keys under `.rumbufs/`, and listings never return `.rumbufs/` entries ([ADR 0014](0014-listing.md) section 4).

### 7. Metrics, client IP and transport (R38, R39)

- **`/metrics` has no authentication and is restricted at the network** (owner decision R38).
- **Client IP (U1, R39; release alpha.3).** By default RumbuFS uses the socket address. An opt-in `trusted_proxies` list of CIDRs lets RumbuFS read one forwarding header from those addresses, taking the rightmost untrusted entry.
- **Amended 2026-12-13 (R174, C15).** U1 as built: the header is read only when the socket peer is in `trusted_proxies`. RumbuFS reads every line of the header, splits on commas, walks right to left skipping trusted entries, and takes the first untrusted one, with or without a port. If no entry qualifies or one does not parse, it uses the socket address. The rate limiter and the audit `client_ip` use the result. The header is named by `server.client_ip_header` (default `X-Forwarded-For`); `Forwarded` (RFC 7239) is refused.
- **Transport security (U10, R39; release alpha.1).** The v0.1 guide says to terminate TLS in front of RumbuFS. RumbuFS logs a startup warning when it listens in plain HTTP on a non-loopback address without an explicit setting, named `server.allow_plain_http` (design call).

### 8. Phase 2 additions (alpha.2)

**Amended 2026-12-12 (Phase 2).** Plan calls are in brackets.

**YAML config (C4).**
- The file is read from `RUMBUFS_CONFIG`, or from `rumbufs serve --config <path>` and `rumbufs probe --config <path>`; the flag wins over the variable.
- The file is strict: at most 1 MiB, one document, no anchors, aliases, merge keys or duplicate keys. An error names the YAML path and line.
- Env overrides YAML field by field, and an env list replaces the YAML list. A YAML field name is the env field name lowercased, so `RUMBUFS_STORES__DOCS__BUCKET` is `stores.docs.bucket`.
- `scopes`, `prefixes` and `stores` are lists of strings; `prefixes` and `stores` also accept the scalar `"*"`. Secrets accept `<field>_file`. `${VAR}` expansion in values follows section 2.
- Unknown `RUMBUFS_*` variables still refuse startup, including ones meant for other tools (section 2).

**Presets and the required `PRESET` (C1, R83).** Every store must name a preset (`RUMBUFS_STORES__<NAME>__PRESET`): `aws`, `b2`, `custom`, `garage`, `gcs`, `r2` or `seaweedfs`. A store without one refuses startup, so an alpha.1 env config needs one added line. Later releases append flags to this table.

| Flag | garage | seaweedfs | aws | r2 | b2 | gcs | custom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `list_continuation` | true | true | true | true | false | false | false |
| `server_side_copy` | true | true | true | true | false | false | false |
| `copy_replace_metadata` | true | true | true | true | false | false | false |
| `conditional_copy` | true | true | true | true | false | false | false |
| `conditional_put` (R159) | false | true | true | true | false | false | false |
| `presign` (R187) | true | true | true | true | false | false | false |

Evidence: S6 (TOK-REPLAY, LV*, CUR) for `list_continuation`, S3 C2 for `server_side_copy`, S3 C2 and C7 for `copy_replace_metadata`, S3 C3, C4b and CP4 for `conditional_copy`. b2 and gcs were not run, so they claim nothing. `conditional_copy: false` is not a 501: copy, move and PATCH compare the ETag from a HEAD before and after the copy, retry once, then answer `409 copy_conflict`, and the last writer wins ([ADR 0011](0011-overwrite-and-copy.md) section 2, C2). `conditional_put` rests on CPUT-OBS ([ADR 0011](0011-overwrite-and-copy.md) section 1): Garage ignores a conditional PUT, while aws, r2 and seaweedfs honour it; `rumbufs probe` re-checks it. `conditional_put: false` is not a 501: the last writer wins. `presign` rests on S1: all four stores that ran refused every changed, dropped or added access header. `rumbufs probe` re-checks it with an upload, a download and three tampered uploads. A false `presign` answers `501 capability_not_supported` on every operation that would hand out a presigned URL. A false `list_continuation`, `server_side_copy` or `copy_replace_metadata` answers `501 capability_not_supported` on the operations that need it.

**Per-store settings.**
- **Capability overrides:** `RUMBUFS_STORES__<NAME>__CAPABILITIES__<FLAG>` (`stores.<name>.capabilities.<flag>` in YAML) overrides one flag by name.
- **`checksums` (C3):** `when_required` or `when_supported`. It sets request checksum calculation and response validation together. Every preset defaults to `when_required`, the setting S5 and Phase 1 measured. The weekly real-provider run tries `when_supported` on AWS and R2, and a preset default changes only on evidence. **Amended 2026-12-12 (alpha.2 compat run):** the HTTP layer passed with `checksums: when_supported` on aws and r2 (7 of 7 cases each; see the [compat matrix](../compat/matrix.md)). Presets stay `when_required` pending the owner's decision. **Owner decision 2026-12-12:** presets stay `when_required` on aws and r2 despite the `when_supported` pass (R152).
- **`max_connections` (C32):** default 64. It is the S3 transport's `MaxConnsPerHost`. Idle connections are closed at shutdown.

**Store-scoped API keys (C5, R88).** `RUMBUFS_API_KEYS__<NAME>__STORES` is `*` or a comma list of store names. It is required when more than one store exists; with one store, absent means that store. A store the key may not use answers the same `404 not_found` body as an unknown store and writes no audit line, so a scoped caller cannot learn which stores exist.

**Route timeouts (C7).** `RUMBUFS_SERVER__TIMEOUTS__{LIST,OBJECT,COPY,BATCH_DELETE,WRITE_IDLE}` default to `30s`, `30s`, `5m`, `2m` and `60s`; each must be above 0. A route timeout is `503 backend_unavailable`. See [ADR 0013](0013-streaming.md) for `WRITE_IDLE`.

**`rumbufs probe` exit codes (C24).** Stdout has one row per flag, `flag preset probed`. A flag the store does not honour also prints a reason word on stderr. Probe never prints a key, an endpoint or a credential.

| Exit | Meaning |
| --- | --- |
| 0 | Every flag matches its preset. |
| 3 | At least one flag differs. New in alpha.2. |
| 1 | No verdict (config or backend failure), or the cleanup did not finish. A cleanup failure never hides a 3. |
| 2 | Usage error. |

**Amended 2026-12-13 (Phase 3, R164, R173, R174, R159).** The alpha.3 config names. The env form is shown; the YAML path is the same name lowercased with `.`.

| Name | Default | Limits |
| --- | --- | --- |
| `RUMBUFS_STORES__<NAME>__DEFAULT_CLASSIFICATION` | `auto` | `auto`, `none`, `internal`, `pii` or `sensitive` |
| `stores.<name>.rules` | none | YAML only; the env name `RUMBUFS_STORES__<NAME>__RULES` refuses startup with `rules can only be set in the config file` ([ADR 0010](0010-rule-semantics.md) section 2) |
| `RUMBUFS_STORES__<NAME>__CAPABILITIES__CONDITIONAL_PUT` | the preset's value | `true` or `false`; the flag names are generated from `backend.FlagNames()` |
| `RUMBUFS_SERVER__TRUSTED_PROXIES` | none | CIDRs, or bare addresses meaning one host; a comma list in env, a sequence in YAML. Leave unset for none: an empty value refuses startup |
| `RUMBUFS_SERVER__CLIENT_IP_HEADER` | `X-Forwarded-For` | A header name; `Forwarded` is refused |
| `RUMBUFS_PUBLIC__RATE_LIMIT__PER_SECOND` | `50` | A decimal above 0 |
| `RUMBUFS_PUBLIC__RATE_LIMIT__BURST` | `100` | At least 1 |
| `RUMBUFS_PUBLIC__RATE_LIMIT__CLIENTS` | `10000` | At least 1 (clients kept in the LRU; IPv6 is keyed by its `/64`) |
| `RUMBUFS_PUBLIC__NEGATIVE_CACHE__TTL` | `5s` | At least 0; `0s` turns the cache off |
| `RUMBUFS_PUBLIC__NEGATIVE_CACHE__ENTRIES` | `10000` | At least 1 |

The rule fields are `match` (required), `visibility`, `classification`, `max_visibility`, `presign_direct` (a strict bool), `signed_url_max_ttl` (above 0; at least `1s` from beta.1, R195), `public_cache_ttl` (0 to 1h), `max_bytes` (an integer, or a `KiB`, `MiB`, `GiB` or `TiB` suffix, above 0) and `allowed_types`. An unknown field refuses startup.

**Amended 2026-12-22 (Phase 4).** The beta.1 config names, added as each part of the release is built.

| Name | Default | Limits |
| --- | --- | --- |
| `RUMBUFS_TOKENS__TTL_CAP__NONE`, `RUMBUFS_TOKENS__TTL_CAP__INTERNAL` | `24h` | At least `1s`; can only be lowered ([ADR 0012](0012-tokens-and-key-ring.md) section 5) |
| `RUMBUFS_TOKENS__TTL_CAP__PII` | `15m` | Same |
| `RUMBUFS_TOKENS__TTL_CAP__SENSITIVE` | `5m` | Same |
| `RUMBUFS_TOKENS__INTAKE_DEFAULT_TTL` | `15m` | Same |
| `RUMBUFS_TOKENS__RATE_LIMIT__PER_SECOND` | `50` | A decimal above 0. Per client address, on `/v1/d` and `/v1/u` together |
| `RUMBUFS_TOKENS__RATE_LIMIT__BURST` | `100` | At least 1 |
| `RUMBUFS_TOKENS__RATE_LIMIT__CLIENTS` | `10000` | At least 1 |
| `RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__PER_SECOND` | `5` | A decimal above 0. Per upload token, on `/v1/u`, on top of the limit per address |
| `RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__BURST` | `20` | At least 1 |
| `RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__TOKENS` | `10000` | At least 1. How many tokens are remembered |
| `RUMBUFS_TOKENS__CORS_ORIGINS` | none | Origins as a browser sends them (`https://app.example.com`; lower case, no path, no default port), comma-separated, or `*` alone; a sequence in YAML. Leave unset for none; an empty value refuses startup (R180, R192) |
| `RUMBUFS_SWEEPER__MAX_AGE` | `48h` | At least `25h`, so an upload with a live token is never aborted (R181) |
| `RUMBUFS_SWEEPER__INTERVAL` | `1h` | Above 0. The pause between two sweeps of a store |
| `RUMBUFS_STORES__<NAME>__SWEEP_MULTIPART` | `true` | `false` turns the sweeper off for the store (R206) |
| `RUMBUFS_STORES__<NAME>__PRESIGN_ENDPOINT` | the `ENDPOINT` | `https://host[:port]`, or `http://` in dev mode. The address in presigned URLs; RumbuFS itself never calls it (R212) |
| `RUMBUFS_STORES__<NAME>__ALLOW_REUSABLE_UPLOAD_URLS` | `false` | `true` allows presigned PUTs on a store without `conditional_put`; no effect elsewhere (R213) |

## Consequences

- Store names are slightly stricter than the plan; a name like `a--b` is refused with a message naming the rule.
- Anyone running a backend over private-network HTTP outside dev mode is refused. This is deliberate friction.
- Every deployment needs three secrets (`RUMBUFS_LOG_HMAC_KEY`, `RUMBUFS_SIGNING_KEYS`, `RUMBUFS_CURSOR_KEY`) outside dev mode, and every replica must share them.
- One degraded store does not remove replicas from rotation; an all-stores outage keeps them in rotation too.

## Alternatives

- **Keep the plan's grammar and escape `__` in names:** rejected; the stricter grammar needs no escape.
- **Allow `_` in names and use a different separator:** rejected; env names with `_` in them are what the plan wanted to avoid.
- **A slow hash for API keys:** rejected; the secret has 256 bits of entropy.
- **Probe at startup:** rejected; a write at every start touches customer buckets and fails on read-only credentials.
- **`/ready` returns 503 when any store is down:** rejected, see section 5.

## Open questions

1. ~~Should a per-store `allow_insecure_endpoint` exist for private-network HTTP backends, instead of forcing dev mode?~~ Answered 2026-12-24 (R226): not in v0.1. Over plain HTTP, anyone on that network can read the files and change a download on its way. An operator puts TLS in front of the store. The setting can be added later without breaking a config.
2. `HeadBucket` under minimal provider permissions (not spiked).
