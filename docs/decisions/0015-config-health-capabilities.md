# ADR 0015: Configuration, health and capabilities

- **Status:** Accepted, 2026-12-09.
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 0 decisions: config, health, capabilities) · [Architecture overview](../architecture/overview.md) (section 6, configuration) · [ADR 0001](0001-classification-defaults-and-public-pii.md) (`RUMBU_LOG_HMAC_KEY`) · [ADR 0014](0014-listing.md) (`RUMBU_CURSOR_KEY`) · [ADR 0016](0016-audit-record.md) (store names and API key IDs in the audit record) · [ADR 0017](0017-state-rule-and-errors.md) (`unauthenticated`) · [S5 streaming memory](../spikes/S5-streaming-memory.md) · [S3 copy to self](../spikes/S3-copy-to-self.md)

## Context

The plan lists five things to fix before code: how store names with underscores map to env names, `${VAR}` expansion, unknown keys, the hashed API key format, and how health, readiness and capabilities behave. It also left open how development mode is switched on (overview, section 6).

## Decision

### 1. Store names and env layout

**Grammar (departure from the plan):** `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, at most 63 characters. Lowercase letters and digits, single hyphens between them, a letter first, no underscore, no leading, trailing or doubled hyphen.

The plan's `[a-z][a-z0-9-]{0,62}` allowed `a--b` and `a-`. With `-` becoming `_`, those give `A__B` and `A_`, and `__` is the level separator, so `RUMBU_STORES__A__B__BUCKET` could not be parsed. The new grammar is a strict subset of the plan's, so nothing the plan allowed that still works is lost.

**Env layout:** `RUMBU_STORES__<NAME>__<FIELD>`, for example `RUMBU_STORES__MY_DOCS__BUCKET` for store `my-docs`.
- `<NAME>` is the store name uppercased with `-` replaced by `_`.
- `<FIELD>` is the YAML field path uppercased, with nested levels joined by `__` (`LIMITS__MAX_SIZE`). Field names use single underscores only, never start or end with one, and never contain `__` (rule for the config schema, checked by a test).

**Why the mapping is unambiguous:**
1. Name to env is injective: each allowed character maps to a distinct env character (`a-z` to `A-Z`, digits to themselves, `-` to `_`), and `_` is not an allowed name character, so no two names give the same env name.
2. Parsing: strip `RUMBU_STORES__`; the first `__` ends `<NAME>`. A valid `<NAME>` in env form contains no `__` (no doubled hyphen) and does not end with `_` (no trailing hyphen) and does not start with `_` or a digit, so that first `__` is the real separator.
3. Env to name: lowercase, `_` to `-`. The result must match the grammar or startup is refused (for example `RUMBU_STORES__A___B__BUCKET`, or a name starting with a digit).

Phase 1 carries a property test: for generated valid names the mapping round-trips and no two names collide. An env store with no YAML entry creates that store; a field set in both YAML and env follows the precedence in the overview (flags, then env, then YAML).

**ADR 0016 cross-check:** it relies on store names not containing `|` or `:`. This grammar excludes both. Its example API key ID `k7q2m4x9p3va` contains `9`, which is not in the base32 alphabet below, so that example should be changed (see Open questions).

### 2. Expansion and unknown keys

- `${VAR}` is expanded in YAML **values** only, after the YAML is parsed (so a value cannot inject structure). Not in env, flags or keys.
- `$${` is the escape and gives a literal `${`.
- A `${VAR}` naming an unset variable refuses startup (design call). There is no `${VAR:-default}` form (design call).
- `*_FILE` reads a secret from a file (overview). Setting both a value and its `_FILE` refuses startup (design call).
- An unknown key, in YAML or env, refuses startup, with the key named in the error.

### 3. Development mode

`RUMBU_DEV=true` (exactly that string). It is never set in the published image; a Phase 1 release check greps the Dockerfile and the image's env for it. It does two things only:
1. A missing `RUMBU_LOG_HMAC_KEY` is generated at startup with a warning (ADR 0001, section 5).
2. A backend `endpoint` of `http://` is accepted. Outside dev mode a plain-HTTP endpoint refuses startup.

The second exists because CI and local quickstarts use garage and seaweedfs, which were run over HTTP only (S5 Setup). Rumbu's upload path (own multipart, S5 M3) needs neither TLS nor a trailing checksum, so HTTP backends lose nothing and CI stays on HTTP (S5 "CI over HTTP"; M1b is unusable even over TLS: aws 411, r2 400, S5 real-provider findings). Dev mode logs a warning at startup.

`RUMBU_CURSOR_KEY` (ADR 0014) is a required secret. Dev mode also generates it when missing, with the same warning (design call; this goes one step past the plan, see Open questions). Cursors then do not survive a restart, which is fine in dev.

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

- **Presets are the declared truth, and config overrides them.** A preset (garage, seaweedfs, aws, r2; b2 and gcs unset until run) sets the capability flags. Evidence-backed values so far: `conditional_copy=true` on all four (S3 C3 and C4b, CP4); unset for b2 and gcs.
- **`rumbu probe <store>`** is an explicit command. It writes only under `.rumbu/probe/` in the store, removes what it wrote (including any multipart it started), and prints the differences between the probed result and the preset. It does not edit config. Exit status is non-zero when a difference exists (design call).
- **No write probes at startup.** Startup reads config only. A wrong preset is found by `rumbu probe`, or by `501 capability_not_supported` at use.
- `.rumbu/probe/` is a reserved prefix: ADR 0008 defines it and refuses client keys under `.rumbu/`. Whether listings hide it is an open question.

## Consequences

- Store names are slightly stricter than the plan; a name like `a--b` is refused with a message naming the rule.
- Anyone running a backend over private-network HTTP outside dev mode is refused. This is deliberate friction.
- Every deployment needs two secrets (`RUMBU_LOG_HMAC_KEY`, `RUMBU_CURSOR_KEY`) outside dev mode.
- One degraded store does not remove replicas from rotation; an all-stores outage keeps them in rotation too.

## Alternatives

- **Keep the plan's grammar and escape `__` in names:** rejected; the stricter grammar needs no escape.
- **Allow `_` in names and use a different separator:** rejected; env names with `_` in them are what the plan wanted to avoid.
- **A slow hash for API keys:** rejected; the secret has 256 bits of entropy.
- **Probe at startup:** rejected; a write at every start touches customer buckets and fails on read-only credentials.
- **`/ready` returns 503 when any store is down:** rejected, see section 5.

## Open questions

1. Should ADR 0016's example API key ID be changed to a valid base32 value (no `9`)? It belongs to that record.
2. Is generating `RUMBU_CURSOR_KEY` in dev mode acceptable, or should dev mode stay limited to the log key and the cursor key be set explicitly?
3. Should a per-store `allow_insecure_endpoint` exist for private-network HTTP backends, instead of forcing dev mode?
4. Do listings hide `.rumbu/` at the store root? ADR 0008 reserves it for client keys but does not say (checked only by a search for the prefix, not read in full).
5. `HeadBucket` under minimal provider permissions (not spiked).
