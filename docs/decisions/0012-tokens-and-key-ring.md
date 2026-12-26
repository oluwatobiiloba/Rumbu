# ADR 0012: Signed tokens and the signing key ring

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** `vis` upload claim (R28); intake tokens carry `prefix` and take their default TTL from ADR 0003; startup behaviour and development mode per ADR 0015 (R29, R30); redemption re-checks current ceilings and names the TTL cap keys (R32).
- **Amended 2026-12-22 (R182, R183, R184, R193, R194):** the library version and parser use (section 1), key IDs confirmed (section 2), the redemption check and `inline` as built (section 3), the `size` and `oid` claims (section 4).
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 4) · [ADR 0001](0001-classification-defaults-and-public-pii.md) · [ADR 0003](0003-write-only-intake-and-redacted-copies.md) (intake mode) · [ADR 0011](0011-overwrite-and-copy.md) (size enforcement at `complete`) · [ADR 0013](0013-streaming.md) · [ADR 0015](0015-config-health-capabilities.md) (dev mode, secrets) · [ADR 0017](0017-state-rule-and-errors.md) · [S1](../spikes/S1-presign-signed-headers.md)

## Context

RumbuFS issues two kinds of its own signed links: service-signed download URLs and signed upload tokens (including the intake mode of ADR 0003). Both appear in URLs, browser history and referrers. They must not reveal the key, store, class or limits, must be revocable without a database, and must be tied to the object's class so a sensitive object cannot get a long-lived link. This is separate from the provider's presigned URLs, which carry their own signature ([S1](../spikes/S1-presign-signed-headers.md)).

## Decision

### 1. Format: PASETO v4.local with the key ID in the footer (design call)

- A token is a PASETO `v4.local` token (symmetric, encrypted), not a signed-only JWT or `v4.public`. Claims are encrypted, so keys, prefixes, limits and class never show in URLs, history or referrers.
- The footer holds the key ID (`kid`) in clear. It is not secret and lets the verifier choose the key before decrypting. The footer is not authenticated until decryption succeeds; the verifier reads `kid`, picks the key, then decrypts with that key, and the footer is part of the authenticated data.
- **Implicit assertion (design call):** a fixed purpose string (`rumbufs/download/v1`, `rumbufs/upload/v1`) is bound as the PASETO implicit assertion, so an upload token cannot be replayed as a download token or the reverse.
- **Library:** `aidanwoods.dev/go-paseto`, MIT. Checked on pkg.go.dev on 2026-12-09: it supports v4 and v4.local (`NewV4SymmetricKey`, `V4Encrypt`, `Parser.ParseV4Local`), footers (`Token.SetFooter`; `Parser.UnsafeParseFooter` reads the footer before decryption), and an implicit-assertion parameter. pkg.go.dev listed `v1.6.0` for the module path without a major suffix and noted a higher tagged major version (v2). **To verify at Phase 4:** which module path and version to import (check whether the v2 path is the maintained one), the parser's default rule set (expiry, issued-at, not-before) against the claims below, and `govulncheck` on the chosen version. No version is pinned by this ADR. **Verified 2026-12-22 (R182):** `aidanwoods.dev/go-paseto` v1.6.0, because the v2 path has only alpha releases. `govulncheck` reports no vulnerability that a v4.local round trip reaches. The default parser refuses an expired token itself, so RumbuFS uses the parser without that rule and checks `exp` after decryption, which keeps `token_expired` for tokens it really issued.

### 2. Key ring

- `RUMBUFS_SIGNING_KEYS` is a comma-separated list of `kid:base64(32 bytes)`. A `kid` is 1 to 32 characters of `[A-Za-z0-9_-]` (design call; enforced from beta.1, R183, where alpha.1 to alpha.3 also took dots and up to 64 characters). Standard base64 must decode to exactly 32 bytes. Duplicate `kid`, bad base64 or a wrong length refuse startup (strict config, overview section 6). `*_FILE` is supported.
- **The first key is active** and signs every new token. **Any listed key verifies.**
- **Removing a key revokes every token it signed.** This is the revocation story for stateless mode ([ADR 0003](0003-write-only-intake-and-redacted-copies.md)); there is no per-token revocation without an index.
- **Rotation (design call):** prepend the new key, keep the old one for at least the longest TTL in use (24 hours at most, section 5), then remove it. To revoke everything now, remove it immediately.
- **If no keys are set, startup is refused** (R29, R30). This is a startup error, not an HTTP code, so there is no 0017 entry. With `RUMBUFS_DEV=true` RumbuFS generates a process-lifetime key instead, with a loud startup warning ([ADR 0015](0015-config-health-capabilities.md) section 3); tokens then do not survive a restart. Outside dev mode every replica must be given the same `RUMBUFS_SIGNING_KEYS` (ADR 0015).

### 3. Download token claims

| Claim | Meaning |
| --- | --- |
| `store`, `key` | Which object |
| `exp`, `iat` | Expiry and issue time |
| `cls` | The object's class at mint time |
| `disp` | `attachment` (default) or `inline` for types RumbuFS allows inline; never inline HTML or SVG |

On redemption RumbuFS still HEADs the object (overview 3.2). It rejects the token if the object is no longer visible to this route, or if the object's **current** class has a shorter TTL cap than the token's lifetime (`exp - iat`) or the current matching rules' `signed_url_max_ttl` is shorter than `exp - iat`. A class that has been raised since minting cannot keep a long link alive (design call, fail-closed). The error is `token_invalid` ([ADR 0017](0017-state-rule-and-errors.md)).

**Amended 2026-12-22 (R193, R194), as built.** The same check runs again on the metadata of the GET that is about to be sent, because raising a class can leave the ETag as it was. `inline` takes effect only for class `none` and a PNG, JPEG, WebP or GIF type.

### 4. Upload token claims

| Claim | Meaning |
| --- | --- |
| `store`; `prefix` or `key` | Where the upload may land. `mode: intake` tokens carry `prefix` only, never `key`, because the key is generated |
| `mode` | `direct` (client-chosen key under the scope) or `intake` (generated key, write-only; [ADR 0003](0003-write-only-intake-and-redacted-copies.md)). The standalone mint issues `intake` tokens only; `direct` tokens are issued only by presign PUT and multipart create (R37) |
| `cls` | Class to stamp; can be raised, never below the prefix's class |
| `max_bytes`, `types` | Size limit and allowed MIME types; enforced while streaming ([ADR 0013](0013-streaming.md)) and at `complete` ([ADR 0011](0011-overwrite-and-copy.md), section 5) |
| `vis` | Requested visibility, `private` or `public`. Absent means the rule default, resolved when the token is minted with the same clamping as [ADR 0010](0010-rule-semantics.md) section 3 (N1, design call), so a direct upload with no `vis` behaves like a proxy PUT. Direct uploads are always stamped `private` in the signed metadata ([S1](../spikes/S1-presign-signed-headers.md)); `vis` is applied at `complete`, after the size and type checks pass ([ADR 0011](0011-overwrite-and-copy.md) section 5). The scope check ([ADR 0010](0010-rule-semantics.md) section 6, `access:write` to ask `public` above the rule default) is made when the token is minted. Absent in `intake` tokens, which force `private` |
| `exp`, `iat`, `jti` | Expiry, issue time, token ID |
| `bound_meta` | Optional, at most 1 KB, echoed in the event so the host application can match the upload |
| `upload_id` | Present on multipart part and `complete` tokens |
| `size` | The size declared at mint, when one was; `complete` compares it with the stored size (R184) |
| `oid` | Direct tokens: the `rumbufs-id` stamped on the upload, so `complete` can tell its own object from another writer's (R184, R188) |

- **Direct tokens as built (2026-12-22, R200, R202).** `max_bytes` is always present: the lower of the rules' limit at mint and 5 GiB, the most one PUT may store (5 TiB for a multipart upload, or the caller's own `max_bytes`). `types` holds the signed type when a rule sets `allowed_types`. The lifetime is capped by the class the object has while it is `private`, so an upload with no class gets the `pii` cap even when `vis` is `public`.
- `jti` is not checked against any store in stateless mode, so a leaked token can be replayed until it expires, within its limits ([ADR 0003](0003-write-only-intake-and-redacted-copies.md)). `max_uses` needs an index and gives `400 requires_index` without one ([ADR 0017](0017-state-rule-and-errors.md)).
- `bound_meta` over 1 KB is refused at mint time with `400 bound_meta_too_large` ([ADR 0017](0017-state-rule-and-errors.md)).
- A token whose `mode` is `intake` forces `private`, a generated key and a receipt-only response, per ADR 0003. The standalone mint issues intake tokens only; direct-upload tokens are issued only by presign PUT and multipart create (R37).

### 5. TTL caps per class

| Class | Maximum lifetime |
| --- | --- |
| `none`, `internal` | 24 h |
| `pii` | 15 min |
| `sensitive` | 5 min |

- **Config keys (design call):** `tokens.ttl_cap.none`, `tokens.ttl_cap.internal`, `tokens.ttl_cap.pii` and `tokens.ttl_cap.sensitive`. Each is configurable downward only; a value above the default refuses startup.
- **Intake tokens (fix round 1):** the default lifetime is 15 minutes, as in [ADR 0003](0003-write-only-intake-and-redacted-copies.md); `tokens.intake_default_ttl` can lower it. A caller may ask for a longer one only up to the class cap, so ADR 0003's default wins when no TTL is requested and the class cap wins as a limit (the lower always applies). An intake token therefore never lives longer than its class cap.
- **Redemption re-check (R32):** the cap applies to the class in force at mint time (`cls`) and again on redemption (section 3). On redemption of an upload token (each part, and `complete`), RumbuFS also re-evaluates the current matching rules: `signed_url_max_ttl` against `exp - iat`, and `max_bytes` and `allowed_types` against the token's `max_bytes` and `types`. A token that exceeds any of them is rejected with `token_invalid`; it is never trimmed. **Amended 2026-12-22 (R205):** part URLs are also refused when the rules no longer allow direct uploads; an abort needs only a valid token. The plan's presigned-URL rules still apply: provider-presigned GET is never issued for `pii` or `sensitive`, provider-presigned PUT never for `sensitive`.

## Consequences

- **Positive:** no database; tokens leak nothing in URLs; key removal revokes in one step; token types cannot be confused.
- **Negative:** stateless tokens are replayable until expiry; a key leak exposes every token that key ever signed until it is removed; key rotation needs a deploy or config reload.
- **Unverified until Phase 4:** the library facts above beyond what pkg.go.dev showed, token size in URLs, and parser defaults.

## Alternatives considered

- **Signed JWT or `v4.public`:** claims readable in the URL; rejected.
- **A random token with a database lookup:** needs state; `index: none` must work.
- **A single key with no `kid`:** rotation would invalidate every token at once.
