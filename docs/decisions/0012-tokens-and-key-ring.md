# ADR 0012: Signed tokens and the signing key ring

- **Status:** Accepted, 2026-12-09.
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 4) · [ADR 0001](0001-classification-defaults-and-public-pii.md) · [ADR 0003](0003-write-only-intake-and-redacted-copies.md) (intake mode) · [ADR 0011](0011-overwrite-and-copy.md) (size enforcement at `complete`) · [ADR 0013](0013-streaming.md) · [ADR 0017](0017-state-rule-and-errors.md) · [S1](../spikes/S1-presign-signed-headers.md)

## Context

Rumbu issues two kinds of its own signed links: service-signed download URLs and signed upload tokens (including the intake mode of ADR 0003). Both appear in URLs, browser history and referrers. They must not reveal the key, store, class or limits, must be revocable without a database, and must be tied to the object's class so a sensitive object cannot get a long-lived link. This is separate from the provider's presigned URLs, which carry their own signature ([S1](../spikes/S1-presign-signed-headers.md)).

## Decision

### 1. Format: PASETO v4.local with the key ID in the footer (design call)

- A token is a PASETO `v4.local` token (symmetric, encrypted), not a signed-only JWT or `v4.public`. Claims are encrypted, so keys, prefixes, limits and class never show in URLs, history or referrers.
- The footer holds the key ID (`kid`) in clear. It is not secret and lets the verifier choose the key before decrypting. The footer is not authenticated until decryption succeeds; the verifier reads `kid`, picks the key, then decrypts with that key, and the footer is part of the authenticated data.
- **Implicit assertion (design call):** a fixed purpose string (`rumbu/download/v1`, `rumbu/upload/v1`) is bound as the PASETO implicit assertion, so an upload token cannot be replayed as a download token or the reverse.
- **Library:** `aidanwoods.dev/go-paseto`, MIT. Checked on pkg.go.dev on 2026-12-09: it supports v4 and v4.local (`NewV4SymmetricKey`, `V4Encrypt`, `Parser.ParseV4Local`), footers (`Token.SetFooter`; `Parser.UnsafeParseFooter` reads the footer before decryption), and an implicit-assertion parameter. pkg.go.dev listed `v1.6.0` for the module path without a major suffix and noted a higher tagged major version (v2). **To verify at Phase 4:** which module path and version to import (check whether the v2 path is the maintained one), the parser's default rule set (expiry, issued-at, not-before) against the claims below, and `govulncheck` on the chosen version. No version is pinned by this ADR.

### 2. Key ring

- `RUMBU_SIGNING_KEYS` is a comma-separated list of `kid:base64(32 bytes)`. A `kid` is 1 to 32 characters of `[A-Za-z0-9_-]` (design call). Standard base64 must decode to exactly 32 bytes. Duplicate `kid`, bad base64 or a wrong length refuse startup (strict config, overview section 6). `*_FILE` is supported.
- **The first key is active** and signs every new token. **Any listed key verifies.**
- **Removing a key revokes every token it signed.** This is the revocation story for stateless mode ([ADR 0003](0003-write-only-intake-and-redacted-copies.md)); there is no per-token revocation without an index.
- **Rotation (design call):** prepend the new key, keep the old one for at least the longest TTL in use (24 hours at most, section 5), then remove it. To revoke everything now, remove it immediately.
- If no keys are set, signed download and upload tokens are unavailable and the routes return an error ([ADR 0017](0017-state-rule-and-errors.md)). How development mode generates a key is the configuration record's decision.

### 3. Download token claims

| Claim | Meaning |
| --- | --- |
| `store`, `key` | Which object |
| `exp`, `iat` | Expiry and issue time |
| `cls` | The object's class at mint time |
| `disp` | `attachment` (default) or `inline` for types Rumbu allows inline; never inline HTML or SVG |

On redemption Rumbu still HEADs the object (overview 3.2). It rejects the token if the object is no longer visible to this route, or if the object's **current** class has a shorter TTL cap than the token's lifetime (`exp - iat`). A class that has been raised since minting cannot keep a long link alive (design call, fail-closed).

### 4. Upload token claims

| Claim | Meaning |
| --- | --- |
| `store`; `prefix` or `key` | Where the upload may land |
| `mode` | `direct` (client-chosen key under the scope) or `intake` (generated key, write-only; [ADR 0003](0003-write-only-intake-and-redacted-copies.md)) |
| `cls` | Class to stamp; can be raised, never below the prefix's class |
| `max_bytes`, `types` | Size limit and allowed MIME types; enforced while streaming ([ADR 0013](0013-streaming.md)) and at `complete` ([ADR 0011](0011-overwrite-and-copy.md), section 5) |
| `exp`, `iat`, `jti` | Expiry, issue time, token ID |
| `bound_meta` | Optional, at most 1 KB, echoed in the event so the host application can match the upload |
| `upload_id` | Present on multipart part and `complete` tokens |

- `jti` is not checked against any store in stateless mode, so a leaked token can be replayed until it expires, within its limits ([ADR 0003](0003-write-only-intake-and-redacted-copies.md)). `max_uses` needs an index and gives `400 requires_index` without one ([ADR 0017](0017-state-rule-and-errors.md)).
- `bound_meta` over 1 KB is refused at mint time with a 400.
- A token whose `mode` is `intake` forces `private`, a generated key and a receipt-only response, per ADR 0003.

### 5. TTL caps per class

| Class | Maximum lifetime |
| --- | --- |
| `none`, `internal` | 24 h |
| `pii` | 15 min |
| `sensitive` | 5 min |

Each cap is configurable downward only; a value above the default refuses startup. The cap applies to the class in force at mint time (`cls`) and again on redemption (section 3). The plan's presigned-URL rules still apply: provider-presigned GET is never issued for `pii` or `sensitive`, provider-presigned PUT never for `sensitive`.

## Consequences

- **Positive:** no database; tokens leak nothing in URLs; key removal revokes in one step; token types cannot be confused.
- **Negative:** stateless tokens are replayable until expiry; a key leak exposes every token that key ever signed until it is removed; key rotation needs a deploy or config reload.
- **Unverified until Phase 4:** the library facts above beyond what pkg.go.dev showed, token size in URLs, and parser defaults.

## Alternatives considered

- **Signed JWT or `v4.public`:** claims readable in the URL; rejected.
- **A random token with a database lookup:** needs state; `index: none` must work.
- **A single key with no `kid`:** rotation would invalidate every token at once.
