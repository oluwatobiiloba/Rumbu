# ADR 0008: Key grammar

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** NFC/NFD evidence hedged and corrected against S6; listing behaviour for reserved and invalid keys now decided in ADR 0014 (R31); `prefix` form added; wire form of the literal `a%2Fb` stated.
- **Amended 2026-12-12 (R68, owner):** observation only, grammar unchanged: the Phase 1 compat run found lower key limits on the CI backends (see "Backend key limits" below).
- **Amended 2026-12-26 (R236, owner):** rule 2 also refuses U+FFFE and U+FFFF, before the grammar becomes permanent in v0.1.0.
- **Amended 2026-12-26 (R247, owner; R248):** a store that reads one name as another refuses the other spellings (see "Names a store reads as another").
- **Related:** [Spike S4](../spikes/S4-key-round-trip.md) · [Spike S6](../spikes/S6-list-cursors.md) · [ADR 0007](0007-url-shape.md) · [ADR 0014](0014-listing.md) (listing of reserved and invalid keys) · [ADR 0017](0017-state-rule-and-errors.md) (`invalid_key`, `reserved_prefix`) · [Delivery plan](../delivery-plan.md)

## Context

Keys are caller-chosen, can be arbitrary bytes on some providers, and are what RumbuFS hands to the bucket. S4 stored a 31-key corpus on AWS S3 (us-east-1) and Cloudflare R2 (S4, "Real-provider bucket round-trip"). Findings:

- Both reject 1,025-byte keys and NUL; both store 1,024-byte keys (S4 real-provider notes, "Length" and "Control bytes"; case S4-B3).
- Both **store** keys containing `0x7f` and `0x1f`, so the control-byte rule must be enforced by RumbuFS (S4, "Control bytes").
- AWS stores all nine dot-segment keys. R2 refused all nine with 403 `SignatureDoesNotMatch` through the Go SDK; the cause (R2 resolving dot segments before verifying) is an inference, and other clients and presigned URLs were not tried (S4, notes).
- R2 treats NFC and NFD spellings of `café` as one key: a second put overwrote the first. AWS kept two (S4, notes; case S4-B2). S6 r2 listings did not keep the two forms apart in every listing; S4 shows the collapse directly. S6 listed both forms on garage, seaweedfs and aws (S6 conclusion 5), but the put-twice test of S4-B2 was not run on Garage or SeaweedFS.

## Decision

### Valid keys

A key is valid if all of these hold:

1. It is valid UTF-8 and 1 to 1,024 bytes (S4: both providers cap at 1,024; the limit covers the whole stored key, so any service-added prefix must fit inside it).
2. It contains no C0 control character (`0x00` to `0x1f`), no `0x7f`, and no U+FFFE or U+FFFF. The last two are not characters of any text, and XML 1.0 cannot carry them. S3 answers are XML: starting an upload in parts with such a name failed on AWS, R2 and Garage and left an open upload behind (R236). With this rule, every valid key fits in an XML answer (`key.TestParseFitsXML`).
3. No path segment (split on `/`) is exactly `.` or `..` (owner ruling R23). This is applied on every provider, not only on R2 (design call: portability, and it protects the planned v0.6 local-disk driver).
4. It is already in Unicode NFC (owner ruling R24). RumbuFS never normalises: a non-NFC key is `400 invalid_key`. The plan proposed leaving non-NFC keys as given; this changes because R2 would silently merge the NFC and NFD spellings into one object (S4-B2).

Nothing else is rewritten. Repeated slashes `//`, a leading `/` and a trailing `/` stay exactly as given, on a store that keeps them. Anything else that breaks a rule is `400 invalid_key`.

### Names a store reads as another

**Added 2026-12-26 (R247, R248).** Rules, key prefixes and the reserved prefix are compared with the name in the request. That is only safe if the store opens the file of exactly that name. Two stores do not:

| Store | `a//b`, `a\b` | `/a/b` | Measured |
| --- | --- | --- | --- |
| SeaweedFS 4.56 | the file `a/b` | the file `a/b` | 2026-12-26 |
| Garage 2.6.0 | a file of its own | the file `a/b` | 2026-12-26 |
| AWS S3, R2 | a file of its own (S4) | a file of its own | `//` and `\` 2026-12-08, `/` 2026-12-26 |

With `v0.1.0-rc.1` on SeaweedFS, a client could therefore get around a rule: with `access:write` it published a file that a rule keeps private, and an upload skipped the class and the size limit of a rule. On Garage an upload skipped the size limit, with an API key for the prefix `*`; publishing a stored file failed there, because Garage does not drop the slash in the source of a copy.

- **Refuse, do not rewrite.** RumbuFS never acts on another name than the one it was given. A refused name is `400 invalid_key`, `401 token_invalid` in a token, and `404` on the public route. Nothing reaches the store. A listing leaves such a name out and counts it as invalid.
- **Per store, not for all.** On AWS, R2 and Garage `a//b` is a file of its own. Refusing it there would hide files that exist.
- **Two capability flags say what a store keeps apart:** `double_slash` for `//` and `\`, `leading_slash` for a `/` at the start. They are false unless known, so b2, gcs and `custom` refuse both kinds until `rumbufs probe` shows more. Both are true on aws and r2, and the compat case `HTTP-NAMES` checks them there.
- **How AWS and R2 were measured for `/`:** `a` and `/a` stayed two files through reading, writing, listing, copying in each direction, deleting, an upload in parts, and presigned reads and writes, with the bucket in the path and in the host name. The same steps on Garage and SeaweedFS showed one file.
- **How it was looked for:** 722 spellings of one name on each of the two stores, with every printable ASCII character and several look-alikes at every place, for reading and for writing. Only these three kinds met the file.
- A rule whose `match` has a name of this kind refuses startup, because it would look like protection and match nothing.

### Folder markers

A trailing `/` is allowed only for HEAD, DELETE and list. For other operations a key ending in `/` is `400 invalid_key` (design call, from the plan).

**Prefix form (R31).** The `prefix` parameter of a listing, and of the generated-key `POST` ([ADR 0007](0007-url-shape.md)), must pass the rules above in prefix form: a trailing `/` is allowed and the empty prefix is allowed. Anything else is `400 invalid_key`.

### Reserved prefix

`.rumbufs/` is reserved for RumbuFS's internal use, with `.rumbufs/tus/`, `.rumbufs/quarantine/` and `.rumbufs/probe/` defined. A client key under it, or a `prefix` under it, returns `403 reserved_prefix` (design call; code per ADR 0017). Listings never return `.rumbufs/` entries (ADR 0014). The prefix check runs after the grammar check. `.rumbufs` is not a dot segment, so it passes rule 3.

### Generated keys

`<prefix><UUIDv7 in lowercase 8-4-4-4-12 form>` (design call).

### Phase 1 fuzz target

`key.Parse(s)` either returns an error, or returns a `Key` whose `Raw()` equals `s` byte for byte. Phase 1 must fuzz this, so a parse can never silently change the key.

## Existing buckets

A bucket with objects written before RumbuFS may hold keys that break this grammar: dot segments, non-NFC names, control bytes `0x7f` or `0x1f`, U+FFFE or U+FFFF, or invalid UTF-8. Those objects become **unaddressable through RumbuFS**: any request for them gets `400 invalid_key`. They stay in the bucket untouched. Listings omit them and count them in a metric (design call, [ADR 0014](0014-listing.md) section 4; S6 has no case for invalid keys). An operator sees them only as `400 invalid_key` when asking for a key directly. S4 did not test how Garage or SeaweedFS handle them.

## Consequences

- Keys that AWS accepts and R2 refuses (dot segments) are rejected everywhere, so a bucket can move between providers without a key becoming unwritable.
- Clients that need NFC must normalise before sending. RumbuFS never does it for them, so no request silently acts on a different spelling.
- `?key=` is not required (ADR 0007), because the keys it would have rescued (`.`, `..`, empty) are invalid.
- Test cases for Phase 1: S4-B1 to B3 per provider, plus: rejects of NUL, `0x1f`, `0x7f`, U+FFFE, U+FFFF, 1,025 bytes, `a/./b`, `a/..`, NFD `café`; accepts of `a//b` and `/a` (on a store that keeps them apart), and the literal key `a%2Fb` (on the wire `a%252Fb`; `a%2Fb` on the wire is the key `a/b`, ADR 0007); trailing `/` accepted for HEAD, DELETE and list only.

## Backend key limits (observed in Phase 1)

The 1,024-byte limit stays: it is the AWS and R2 limit (S4-B3), and RumbuFS cannot raise a backend's own limit. The Phase 1 compat run (`TestS4BKeyRoundTrip`, 2026-12-12) found two CI backends that refuse long keys RumbuFS accepts:

- Garage v2.6.0 answers `503` for keys of about 512 bytes or more, which RumbuFS returns as `503 backend_unavailable`.
- SeaweedFS 4.56 refuses any path segment over 255 bytes, which RumbuFS returns as `500 internal`.

These are logged as compat observations, not asserted. The [deployment notes](../deployment.md) tell operators to keep keys within their backend's limits. The alpha.2 [compat matrix](../compat/matrix.md) records each provider's limit.

## Not verified

- Dot-segment rejection on R2 was shown with the Go SDK only.
- Garage and SeaweedFS kept both NFC and NFD forms in S6 listings (S6 conclusion 5), but no put-twice overwrite test (S4-B2) was run on them, and neither was probed for dot segments. B2 and GCS were not probed for NFC/NFD or dot segments.
- **Corrected 2026-12-26:** S4 tested the key `/a` behind a run prefix, so it never sent a name that starts with `/`. That was measured later the same day, see "Names a store reads as another".
- No test shows the NFC check against Unicode versions of the normalisation tables; Phase 1 picks the library.
