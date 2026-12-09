# ADR 0008: Key grammar

- **Status:** Accepted, 2026-12-09.
- **Related:** [Spike S4](../spikes/S4-key-round-trip.md) · [Spike S6](../spikes/S6-list-cursors.md) · [ADR 0007](0007-url-shape.md) · [ADR 0017](0017-state-rule-and-errors.md) (`invalid_key`, `reserved_prefix`) · [Delivery plan](../delivery-plan.md)

## Context

Keys are caller-chosen, can be arbitrary bytes on some providers, and are what Rumbu hands to the bucket. S4 stored a 31-key corpus on AWS S3 (us-east-1) and Cloudflare R2 (S4, "Real-provider bucket round-trip"). Findings:

- Both reject 1,025-byte keys and NUL; both store 1,024-byte keys (S4 real-provider notes, "Length" and "Control bytes"; case S4-B3).
- Both **store** keys containing `0x7f` and `0x1f`, so the control-byte rule must be enforced by Rumbu (S4, "Control bytes").
- AWS stores all nine dot-segment keys. R2 refused all nine with 403 `SignatureDoesNotMatch` through the Go SDK; the cause (R2 resolving dot segments before verifying) is an inference, and other clients and presigned URLs were not tried (S4, notes).
- R2 treats NFC and NFD spellings of `café` as one key: a second put overwrote the first. AWS kept two. Garage and SeaweedFS were not probed (S4, notes; case S4-B2; S6 r2 observed the same collapse per the owner ruling R24).

## Decision

### Valid keys

A key is valid if all of these hold:

1. It is valid UTF-8 and 1 to 1,024 bytes (S4: both providers cap at 1,024; the limit covers the whole stored key, so any service-added prefix must fit inside it).
2. It contains no C0 control character (`0x00` to `0x1f`) and no `0x7f`.
3. No path segment (split on `/`) is exactly `.` or `..` (owner ruling R23). This is applied on every provider, not only on R2 (design call: portability, and it protects the planned v0.6 local-disk driver).
4. It is already in Unicode NFC (owner ruling R24). Rumbu never normalises: a non-NFC key is `400 invalid_key`. The plan proposed leaving non-NFC keys as given; this changes because R2 would silently merge the NFC and NFD spellings into one object (S4-B2).

Nothing else is rewritten. Repeated slashes `//`, a leading `/` and a trailing `/` stay exactly as given. Anything else that breaks a rule is `400 invalid_key`.

### Folder markers

A trailing `/` is allowed only for HEAD, DELETE and list. For other operations a key ending in `/` is `400 invalid_key` (design call, from the plan).

### Reserved prefix

`.rumbu/` is reserved for Rumbu's internal use, with `.rumbu/tus/`, `.rumbu/quarantine/` and `.rumbu/probe/` defined. A client key under it returns `403 reserved_prefix` (design call; code per ADR 0017). The prefix check runs after the grammar check. `.rumbu` is not a dot segment, so it passes rule 3.

### Generated keys

`<prefix><UUIDv7 in lowercase 8-4-4-4-12 form>` (design call).

### Phase 1 fuzz target

`key.Parse(s)` either returns an error, or returns a `Key` whose `Raw()` equals `s` byte for byte. Phase 1 must fuzz this, so a parse can never silently change the key.

## Existing buckets

A bucket with objects written before Rumbu may hold keys that break this grammar: dot segments, non-NFC names, control bytes `0x7f` or `0x1f`, or other invalid UTF-8. Those objects become **unaddressable through Rumbu**: any request for them gets `400 invalid_key`. They stay in the bucket untouched. An operator sees them only as `400 invalid_key` when asking for a key directly. What a listing shows for such keys is not decided here (list behaviour is in the listing record, and S6 has no case for invalid keys). S4 did not test how Garage or SeaweedFS handle them.

## Consequences

- Keys that AWS accepts and R2 refuses (dot segments) are rejected everywhere, so a bucket can move between providers without a key becoming unwritable.
- Clients that need NFC must normalise before sending. Rumbu never does it for them, so no request silently acts on a different spelling.
- `?key=` is not required (ADR 0007), because the keys it would have rescued (`.`, `..`, empty) are invalid.
- Test cases for Phase 1: S4-B1 to B3 per provider, plus: rejects of NUL, `0x1f`, `0x7f`, 1,025 bytes, `a/./b`, `a/..`, NFD `café`; accepts of `a//b`, `/a`, `a%2Fb` as a literal key; trailing `/` accepted for HEAD, DELETE and list only.

## Not verified

- Dot-segment rejection on R2 was shown with the Go SDK only.
- Garage, SeaweedFS, B2 and GCS were not probed for NFC/NFD or dot segments.
- No test shows the NFC check against Unicode versions of the normalisation tables; Phase 1 picks the library.
