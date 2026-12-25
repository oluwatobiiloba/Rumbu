# ADR 0009: On-object metadata format

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** a flip preserves `rumbufs-id`, `rumbufs-key` and `rumbufs-v` (R27).
- **Related:** [ADR 0001](0001-classification-defaults-and-public-pii.md) (classes, derived versus explicit) · [ADR 0010](0010-rule-semantics.md) (rules) · [Architecture overview, section 8](../architecture/overview.md#8-safety-design) (fail-closed parsing) · spikes [S1](../spikes/S1-presign-signed-headers.md), [S2](../spikes/S2-conditional-responses.md), [S3](../spikes/S3-copy-to-self.md)

## Context

RumbuFS keeps no database in v0.1. An object's access state lives in the object's own user metadata, so these names and values become a permanent format once v0.1 ships, and every later RumbuFS version must read what an earlier one wrote. ADR 0001 fixed three logical names; this record adds three more, fixes the encoding, and settles how malformed input is read.

## Decision

### 1. Logical names

| Logical name | Values | Written when | When missing |
| --- | --- | --- | --- |
| `rumbufs-visibility` | `private`, `public` | Every RumbuFS write | `private` |
| `rumbufs-classification` | `none`, `internal`, `pii`, `sensitive` | Only an explicit class (ADR 0001 section 2); the derived class is never written | Derived (ADR 0001) |
| `rumbufs-key` | `generated` | Only when RumbuFS generated the key | The caller chose the key |
| `rumbufs-id` | A UUIDv7, lowercase, hyphenated (the `object_id`) | Every content write and every copy to a new key; preserved by a flip (design call, section 5) | Pre-existing object (section 5) |
| `rumbufs-filename` | RFC 8187 percent-encoded UTF-8 | Only if the effective class is `none` or `internal` | No stored filename |
| `rumbufs-v` | `1` | Every RumbuFS write | Read as `1` (design call) |

`rumbufs-id`, `rumbufs-filename` and `rumbufs-v` are new in this record.

### 2. Encoding by provider

- **S3 and S3-compatible (garage, seaweedfs, aws, r2):** the header `x-amz-meta-<name>`, all lowercase. The SDK exposes the name without the prefix, for example `Metadata["rumbufs-visibility"]` (S2, "Method" and the `meta:y` column).
- **GCS through its S3 API:** the same as S3. Not tested: S1, S2 and S3 ran no gcs or b2 case ("no account yet").
- **Azure (v0.6):** `-` becomes `_`, because Azure metadata names cannot contain hyphens (ADR 0001): `rumbufs_visibility`, `rumbufs_classification`, `rumbufs_key`, `rumbufs_id`, `rumbufs_filename`, `rumbufs_v`. Not tested.
- **Case:** RumbuFS writes lowercase names and matches names case-insensitively on read. Values are matched exactly (section 3).
- Drivers hide the encoding. Nothing above `internal/backend` sees a provider name.

### 3. Reading values, fail-closed

This confirms the reading in the overview, section 8 (`ParseVisibility`, `ParseClass`).

- **Closed, lowercase sets.** Matching is exact and case-sensitive. There is no trimming. `Public`, `PII`, ` public` and `public,public` are all unknown values.
- **Missing visibility** is `private`. **Unknown or malformed visibility** is `private`.
- **Missing class** is `Unset`; `access` derives it from visibility (ADR 0001). **Unknown or malformed class**, including a present but empty value, is `sensitive`. It is not `Unset`.
- **Consequence:** an object stamped `public` with an unknown class is `sensitive`, and `sensitive` is never public (ADR 0001 section 4). The public route returns the same 404 as for a private object (design call, follows ADR 0001).
- **`rumbufs-key`:** only the exact value `generated` counts. Anything else means the caller chose the key. This is the strict direction, because a generated key is what permits public PII.
- **`rumbufs-v`:**
  - missing is read as `1`, so an object stamped by hand with `rumbufs-visibility` still works;
  - `1` is the current schema;
  - any other value (a newer schema, or a malformed one) is read as `private` and `sensitive`, and logged once per object (design call: a downgrade must not expose what a newer RumbuFS meant to protect).
- **`rumbufs-id`:** an unparseable value is treated as absent (section 5) and logged. It never affects access.
- **Only these six names are read.** See section 6.

### 4. Size

- The total of all user-metadata names and values on an object stays **under 2 KB**. This is the S3 documented limit; no spike measured it (design call: apply it to every provider).
- RumbuFS's own fields use at most 136 bytes of names and fixed values (`rumbufs-visibility` 16 + `private` 7, `rumbufs-classification` 20 + `sensitive` 9, `rumbufs-key` 9 + `generated` 9, `rumbufs-id` 8 + 36, `rumbufs-v` 7 + 1, `rumbufs-filename` 14), plus the filename value.
- **Filename:** at most 255 bytes of UTF-8 before encoding, so at most 765 bytes encoded. A longer name is not stored (the upload still succeeds). That keeps RumbuFS's total near 900 bytes and leaves room for metadata that pre-existing objects already carry (design call).
- A rewrite that would push the total over 2 KB fails and leaves the object unchanged.

### 5. Object identity

- Every content write (a PUT, or an upload at `complete`) stamps a fresh `rumbufs-id`.
- **A flip or class change (copy-to-self REPLACE) preserves `rumbufs-id`, `rumbufs-key` and `rumbufs-v`** (R27, design call; [ADR 0011](0011-overwrite-and-copy.md) section 2). It is the same object with new access state, so audit records keep joining on one id, and a generated key stays generated.
- **Copy** gives the destination a new `rumbufs-id`. **Move** keeps the source's `rumbufs-id`, because it is the same object under a new key (design call).
- **Copy and move do not carry `rumbufs-key`.** The destination key is chosen by the caller, so `generated` would be false there and would unlock public PII under a readable key (design call).
- **Pre-existing objects** have no `rumbufs-id`. They are audited by their keyed-HMAC key only (ADR 0001 section 5). An access rewrite (a visibility or class change) on such an object stamps a `rumbufs-id` from then on; audit records before that point cannot be joined to it by id.
- `rumbufs-filename` is honoured only while the effective class is `none` or `internal`. A rewrite that makes the effective class `pii` or `sensitive` removes the field (design call; ADR 0001 section 6).

### 6. Only `rumbufs-*` names the service wrote are read

RumbuFS ignores every user-metadata name outside the six above, and it makes no access decision from any of them (design call, defence in depth for untested providers). That includes unknown `rumbufs-*` names such as S1's `rumbufs-owner`.

- **Presigned PUT.** S1 T5 sent an extra unsigned `x-amz-meta-rumbufs-owner` and every target rejected it: garage 400, seaweedfs 403, aws 403 `AccessDenied`, r2 403 `SignatureDoesNotMatch` (S1 table and "Real-provider findings"). So on those four an extra unsigned name cannot ride on a presigned PUT. The rule stays for three reasons: b2 and gcs are untested (S1 conclusion); any holder of bucket credentials can write any metadata outside RumbuFS; and pre-existing objects carry arbitrary names.
- **Signed names.** Where a client can add a header, the six access names are signed into the presigned PUT, and S1 T1 to T4, T9, T11 and T12 show a missing, changed, duplicated or query-borne value is rejected on all four targets. That is a presign property, not a reading rule, and is unchanged from ADR 0001.
- **Proxy writes.** RumbuFS does not forward client-supplied metadata in v0.1 (design call). It stamps its own six names over anything a client sent.
- **Rewrites keep what is there.** A metadata rewrite by copy-to-self (S3) replaces the whole set, so RumbuFS reads the current metadata first and writes back every non-RumbuFS name it found, unchanged. It also resends the six content headers. S3 C1 shows what happens without them: aws sets Content-Type `binary/octet-stream` and r2 empties Content-Type, and both drop the other five; S3 C2, C3 and C7 show a full resend keeps all six on garage, seaweedfs, aws and r2. The copy procedure itself is ADR 0011.
- **304 responses.** S2 C1 and C1b show that aws and r2 put `x-amz-meta-rumbufs-visibility` on a 304, while garage and seaweedfs do not. RumbuFS never reads metadata from a 304, and never relays a backend 304 or error on the public route (it relays only the 200 or 206 body of an object verified public) (ADR 0011 (public-route read path)), so the difference has no effect. No rule may depend on it.

## Consequences

- **Positive:**
  - A fresh bucket with no metadata is private and derived `pii`, so attaching RumbuFS to an existing bucket exposes nothing.
  - A newer schema cannot be misread by an older RumbuFS.
  - Rolling back RumbuFS loses no access state, because all of it is on the objects.
- **Negative:**
  - Access state is spread over objects. `rumbufs audit-public` (v0.2) has to list the bucket to report it.
  - Foreign metadata and the 2 KB budget constrain how much a pre-existing object can carry once RumbuFS rewrites it.
  - `rumbufs-v: 1` is a promise: a field added later needs a new name or a new version, never a changed meaning.

## Alternatives considered

- **A single JSON metadata value:** rejected. One field cannot be signed, checked or ignored piece by piece, and a parse error would lose every field at once.
- **A sidecar object or a database for access state:** rejected for v0.1. It doubles the backend calls on the public route and adds a consistency problem; the SQLite index arrives later and is a cache, not the authority.
- **Trusting any metadata that happens to be present, such as an `owner` field:** rejected. Nothing signs it and the S1 matrix covers only the six names RumbuFS signs.
- **Stamping the derived class:** already rejected in ADR 0001.

## Departures from the plan

The plan asked this record to state what RumbuFS does "where unsigned extra metadata is accepted (S1 case T5)". T5 shows it is accepted on none of the four targets run, so section 6 states the ignore rule as defence in depth instead, with the evidence above.

## Verification

1. A table-driven test covers section 3: every missing, unknown, mixed-case, empty and comma-joined value for each field resolves as stated. The key constructor and metadata parser are fuzzed (overview, section 8).
2. A write through RumbuFS stamps all six fields that apply, and a client-sent `x-amz-meta-*` header on a proxy write does not appear on the object.
3. Copy yields a new `rumbufs-id` and no `rumbufs-key`; move keeps the `rumbufs-id` and carries no `rumbufs-key`; a flip or class change keeps `rumbufs-id`, `rumbufs-key` and `rumbufs-v` unchanged.
4. An object stamped `public` with class `PII` (wrong case) returns the public route's 404.
5. `rumbufs-v: 2` reads as private and sensitive.
6. A visibility flip on an object that carries foreign metadata and all six content headers returns every one of them unchanged, on garage, seaweedfs, aws and r2.
