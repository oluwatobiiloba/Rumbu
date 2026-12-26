# ADR 0011: Overwrite, copy-to-self, direct-upload size and the public-route read path

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** scopes for PUT and flip (R26); flip identity (R27); direct-upload visibility and the codes at `complete` (R28, R29); `copy_conflict` (R29); the public route is the reference for ADR 0017 section 4 (R25).
- **Amended 2026-12-12 (Phase 2, C15 to C17, C19, C20, C25):** copy and move semantics, the metadata PATCH rules and conditional PUT as a compat observation (new section 7).
- **Amended 2026-12-12 (alpha.2 compat run, Task 16):** the `CPUT-OBS` and `CP-ATTRS` results are recorded in section 7 (the `CPUT-OBS` note concerns section 1, the `CP-ATTRS` note section 2).
- **Amended 2026-12-12 (R159):** conditional writes are adopted where the store honours them (section 1).
- **Amended 2026-12-13 (R171, C12):** the public route's flow, as built, in section 6.
- **Amended 2026-12-13 (alpha.3 compat run, Task 16):** the `PUB-TIMING` result on AWS and R2 (U7) is recorded in section 6.
- **Amended 2026-12-22 (R213, owner):** no presigned PUT without `conditional_put` unless the store allows it (section 5).
- **Amended 2026-12-22 (R178, R179, R188, R209):** abandoned single PUTs, new keys only, and what `complete` may delete (section 5).
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 0 "overwrite and copy") · [Architecture overview](../architecture/overview.md) (section 3 flows) · [ADR 0001](0001-classification-defaults-and-public-pii.md) · [ADR 0003](0003-write-only-intake-and-redacted-copies.md) · [ADR 0012](0012-tokens-and-key-ring.md) · [ADR 0013](0013-streaming.md) · [ADR 0017](0017-state-rule-and-errors.md) · spikes [S1](../spikes/S1-presign-signed-headers.md), [S2](../spikes/S2-conditional-responses.md), [S3](../spikes/S3-copy-to-self.md)

## Context

Access state lives in object metadata ([ADR 0001](0001-classification-defaults-and-public-pii.md)), so every write that replaces an object, and every visibility flip, can change who may read it. Four questions were open: what a PUT over an existing key does to visibility and class; how a flip is done safely; how the size of a presigned upload is enforced; and how the public route answers conditional and Range requests without revealing that a private object exists.

Evidence covers Garage v2.6.0, SeaweedFS 4.56, AWS S3 and Cloudflare R2, all on non-versioned buckets. B2 and GCS are untested.

## Decision

### 1. PUT over an existing key (design call)

- **Visibility** is the request's value; if the request has none, the rule default; if there is no rule, `private`. It is never inherited from the object being replaced. Fail-closed: replacing a public file cannot leave a new, unreviewed body public by accident.
- **Class** is inherited from the existing object when that class is explicit, and can only be raised ([ADR 0001](0001-classification-defaults-and-public-pii.md)). A derived class is not stamped.
- **Scope (R26, design call):** a content PUT needs `objects:write`. With it, the PUT may take the rule default, narrow (ask `private`), or raise the class. Asking `public` where the rule default is not `public` needs `access:write` ([ADR 0010](0010-rule-semantics.md) section 6). A PUT over an existing object resets visibility as above; that is a content write, not an access change, and it stamps a fresh `rumbufs-id` ([ADR 0009](0009-metadata-format.md) section 5).
- The flow reads the existing object's metadata with a HEAD first (overview 3.1), so the check and the write are two calls. A concurrent writer between them can win a class raise (last writer wins). Where the provider supports a conditional PUT, RumbuFS sends `If-Match` with the HEAD's ETag. Conditional PUT was **not** spiked; mark it "to verify at Phase 2" per provider. **Amended 2026-12-12 (Phase 2, C25):** verified, not adopted. See section 7.
  **Amended 2026-12-12 (R159):** adopted where the store honours it (capability `conditional_put`: aws, r2, seaweedfs; not garage, b2, gcs or custom). A PUT over a key RumbuFS HEADed sends `If-Match` with the HEAD's ETag, or `If-None-Match: *` when the HEAD found nothing; a multipart upload sends it on `CompleteMultipartUpload`, and a lost race aborts the upload, stores nothing and answers `409 write_conflict` ([ADR 0017](0017-state-rule-and-errors.md)). A generated key sends no condition. A store that refuses with 412 after RumbuFS's own retried write landed is not a conflict: RumbuFS HEADs the key, and when the stored `rumbufs-id` is the one it stamped, the write succeeded. Where the flag is false the last writer wins, as before.

The plan said only that this was open; no evidence changes it.

### 2. Visibility flip: copy-to-self

A flip is `CopyObject` from the key to itself with `MetadataDirective: REPLACE`. The access-change API (a flip, or a class change) always needs `access:write`, in either direction (R26, [ADR 0010](0010-rule-semantics.md) section 6).

- **Identity is preserved (R27, design call).** A flip or class change keeps `rumbufs-id`, `rumbufs-key` and `rumbufs-v` exactly as they were; only a pre-existing object with no `rumbufs-id` gets one ([ADR 0009](0009-metadata-format.md) section 5). Only a copy or move to a new key changes identity: a copy gets a new id, a move keeps it, and neither carries `rumbufs-key: generated`.

- **Resend the six content headers.** Without them REPLACE drops all six: `Content-Type`, `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires` (S3 C1; aws leaves Content-Type `binary/octet-stream`, r2 leaves it empty, S3 real-provider findings). Resending all six keeps all six on all four targets (S3 C2, C7). RumbuFS reads the values from a HEAD immediately before the copy. Reading them back from HEAD and resending was **not tested** (S3 conclusion 1); the spike resent constants. Phase 2 must add that case.
- **Other attributes** (storage class, SSE, tagging, website redirect, checksums) may also be reset by REPLACE. Untested (S3 conclusion 1 and 6). Phase 2 compat tests must check them before RumbuFS flips objects that use them.
- **Condition the copy** with `CopySourceIfMatch: <ETag from that HEAD>`. All four targets return `412 PreconditionFailed` for a stale ETag and leave the concurrent writer's object untouched (S3 C4b, CP4). RumbuFS retries once after a fresh HEAD, then answers `409 copy_conflict` (retry policy: error record, [ADR 0017](0017-state-rule-and-errors.md)).
- **`conditional_copy` is a per-provider capability flag.** `true` on garage, seaweedfs, aws and r2 (S3 C3, C4b); unset for b2 and gcs until run. Where it is false, RumbuFS does a HEAD-compare before and after the copy and **documents that the last writer wins**: a residual race remains.
- **The ETag does not change on a copy** (S3 conclusion 4), so an ETag change can never be used to detect that a flip happened.
- **Flips are repeatable** (private to public to private) on the four targets (S3 C7), so visibility is not write-once there.
- **Over 5 GB** a single copy is not possible; the flip needs multipart copy (v0.4) and returns `501 requires_index` until then ([ADR 0017](0017-state-rule-and-errors.md)). S3 C6 was not run.

### 3. Versioned buckets (design call, unverified)

S3 C5 was not run: none of the four buckets was versioned. Nothing below is evidence-based.

- A flip rewrites the **current** version only. Older versions keep whatever metadata they had.
- The public route never accepts or forwards a `versionId`, so an old version cannot be read through RumbuFS. Direct access to an old version outside RumbuFS is outside its control.
- Erasure on versioned buckets is v0.7 work. Phase 2 adds CP6 on a versioned AWS bucket before this section is relied on. **Amended 2026-12-12 (Phase 2):** CP6 is not run unless a versioned bucket is configured, and versioned buckets stay unsupported in the guide.

### 4. Forged metadata on presigned PUT: no fallback needed

Tampering cases T1 to T4, T6 to T9, T11 and T12 were all rejected on garage, seaweedfs, aws and r2, and nothing was stored (S1 results table; S1 real-provider findings). The quarantine-and-stamp fallback is **not** used on these four. A provider that later fails any of S1-T1, T2, T3, T4, T6 or T7 gets the quarantine path (S1 conclusion). RumbuFS reads only the `rumbufs-*` keys it stamped and ignores other user metadata for access decisions, because b2 and gcs are untested (S1 conclusion on T5; T5 was rejected on all four).

### 5. Size of a direct upload is enforced at `complete`, not by the URL (design call)

S1-T10: a request body longer than `Content-Length` is accepted and truncated to the declared length on all four targets (200, 14 bytes stored), and `Content-Length` is not among the signed headers on any of them. A presigned PUT therefore does not bound object size: the client chooses the length.

- The `complete` step (single PUT and multipart) HEADs the object (multipart: sums `ListParts`), compares the size with the token's `max_bytes` ([ADR 0012](0012-tokens-and-key-ring.md)) and with the size declared when the upload started, and checks the stored `Content-Type` against the token's `types`.
- A size over `max_bytes` gives `413 payload_too_large`; a size that differs from the declared size gives `422 upload_mismatch`; a disallowed type gives `415 unsupported_media_type` (codes in [ADR 0017](0017-state-rule-and-errors.md)). In all three cases RumbuFS deletes the object (or aborts the multipart upload). It emits no `object.created`.
- **Visibility of a direct upload (R28, design call):** a direct (presigned) upload is always stamped `private`, with the access names in signed metadata. The requested visibility is the token's `vis` claim; it is applied at `complete`, after the size and type checks pass, and the `access:write` check for it was made when the token was minted. An absent `vis` means the rule default, resolved at mint with the clamping of ADR 0010 section 3, so a direct upload with no `vis` behaves like a proxy PUT.
- **Re-evaluation at `complete` (design call):** after the size and type checks pass, RumbuFS re-evaluates the current rules, as for token redemption ([ADR 0012](0012-tokens-and-key-ring.md) section 5), before applying `vis`. If the requested visibility is now illegal (`pii` under a caller-chosen key, `sensitive`, or above `max_visibility`), the object is kept and stays `private`, and `complete` returns the matching 409 (`public_pii_needs_opaque_key`, `sensitive_cannot_be_public` or `visibility_above_ceiling`), saying the object was kept private. If the flip itself fails, the object stays `private` and `complete` returns `409 copy_conflict` or `503 backend_unavailable`. `complete` is retryable and idempotent: a repeat finds the object already complete and applies `vis` again.
- Until `complete`, an oversized object exists in the bucket. It is `private` and its signed metadata cannot be forged (S1 T1 to T4); the signature does not itself make it private, the always-`private` stamp does. The orphan sweeper removes objects that never complete. **Amended 2026-12-22 (R178):** it removes multipart uploads that never complete, not single PUTs. Without stored state an uncompleted single PUT looks the same as a finished private file, so it stays in the bucket, `private`, until someone deletes it.
- **New keys only (2026-12-22, R179).** A presigned PUT replaces the stored object before `complete` can reject the new one, so RumbuFS issues one only for a key that holds no object. The mint checks with a HEAD, and `If-None-Match: *` is signed into the URL where the store honours it (`conditional_put`). Elsewhere a writer that creates the key after the mint could still be overwritten, also by a second upload through the same URL after `complete`. **Amended 2026-12-22 (R213, owner):** so a store without `conditional_put` gives out no presigned PUT (`501 capability_not_supported`) unless it sets `allow_reusable_upload_urls: true`. Multipart uploads stay available there: their part URLs end with the upload, and one part is enough.
- **Only its own object (2026-12-22, R188).** The deletes above apply only while the stored `rumbufs-id` is the one RumbuFS stamped for this token. Any other object at the key belongs to another writer: `complete` answers `422 upload_mismatch` and leaves it untouched.
- **As built (2026-12-22, R200, R201).** The copy that applies `vis` is conditional on the ETag of the object that was checked. If a client replaces the file while `complete` runs, the new file is checked from the start; if it changes again the answer is `409 copy_conflict` and the object stays `private`. `complete` also refuses, with `422`, a stored class below the token's or a `rumbufs-key` that a direct upload never has: only a store that ignores the signature lets a client write those. A rule that became stricter than the token is `401 token_invalid`, and the file is kept.
- **A type changed later (2026-12-22, R209).** This replaces "a disallowed type gives `415`" above. A repeated `complete` used to delete a finished file whose owner had since corrected its `Content-Type`: the metadata PATCH keeps `rumbufs-id`, so the file still looked like this token's upload. Where types are limited, by the rules or by `types`, the token now names the one type that is signed into the upload. A stored object of another type was changed afterwards: `complete` answers `422 upload_mismatch` and leaves it untouched. `415` and the delete remain for a file whose first bytes do not agree with its type.
- **A second look (2026-12-22, R209).** After reading the first bytes, `complete` reads the object's metadata again and starts over if the ETag, the type or any RumbuFS metadata changed. Raising a class does not change the ETag of a single PUT on the providers tested, so the conditional copy alone would undo it. What is left is one round trip between the last look and the copy or the delete (U14 in the [threat model](../security/threat-model.md)). Section 2 has the same gap for every flip.
- **Multipart as built (2026-12-22, R203, R204).** `complete` first looks at the key and leaves another writer's object alone. It then compares the client's part list with `ListParts` and every part's size with the plan made at mint, and only then joins the parts, with `If-None-Match: *` where the store honours it. A wrong list is `400` and keeps the upload open. After the join, the checks and the visibility change are those of a single PUT.
- Signing `Content-Length` into the URL was not tried (S1). It may be added later for clients that know their length, as an extra, not a replacement.
- MIME sniffing for intake happens at `complete` from a ranged read of the first bytes (design call; not spiked). It also applies to every direct upload whose token sets `types`, not only to intake (U4, R39; release beta.1).

### 6. Public route: strip `If-*`, evaluate in RumbuFS (design a)

Chosen on garage and seaweedfs and re-checked on aws and r2 (S2 conclusion and real-provider findings). The plan proposed (a) or (b); (a) is kept, (b) (HEAD then GET behind a cache) stays the fallback only if a provider's GET omits `x-amz-meta-*` on 200 or 206, which none did.

- **General rule (R19):** the only backend statuses relayed are **200 and 206 for an object verified `public`**. Every 404 is built locally; backend error bodies and headers are never copied. Any other backend status (304, 412, 416, 400, 5xx) becomes a locally built response after visibility is known.
- **Backend failure is a 503, never a 404.** A HEAD or GET that fails with a 5xx or a timeout returns one identical `503 backend_unavailable`, so an outage is not hidden as "not found" (design call; closes the Task 7 minor). This is safe because the failure comes before visibility is known, so it is the same for public, private and missing objects. Rate limiting is `429`. ADR 0017 section 4 follows this record (R25).
- **`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range` are never sent to the backend.** RumbuFS evaluates them against the returned ETag and `Last-Modified` once the object is known `public` and answers 304 or 412 itself (S2 C1b, C2, C3).
- **Range: HEAD first for every Range or If-Range request.** HEAD has no `Range` and no conditions. A private or missing object each cost exactly one backend call and give the identical 404, so there is no call-count timing difference (S2 Range rule, R19). For `public`, RumbuFS parses and validates the Range against the HEAD length itself, answers a local 416 for an unsatisfiable range (S2 C5), and sends the ranged GET only for a valid one. The earlier "send Range, map 416 to 404, then HEAD" was rejected: it breaks legitimate 416s on public objects and made private cost two calls and missing one (S2).
- **Why RumbuFS validates and evaluates itself:** providers disagree. `If-Modified-Since` in the future: aws 200, r2 304 (S2 C3). Range with a wrong `If-Range`: aws 200 full body, r2 206 (S2 C6). Malformed Range: garage 416, seaweedfs and aws 200, r2 400 (S2 C9). Multi-range: r2 400, others 200 (S2 C8). r2 appears to check Range before the key exists (inference from S2 C8 and C9, not documented).
- **Multi-range and malformed Range** are answered by RumbuFS (serve the full object with 200, or a local 416; policy is an S2-R5 test case, chosen at Phase 1).
- **aws and r2 return `x-amz-meta-rumbufs-visibility` on 304** while garage and seaweedfs do not (S2 real-provider findings). No rule depends on it, and a backend 304 is never relayed.
- Not run: zero-byte objects, start-beyond-end ranges on large objects, `If-Unmodified-Since`, and several validators at once (S2 notes and Task 7 minors). These become Phase 1 tests.
- The residual timing difference between an existing and a missing object's backend latency is not measured (S2 Range rule 5). **Amended 2026-12-13 (alpha.3 compat run, Task 16):** measured with `PUB-TIMING` (n=40 each, negative cache off, two runs per provider). On AWS and R2 a private key answered more slowly than a missing one in all four samples: by 7 to 58 ms at the median and 7 to 24 ms at the 90th percentile. The medians were 212 to 280 ms and include the round trip from the test workstation. One class varied by about 50 ms (50.50) between runs, so the size of the gap is not established, and its cause was not isolated. Equal call counts therefore do not remove a latency difference, and the oracle is not ruled out. The residual risk is the threat model's U7 (Low, open). The per-run figures are in the threat model, section 13, and in the [compat matrix](../compat/matrix.md).

**Amended 2026-12-13 (R171, C12).** The route, as built:
- **Order.** Rate limit (`429`); any method but GET, an unknown store, an invalid key or a reserved prefix (the fixed `404`); the negative cache (`404`); the backend call; effective visibility (`404`, cached); preconditions; Range; serve.
- **Ranged path.** A Range or `If-Range` request does a HEAD, then the local checks, then a ranged GET. The GET's metadata must still be servable (else `404`), and its ETag must equal the HEAD's (else the fixed `503`).
- **Evaluation.** An `If-Modified-Since` later than now is ignored. A multi-range or malformed `Range` is served as a full `200`, which settles the earlier "chosen at Phase 1" note.
- **Answers.** `412` and `416` have empty bodies, and `416` carries `Content-Range: bytes */<size>`. `304` carries `ETag`, `Last-Modified` and `Cache-Control`.
- **Mid-stream failure** aborts the connection with `http.ErrAbortHandler`; the status is already sent. **Amended 2026-12-13 (final review; R73, R113):** a client that left, before or after the headers, is recorded as 499 in the access log and the metrics, and nothing is written to it before the headers. A failed backend read while the client is still there logs one ERROR line (`request_id`, `op`, `kind`, `cause`; no key) before the abort.
- **Tested.** A zero-byte object and a start beyond the end are now cases of `publicroute.TestPublicRange`. `If-Unmodified-Since` and several validators at once stay untested.

### 7. Copy, move and metadata PATCH (Phase 2)

**Amended 2026-12-12 (Phase 2).** These operations arrive in alpha.2. They use the copy-to-self flow of section 2, with the ETag compare of C2 where `conditional_copy` is false.

**Copy and move (C15 to C17).**
- The same source and destination key is `400 invalid_request`.
- The destination is `private`. Its class is the higher of the source's explicit class and an existing destination's explicit class, so a copy never lowers a class.
- A copy stamps a new `rumbufs-id`. A move keeps the source's, or stamps one if the source has none. Neither writes `rumbufs-key`, so a copy cannot unlock public PII under a readable key.
- `rumbufs-filename` is carried only when the destination's effective class is `none` or `internal`.
- The source's non-RumbuFS metadata and its six content headers are written. Storage class, SSE settings and the website redirect are preserved. Tags follow the provider default (`TaggingDirective: COPY`).
- A move is a conditional copy, then a delete of the source. If the delete fails, the answer is `503 backend_unavailable`, the destination stays, and `object.move` is audited with `outcome: error` ([ADR 0016](0016-audit-record.md)). Retrying the move is safe. A move needs `server_side_copy`.
- A source above 5,368,709,120 bytes is `501 requires_index`, as in section 2.

**Metadata PATCH (C19, C20).**
- It preserves every metadata name byte for byte and stamps no `rumbufs-id`, because it is not an access change.
- Values must be valid HTTP field values of at most 1,024 bytes. `content_type` must parse as a media type. Rewritten user metadata over 2,048 bytes is `413 payload_too_large`.
- `expires` is an RFC 3339 time in the request and is stored as an HTTP date. A stored `Expires` is read as its raw string and resent unchanged, so a value RumbuFS did not write survives a PATCH. This closes the Phase 0 carry item on resending `Expires` from a HEAD.

**Conditional PUT (C25).** Verified, not adopted. The compat suite observes `If-None-Match: *` and a stale `If-Match` on `PutObject` and `CompleteMultipartUpload` per provider (`CPUT-OBS`). The results are in the [compat matrix](../compat/matrix.md). PUT is unchanged in alpha.2, and the overwrite race in section 1 stays documented. **Amended 2026-12-12 (R159):** conditional PUT is adopted where the store honours it; see section 1.

**Amended 2026-12-12 (alpha.2 compat run), `CPUT-OBS` (section 1).** aws, r2 and seaweedfs answer 412 to `If-None-Match: *` on `PutObject`, to a stale `If-Match` on `PutObject`, and to `If-None-Match: *` on `CompleteMultipartUpload`. Garage answers 200 to all three, so it ignores the condition. This is evidence only: conditional PUT is not adopted (C25). **Amended 2026-12-12 (R159):** conditional PUT is adopted where the store honours it; see section 1.

**Untested attributes.** The compat case `CP-ATTRS` records, per provider, whether a PATCH keeps storage class, SSE, tags, website redirect and checksum. Results are in the [compat matrix](../compat/matrix.md). Until a provider shows `kept` for an attribute, treat it as at risk (threat model U6).

**Amended 2026-12-12 (alpha.2 compat run), `CP-ATTRS` (section 2).** Whether a header PATCH keeps each attribute (`unsupported` means the case could not test the attribute: the store refused to set it or did not report it back before the PATCH):

| Store | Storage class | SSE | Tags | Website redirect | Checksum |
|---|---|---|---|---|---|
| garage | unsupported | unsupported | unsupported | kept | kept |
| seaweedfs | kept | unsupported | kept | unsupported | kept |
| aws | kept | kept | kept | kept | kept |
| r2 | kept | unsupported | unsupported | unsupported | kept |

No store showed `dropped`. `CP-RESEND` also records that r2 does not return `Expires: "0"` as written, and that seaweedfs refuses a PUT with `Expires: "0"` (400 `MalformedDate`); the other six content headers are kept on both.

## Consequences

- **Positive:** a flip cannot lose content headers or overwrite a concurrent writer where the provider enforces the condition; the public route leaks neither existence nor backend quirks; size limits do not depend on provider behaviour.
- **Negative:** a conditional request on a public object may start a backend transfer that RumbuFS discards; a public ranged GET costs two backend calls; an oversized direct upload briefly occupies storage; the HEAD-compare fallback leaves a race on providers without conditional copy.
- **Unverified:** conditional PUT, versioned buckets, REPLACE side effects on other attributes, b2 and gcs.

## Alternatives considered

- **Inherit visibility on overwrite:** rejected. A new body would inherit a public flag that was set for the old body.
- **Sign `Content-Length` to bound size:** not tried; clients with unknown length cannot use it. Kept as an optional addition.
- **Design (b) for conditionals:** a round trip and a cache that must be invalidated on every flip, since a stale `public` entry would serve a now-private object.
