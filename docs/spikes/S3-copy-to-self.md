# S3: copy-to-self with replaced metadata

## Question

Rumbu changes an object's visibility (private <-> public) by rewriting its `x-amz-meta-rumbu-*` metadata in place with `CopyObject` from the object to itself and `MetadataDirective: REPLACE`. Two things can go wrong:

- REPLACE swaps the whole metadata set, so a content header the copy does not carry could be dropped (a bug: a PNG served as `binary/octet-stream`, or caching lost);
- if a provider ignores `CopySourceIfMatch`, a concurrent writer's new object could get the wrong visibility (a race).

Which headers must Rumbu resend, does each provider enforce `CopySourceIfMatch`, and are visibility flips safe (repeatable) or write-once?

## Setup

- Date: 2026-12-08. Code: `spikes/s3copyself/main.go` (throwaway, no unit tests).
- SDK: `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, path-style addressing, checksum calculation `WhenRequired`.
- Targets run: Garage v2.6.0 and SeaweedFS 4.56 (local Docker, compose project `rumbu-backends`), run as `go run ./s3copyself` with `test/backends/.env.backends`.
- Real-provider pass (Task 11b, 2026-12-08): the same code was run against aws (S3, us-east-1, https, non-versioned bucket) and r2 (Cloudflare R2, region `auto`, https, non-versioned bucket). Raw output: `docs/spikes/S3-raw/real-providers.txt` (per-case HEAD lines, cleanup and prefix-empty confirmation). The local targets were not re-run.
- Targets not run: b2 and gcs (no account yet). Owner ruling R40 (2026-12-09): Phase 0 closes with b2 and gcs not tested and the design unchanged; S1–S4 run on them before either is listed as supported.
- Each case uses its own fresh object under `Prefix("s3")`, created with `PutObject`: `Content-Type: image/png`, `Cache-Control: max-age=60`, `Content-Disposition: attachment`, `Content-Encoding: gzip`, `Content-Language: en`, `Expires: Tue, 01 Jan 2030 00:00:00 GMT`, metadata `rumbu-visibility=private`. The brief lists only the first three content headers plus the metadata; Content-Encoding, Content-Language and Expires were added so all six headers named in the review rules are exercised. Body is a short ASCII string (7 to 25 bytes), so no case is near the 5 GB single-copy limit.
- Observations come from `HeadObject` before and after each copy. The copy status is 200 when the SDK call succeeds (the SDK turns non-2xx into an error); error statuses and codes come from the SDK `ResponseError`.
- "Resend" means the copy request carries `ContentType`, `CacheControl`, `ContentDisposition`, `ContentEncoding`, `ContentLanguage` and `Expires` with the original values.
- All output passes through `harness.Redact`. Objects were deleted at the end of the run (`cleanup ...: all gone=y` for both targets).

| Case | Copy request |
| --- | --- |
| C1 | REPLACE with new metadata only (`rumbu-visibility=public`), no content headers |
| C2 | C1 plus all six content headers resent |
| C3 | C2 plus `CopySourceIfMatch: <current ETag>` |
| C4 | C2-style copy first, then a second C2-style copy (`rumbu-visibility=private`) with `CopySourceIfMatch: <the ETag from before the first copy>` |
| C4b | Added. A concurrent writer overwrites the object (different body, `rumbu-visibility=writer-set`), then a C2-style copy (`public`) with `CopySourceIfMatch: <the ETag from before the overwrite>` |
| C5 | Versioned bucket only: after C2, list versions; the old version must keep the old metadata |
| C6 | Object over 5 GB |
| C7 | Added. Flip private -> public -> private with two C2-style copies, HEAD after each |

## Results

Cell encoding:

- `<status>`: HTTP status of the copy (the second copy for C4, C4b).
- `hdr:<TCDELX>`: HEAD after the copy, compared with HEAD before it. One letter per header that is unchanged, `-` per header that changed or went missing. Order: T Content-Type, C Cache-Control, D Content-Disposition, E Content-Encoding, L Content-Language, X Expires. `TCDELX` = all six kept; `------` = none kept.
- `vis:<value>`: `rumbu-visibility` read back by HEAD after the copy.
- `etag:same|chg`: HEAD ETag after the copy vs before it.
- `stale:<y|n>`: whether the ETag sent in `CopySourceIfMatch` really differed from the object's current ETag at that moment.
- `vis-changed:<y|n>`: whether the copy changed the stored `rumbu-visibility` (y for C4 is expected: the ETag sent was still current, `stale:n`, so the copy was allowed; n for C4b means the stale condition was enforced and the writer's object was left alone).
- C7: `<before>><after flip 1>><after flip 2> hdr:<after flip 1>/<after flip 2>`.
- C5: `n/a (not versioned)`: none of the four targets run is configured versioned (the aws and r2 buckets used are not versioned). The code path exists for AWS with `SPIKE_AWS_VERSIONED=true` (it prints `versions:<n> old-vis:<value>`).
- C6: not run on any target (see Conclusion).

| Case | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- |
| C1 | 200 hdr:------ vis:public etag:same | 200 hdr:------ vis:public etag:same | 200 hdr:------ vis:public etag:same | 200 hdr:------ vis:public etag:same | not run (no account yet) | not run (no account yet) |
| C2 | 200 hdr:TCDELX vis:public etag:same | 200 hdr:TCDELX vis:public etag:same | 200 hdr:TCDELX vis:public etag:same | 200 hdr:TCDELX vis:public etag:same | not run (no account yet) | not run (no account yet) |
| C3 | 200 hdr:TCDELX vis:public etag:same | 200 hdr:TCDELX vis:public etag:same | 200 hdr:TCDELX vis:public etag:same | 200 hdr:TCDELX vis:public etag:same | not run (no account yet) | not run (no account yet) |
| C4 | 200 stale:n vis-changed:y | 200 stale:n vis-changed:y | 200 stale:n vis-changed:y | 200 stale:n vis-changed:y | not run (no account yet) | not run (no account yet) |
| C4b | 412 stale:y vis-changed:n | 412 stale:y vis-changed:n | 412 stale:y vis-changed:n | 412 stale:y vis-changed:n | not run (no account yet) | not run (no account yet) |
| C5 | n/a (not versioned) | n/a (not versioned) | n/a (not versioned) | n/a (not versioned) | not run (no account yet) | not run (no account yet) |
| C6 | not run (needs multipart copy, v0.4) | not run (needs multipart copy, v0.4) | not run (needs multipart copy, v0.4) | not run (needs multipart copy, v0.4) | not run (no account yet) | not run (no account yet) |
| C7 | private>public>private hdr:TCDELX/TCDELX | private>public>private hdr:TCDELX/TCDELX | private>public>private hdr:TCDELX/TCDELX | private>public>private hdr:TCDELX/TCDELX | not run (no account yet) | not run (no account yet) |

### Exact observed values

Content headers and metadata after `PutObject` (identical on both targets, every case):

`Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private]`

After a copy:

| Case | garage | seaweedfs |
| --- | --- | --- |
| C1 | all six headers `""`, meta `public` | Content-Type `"binary/octet-stream"`, other five `""`, meta `public` |
| C2, C3, C7 (both flips) | six headers identical to the PUT values, meta as requested | same as garage |
| C4 first copy, C4 second copy | six headers identical to the PUT values; meta `public`, then `private` | same as garage |
| C4b after the 412 | six headers identical to the PUT values; meta `writer-set` (the writer's) | same as garage |

After a copy on aws and r2 (from the raw file; C2 to C7 and ETags are identical to the local values above):

| Case | aws | r2 |
| --- | --- | --- |
| C1 | Content-Type `"binary/octet-stream"`, other five `""`, meta `public` (same as SeaweedFS) | all six headers `""`, meta `public` (same as Garage) |
| C2, C3, C7 (both flips), C4 | six headers identical to the PUT values, meta as requested | same |
| C4b after the 412 | six headers identical to the PUT values; meta `writer-set`; ETag the writer's | same |

ETags (S3 single-part ETag is the body MD5, not a secret). The copy did not change the ETag in any case (`etag:same`; the copy result's ETag equals the HEAD ETag), for example C2 `"553412961cd10d15936ba537f55e788c"` before and after, C3 `"7c1539df201c7d45c438db736fe19a7b"` before, in `CopySourceIfMatch` and after. C4b: ETag before the writer `"26a2cb3eeb448cac6672e277e2de2491"`, after the writer `"8411fabc40ecd41ebacce6ab6b456005"`.

C4 reading: because the copy rewrote metadata only, the ETag after the first copy equals the one before (`stale:n`), so the "previous ETag" was in fact still current and the second copy correctly succeeded (200, visibility changed to `private`). C4 therefore does **not** show whether the condition is enforced. C4b is the case that does: the ETag is made stale for real by a concurrent overwrite, and both targets returned 412 `PreconditionFailed` and left the writer's metadata untouched.

### Full run output

```
[garage] c1 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="9c29987b869624748a7696a4a0397430"
[garage] C1 copy status=200 code= resultETag="9c29987b869624748a7696a4a0397430"
[garage] C1 after copy: Content-Type="" Cache-Control="" Content-Disposition="" Content-Encoding="" Content-Language="" Expires="" meta=map[rumbu-visibility:public] etag="9c29987b869624748a7696a4a0397430"
[garage] c2 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="553412961cd10d15936ba537f55e788c"
[garage] C2 copy status=200 code= resultETag="553412961cd10d15936ba537f55e788c"
[garage] C2 after copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="553412961cd10d15936ba537f55e788c"
[garage] c3 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="7c1539df201c7d45c438db736fe19a7b"
[garage] C3 copy status=200 code= resultETag="7c1539df201c7d45c438db736fe19a7b" ifMatch="7c1539df201c7d45c438db736fe19a7b"
[garage] C3 after copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="7c1539df201c7d45c438db736fe19a7b"
[garage] c4 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="5fdeb473e0b531d0af54cd50dec92e00"
[garage] C4 after first copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="5fdeb473e0b531d0af54cd50dec92e00"
[garage] C4 second copy (ifMatch=previous "5fdeb473e0b531d0af54cd50dec92e00", current "5fdeb473e0b531d0af54cd50dec92e00", actually stale=n) status=200 code=
[garage] C4 after second copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="5fdeb473e0b531d0af54cd50dec92e00"
[garage] c4b after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="26a2cb3eeb448cac6672e277e2de2491"
[garage] C4b writer etag="8411fabc40ecd41ebacce6ab6b456005", copy ifMatch="26a2cb3eeb448cac6672e277e2de2491" (stale=y) status=412 code=PreconditionFailed
[garage] C4b after copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:writer-set] etag="8411fabc40ecd41ebacce6ab6b456005"
[garage] c7 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="2891e062c75f64a4630356ce4a54ee87"
[garage] C7 after flip to public: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="2891e062c75f64a4630356ce4a54ee87"
[garage] C7 after flip back to private: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="2891e062c75f64a4630356ce4a54ee87"
cleanup garage: 6 objects, all gone=y
[seaweedfs] c1 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="9c29987b869624748a7696a4a0397430"
[seaweedfs] C1 copy status=200 code= resultETag="9c29987b869624748a7696a4a0397430"
[seaweedfs] C1 after copy: Content-Type="binary/octet-stream" Cache-Control="" Content-Disposition="" Content-Encoding="" Content-Language="" Expires="" meta=map[rumbu-visibility:public] etag="9c29987b869624748a7696a4a0397430"
[seaweedfs] c2 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="553412961cd10d15936ba537f55e788c"
[seaweedfs] C2 copy status=200 code= resultETag="553412961cd10d15936ba537f55e788c"
[seaweedfs] C2 after copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="553412961cd10d15936ba537f55e788c"
[seaweedfs] c3 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="7c1539df201c7d45c438db736fe19a7b"
[seaweedfs] C3 copy status=200 code= resultETag="7c1539df201c7d45c438db736fe19a7b" ifMatch="7c1539df201c7d45c438db736fe19a7b"
[seaweedfs] C3 after copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="7c1539df201c7d45c438db736fe19a7b"
[seaweedfs] c4 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="5fdeb473e0b531d0af54cd50dec92e00"
[seaweedfs] C4 after first copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="5fdeb473e0b531d0af54cd50dec92e00"
[seaweedfs] C4 second copy (ifMatch=previous "5fdeb473e0b531d0af54cd50dec92e00", current "5fdeb473e0b531d0af54cd50dec92e00", actually stale=n) status=200 code=
[seaweedfs] C4 after second copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="5fdeb473e0b531d0af54cd50dec92e00"
[seaweedfs] c4b after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="26a2cb3eeb448cac6672e277e2de2491"
[seaweedfs] C4b writer etag="8411fabc40ecd41ebacce6ab6b456005", copy ifMatch="26a2cb3eeb448cac6672e277e2de2491" (stale=y) status=412 code=PreconditionFailed
[seaweedfs] C4b after copy: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:writer-set] etag="8411fabc40ecd41ebacce6ab6b456005"
[seaweedfs] c7 after PUT: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="2891e062c75f64a4630356ce4a54ee87"
[seaweedfs] C7 after flip to public: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:public] etag="2891e062c75f64a4630356ce4a54ee87"
[seaweedfs] C7 after flip back to private: Content-Type="image/png" Cache-Control="max-age=60" Content-Disposition="attachment" Content-Encoding="gzip" Content-Language="en" Expires="Tue, 01 Jan 2030 00:00:00 GMT" meta=map[rumbu-visibility:private] etag="2891e062c75f64a4630356ce4a54ee87"
cleanup seaweedfs: 6 objects, all gone=y
```

## Conclusion

Garage, SeaweedFS, AWS S3 and R2 were run. B2 and GCS are untested, so everything below holds for those four only.

1. **Content headers (garage, seaweedfs).** C1 shows `MetadataDirective: REPLACE` with metadata only drops every content header (Garage: all six empty; SeaweedFS: all five other headers empty and Content-Type reset to `binary/octet-stream`). C2 shows that resending all six keeps all six on both targets. C1 on aws and r2 drops all six as well (aws resets Content-Type to `binary/octet-stream`, r2 empties it), and C2 on both keeps all six. **Resend list for Task 14 (exact): `Content-Type`, `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`**, with the values read from a HEAD of the object immediately before the copy (the spike resent known constants, so reading them back from HEAD and resending is an assumption, not tested; nor were `Website-Redirect-Location`, storage class, SSE or tagging, which REPLACE may also reset). The AWS result agrees with that.
2. **`conditional_copy` flag (for Task 14).** `conditional_copy=true` for garage, seaweedfs, aws and r2: C3 returned 200 with the current ETag and C4b returned 412 `PreconditionFailed` for a stale ETag with the concurrent writer's metadata unchanged. b2, gcs: not yet known (unset until run). If a provider ignores the condition, that is `conditional_copy=false` and Rumbu must fall back to a HEAD-compare around the copy and accept a residual race. Note that the C4 cell alone (200, `stale:n`) is not evidence either way. Caveat: `conditional_copy = true` shows the condition was honoured in these runs, not that the check and the write are atomic.
3. **Flips safe or write-once (for Task 14).** Safe (repeatable) on garage, seaweedfs, aws and r2: C7 flipped private -> public -> private by two copies, each verified by HEAD, with all six content headers intact after both flips. Unknown for b2, gcs. C5 (versioned bucket: old version keeps old metadata) was not run on any target (none of the four buckets is versioned), so nothing is claimed about versioned buckets: whether an old version stays reachable with its old visibility is untested.
4. **ETag.** The copy did not change the ETag on any of the four targets, so the new ETag in C3 is the same as the old one. Rumbu cannot use an ETag change to detect that a flip happened.
5. **C6 (over 5 GB): not run on any target.** A single `CopyObject` is limited to 5 GB, so larger objects need multipart copy (`UploadPartCopy`), which ships in v0.4. Until then a visibility flip on such an object is unsupported; it is not exercised here.
6. **Untested:** each provider's response when `CopySourceIfMatch` and `MetadataDirective` are combined with checksums or SSE; `CopySourceIfUnmodifiedSince`; behaviour with non-ASCII metadata values.

### Real-provider findings

- AWS and R2 agree with the local targets on every case that ran (C1 to C4b, C7): 200 for a metadata-and-headers REPLACE, six headers kept when resent, 412 `PreconditionFailed` for a stale `CopySourceIfMatch` with the writer's object untouched, repeatable flips, ETag unchanged by the copy. The only difference is C1 (headers dropped, no resend): aws leaves Content-Type `binary/octet-stream`, r2 leaves it empty.
- No earlier recommendation changes: the resend list stands, and `conditional_copy=true` now holds for aws and r2 as well as the two local backends. Since the two providers Rumbu ships against first both enforce the condition, the HEAD-compare fallback is needed only for b2 and gcs if they turn out not to.
- Not covered on any provider: C5 (versioned bucket), C6 (over 5 GB), copy with checksums or SSE, `CopySourceIfUnmodifiedSince`.

## Compat-test cases for Phase 2 (`test/compat`)

Fixture: object `obj` with the six content headers above and `rumbu-visibility=private`; helper `flip(vis)` is a C2-style copy-to-self.

| ID | Steps | Expected |
| --- | --- | --- |
| CP1 | PUT `obj`; copy-to-self REPLACE with new metadata only; HEAD | Record which of the six headers survive. Garage, SeaweedFS, aws and r2: none (SeaweedFS and aws Content-Type becomes `binary/octet-stream`; Garage and r2 empty). Documents why the resend is needed. |
| CP2 | PUT `obj`; `flip(public)`; HEAD | 200; all six content headers equal the PUT values; `rumbu-visibility=public` |
| CP3 | PUT `obj`; HEAD for ETag; `flip(public)` with `CopySourceIfMatch=<that ETag>` | 200; headers kept; visibility `public` |
| CP4 | PUT `obj`; HEAD for ETag; overwrite `obj` with a different body (`rumbu-visibility=writer-set`); `flip(public)` with `CopySourceIfMatch=<old ETag>`; HEAD | 412 `PreconditionFailed`; visibility still `writer-set`; ETag is the writer's. A provider returning 200 here sets `conditional_copy=false`. |
| CP5 | PUT `obj`; `flip(public)`; `flip(private)`; HEAD after each | `private`, then `public`, then `private`; six headers kept after both flips |
| CP6 | Versioned bucket only: PUT `obj`; `flip(public)`; list versions; HEAD old version | Two versions; old version `private`, latest `public` (case C5, untested until a versioned target runs) |
| CP7 | (v0.4) Object over 5 GB; flip | Single copy fails; multipart copy succeeds with headers and metadata applied (case C6, not run) |
