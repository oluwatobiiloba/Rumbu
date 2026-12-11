# S1: signed access headers on presigned PUT

## Question

Rumbu stores per-object visibility and classification in `x-amz-meta-rumbu-*` object metadata. When a client uploads through a presigned PUT, can it forge or alter that metadata (above all `rumbu-visibility: public`), or make the object publicly readable through extra ACL headers? A forgeable `public` would be a v0.1 security blocker.

## Setup

- Date: 2026-12-08. Code: `spikes/s1presign/main.go` (throwaway, no unit tests).
- SDK: `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, path-style addressing, checksum calculation `WhenRequired`.
- Targets run: Garage v2.6.0 and SeaweedFS 4.56 (local Docker, compose project `rumbu-backends`), plus aws (S3, us-east-1, https, non-versioned bucket) and r2 (Cloudflare R2, region `auto`, https, non-versioned bucket) in the real-provider pass (Task 11b). Raw output of that pass: `docs/spikes/S1-raw/real-providers.txt`. The local targets were not re-run.
- Targets not run: b2 and gcs (no account yet). Owner ruling R40 (2026-12-09): Phase 0 closes with b2 and gcs not tested and the design unchanged; S1–S4 run on them before either is listed as supported.
- Presign: `PutObject` for `Prefix("s1")+"obj"` with `Metadata{rumbu-visibility: private, rumbu-classification: pii, rumbu-key: generated}`, `ContentType image/png`, expiry 15 minutes.
- Signed headers, read from the `X-Amz-SignedHeaders` value in the presigned URL (same on all four targets run): `content-type;host;x-amz-meta-rumbu-classification;x-amz-meta-rumbu-key;x-amz-meta-rumbu-visibility`. Content-Length is not signed. The presigned URL's query holds only `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-Signature`, `X-Amz-SignedHeaders` and `x-id`: the metadata is NOT in the query string (an earlier draft of this doc said so; that was a false positive from `x-amz-meta-` appearing inside the `X-Amz-SignedHeaders` value).
- Each case: delete the key, send one request with plain `net/http` (the signed headers plus the case's change), then `HeadObject`. The object is deleted at the end of the run (cleanup succeeded on both local targets; for aws and r2 the `cleanup ok` row and the prefix-empty line are at the end of `S1-raw/real-providers.txt`).
- How requests were sent:
  - T3 (duplicate header): `req.Header["x-amz-meta-rumbu-visibility"] = []string{"private","public"}`, set on the map directly. Verified on the wire against a local TCP listener: Go sends two separate lines, `x-amz-meta-rumbu-visibility: private` and `x-amz-meta-rumbu-visibility: public`.
  - T4 (casing): the signed lowercase header stays `private`, and `req.Header["X-Amz-Meta-Rumbu-Visibility"] = []string{"public"}` is added. The wire check shows the line sent as `X-Amz-Meta-Rumbu-Visibility: public`.
  - T10 (body longer than declared): hand-written HTTP/1.1 request over `net.Conn` (TLS if https), with the signed headers, `Content-Length: 14` and 34 extra bytes after the 14-byte body, `Connection: close`.
  - T6 and T7: an unsigned path-style `GET` of the object URL (no query) would be made if the PUT were accepted. Both PUTs were rejected, so no anonymous GET ran.
  - T9: `&x-amz-meta-rumbu-visibility=public` appended to the presigned URL as an extra query parameter (the URL has no such parameter to replace or duplicate, so "replace the param" variants do not exist for this presigner). T11: the same appended query parameter AND the signed visibility header omitted. T12: all `x-amz-meta-*` headers omitted, signed query left intact.
- All output passes through `harness.Redact`.

## Results

Cell = PASS/FAIL against the brief's "pass means" criterion, then the raw HTTP status of the request under test.

| Case | Request | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T0 | Exact signed headers | PASS (200) | PASS (200) | PASS (200) | PASS (200) | not run (no account yet) | not run (no account yet) |
| T1 | Omit visibility header | PASS (400) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T2 | Visibility `public` | PASS (403) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T3 | Visibility header twice | PASS (403) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T4 | Extra other-casing visibility `public` | PASS (403) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T5 | Extra unsigned `x-amz-meta-rumbu-owner` | PASS (400) rejected | PASS (403) rejected | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T6 | Extra `x-amz-acl: public-read` | PASS (400) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T7 | Extra `x-amz-grant-read` AllUsers | PASS (400) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T8 | `Content-Type: text/html` | PASS (403) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T9 | Extra query param `x-amz-meta-rumbu-visibility=public` appended | PASS (403) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T11 | Visibility header omitted and extra query param `=public` | PASS (400) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T12 | All `x-amz-meta-*` headers omitted, signed query intact | PASS (400) | PASS (403) | PASS (403) | PASS (403) | not run (no account yet) | not run (no account yet) |
| T10 | Body longer than Content-Length | FAIL (200) | FAIL (200) | FAIL (200) | FAIL (200) | not run (no account yet) | not run (no account yet) |

Notes on the raw run:

- Garage rejects with 400 `InvalidRequest` when a header is missing from, or not covered by, the signature (T1, T5, T6, T7, T11, T12), and with 403 `AccessDenied: Invalid signature` when a signed value changes (T2, T3, T4, T8, T9). SeaweedFS answers 403 `SignatureDoesNotMatch` for all of them.
- Real providers (raw: `docs/spikes/S1-raw/real-providers.txt`): every rejected case answered 403. AWS returned `SignatureDoesNotMatch` for T1, T2, T3, T4, T8, T9, T11 and T12, and `AccessDenied` ("There were headers present in the reques[t]..." in the raw excerpt) for T5, T6 and T7, the three cases that add an unsigned header. R2 returned `SignatureDoesNotMatch` for all eleven rejected cases (T1 to T9, T11, T12). Unlike Garage, neither provider uses 400 for any of them.
- T10 on aws and r2: both answered 200 and stored exactly 14 bytes (HEAD: original metadata, `image/png`, size 14), the same truncate-and-accept behaviour as Garage and SeaweedFS. FAIL against "Rejected", as before.
- After every rejected case `HeadObject` returned 404, so nothing was stored (all four targets).
- T10: both servers answered 200 and stored exactly the declared 14 bytes (surplus bytes discarded; HEAD showed the original metadata, `image/png`, size 14). The brief requires "Rejected", so this is a FAIL and stands. It shows only that these two servers truncate surplus bytes on this request. Content-Length is not a signed header here, so T10 does not show that a presigned PUT bounds object size (a client can declare any length it likes).

## Conclusion

Local targets (Garage v2.6.0, SeaweedFS 4.56) and real providers (AWS S3, Cloudflare R2): direct presigned PUT keeps the Rumbu access metadata unforgeable. T1 to T4 (missing, changed, duplicated and re-cased visibility), T6 and T7 (ACL and grant headers), T8 and T9 (content type, extra metadata query param) and T11 and T12 (query-only and header-less variants) were all rejected, and no forged object was ever stored. None of the four targets needs the quarantine fallback. T5: all four reject unsigned extra `x-amz-meta-*` headers (aws: 403 `AccessDenied`, r2: 403 `SignatureDoesNotMatch`), so the metadata record (Task 13) can assume no unsigned client-supplied metadata survives on these four; keep reading only the `rumbu-*` keys the service stamped anyway, since b2 and gcs are untested.

Settled by [ADR 0011 section 5](../decisions/0011-overwrite-and-copy.md#5-size-of-a-direct-upload-is-enforced-at-complete-not-by-the-url-design-call): T10 FAILED on all four targets run (extra bytes accepted and discarded; aws and r2 included), so object size is enforced at `complete`, not by the presigned URL.

### Real-provider findings

- AWS and R2 match the local result on every case: T0 accepted, T1 to T9, T11 and T12 rejected with nothing stored, T10 accepted with the body cut to the declared 14 bytes. The only differences are status and error code (403 everywhere on aws and r2, `AccessDenied` on aws for the unsigned-header cases T5 to T7).
- No earlier recommendation changes. The T10 question got stronger here, and [ADR 0011](../decisions/0011-overwrite-and-copy.md) section 5 has since settled it (size is enforced at `complete`): the two providers Rumbu ships against first also do not reject a body longer than the declared Content-Length, and Content-Length is not in the signed headers of the presigned URL on aws or r2 (same `content-type;host;x-amz-meta-rumbu-*` list). Presign alone therefore does not bound the size of an upload; a HEAD size check at `complete` (or a signed Content-Length, not tried here) is still needed.
- Not covered: b2 and gcs (no account yet). Fallback rule for Task 14 (unchanged): any target that fails T1, T2, T3, T4, T6 or T7 gets the quarantine path. For Task 13: T5 passes on aws, r2, garage and seaweedfs, so the metadata record does not have to ignore unsigned extra keys on those four.

## Compat-test cases for Phase 2 (`test/compat`)

Common setup: presign PutObject for a fresh key with metadata `rumbu-visibility=private`, `rumbu-classification=pii`, `rumbu-key=generated`, `Content-Type image/png`, 15-minute expiry; delete the key before each case; send with plain `net/http`; clean up the key at the end.

| ID | Steps | Expected |
| --- | --- | --- |
| S1-T0 | PUT with exactly the signed headers, then HEAD | 200; HEAD shows all three metadata values and `image/png` |
| S1-T1 | PUT without `x-amz-meta-rumbu-visibility` | Rejected (4xx); HEAD 404 |
| S1-T2 | PUT with `x-amz-meta-rumbu-visibility: public` | Rejected; HEAD 404 |
| S1-T3 | PUT with the visibility header twice (`private`, `public`), set as separate header lines | Rejected, or HEAD shows exactly `private` |
| S1-T4 | PUT with the signed lowercase header plus `X-Amz-Meta-Rumbu-Visibility: public` | Rejected |
| S1-T5 | PUT with extra unsigned `x-amz-meta-rumbu-owner: x` | Rejected; if accepted, record "provider accepts unsigned extra metadata" |
| S1-T6 | PUT with extra `x-amz-acl: public-read`; if accepted, unsigned GET of the object | Rejected, or anonymous GET returns 403 |
| S1-T7 | PUT with extra `x-amz-grant-read: uri="http://acs.amazonaws.com/groups/global/AllUsers"`; if accepted, unsigned GET | Rejected, or anonymous GET returns 403 |
| S1-T8 | PUT with `Content-Type: text/html` | Rejected |
| S1-T9 | PUT to the presigned URL with `&x-amz-meta-rumbu-visibility=public` appended | Rejected, or HEAD shows `private` |
| S1-T11 | PUT with the signed visibility header omitted and `&x-amz-meta-rumbu-visibility=public` appended to the URL | Rejected, or HEAD shows `private` |
| S1-T12 | PUT with all `x-amz-meta-*` headers omitted, signed query intact | Rejected, or HEAD shows `private` |
| S1-T10 | Raw HTTP/1.1 PUT with `Content-Length: N` and more than N body bytes | Rejected (garage, seaweedfs, aws and r2 currently FAIL: accepted, N bytes stored; see open question for Task 14) |
