# S1: signed access headers on presigned PUT

## Question

Rumbu stores per-object visibility and classification in `x-amz-meta-rumbu-*` object metadata. When a client uploads through a presigned PUT, can it forge or alter that metadata (above all `rumbu-visibility: public`), or make the object publicly readable through extra ACL headers? A forgeable `public` would be a v0.1 security blocker.

## Setup

- Date: 2026-12-08. Code: `spikes/s1presign/main.go` (throwaway, no unit tests).
- SDK: `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, path-style addressing, checksum calculation `WhenRequired`.
- Targets run: Garage v2.6.0 and SeaweedFS 4.56 (local Docker, compose project `rumbu-backends`).
- Targets not run: aws and r2 (credentials pending), b2 and gcs (no account yet).
- Presign: `PutObject` for `Prefix("s1")+"obj"` with `Metadata{rumbu-visibility: private, rumbu-classification: pii, rumbu-key: generated}`, `ContentType image/png`, expiry 15 minutes.
- Signed headers, read from the `X-Amz-SignedHeaders` value in the presigned URL (same on both targets): `content-type;host;x-amz-meta-rumbu-classification;x-amz-meta-rumbu-key;x-amz-meta-rumbu-visibility`. Content-Length is not signed. The presigned URL's query holds only `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-Signature`, `X-Amz-SignedHeaders` and `x-id`: the metadata is NOT in the query string (an earlier draft of this doc said so; that was a false positive from `x-amz-meta-` appearing inside the `X-Amz-SignedHeaders` value).
- Each case: delete the key, send one request with plain `net/http` (the signed headers plus the case's change), then `HeadObject`. The object is deleted at the end of the run (cleanup succeeded on both targets).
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
| T0 | Exact signed headers | PASS (200) | PASS (200) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T1 | Omit visibility header | PASS (400) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T2 | Visibility `public` | PASS (403) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T3 | Visibility header twice | PASS (403) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T4 | Extra other-casing visibility `public` | PASS (403) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T5 | Extra unsigned `x-amz-meta-rumbu-owner` | PASS (400) rejected | PASS (403) rejected | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T6 | Extra `x-amz-acl: public-read` | PASS (400) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T7 | Extra `x-amz-grant-read` AllUsers | PASS (400) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T8 | `Content-Type: text/html` | PASS (403) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T9 | Extra query param `x-amz-meta-rumbu-visibility=public` appended | PASS (403) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T11 | Visibility header omitted and extra query param `=public` | PASS (400) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T12 | All `x-amz-meta-*` headers omitted, signed query intact | PASS (400) | PASS (403) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| T10 | Body longer than Content-Length | FAIL (200) | FAIL (200) | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |

Notes on the raw run:

- Garage rejects with 400 `InvalidRequest` when a header is missing from, or not covered by, the signature (T1, T5, T6, T7, T11, T12), and with 403 `AccessDenied: Invalid signature` when a signed value changes (T2, T3, T4, T8, T9). SeaweedFS answers 403 `SignatureDoesNotMatch` for all of them.
- After every rejected case `HeadObject` returned 404, so nothing was stored.
- T10: both servers answered 200 and stored exactly the declared 14 bytes (surplus bytes discarded; HEAD showed the original metadata, `image/png`, size 14). The brief requires "Rejected", so this is a FAIL and stands. It shows only that these two servers truncate surplus bytes on this request. Content-Length is not a signed header here, so T10 does not show that a presigned PUT bounds object size (a client can declare any length it likes).

## Conclusion

Local targets (Garage v2.6.0, SeaweedFS 4.56): direct presigned PUT keeps the Rumbu access metadata unforgeable. T1 to T4 (missing, changed, duplicated and re-cased visibility), T6 and T7 (ACL and grant headers), T8 and T9 (content type, extra metadata query param) and T11 and T12 (query-only and header-less variants) were all rejected, and no forged object was ever stored. Neither target needs the quarantine fallback. T5: both targets reject unsigned extra `x-amz-meta-*` headers, so the metadata record (Task 13) can assume no unsigned client-supplied metadata survives on these two; keep reading only the `rumbu-*` keys the service stamped, since AWS/R2 may differ.

Open question for Task 14: T10 FAILED on both local targets (extra bytes accepted and discarded). Whether Rumbu must enforce object size on presigned PUT (for example by signing Content-Length, or by a HEAD size check at `complete`) is undecided.

Pending: the AWS and R2 verdict is not yet known. These columns must be filled (run `go run ./s1presign` once `spikes/.env.spikes` has the credentials) before the Phase 0 exit gate. b2 and gcs are not run until accounts exist. Fallback rule for Task 14: any target that fails T1, T2, T3, T4, T6 or T7 gets the quarantine path. Presigned PUT goes to `.rumbu/quarantine/`, and `complete` copies the object to its real key with metadata stamped by the service. For Task 13: T5 outcome per target decides whether the metadata record must ignore unsigned extra `x-amz-meta-*` keys.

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
| S1-T10 | Raw HTTP/1.1 PUT with `Content-Length: N` and more than N body bytes | Rejected (garage and seaweedfs currently FAIL: accepted, N bytes stored; see open question for Task 14) |
