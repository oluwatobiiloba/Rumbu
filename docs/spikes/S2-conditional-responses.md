# S2: conditional and Range GETs on the public route

## Question

Rumbu's public route serves an object only when its `x-amz-meta-rumbu-visibility` is `public`. A private object and a missing object must give byte-identical 404 responses, on every request shape. If Rumbu forwards `If-None-Match`, `If-Match`, `If-Modified-Since`, `Range` or `If-Range` to the backend before it has seen the metadata, a 304, 412 or 416 from the backend can reveal that a private object exists (a missing object always gives 404). Which responses carry `x-amz-meta-*` so Rumbu can decide, and which do not?

## Setup

- Date: 2026-12-08. Code: `spikes/s2conditional/main.go` (throwaway, no unit tests).
- SDK: `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, path-style addressing, checksum calculation `WhenRequired`. `smithy-go` v1.28.11 became a direct dependency in `spikes/go.mod` (used for the `If-Range` header and error types).
- Targets run: Garage v2.6.0 and SeaweedFS 4.56 (local Docker, compose project `rumbu-backends`), plus aws (S3, us-east-1, https, non-versioned bucket) and r2 (Cloudflare R2, region `auto`, https, non-versioned bucket) in the real-provider pass (Task 11b, 2026-12-08). The aws and r2 columns come from `docs/spikes/S2-raw/real-providers.txt`; the local targets were not re-run.
- Targets not run: b2 and gcs (no account yet). Owner ruling R40 (2026-12-09): Phase 0 closes with b2 and gcs not tested and the design unchanged; S1–S4 run on them before either is listed as supported.
- Objects per target, under `Prefix("s2")`: `pub` (100 bytes of `a`, metadata `rumbu-visibility=public`, `rumbu-classification=none`), `priv` (100 bytes of `b`, `rumbu-visibility=private`, `rumbu-classification=none`) and `missing` (never created). The bodies differ on purpose so the two ETags differ. Objects are deleted at the end of the run (cleanup succeeded on both targets).
- Two call paths per case (`sdk` and `raw`):
  - `sdk`: `GetObject` through the SDK client. The status comes from the SDK's `ResponseError` when the call fails (304, 412 and 416 are SDK errors), and from the success result otherwise (206 inferred from `ContentRange`).
  - `raw`: `PresignGetObject` with the same conditions, so the SDK signs them as headers, then a plain `net/http` GET with the signed headers. This shows the raw status, headers and XML error body.
- `HeadObject` runs the same way (`sdk`: `HeadObject`; `raw`: `PresignHeadObject` over `net/http`). `If-Range` has no field on `GetObjectInput`; it is added with `smithyhttp.AddHeaderValue` as a client option, so it is signed.
- Cases C0 to C6 are the brief's list. C7 to C10 (Range shapes) and H0 and H1 (HEAD) were added in fix round 1. C1b is added: C1 sends `pub`'s ETag to all three objects (the brief's wording), so for `priv` it never matches. C1b sends each object's own ETag (`pub`'s for `missing`), which is what a real client replaying a cached validator does.
- All output passes through `harness.Redact`. No URL or error text is printed raw.

| Case | Request |
| --- | --- |
| C0 | GET, no conditions |
| C1 | GET, `If-None-Match: <ETag of pub>` for all three objects |
| C1b | GET, `If-None-Match: <the object's own ETag>` (pub's for missing) |
| C2 | GET, `If-Match: "wrong"` |
| C3 | GET, `If-Modified-Since: now + 24h` |
| C4 | GET, `Range: bytes=0-9` |
| C5 | GET, `Range: bytes=500-` (object is 100 bytes) |
| C6 | GET, `Range: bytes=0-9` and `If-Range: "wrong"` |
| C7 | GET, `Range: bytes=-10` (suffix) |
| C8 | GET, `Range: bytes=0-1,5-6` (multi-range) |
| C9 | GET, `Range: bytes=abc` (malformed) |
| C10 | GET, `Range: bytes=0-0` |
| H0 | HEAD, no conditions |
| H1 | HEAD, `Range: bytes=0-9` |

## Results

Cell encoding: `STATUS meta:<y|n> len:<Content-Length> etag:<y|n> [code:<error code>]`.

- `meta:y` means `x-amz-meta-rumbu-visibility` was present on the response (SDK: `Metadata["rumbu-visibility"]` non-empty). This is what Rumbu needs to decide visibility from the response itself.
- `len:` is the `Content-Length` header. On the `sdk` path for 304 it is empty because the SDK error carries no Content-Length; the `raw` path shows `0`. On a HEAD the length is the object's (or range's) size, not a body.
- `etag:y` means an `ETag` header was present.
- `code:` is the S3 error code (SDK error code, or `<Code>` from the XML body on `raw`; HEAD 404 has no body, so `raw` HEAD shows none, and the SDK reports `NotFound`).
- Row key is case, path and object; one column per target.

| Case | Path | Object | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C0 | sdk | pub | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| C0 | sdk | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| C0 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C0 | raw | pub | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| C0 | raw | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| C0 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C1 | sdk | pub | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 304 meta:y len: etag:y code:NotModified | 304 meta:y len: etag:y code:NotModified | not run (no account yet) | not run (no account yet) |
| C1 | sdk | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| C1 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C1 | raw | pub | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 304 meta:y len:0 etag:y | 304 meta:y len:0 etag:y | not run (no account yet) | not run (no account yet) |
| C1 | raw | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| C1 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C1b | sdk | pub | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 304 meta:y len: etag:y code:NotModified | 304 meta:y len: etag:y code:NotModified | not run (no account yet) | not run (no account yet) |
| C1b | sdk | priv | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 304 meta:y len: etag:y code:NotModified | 304 meta:y len: etag:y code:NotModified | not run (no account yet) | not run (no account yet) |
| C1b | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C1b | raw | pub | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 304 meta:y len:0 etag:y | 304 meta:y len:0 etag:y | not run (no account yet) | not run (no account yet) |
| C1b | raw | priv | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 304 meta:y len:0 etag:y | 304 meta:y len:0 etag:y | not run (no account yet) | not run (no account yet) |
| C1b | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C2 | sdk | pub | 412 meta:n len:0 etag:y code:PreconditionFailed | 412 meta:n len:343 etag:n code:PreconditionFailed | 412 meta:n len: etag:n code:PreconditionFailed | 412 meta:n len:165 etag:n code:PreconditionFailed | not run (no account yet) | not run (no account yet) |
| C2 | sdk | priv | 412 meta:n len:0 etag:y code:PreconditionFailed | 412 meta:n len:345 etag:n code:PreconditionFailed | 412 meta:n len: etag:n code:PreconditionFailed | 412 meta:n len:165 etag:n code:PreconditionFailed | not run (no account yet) | not run (no account yet) |
| C2 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C2 | raw | pub | 412 meta:n len:0 etag:y | 412 meta:n len:343 etag:n code:PreconditionFailed | 412 meta:n len:328 etag:n code:PreconditionFailed | 412 meta:n len:165 etag:n code:PreconditionFailed | not run (no account yet) | not run (no account yet) |
| C2 | raw | priv | 412 meta:n len:0 etag:y | 412 meta:n len:345 etag:n code:PreconditionFailed | 412 meta:n len:328 etag:n code:PreconditionFailed | 412 meta:n len:165 etag:n code:PreconditionFailed | not run (no account yet) | not run (no account yet) |
| C2 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C3 | sdk | pub | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 200 meta:y len:100 etag:y | 304 meta:y len: etag:y code:NotModified | not run (no account yet) | not run (no account yet) |
| C3 | sdk | priv | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 200 meta:y len:100 etag:y | 304 meta:y len: etag:y code:NotModified | not run (no account yet) | not run (no account yet) |
| C3 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C3 | raw | pub | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 200 meta:y len:100 etag:y | 304 meta:y len:0 etag:y | not run (no account yet) | not run (no account yet) |
| C3 | raw | priv | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 200 meta:y len:100 etag:y | 304 meta:y len:0 etag:y | not run (no account yet) | not run (no account yet) |
| C3 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C4 | sdk | pub | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C4 | sdk | priv | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C4 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C4 | raw | pub | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C4 | raw | priv | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C4 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C5 | sdk | pub | 416 meta:n len:215 etag:n code:InvalidRange | 416 meta:n len:314 etag:n code:InvalidRange | 416 meta:n len: etag:n code:InvalidRange | 416 meta:n len:135 etag:n code:InvalidRange | not run (no account yet) | not run (no account yet) |
| C5 | sdk | priv | 416 meta:n len:216 etag:n code:InvalidRange | 416 meta:n len:316 etag:n code:InvalidRange | 416 meta:n len: etag:n code:InvalidRange | 416 meta:n len:135 etag:n code:InvalidRange | not run (no account yet) | not run (no account yet) |
| C5 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C5 | raw | pub | 416 meta:n len:215 etag:n code:InvalidRange | 416 meta:n len:314 etag:n code:InvalidRange | 416 meta:n len:351 etag:n code:InvalidRange | 416 meta:n len:135 etag:n code:InvalidRange | not run (no account yet) | not run (no account yet) |
| C5 | raw | priv | 416 meta:n len:216 etag:n code:InvalidRange | 416 meta:n len:316 etag:n code:InvalidRange | 416 meta:n len:351 etag:n code:InvalidRange | 416 meta:n len:135 etag:n code:InvalidRange | not run (no account yet) | not run (no account yet) |
| C5 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C6 | sdk | pub | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C6 | sdk | priv | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C6 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C6 | raw | pub | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C6 | raw | priv | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C6 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C7 | sdk | pub | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C7 | sdk | priv | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C7 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C7 | raw | pub | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C7 | raw | priv | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| C7 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C8 | sdk | pub | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C8 | sdk | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C8 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C8 | raw | pub | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C8 | raw | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C8 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C9 | sdk | pub | 416 meta:n len:218 etag:n code:InvalidRange | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C9 | sdk | priv | 416 meta:n len:219 etag:n code:InvalidRange | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C9 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C9 | raw | pub | 416 meta:n len:218 etag:n code:InvalidRange | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C9 | raw | priv | 416 meta:n len:219 etag:n code:InvalidRange | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C9 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 400 meta:n len:213 etag:n code:InvalidArgument | not run (no account yet) | not run (no account yet) |
| C10 | sdk | pub | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | not run (no account yet) | not run (no account yet) |
| C10 | sdk | priv | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | not run (no account yet) | not run (no account yet) |
| C10 | sdk | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len: etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| C10 | raw | pub | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | not run (no account yet) | not run (no account yet) |
| C10 | raw | priv | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | 206 meta:y len:1 etag:y | not run (no account yet) | not run (no account yet) |
| C10 | raw | missing | 404 meta:n len:193 etag:n code:NoSuchKey | 404 meta:n len:314 etag:n code:NoSuchKey | 404 meta:n len:303 etag:n code:NoSuchKey | 404 meta:n len:127 etag:n code:NoSuchKey | not run (no account yet) | not run (no account yet) |
| H0 | sdk | pub | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| H0 | sdk | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| H0 | sdk | missing | 404 meta:n len:193 etag:n code:NotFound | 404 meta:n len:314 etag:n code:NotFound | 404 meta:n len: etag:n code:NotFound | 404 meta:n len: etag:n code:NotFound | not run (no account yet) | not run (no account yet) |
| H0 | raw | pub | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| H0 | raw | priv | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | not run (no account yet) | not run (no account yet) |
| H0 | raw | missing | 404 meta:n len:193 etag:n | 404 meta:n len:314 etag:n | 404 meta:n len:0 etag:n | 404 meta:n len:0 etag:n | not run (no account yet) | not run (no account yet) |
| H1 | sdk | pub | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| H1 | sdk | priv | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| H1 | sdk | missing | 404 meta:n len:193 etag:n code:NotFound | 404 meta:n len:314 etag:n code:NotFound | 404 meta:n len: etag:n code:NotFound | 404 meta:n len: etag:n code:NotFound | not run (no account yet) | not run (no account yet) |
| H1 | raw | pub | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| H1 | raw | priv | 200 meta:y len:100 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | not run (no account yet) | not run (no account yet) |
| H1 | raw | missing | 404 meta:n len:193 etag:n | 404 meta:n len:314 etag:n | 404 meta:n len:0 etag:n | 404 meta:n len:0 etag:n | not run (no account yet) | not run (no account yet) |

### Priv vs missing

`same` means the private and missing responses have identical status, visibility-header presence, length, ETag presence, error code and SDK error type; `DIFFERS` means the backend answer for the private object is distinguishable from the missing one. It describes raw backend responses, not Rumbu's output. Every row differs on the local backends, and on aws and r2 except C8 and C9 on r2 (`same`, since r2 answers 400 for both), because an existing object otherwise never returns a 404, so the table only says what would leak if a response were passed through; the next section says which of those Rumbu can resolve.

| Case | Path | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C0 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C0 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C1 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C1 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C1b | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C1b | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C2 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C2 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C3 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C3 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C4 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C4 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C5 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C5 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C6 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C6 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C7 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C7 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C8 | sdk | DIFFERS | DIFFERS | DIFFERS | same | not run (no account yet) | not run (no account yet) |
| C8 | raw | DIFFERS | DIFFERS | DIFFERS | same | not run (no account yet) | not run (no account yet) |
| C9 | sdk | DIFFERS | DIFFERS | DIFFERS | same | not run (no account yet) | not run (no account yet) |
| C9 | raw | DIFFERS | DIFFERS | DIFFERS | same | not run (no account yet) | not run (no account yet) |
| C10 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| C10 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| H0 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| H0 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| H1 | sdk | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |
| H1 | raw | DIFFERS | DIFFERS | DIFFERS | DIFFERS | not run (no account yet) | not run (no account yet) |

### Reading the table

Behaviour is the same on both local targets except where noted. The aws and r2 differences are in "Real-provider findings" below.

| Case | Backend answer for `priv` | Carries `x-amz-meta-rumbu-visibility`? | Leak if passed through? |
| --- | --- | --- | --- |
| C0, C1 (non-matching ETag) | 200 | yes | no: Rumbu sees `private` and answers its own 404 |
| C1b (own ETag), C3 | 304 | no | YES: 304 vs 404 for missing; the 304 also carries the ETag |
| C2 | 412 | no | YES: 412 vs 404 (garage's 412 carries the ETag) |
| C4, C7, C10 | 206 | yes | no |
| C5 (`bytes=500-`) | 416 | no | YES: 416 vs 404 |
| C8 (multi-range) | 200, full body | yes | no (both backends ignore multi-range) |
| C9 (`bytes=abc`) | garage 416 without metadata; seaweedfs 200 with metadata | garage no, seaweedfs yes | YES on garage |
| C6 (wrong `If-Range`) | 206 | yes | no (both backends ignore `If-Range`) |
| H0 | 200 | yes | no |
| H1 (HEAD with Range) | garage 200 (Range ignored), seaweedfs 206 | yes | no |

- HEAD metadata, observed: a HEAD with no conditions returns 200 with `x-amz-meta-rumbu-visibility` for both `pub` and `priv`, on both targets and both paths, and 404 for `missing`. The 404 differs from `priv`'s 200 in status, so Rumbu, which maps `priv` to its own local 404, sees: `pub` 200 with `public`; `priv` 200 with `private`; `missing` 404. A HEAD never returns 304, 412 or 416 when sent without conditions, so it exposes nothing that has to be hidden.
- HEAD with Range: garage ignores it (200, full length), seaweedfs returns 206 with metadata. Either way the metadata is present, but the Range rule below sends the HEAD without `Range` to avoid depending on this.
- 404 for `priv` is not a thing the backend ever returns; the identical 404 is built by Rumbu. Backend 404 bodies for `missing` differ by target (193 bytes on garage, 314 on seaweedfs, key echoed) and must not be forwarded either.
- Every 304, 412 and 416 lacks `x-amz-meta-*` on the two local backends, on both paths. On aws and r2 only the 412 and 416 lack it; their 304 carries it (see "Real-provider findings").
- Error bodies differ even between `pub` and `priv`: the 416 body is 215 bytes for `pub` and 216 for `priv` on garage (314 and 316 on seaweedfs), and seaweedfs's 412 body is 343 vs 345, because the XML echoes the key name. Backend error bodies must never be passed through.
- The malformed Range (C9) shows the backends disagree on edge shapes: garage answers 416, seaweedfs ignores it and returns 200. Other providers will differ again, which is why the rule below is keyed on "anything other than 200, 206, 404" and not on 416.
- `sdk` and `raw` agree on every case, so the leak is backend behaviour, not an SDK artefact.

## Conclusion

The choice below was made on Garage v2.6.0 and SeaweedFS 4.56 and then checked against AWS S3 and R2 (see "Real-provider findings": it still holds). B2 and GCS are untested.

**General rule (R19): no backend status other than 200, 206 and 404 is ever forwarded to the client.** Any other backend status (304, 412, 416, 400, 5xx, or one a provider invents) is turned into a response Rumbu builds itself, and only after visibility is known. If visibility is not known, or the object is not `public`, the response is the identical 404. Backend error bodies and error headers (`ETag` on a 304, `x-amz-request-id`) are never copied.

**Conditionals: design (a), strip `If-*` before the backend call, evaluate in Rumbu.**

- Rumbu never forwards `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` or `If-Range` to the backend. An existing object then returns 200 or 206 with the visibility header (C0, C1, C4, C6), and a missing one 404. Rumbu decides visibility from the metadata and answers its own 404 for `private`, absent or unreadable metadata, byte-identical to the missing case.
- Once visibility is `public`, Rumbu evaluates the conditions against the returned `ETag` and `Last-Modified` and answers 304 or 412 itself.
- Cost: a conditional request for a public object starts a backend body transfer that Rumbu may discard (it can close the body as soon as it has the headers and decides 304).
- Design (b) (HEAD, then GET, behind a short cache) also closes the leak, but adds a round trip and needs cache invalidation on visibility changes (a stale `public` entry would serve a now-private object). It stays the fallback if a provider's GET omits `x-amz-meta-*` on 200 or 206 (none observed so far).

**Range: HEAD first for every Range request** (the brief's second option).

1. Rumbu sends a HEAD with no `Range` and no conditions. 404, any non-200 status, absent or unreadable visibility, or visibility other than `public` gives the identical local 404. A private object and a missing object therefore each cost exactly one backend call before the same 404, so there is no call-count timing difference between them. A public object costs HEAD plus a ranged GET.
2. For `public`, Rumbu validates the Range against the HEAD's `Content-Length` itself, answers a local 416 for an unsatisfiable range (C5; and a malformed or out-of-range shape, C9, per its own parser), and otherwise sends the GET with `Range`. A suffix (C7), `0-0` (C10) and ordinary ranges return 206 with metadata. Multi-range requests (C8) come back as a full 200 from both local backends and aws (r2 answers 400); Rumbu should decide its own policy (serve the full object or a local 416) rather than inherit the backend's.
3. The GET response must still carry `rumbu-visibility: public`; if it carries anything else (the object changed between the two calls) the result is the identical 404, and any status other than 200 or 206 on that GET (for example a 416 or 404 from a race) is turned into a local response under the general rule.
4. The rejected alternative, "send Range and map 416 to 404 when visibility is unknown", is unsafe in two ways: a blanket 416 to 404 breaks public objects (a client asking `bytes=500-` of a public 100-byte object must get 416); and 416 is not the only status a bad Range can produce, since other shapes yield 200 (seaweedfs, C9) or no metadata (garage, C9). The earlier "416 then HEAD" refinement was dropped because it made a private object cost two backend calls and a missing one cost one, a timing oracle for existence.
5. Residual timing: HEAD-first makes private and missing identical in backend calls, but backend latency for an existing object versus a missing one can still differ slightly. Not measured here.
6. If `If-Range` is present, Rumbu sends no `Range` and no `If-Range` to the backend, takes the 200, and applies the range itself once visibility is known.

### Real-provider findings

Raw: `docs/spikes/S2-raw/real-providers.txt`. `sdk` and `raw` agree on every aws and r2 cell, as they did locally. For every case, `priv` and `missing` differ on both providers except where noted (an existing object never returns 404, so that column is not informative; see "Priv vs missing").

| Case | Local (garage, seaweedfs) | aws | r2 |
| --- | --- | --- | --- |
| C1 / C1b 304 (pub, and priv with its own ETag) | 304 without `x-amz-meta-*` | 304 **with** `x-amz-meta-rumbu-visibility` and ETag | same as aws |
| C2 `If-Match: "wrong"` | 412, no metadata (garage carries an ETag) | 412, no metadata, no ETag | 412, no metadata, no ETag |
| C3 `If-Modified-Since` now+24h | 304 | **200** with the full body and metadata (condition not applied) | 304 with metadata |
| C5 `bytes=500-` | 416, no metadata | 416, no metadata | 416, no metadata |
| C6 `Range` plus wrong `If-Range` | 206 | **200** with the full body (If-Range honoured) | 206 (If-Range ignored) |
| C8 multi-range | 200 full body | 200 full body | **400 `InvalidArgument`**, for `pub`, `priv` and `missing` alike (`priv` vs `missing` is `same`) |
| C9 `bytes=abc` | garage 416, seaweedfs 200 | 200 full body with metadata | **400 `InvalidArgument`**, for all three objects (`same`) |
| H1 HEAD with Range | garage 200, seaweedfs 206 | 206 | 206 |
| `missing` 404 body (GET) | 193 / 314 bytes | 303 bytes | 127 bytes |

- Every 412 and 416 on aws and r2 lacks `x-amz-meta-*`, as locally. The 304 does not: aws and r2 put `x-amz-meta-rumbu-visibility` on 304 responses. This does not help Rumbu on a path that sends `If-*` (a 304 from the backend still must not be relayed before Rumbu has evaluated it itself), and Garage and SeaweedFS do not do it, so no rule should depend on it.
- R2 appears to check the Range header before it checks that the key exists (an inference from the 400 on a missing key in C8 and C9, not a documented behaviour): those cases return 400 for a missing key, not 404. That is no leak (private and missing give the same 400), but it is a status outside {200, 206, 404}. The general rule (never forward any other status) already covers it, and HEAD-first for Range (no `Range` on the first call) never triggers it for private or missing keys. For a `public` object, Rumbu sending an unvalidated client Range to R2 would produce a backend 400, which Rumbu must turn into its own response (policy choice, S2-R5).
- The three providers disagree on `If-Range` (aws honours it, r2 and both local ignore it) and on `If-Modified-Since` (aws returned 200 for a future date). Rumbu strips `If-*` and `If-Range` before the backend call and evaluates them itself, so this does not change the design; it is more evidence that backend conditional handling cannot be relied on.
- Conclusions are unchanged: design (a), the general rule (R19) and HEAD-first for Range all hold on aws and r2. Not tested on aws or r2: conditional requests with several validators at once, `If-Unmodified-Since`, and Range on objects larger than the 100-byte test body.

**For Task 14:** implement design (a), the general rule, and HEAD-first for Range. Always build error responses locally; never relay backend 304, 412, 416 or their headers or bodies.

## Compat-test cases for Phase 2 (`test/compat`)

Common setup: put `pub` (100 bytes, `rumbu-visibility=public`, `rumbu-classification=none`) and `priv` (100 bytes of different content, `rumbu-visibility=private`, `rumbu-classification=none`); `missing` is never created; clean up at the end. Each backend case runs against `pub`, `priv` and `missing`, through the SDK and through a presigned raw request.

| ID | Steps | Expected |
| --- | --- | --- |
| S2-C0 | GET, no conditions | `pub` 200 and `priv` 200, both with the visibility header; `missing` 404 |
| S2-C1 | GET, `If-None-Match: <ETag of pub>` | `pub` 304; `priv` 200 with the visibility header; `missing` 404 |
| S2-C1b | GET, `If-None-Match: <own ETag>` | Record the backend status and whether metadata is present (garage and seaweedfs: 304 without metadata; aws and r2: 304 with metadata; all: 404 for `missing`); Rumbu must never relay it |
| S2-C2 | GET, `If-Match: "wrong"` | Record (garage and seaweedfs: 412 without metadata for `pub` and `priv`) |
| S2-C3 | GET, `If-Modified-Since` 24 hours ahead | Record (garage, seaweedfs and r2: 304 for `pub` and `priv`; aws: 200 with full body) |
| S2-C4 | GET, `Range: bytes=0-9` | `pub` and `priv` 206, 10 bytes, visibility header present; `missing` 404 |
| S2-C5 | GET, `Range: bytes=500-` | Record (garage and seaweedfs: 416 without metadata for `pub` and `priv`) |
| S2-C6 | GET, `Range: bytes=0-9` and `If-Range: "wrong"` | Record 200 or 206 (garage, seaweedfs and r2: 206 with metadata; aws: 200 full body with metadata) |
| S2-C7 | GET, `Range: bytes=-10` | Record (garage and seaweedfs: 206, 10 bytes, metadata present) |
| S2-C8 | GET, `Range: bytes=0-1,5-6` | Record (garage, seaweedfs and aws: 200, full body, metadata present; r2: 400 `InvalidArgument` for `pub`, `priv` and `missing`) |
| S2-C9 | GET, `Range: bytes=abc` | Record (garage: 416 without metadata; seaweedfs and aws: 200 with metadata; r2: 400 `InvalidArgument` for all three objects) |
| S2-C10 | GET, `Range: bytes=0-0` | Record (garage and seaweedfs: 206, 1 byte, metadata present) |
| S2-H0 | HEAD, no conditions | `pub` and `priv` 200 with `x-amz-meta-rumbu-visibility`; `missing` 404 |
| S2-H1 | HEAD, `Range: bytes=0-9` | Record (garage 200; seaweedfs, aws and r2 206); metadata present on `pub` and `priv`; `missing` 404 |
| S2-R1 | Rumbu public route, every request shape above, against `priv` and `missing` | Status, headers and body byte-identical between `priv` and `missing` |
| S2-R2 | Rumbu public route, `Range: bytes=500-` on `pub` | Local 416 |
| S2-R3 | Rumbu public route, `If-None-Match: <own ETag>` on `pub` | 304 evaluated by Rumbu; no backend 304 relayed |
| S2-R4 | Rumbu public route, any Range request against `priv` and `missing`, counting backend calls | Exactly one backend call (HEAD) each, identical 404 |
| S2-R5 | Rumbu public route, `Range: bytes=abc` and `bytes=0-1,5-6` on `pub` | A Rumbu-built response (policy choice); no backend 416 relayed |
