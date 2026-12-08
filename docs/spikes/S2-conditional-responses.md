# S2: conditional and Range GETs on the public route

## Question

Rumbu's public route serves an object only when its `x-amz-meta-rumbu-visibility` is `public`. A private object and a missing object must give byte-identical 404 responses, on every request shape. If Rumbu forwards `If-None-Match`, `If-Match`, `If-Modified-Since`, `Range` or `If-Range` to the backend before it has seen the metadata, a 304, 412 or 416 from the backend can reveal that a private object exists (a missing object always gives 404). Which responses carry `x-amz-meta-*` so Rumbu can decide, and which do not?

## Setup

- Date: 2026-12-08. Code: `spikes/s2conditional/main.go` (throwaway, no unit tests).
- SDK: `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, path-style addressing, checksum calculation `WhenRequired`. `smithy-go` v1.28.11 became a direct dependency in `spikes/go.mod` (used for the `If-Range` header and error types).
- Targets run: Garage v2.6.0 and SeaweedFS 4.56 (local Docker, compose project `rumbu-backends`).
- Targets not run: aws and r2 (credentials pending), b2 and gcs (no account yet).
- Objects per target, under `Prefix("s2")`: `pub` (100 bytes of `a`, metadata `rumbu-visibility=public`, `rumbu-classification=none`), `priv` (100 bytes of `b`, `rumbu-visibility=private`, `rumbu-classification=none`) and `missing` (never created). The bodies differ on purpose so the two ETags differ. Objects are deleted at the end of the run (cleanup succeeded on both targets).
- Two call paths per case:
  - `sdk`: `GetObject` through the SDK client. The status comes from the SDK's `ResponseError` when the call fails (304, 412 and 416 are SDK errors), and from the success result otherwise (206 inferred from `ContentRange`).
  - `raw`: `PresignGetObject` with the same conditions, so the SDK signs them as headers, then a plain `net/http` GET with the signed headers. This shows the raw status, headers and XML error body.
- `If-Range` has no field on `GetObjectInput`; it is added with `smithyhttp.AddHeaderValue` as a client option, so it is signed.
- Cases C0 to C6 are the brief's list. C1b is added: C1 sends `pub`'s ETag to all three objects (the brief's wording), so for `priv` it never matches. C1b sends each object's own ETag (`pub`'s for `missing`), which is what a real client replaying a cached validator does.
- All output passes through `harness.Redact`. No URL or error text is printed raw.

| Case | Request header(s) |
| --- | --- |
| C0 | none |
| C1 | `If-None-Match: <ETag of pub>` for all three objects |
| C1b | `If-None-Match: <the object's own ETag>` (pub's for missing) |
| C2 | `If-Match: "wrong"` |
| C3 | `If-Modified-Since: now + 24h` |
| C4 | `Range: bytes=0-9` |
| C5 | `Range: bytes=500-` (object is 100 bytes) |
| C6 | `Range: bytes=0-9` and `If-Range: "wrong"` |

## Results

Cell encoding: `STATUS meta:<y|n> len:<Content-Length> etag:<y|n> [code:<error code>]`.

- `meta:y` means an `x-amz-meta-*` header (SDK: a non-empty `Metadata` map) was present on the response. This is what Rumbu needs to decide visibility from the response itself.
- `len:` is the `Content-Length` header. On the `sdk` path for 304 it is empty because the SDK error carries no Content-Length; the `raw` path shows `0`.
- `etag:y` means an `ETag` header was present.
- `code:` is the S3 error code (SDK error code, or `<Code>` from the XML body on `raw`).
- The last column compares `priv` with `missing` on status, meta, length, etag, code and SDK error type. `DIFFERS` means the backend's response for the private object is distinguishable from the missing one. It is a property of the raw backend response, not of Rumbu's output; it says what would leak if the response were passed through.

### garage

| Case | Path | pub | priv | missing | priv vs missing |
| --- | --- | --- | --- | --- | --- |
| C0 | sdk | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C0 | raw | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C1 | sdk | 304 meta:n len: etag:y code:NotModified | 200 meta:y len:100 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C1 | raw | 304 meta:n len:0 etag:y | 200 meta:y len:100 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C1b | sdk | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C1b | raw | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C2 | sdk | 412 meta:n len:0 etag:y code:PreconditionFailed | 412 meta:n len:0 etag:y code:PreconditionFailed | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C2 | raw | 412 meta:n len:0 etag:y | 412 meta:n len:0 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C3 | sdk | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C3 | raw | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C4 | sdk | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C4 | raw | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C5 | sdk | 416 meta:n len:215 etag:n code:InvalidRange | 416 meta:n len:216 etag:n code:InvalidRange | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C5 | raw | 416 meta:n len:215 etag:n code:InvalidRange | 416 meta:n len:216 etag:n code:InvalidRange | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C6 | sdk | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |
| C6 | raw | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:193 etag:n code:NoSuchKey | DIFFERS |

### seaweedfs

| Case | Path | pub | priv | missing | priv vs missing |
| --- | --- | --- | --- | --- | --- |
| C0 | sdk | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C0 | raw | 200 meta:y len:100 etag:y | 200 meta:y len:100 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C1 | sdk | 304 meta:n len: etag:y code:NotModified | 200 meta:y len:100 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C1 | raw | 304 meta:n len:0 etag:y | 200 meta:y len:100 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C1b | sdk | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C1b | raw | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C2 | sdk | 412 meta:n len:343 etag:n code:PreconditionFailed | 412 meta:n len:345 etag:n code:PreconditionFailed | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C2 | raw | 412 meta:n len:343 etag:n code:PreconditionFailed | 412 meta:n len:345 etag:n code:PreconditionFailed | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C3 | sdk | 304 meta:n len: etag:y code:NotModified | 304 meta:n len: etag:y code:NotModified | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C3 | raw | 304 meta:n len:0 etag:y | 304 meta:n len:0 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C4 | sdk | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C4 | raw | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C5 | sdk | 416 meta:n len:314 etag:n code:InvalidRange | 416 meta:n len:316 etag:n code:InvalidRange | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C5 | raw | 416 meta:n len:314 etag:n code:InvalidRange | 416 meta:n len:316 etag:n code:InvalidRange | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C6 | sdk | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |
| C6 | raw | 206 meta:y len:10 etag:y | 206 meta:y len:10 etag:y | 404 meta:n len:314 etag:n code:NoSuchKey | DIFFERS |

### aws, r2, b2, gcs

| Target | Result |
| --- | --- |
| aws | not run (credentials pending) |
| r2 | not run (credentials pending) |
| b2 | not run (no account yet) |
| gcs | not run (no account yet) |

### Reading the table

Both local targets behave the same on status and on which responses carry metadata. The metadata question is the one that matters:

| Case | Backend answer for `priv` | Carries `x-amz-meta-*`? | Leak if passed through? |
| --- | --- | --- | --- |
| C0 | 200 | yes | no: Rumbu sees `private` and answers its own 404 |
| C1 (non-matching ETag) | 200 | yes | no, same as C0 |
| C1b (matching ETag) | 304 | no | YES: 304 vs 404 for missing |
| C2 | 412 (garage and seaweedfs) | no | YES: 412 vs 404 |
| C3 | 304 | no | YES: 304 vs 404 |
| C4 | 206 | yes | no: Rumbu sees `private` |
| C5 | 416 | no | YES: 416 vs 404 |
| C6 | 206 | yes | no (the wrong `If-Range` is ignored by both backends; the full `Range` result comes back) |

Details worth keeping:

- Every 304, 412 and 416 lacks `x-amz-meta-*`, on both backends and both paths. Rumbu cannot learn visibility from them.
- The 304 carries an ETag (`etag:y`), so it leaks an ETag too. Garage's 412 also carries an ETag; SeaweedFS's 412 does not.
- Error bodies differ even between `pub` and `priv`: the 416 body is 215 bytes for `pub` and 216 for `priv` on garage (314 and 316 on seaweedfs), and seaweedfs's 412 body is 343 vs 345. The XML echoes the key name (and `missing`'s 404 differs again), so backend error bodies must never be passed through.
- With `Range` and a wrong `If-Range`, both backends returned 206 (they ignore `If-Range` or treat it as non-matching tags loosely). A client expecting a full 200 gets 206 from the backend; Rumbu must evaluate `If-Range` itself.
- `sdk` and `raw` agree on every case, so the leak is a backend behaviour, not an SDK artefact.

## Conclusion

Provisional until the AWS and R2 columns are filled (run `go run ./s2conditional` once `spikes/.env.spikes` has the credentials; this must happen before the Phase 0 exit gate). The choice below rests only on Garage v2.6.0 and SeaweedFS 4.56.

**Design for the public route: (a), strip `If-*` before the backend call, evaluate the conditions in Rumbu.**

- Rumbu never forwards `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` or `If-Range` to the backend. The backend then returns 200 or 206 for an existing object, with `x-amz-meta-*` present (C0, C1, C4, C6 on both backends), and 404 for a missing one. Rumbu decides visibility from the metadata and answers its own 404 for `private`, absent or unreadable metadata, byte-identical to the missing case.
- Only after visibility is `public` does Rumbu evaluate the conditions against the returned `ETag` and `Last-Modified` and answer 304 or 412 itself. Nothing on this path depends on backend 304 or 412 semantics, which also removes provider differences there.
- Cost: a conditional request for a public object transfers a body from the backend before Rumbu discards it. Rumbu can close the backend body as soon as it has the headers and decided 304; for large objects this is a connection teardown, not a full read.
- Design (b) (HEAD, then GET, behind a short cache) also closes the leak, but it adds a round trip, needs cache invalidation on visibility changes (a stale `public` entry would serve a now-private object), and gains nothing the headers of the GET do not already give. It stays the fallback if a provider's GET omits `x-amz-meta-*` on 200/206 (none observed so far).

**Range rule: send `Range` to the backend, and on a 416 do one HEAD to learn visibility.**

- 206 carries metadata (C4, C6), so it needs no extra call.
- 416 does not (C5), and blindly mapping every 416 to the 404 would be wrong for public objects (a client asking `bytes=500-` of a public 100-byte object should get 416). So on 416 Rumbu issues a HEAD (which carries metadata), then answers 416 for `public` and the identical 404 for anything else. This is the brief's first rule with the 416 mapping resolved by a HEAD instead of unconditionally to 404. The cost is limited to out-of-range requests.
- If `If-Range` is present, Rumbu evaluates it itself: it forwards no `Range` and no `If-Range`, takes the 200, then applies the range or the full body locally once visibility is known.
- Rumbu's own 404, and any 416 for public objects, are built by Rumbu, never copied from a backend body (the XML bodies echo the key and differ in length).

**For Task 14:** implement design (a) plus the Range rule above; always build error responses locally; never relay backend 304, 412, 416 or their headers (`ETag` on 304 leaks the ETag of a private object). Open item: whether a timing difference (extra HEAD on 416, closing the body early) is acceptable as a side channel is not measured here.

## Compat-test cases for Phase 2 (`test/compat`)

Common setup: put `pub` (100 bytes, `rumbu-visibility=public`, `rumbu-classification=none`) and `priv` (100 bytes of different content, `rumbu-visibility=private`, `rumbu-classification=none`); `missing` is never created; clean up at the end. Each case runs against `pub`, `priv` and `missing` through the SDK and through a presigned (signed-header) raw GET.

| ID | Steps | Expected |
| --- | --- | --- |
| S2-C0 | GET with no conditions | `pub` 200 with metadata; `priv` 200 with metadata (Rumbu then answers 404); `missing` 404 |
| S2-C1 | GET with `If-None-Match: <ETag of pub>` | Record statuses; `priv` must not match (200 with metadata) |
| S2-C1b | GET with `If-None-Match: <own ETag>` | Record whether the backend answers 304 without metadata (garage and seaweedfs: yes, for pub and priv); Rumbu must never relay it |
| S2-C2 | GET with `If-Match: "wrong"` | Record 412 vs 404 (garage and seaweedfs: 412 for pub and priv); Rumbu must never relay it |
| S2-C3 | GET with `If-Modified-Since` 24 hours in the future | Record 304 vs 404 (garage and seaweedfs: 304 for pub and priv) |
| S2-C4 | GET with `Range: bytes=0-9` | 206, 10 bytes, with metadata, for `pub` and `priv`; 404 for `missing` |
| S2-C5 | GET with `Range: bytes=500-` | Record 416 without metadata for `pub` and `priv`, 404 for `missing` |
| S2-C6 | GET with `Range: bytes=0-9` and `If-Range: "wrong"` | Record 200 or 206 (garage and seaweedfs: 206 with metadata) |
| S2-R1 | Rumbu public route, every case above, with `priv` and `missing` | Status, headers and body byte-identical between `priv` and `missing` |
| S2-R2 | Rumbu public route, `Range: bytes=500-` on `pub` | 416 |
| S2-R3 | Rumbu public route, `If-None-Match: <own ETag>` on `pub` | 304 evaluated by Rumbu, no backend 304 relayed |
