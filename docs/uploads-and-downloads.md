# Uploads and downloads

How RumbuFS moves object bodies in v0.1. It is written for two readers: developers writing a client, and operators sizing and running RumbuFS. Where it states a value, the value is the one in the code. The decisions behind it are [ADR 0013](decisions/0013-streaming.md) (streaming), [ADR 0011](decisions/0011-overwrite-and-copy.md) (overwrite) and [ADR 0009](decisions/0009-metadata-format.md) (metadata). The wire contract is [`api/openapi.yaml`](../api/openapi.yaml).

RumbuFS never holds a whole body. An upload is read in parts and each part goes to the store as it fills. A download is copied from the store to the client in small chunks.

The examples use `https://rumbufs.example.internal`, a store named `files`, and an API key in `$RUMBUFS_KEY`.

## Uploads

### The routes

| Route | Key | Body |
| --- | --- | --- |
| `PUT /v1/stores/{store}/objects/{key}` (`putObject`) | You choose it | The raw body is the object |
| `POST /v1/stores/{store}/objects` (`createObject`) | RumbuFS generates `<prefix><UUIDv7>` | A raw body, or one `multipart/form-data` form |

Both need the `objects:write` scope. Both answer `201` with the object's [`ObjectInfo`](#what-the-client-gets-back).

**PUT.** A key that ends in `/` is `400 invalid_key`. Send `Rumbufs-Visibility` and `Rumbufs-Classification` as headers, and `Content-Type` to set the stored type (the default is `application/octet-stream`).

```sh
curl -X PUT "https://rumbufs.example.internal/v1/stores/files/objects/reports/2026/q4.pdf" \
  -H "Authorization: Bearer $RUMBUFS_KEY" \
  -H "Content-Type: application/pdf" \
  -H "Rumbufs-Visibility: private" \
  -H "Rumbufs-Classification: internal" \
  --data-binary @q4.pdf
```

**createObject, raw body.** The prefix comes from `?prefix=` (empty means the store root). The key is the prefix plus a lowercase UUIDv7 (8-4-4-4-12). A prefix longer than 988 bytes is `400 invalid_key`. Visibility and class travel in the same two headers as for PUT.

**createObject, form.** Send `multipart/form-data` with the fields `visibility` and `classification` and one part named `file`.

```sh
curl -X POST "https://rumbufs.example.internal/v1/stores/files/objects?prefix=inbox/" \
  -H "Authorization: Bearer $RUMBUFS_KEY" \
  -F visibility=private \
  -F classification=internal \
  -F file=@q4.pdf
```

Form rules:

- The form is streamed, never parsed whole.
- **Fields must come before the file part.** A field after it is `400 form_field_after_file`.
- One file per request. A second file part is `400 multiple_files`.
- Only `visibility` and `classification` are read. Any other field is ignored. A repeated one is `400 invalid_request`.
- The values of all non-file fields together may be at most 64 KiB. Over that is `413 payload_too_large`.
- A form upload sends visibility and class as fields. Sending the `Rumbufs-Visibility` or `Rumbufs-Classification` header with a form is `400 invalid_request`.
- The file part's content type is the part's `Content-Type`, or `application/octet-stream`. Its file name is the base name from the part.
- A form body has no known length, so it always uses the unknown-length path below.

`Idempotency-Key` is accepted on `createObject` and ignored. A retried request makes a second object under a new key.

### The checks a request passes

Each check runs before any byte of the body reaches the store. The first one that fails answers.

| Step | Check | Failure |
| --- | --- | --- |
| 1 | The API key is valid | `401 unauthenticated` |
| 2 | The key has `objects:write` | `403 scope_missing` |
| 3 | The store exists and the key may use it | `404 not_found` (one identical body for both cases) |
| 4 | createObject form only: the fields are read up to the file part | `400 invalid_request`, `413 payload_too_large`, `408 client_timeout` |
| 5 | The key (PUT) or prefix (createObject) is valid, and the store does not [read it as another](deployment.md#names-a-store-reads-as-another) | `400 invalid_key` |
| 6 | The key is not under the reserved `.rumbufs/` prefix | `403 reserved_prefix` |
| 7 | The API key's prefixes allow it | `403 prefix_not_allowed` |
| 8 | The `Rumbufs-Visibility` and `Rumbufs-Classification` values (or form fields) are valid, and not repeated | `400 invalid_request` |
| 8a | The store's rules, from config alone (no store call): `public` above the rule default needs `access:write`; the visibility is within `max_visibility`; the declared length is within `max_bytes`; the `Content-Type` is within `allowed_types` | `403 scope_missing`, `409 visibility_above_ceiling`, `413 payload_too_large`, `415 unsupported_media_type` |
| 9 | The declared length needs at most 10,000 parts of 16 MiB (about 156 GiB) | `413 payload_too_large` |
| 10 | PUT only: a HEAD of the key reads the existing object (see [Overwrite behaviour](#overwrite-behaviour)) | `503 backend_unavailable` |
| 11 | The access decision (visibility and class), checked in this order | `409 class_cannot_be_lowered`, `409 sensitive_cannot_be_public`, `409 public_pii_needs_opaque_key` |
| 12 | The write itself, on a store that honours conditional writes | `409 write_conflict` (see [Overwrite behaviour](#overwrite-behaviour)) |

Refusals at steps 2, 6, 7, 8a and 11 write a `policy.deny` audit line. Steps 1, 3 and 5 write none. A `write_conflict` is an `object.write` line with `outcome: error`. A chunked body that grows past a rule's `max_bytes` aborts with `413` and stores nothing.

The access PATCH (`PATCH /v1/stores/{store}/access/{key}`) follows the same order: the key is checked (scope `access:write`, store, key grammar, reserved prefix, credential prefix) **before** its JSON body is read (at most 16 KiB: `415`, `413`, `400 invalid_request`), then the values, then the config-only access check (8a), then the store's capabilities (`501 capability_not_supported`; it needs `server_side_copy` and `copy_replace_metadata`), then the store calls. The metadata PATCH does the same. Copy, move and batch delete name their keys in the body, so they read it first and check each key after.

Two things to know:

- The HEAD at step 10 is the one store call that precedes the post-HEAD `409`s of step 11. A refusal from config alone, such as `409 visibility_above_ceiling` from a `max_visibility` rule, is answered at step 8a before it, with no store call. A generated key skips the HEAD, so `createObject` makes no store call before the body.
- Steps 8a to 11 run before the first byte of the body is read. For a form, the fields (step 4) have already been read by then.

### Single PUT or multipart

RumbuFS picks the way to write the object while it reads the body. It does not need the length up front.

| Body | What RumbuFS does |
| --- | --- |
| Known length, at most the part size | One `PutObject` |
| Known length, larger | Multipart upload |
| Unknown length (chunked, or any form), shorter than 8 MiB | One `PutObject` |
| Unknown length, 8 MiB or more | Multipart upload |

The size of a multipart part:

| Length | Part size | Largest object |
| --- | --- | --- |
| Unknown | 8 MiB | 10,000 parts, about 78 GiB |
| Known | `ceil(size / 10,000)`, rounded up to a whole MiB, never below 8 MiB, never above 16 MiB | About 156 GiB |

Above the largest size the answer is `413 payload_too_large`. For a known length this is answered at step 9, before any store call. For an unknown length it is answered when the 10,001st part would start, and the multipart upload is aborted. Larger objects need a [presigned multipart upload](#presigned-uploads).

Send `Content-Length` when you can: it raises the largest object from about 78 GiB to about 156 GiB, and it rejects an object that is too large before any store call.

### Memory: the budget and the two-part rule

Part buffers come from one process-wide budget. These are the settings, with their defaults:

| Setting (env) | Default | Meaning |
| --- | --- | --- |
| `RUMBUFS_TRANSFER__BUFFER_BUDGET_MIB` | 64 | Total part-buffer memory. Below 16 is refused at startup, because the largest part (16 MiB) must fit |
| `RUMBUFS_TRANSFER__MAX_CONCURRENT_UPLOADS` | 16 | Uploads that may write at once. A further one is `503 budget_exhausted` |
| `RUMBUFS_TRANSFER__PART_READ_TIMEOUT` | `60s` | How long one part may take to arrive |

Fixed values (not configurable):

| Value | Setting |
| --- | --- |
| Wait for budget or an upload slot | 1 s, then `503 budget_exhausted` with `Retry-After: 1` |
| Parts in flight per upload | At most 2 |
| Peek buffer | 64 KiB per request |
| Abort deadline | 30 s |

How a request takes memory:

1. RumbuFS reads the first 64 KiB into a small peek buffer. An idle connection holds no budget and no slot.
2. When data arrives, the upload takes one of the 16 slots. If none is free within 1 s, the answer is `503 budget_exhausted`.
3. If the body ends inside the peek buffer, it needs no part buffer and goes out as one `PutObject`.
4. Otherwise the upload takes budget equal to one **whole part size**, even when the body turns out to be smaller. A 1 MiB known-length upload that does not fit in the peek buffer reserves 8 MiB.
5. While part 1 uploads, RumbuFS reads part 2.

**No hold-and-wait (C28).** An upload that holds a part buffer never waits for a second one. It tries for the second buffer without blocking. If the budget has no room, it waits for its first part to finish and free its buffer, then waits for the budget while holding nothing. So two parts in flight is a ceiling, not a promise. A full budget slows uploads. It cannot deadlock them.

What this means for sizing:

- One unknown-length upload holds at most 2 x 8 MiB = 16 MiB. A known-length upload holds at most 2 x 16 MiB = 32 MiB.
- With the 64 MiB default, four unknown-length uploads can run both parts at once. More share the budget by waiting.
- Give the container at least the budget plus 64 MiB (128 MiB by default). See [Memory](deployment.md#memory) in the deployment notes.
- The metrics `rumbufs_uploads_in_flight`, `rumbufs_uploads_aborted_total` (by reason) and `rumbufs_route_timeouts_total` show the load. If clients see `budget_exhausted`, raise the budget with the container, or lower the number of concurrent writers.

### Streaming and slow clients

Nothing buffers the whole body. The only buffers are the 64 KiB peek and the part buffers above.

A **per-part read deadline** (`PART_READ_TIMEOUT`, 60 s by default) is set on the connection before RumbuFS reads each part, and again after any wait for budget, so it covers only the time the client takes. For a form, one deadline of the same length covers reading all the fields up to the file part. At 60 s, an 8 MiB part needs about 1.1 Mbit/s.

| What the client does | What it gets |
| --- | --- |
| Sends a part slower than the deadline | `408 client_timeout`, with `Connection: close`. The multipart upload is aborted. A `object.write` audit line with `outcome: error` is written |
| Disconnects, resets the connection, or sends fewer bytes than its `Content-Length` | Nothing: RumbuFS has no one to answer. The access log and metrics show status `499`. The upload is aborted. No audit line is written |
| Sends a malformed body (a bad chunk, a broken form) | `400 invalid_request`. The upload is aborted. No audit line |

**Other requests.** A JSON body must arrive within 30 seconds, whatever its size. A request that takes no body, such as a `GET`, should not announce one: RumbuFS waits 5 seconds for it before it does anything else, and refuses more than 256 KiB with `413`. Both answer `408 client_timeout`. These limits are fixed.

If the server cannot set a read deadline, RumbuFS logs one WARN, `read deadline unsupported; slow uploads are not cut off`, and the body is read with no time limit.

RumbuFS sets `ReadHeaderTimeout` to 10 s and `IdleTimeout` to 120 s on the listener. It sets no overall limit on a request body, so a slow upload ends only by the per-part deadline.

### What is stored with the object

RumbuFS stamps its own access state into the object's user metadata. The names are in [ADR 0009](decisions/0009-metadata-format.md).

| Name | Value | When |
| --- | --- | --- |
| `rumbufs-v` | `1` | Always |
| `rumbufs-visibility` | `private` or `public` | Always. `public` only when asked for (with `access:write`) or given by a rule, and only where it is legal (see below) |
| `rumbufs-id` | A new lowercase UUIDv7 | Every write, including an overwrite |
| `rumbufs-classification` | `none`, `internal`, `pii` or `sensitive` | Only when a class is set or inherited. A derived class is never stored |
| `rumbufs-key` | `generated` | Only for `createObject` |
| `rumbufs-filename` | The file name, RFC 8187 percent-encoded | Only for a form upload, and only while the class is `none` or `internal` |

Client-sent `x-amz-meta-*` headers are not forwarded. The `Content-Type` is stored as the object's content type.

How visibility and class are decided:

- **Visibility** is the `Rumbufs-Visibility` header (or form field) if given, else the matching rules' default, else `private`. It is never inherited from an object being replaced. Asking for `public` above the rule default needs the `access:write` scope (`403 scope_missing` without it), and a `max_visibility` that forbids it is `409 visibility_above_ceiling`. A `pii` object under a key RumbuFS did not generate cannot be public (`409 public_pii_needs_opaque_key`), and a `sensitive` object never (`409 sensitive_cannot_be_public`).
- **Class** is the highest of the one you ask for, the classes of the matching rules and the existing explicit class. With none of them, no class is stored, and the object reads as the store's default: `pii` while it is private under `default_classification: auto`. A class can be raised. Asking for one below the existing explicit class is `409 class_cannot_be_lowered`.
- **Filename** is kept only for class `none` or `internal`, only if it is valid UTF-8 and at most 255 bytes. Otherwise it is dropped without an error.

### Overwrite behaviour

A PUT to an existing key replaces the object.

- RumbuFS sends a HEAD first to read the existing class. A generated key is new, so `createObject` skips it. If the HEAD fails for any reason except "not found", the PUT fails with `503 backend_unavailable` and nothing is written.
- The new object gets the visibility the request or the rules give (else `private`) and a new `rumbufs-id`. It never inherits visibility from the old one. It inherits an explicit class and may raise it.
- The HEAD and the write are two calls. Another writer between them is detected where the store honours conditional writes (`conditional_put`: aws, r2, seaweedfs). The write carries `If-Match` with the HEAD's ETag, or `If-None-Match: *` when the key was absent (a multipart upload sends it on Complete), and a lost race stores nothing and answers `409 write_conflict`. Where the flag is false (garage, b2, gcs, custom) the last writer wins ([ADR 0011](decisions/0011-overwrite-and-copy.md) section 1, R159). There is no lock, and a client cannot send its own `If-Match` on PUT.

### Checksums

`checksums` is a per-store setting: `when_required` (the default for every preset) or `when_supported` (`RUMBUFS_STORES__<NAME>__CHECKSUMS`). It switches the request checksum and response validation of the store client together. Keep `when_required` unless the provider's weekly compat run shows `when_supported` works. See [Deployment notes](deployment.md#checksums-and-connections).

### When an upload fails

| Failure | What happens |
| --- | --- |
| The client is too slow | `408 client_timeout`, upload aborted ([above](#streaming-and-slow-clients)) |
| The client goes away | `499` in the access log, no response, no audit line, upload aborted |
| The body is too large | `413 payload_too_large`, upload aborted. An `object.write` line with `outcome: error` is written |
| Upload buffer full or too many uploads | `503 budget_exhausted` with `Retry-After: 1` |
| The store is down or a store call fails | `503 backend_unavailable`, upload aborted, an `object.write` error line and one ERROR log line with no key in it |
| The store throttles RumbuFS | `503 backend_unavailable` with `Retry-After: 1` |
| The store accepted the write but the HEAD after it failed | Success. See below |

**Abort.** Any failure after a multipart upload has started aborts it. The abort runs on a fresh context with a 30 s deadline, not on the request context, which is already cancelled when a client drops. A body that ends early never completes: an early end of the body is an error, not a short last part. If the abort itself fails, RumbuFS logs a WARN `multipart abort failed` with the error type only. From beta.1 the sweeper removes such uploads after 48 hours (see [Orphaned multipart uploads](deployment.md#orphaned-multipart-uploads)).

**Unverified write.** After a write RumbuFS sends a HEAD to read the result. If that HEAD fails, the write is real, so the client still gets `201`. The body carries the bytes sent, the ETag and a time, and RumbuFS logs a WARN `write result unverified` with the operation (`Put` or `CompleteMultipart`). A multipart upload is never aborted in this case.

**Route timeouts.** `putObject` and `createObject` have no route timeout. A body can stream for as long as its parts keep arriving. The `OBJECT` timeout (30 s) covers HEAD, DELETE and metadata PATCH, not PUT or POST. See [Route timeouts](deployment.md#route-timeouts).

### What the client gets back

Both routes answer `201 Created` with `Content-Type: application/json` and `Cache-Control: no-store`. The body is an `ObjectInfo`:

```json
{
  "key": "inbox/01934f2e-7b1c-7d3a-9f10-2a4b6c8d0e12",
  "size": 482113,
  "etag": "\"9bb58f26192e4ba00f01e2e7b136bbd8\"",
  "last_modified": "2026-12-12T09:14:03.512Z",
  "content_type": "application/pdf",
  "object_id": "01934f2e-7b1d-7000-8a21-5c3e9f0b1a47"
}
```

There is no `Location` header. For `createObject`, read the key from the body.

A success writes one audit line, `object.write`, with `outcome: allow`, the object's `object_id`, the effective `class` and `visibility`, and the key as an HMAC (never the key). It is written before the response. A derived class shows as `pii`.

### Upload sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant R as RumbuFS
    participant S as Store
    C->>R: PUT or POST (headers, then body)
    R->>R: key, scope, store, key grammar, prefix, headers
    R->>R: part size from Content-Length (413 if too large)
    opt PUT over a chosen key
        R->>S: HEAD key (existing class)
        S-->>R: metadata or 404
    end
    R->>R: access decision (409 if public or class lowered)
    C->>R: first bytes (64 KiB peek)
    R->>R: take an upload slot (1 s, else 503)
    alt body ends inside the first part
        R->>S: PutObject (one call)
    else longer body
        R->>S: CreateMultipartUpload
        loop each 8 to 16 MiB part
            C->>R: part bytes (60 s deadline per part)
            R->>R: take budget (second part: no waiting)
            R->>S: UploadPart (at most 2 in flight)
        end
        R->>S: CompleteMultipart
    end
    S-->>R: result (ETag)
    R->>S: HEAD key to confirm (a failure still succeeds)
    R-->>C: 201 ObjectInfo, object.write audit line
```

On any failure after `CreateMultipartUpload`, RumbuFS sends `AbortMultipartUpload` on a fresh context and answers with the error.

## Downloads

### The routes

| Route | Scope | Notes |
| --- | --- | --- |
| `GET /v1/stores/{store}/objects/{key}` (`getObject`) | `objects:read` | A key ending in `/` is `400 invalid_key` |
| `HEAD /v1/stores/{store}/objects/{key}` (`headObject`) | `objects:read` | Same headers, no body. A key ending in `/` is allowed. Not audited |

### The checks a request passes

Steps 1 to 3 and 5 to 7 of the [upload table](#the-checks-a-request-passes) apply with `objects:read` in step 2. Then:

1. RumbuFS asks the store for the object, passing the range and the conditions.
2. For a range that no object can satisfy (`bytes=-0`) it asks for the metadata only. The conditions and `If-Range` count as for any other range; if they leave the range standing, the answer is `416`.
3. The access decision is read from the stored metadata. RumbuFS then sets the headers and streams the body.

A missing object is `404 not_found`.

### Response headers

| Header | Value |
| --- | --- |
| `ETag`, `Last-Modified` | From the store (`Last-Modified` only when the store gave one) |
| `Accept-Ranges` | `bytes` |
| `Content-Type` | The stored type, or `application/octet-stream` |
| `Content-Length` | The object size, or the range length |
| `Cache-Control` | `private, no-store` |
| `Content-Disposition` | `attachment`, or `inline` only for class `none` and a PNG, JPEG, WebP or GIF content type |
| `X-Content-Type-Options` | `nosniff` |
| `Content-Security-Policy` | `sandbox` |
| `Content-Range` | `bytes <start>-<end>/<size>`, on a `206` only |

`Content-Disposition` carries `filename*=UTF-8''<name>` (RFC 8187 percent-encoded) only when a name is stored and the class is `none` or `internal`. For example: `attachment; filename*=UTF-8''q4.pdf`.

RumbuFS does not return the object's visibility or class as response headers. Read them with the access routes or the audit log.

### Range requests

RumbuFS accepts a single byte range, with the `bytes` unit:

| Header | Meaning |
| --- | --- |
| `bytes=0-99` | Bytes 0 to 99 |
| `bytes=100-` | From byte 100 to the end |
| `bytes=-500` | The last 500 bytes |

```sh
curl -H "Authorization: Bearer $RUMBUFS_KEY" -H "Range: bytes=0-1048575" \
  -o part1.bin "https://rumbufs.example.internal/v1/stores/files/objects/reports/2026/q4.pdf"
```

- A satisfiable range is `206` with `Content-Range`.
- A range that starts past the end of the object is `416 range_not_satisfiable` with `Content-Range: bytes */<size>`. `bytes=-0` is the same. The size comes from a HEAD.
- **Anything else is ignored and the whole object is sent with `200`:** several ranges (`bytes=0-1,5-9`), a start after the end, a malformed value, or another unit.
- **`If-Range`** applies only with a `Range`. It takes a strong ETag (in quotes) or an HTTP date. A weak ETag never matches. A date must equal `Last-Modified` to the second. If it does not match, RumbuFS ignores the range and sends the whole object with `200`. This includes a stale validator on a range that no longer fits. A missing object stays `404`.

### Conditional requests

All four conditions pass to the store, and an unparseable date is ignored.

| Header | Result |
| --- | --- |
| `If-None-Match`, `If-Modified-Since` | A match gives `304`, with no body. It carries `ETag`, `Last-Modified` (when the store gave one) and `Cache-Control: private, no-store` |
| `If-Match`, `If-Unmodified-Since` | A failed match gives `412 precondition_failed` |

GET and HEAD both honour them.

### Streaming to the client

The object is copied from the store to the client in small chunks, with no full-body buffer.

- **There is no total deadline on GET.** A large download is not cut off.
- **There is a write-idle deadline of 60 s** (`RUMBUFS_SERVER__TIMEOUTS__WRITE_IDLE`, R78). Before every write to the client the deadline is set to now plus that time. It renews after each write. A client that stops reading is cut off after 60 s without progress. It needs no proxy send timeout.
- The status and headers are sent before the body. A failure part-way can no longer change the status.
- HEAD has a route timeout (`OBJECT`, 30 s). GET does not.

### When a download fails

| Failure | What happens |
| --- | --- |
| Before the first byte (store down, throttled, timeout) | `503 backend_unavailable` (`Retry-After: 1` when throttled). A GET writes an `object.read` line with `outcome: error` |
| The client disconnects or stops reading | `499` in the access log. RumbuFS counts it as client gone (C30) and does not treat it as a store failure |
| The store fails while streaming | The body ends short of `Content-Length`. RumbuFS writes an `object.read` line with `outcome: error` and `reason: backend_unavailable` |

### Audit

A `GET` writes `object.read` for a permitted read of an object whose class is `internal`, `pii` or `sensitive`. Reads of class `none` are not audited, unless the store failed mid-stream. A derived class counts: an object stored with no class reads as `pii`, so reading it is audited. The line is written after the body, including when the client dropped part-way, because bytes had left. HEAD is never audited.

### Download sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant R as RumbuFS
    participant S as Store
    C->>R: GET key (Range, If-Range, If-None-Match)
    R->>R: key, scope, store, key grammar, prefix
    R->>R: parse Range (bytes=-0 needs only a HEAD)
    R->>S: GET key (range and conditions)
    alt 304 or 412
        S-->>R: not modified, or precondition failed
        R-->>C: 304 (ETag, Last-Modified) or 412
    else range beyond the end
        S-->>R: 416
        R->>S: HEAD key (size)
        R-->>C: 416, Content-Range: bytes */size
    else object found
        S-->>R: status, metadata, body stream
        opt If-Range does not match
            R->>S: GET key again, without the range
        end
        R->>R: class and filename from metadata, set headers
        R-->>C: 200 or 206 with headers
        loop until the body ends
            S-->>R: chunk
            R-->>C: write (60 s write-idle deadline)
        end
        R->>R: object.read audit line (class is not none)
    end
```

## Without an API key: links, tokens and presigned URLs

A browser or a partner's server should never hold your API key. Your own server asks RumbuFS for a link or a token with its key, and passes that on. Each one is for a single purpose and ends by itself.

| You want | Ask RumbuFS for | The bytes go through |
| --- | --- | --- |
| Someone to download one file | A [signed link](#signed-links) | RumbuFS |
| Someone to send you files, and see nothing | An [intake token](#intake-uploads) | RumbuFS |
| A large upload that does not pass through RumbuFS | A [presigned upload](#presigned-uploads) | The store |
| A download of an unclassified file that does not pass through RumbuFS | A [presigned download](#presigned-downloads) | The store |

Start with the first two. They need no change to the bucket, work for every class, and every use is checked and audited by RumbuFS. Presigned URLs save RumbuFS's bandwidth. They need a store with the `presign` flag, an address that the client can reach, and for a web page a [CORS rule on the bucket](deployment.md#browsers-on-another-origin).

**Treat every link, token and presigned URL like a password.** Whoever has it can use it. Send it over HTTPS only and keep it out of logs. How long each may live, and how to end them early, is in [Tokens and signing keys](deployment.md#tokens-and-signing-keys). `ttl_seconds` asks for a shorter or longer life; above the cap it is shortened, so read `expires_at`.

### Signed links

Your server needs `objects:read` on the key:

```sh
curl -X POST "https://rumbufs.example.internal/v1/stores/files/download-urls" \
  -H "Authorization: Bearer $RUMBUFS_KEY" -H "Content-Type: application/json" \
  -d '{"key":"reports/2026/q4.pdf","ttl_seconds":600}'
# {"url":"/v1/d/v4.local...","expires_at":"2026-12-22T10:10:00Z"}
```

`url` is a path. Put the address that your clients use for RumbuFS in front of it. `GET` on it serves the file as an attachment, with `Range` support. `"disposition":"inline"` shows it in the browser instead, for class `none` and a PNG, JPEG, WebP or GIF only.

The link follows the key: if the file is replaced, it serves the new one, as long as the rules still allow it. If the class was raised or a rule became stricter so that the link would now live too long, it answers `401 token_invalid`.

### Intake uploads

Your server needs `objects:write` on the prefix:

```sh
curl -X POST "https://rumbufs.example.internal/v1/stores/files/upload-tokens" \
  -H "Authorization: Bearer $RUMBUFS_KEY" -H "Content-Type: application/json" \
  -d '{"prefix":"kyc/case-4711/","classification":"pii","max_bytes":10485760,"types":["image/*","application/pdf"],"bound_meta":"case-4711"}'
# {"token":"v4.local...","expires_at":"..."}
```

The page then sends the file, as the raw body or as a form:

```js
const r = await fetch(`https://rumbufs.example.internal/v1/u/${token}`, { method: "POST", body: file });
const receipt = await r.json(); // {object_id, sha256, size_bytes, classification}
```

- The file is always `private` and its key is always generated. The sender cannot choose a key, a visibility or a lower class, and the receipt does not show the key.
- The first 512 bytes must agree with the declared type, else `415 unsupported_media_type`.
- **Give each form its own prefix,** as above. The receipt does not name the key, and no route turns its `object_id` into one. Your server finds the file by listing `kyc/case-4711/`. The log line `object.created` carries the `object_id` and your `bound_meta`, for matching afterwards. Webhooks come in v0.4.
- A token can be used more than once until it expires. Give each form its own token, with a short life and a `max_bytes`.

### Presigned uploads

The client sends the file to the store and then tells RumbuFS. Until that last step the file is `private`, whatever was asked for, and nothing has checked it.

1. **Your server** calls `POST /v1/stores/{store}/presign/put` with `{"key":"media/clip.mp4","content_type":"video/mp4","size":73400320,"visibility":"public"}` and gets `url`, `headers`, `upload_token` and `expires_at`. The key must be new, else `409 object_exists`. Asking for `public` needs the `access:write` scope, unless a rule makes the prefix public.
2. **The client** sends the file with exactly those headers. They are signed, so a changed or missing one is refused by the store.
3. **The client** calls `POST /v1/u/{upload_token}/complete` and gets the object's `ObjectInfo`.

```js
const put = await fetch(p.url, { method: "PUT", headers: p.headers, body: file });
if (!put.ok) throw new Error(`upload: ${put.status}`);
const done = await fetch(`https://rumbufs.example.internal/v1/u/${p.upload_token}/complete`, { method: "POST" });
```

All three steps must finish before `expires_at`. `complete` checks the size and the type, and only then makes a public file public. A file that fails is deleted (`413`, `415`, or `422` for another size). `complete` can be called again after a lost answer. If the file at the key is no longer the one that was sent, because someone replaced it or changed its content type, the answer is `422` and nothing is touched.

**On garage** this kind of upload is off, because the same URL would take a second upload. Use the steps [in parts](#in-parts) below; a small file is one part. The [deployment notes](deployment.md#presigned-urls) say how to allow it anyway.

**What a token holder can do until it expires:**

- **Publish again.** Each `complete` applies the visibility that was asked for. If you set a finished public file back to `private`, the holder can make it public again. Delete the file to prevent that.
- **Send the file again, only where a store sets `allow_reusable_upload_urls`.** The same URL replaces whatever is at the key by then, also after `complete` and also a newer version of your own. The new file is `private` and unchecked until the next `complete`. Give out short lifetimes, and do not reuse the key until the URL has expired. aws, r2 and seaweedfs refuse a second upload with `412` while the file is there.

An upload that never reaches `complete` stays in the bucket as a private file, and nobody is told. RumbuFS does not remove it. Set `size` when you know it, so that a cut-off file is noticed.

#### In parts

For a file over 5 GiB, a connection that breaks, or a store on garage:

1. `POST /v1/stores/{store}/multipart` with `key` and `size` returns `upload_token` and `part_size`.
2. `POST /v1/u/{token}/parts` with `{"part_numbers":[1,2,3]}` returns a URL for each part, at most 1,000 per call. Part 1 is the first `part_size` bytes, and so on; only the last part is shorter.
3. `PUT` each part to its URL and keep the `ETag` response header. Parts can run at the same time, and a failed one can be sent again.
4. `POST /v1/u/{token}/complete` with `{"parts":[{"part_number":1,"etag":"..."}]}`, naming every part once.

`DELETE /v1/u/{token}` gives up and removes the parts. An upload that is simply dropped is removed by the [sweeper](deployment.md#orphaned-multipart-uploads) after 48 hours. A file is at most 5 TiB, and one that will be public at most 5 GiB (`501 requires_index`).

The lifetime is short for a large file: an upload with no class counts as `pii` until it is finished, so it has 15 minutes. State `"classification":"none"` or `"internal"` where that is true, with a `ttl_seconds` of up to 24 hours.

### Presigned downloads

`POST /v1/stores/{store}/presign/get` with `{"key":"media/clip.mp4"}` returns a URL that reads the file from the store. It is issued for class `none` only (`409 presign_not_allowed` otherwise), because RumbuFS does not see the request and cannot audit it.

**It cannot be taken back.** Unlike a signed link, it keeps working until it expires, up to 24 hours, also after the file is replaced or its class is raised. Only deleting the file stops it. Use a signed link for a key that may ever hold something private.

### What the client sees when it fails

| Answer | Meaning | What to do |
| --- | --- | --- |
| `401 token_expired` | The link or token is too old | Ask your server for a new one |
| `401 token_revoked` | Its signing key was removed | Same |
| `401 token_invalid` | Damaged, or no longer allowed by the file's class or the rules | Same; if it repeats, look at the rules |
| `409 copy_conflict` | The file kept changing while `complete` ran | Call `complete` again |
| `409 write_conflict` from `complete` | Another file was at the key for a moment. Nothing was stored, and the upload is still open | Call `complete` again |
| `409 visibility_above_ceiling`, `sensitive_cannot_be_public` or `public_pii_needs_opaque_key` from `complete` | The rules no longer allow it to be public | The file is stored and stays `private` |
| `400 invalid_request` from `complete` | The list of parts is not right. The upload is still open | Send the full list |
| `413`, `415`, `422` | Too large, of a wrong type, or not what was declared | Start again with a new token. After a `422` to a repeated `complete`, look at the file first: it may be finished and changed since |
| `408 client_timeout` | The request body did not arrive in time | Repeat the request |
| `429` with `Retry-After` | Over the rate limit | Wait and repeat |

### Audit

`url.mint` and `token.mint` record who created a link or a token. `url.redeem` records a download through a link, `intake.upload` a file that arrived, and `object.write` a finished presigned upload. The traffic between the client and the store is not in RumbuFS's log.

**Who allowed this upload?** Both mint lines carry a `token_id`. Every use of that link or token has the same value as its `actor.id`. So take the `actor.id` of the upload or download, find the mint line with that `token_id`, and its `actor` is the API key.
