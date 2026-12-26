# ADR 0013: Streaming uploads and the memory budget

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** proxied part size capped at 16 MiB (design call); seaweedfs figures separated; error codes named (R29); overview section 7 updated to match.
- **Amended 2026-12-12 (R79):** the memory bound now covers kernel socket buffers. The Phase 1 CI gate showed that cgroup v2 charges them to the container, and Linux autotuning had grown them to several MiB per connection. RumbuFS now sets SO_RCVBUF and SO_SNDBUF to 256 KiB on every client and backend connection.
- **Amended 2026-12-12 (Phase 2, C7, C28; R78 closed):** GET gets a 60 s write-idle deadline (section 4); an upload holding a part buffer never waits for a second (section 3).
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 1 gate: 1 GiB under 128 MiB) · [Architecture overview](../architecture/overview.md) (section 7) · [ADR 0005](0005-implementation-language.md) · [ADR 0011](0011-overwrite-and-copy.md) · [ADR 0012](0012-tokens-and-key-ring.md) · [ADR 0017](0017-state-rule-and-errors.md) · [S5](../spikes/S5-streaming-memory.md)

## Context

A proxied upload can arrive chunked with no length. The Phase 1 gate is 1 GiB proxied under a 128 MiB container limit. Overview section 7 proposed 8 MiB parts, a process-wide part-buffer budget, and a 128 MiB default budget sized on the SDK's default concurrency of 5 (40 MiB per upload).

## Decision

### 1. Unknown-length uploads use our own multipart (S5 M3)

- **Chosen:** own multipart code: 8 MiB parts, at most 2 parts in flight per upload, one process-wide weighted semaphore for part buffers, each part a seekable in-memory slice signed with a SHA-256 payload hash.
- **Rejected, with evidence:**
  - `PutObject` with an unseekable body (M1) and with a `ContentLength` from a header (M2) fail over HTTP on garage and seaweedfs: `request stream is not seekable` (S5 M1, M2).
  - Unsigned payload with a trailing checksum (M1b) is refused over HTTP by the SDK (S5 M1b local) and over TLS by aws (411 `MissingContentLength`) and r2 (400 `Trailer section exceeds maximum size`) (S5 real-provider findings). TLS would not make it usable. M2 over TLS was not tried.
  - The SDK `transfermanager` (M4) passes one 1 GiB upload (59 to 67 MiB) but is OOM-killed on 4x256 MiB at 128 MiB (S5 M4 4x256MiB, garage and seaweedfs). It has no budget shared across uploads.
- **An upload that ends inside the first buffer** may use one `PutObject` instead of a one-part multipart (design call; not spiked, a Phase 1 test).
- **Broken bodies:** any read error other than `io.EOF`, including `io.ErrUnexpectedEOF`, aborts the multipart upload, returns an error and never completes. The first M3 loop treated `ErrUnexpectedEOF` as a short final part, which would have stored a truncated object; the fixed loop left no object and no upload behind on both local targets (S5 M3-abort). Not run on aws or r2.
- **Abort uses a fresh `context.Background()` with a deadline** (design call, 30 s), not the request context, which is already cancelled when the client drops. S5 used a fresh context with no deadline. If the abort fails, the orphan sweeper removes the upload ([ADR 0017](0017-state-rule-and-errors.md), state rule). **Amended 2026-12-12:** the sweeper is not in alpha.2; use a bucket lifecycle rule that aborts incomplete multipart uploads (see [deployment notes](../deployment.md), "Orphaned multipart uploads").

### 2. Part size

- **Unknown length: 8 MiB**, so the limit is 10,000 parts x 8 MiB, about 78 GiB. Above that, the upload is aborted with `413 payload_too_large` ([ADR 0017](0017-state-rule-and-errors.md)) and the caller must send `Content-Length` or use presigned multipart.
- **Known length: scale** the part size to `ceil(size / 10,000)` rounded up to a whole MiB, never below 8 MiB, and never above **16 MiB** for proxied uploads (design call, fix round 1), which gives about 156 GiB. Larger objects must use presigned multipart. The cap exists because a part weight larger than the budget could never be acquired, and because with 2 parts in flight a 32 MiB part size would let one known-length upload take the whole 64 MiB budget (2 x 32 MiB) and starve every other upload. At 16 MiB one upload holds at most 32 MiB, so two uploads still fit at once. This was chosen over stating the single-upload case as acceptable.
- The 10,000-part limit and the part-size bounds are S3 facts taken from provider documentation, not measured in S5; S5 measured only 8 MiB parts (up to 128 per upload). Other providers' limits are untested.

### 3. Memory budget: 64 MiB, not 128 MiB (the plan proposed 128 MiB)

- **What was measured (S5):** with a **64 MiB** semaphore inside a **128 MiB** container with `GOMEMLIMIT=100MiB`, peak container memory was 40 and 32 MiB for one 1 GiB upload (garage, seaweedfs), 36 and 40 MiB on aws and r2 (S5 M3 1x1GiB and real-provider table), 92 and 85 MiB for 4x256 MiB, and 94 and 90 MiB for 16x64 MiB. The budget bounds part buffers only; the rest of the peak at 4 and 16 uploads (about 28 to 30 MiB on garage, 21 to 26 MiB on seaweedfs) is the client process (8.5 to 12 MiB, included in the cgroup number), the Go runtime, and HTTP and SDK buffers (S5 findings).
- **Why 128 MiB does not fit:** a 128 MiB budget inside a 128 MiB container leaves nothing for the rest. The overview's 40 MiB per upload came from the SDK's default concurrency of 5; RumbuFS's own code holds at most 2 x 8 MiB = 16 MiB per unknown-length upload (at most 2 x 16 MiB = 32 MiB for a known-length one, section 2), so a 64 MiB budget lets 4 uploads run both parts at once (2 at the largest known-length part size) and more share it by waiting.
- **Defaults (design call):**
  - budget **64 MiB**, a process-wide semaphore;
  - at most **16 concurrent part-uploading requests** (the highest load measured, S5 recommendation); beyond that, `503`;
  - container memory at least **budget + 64 MiB** (128 MiB at the default), `GOMEMLIMIT` about 80% of the container limit;
  - the budget is set per deployment, and a larger container should get a larger budget.
- **Headroom is thin.** At 16 uploads the peak was 94 MiB of 128. On seaweedfs the 16-upload run had 20% GC CPU, so `GOMEMLIMIT` was probably holding the heap down (S5 per-run table). The measured per-extra-upload cost (0.2 to 0.4 MiB) is likely flattered by that, and **the "about 32 uploads" and "2 MiB per extra upload" figures in S5 are unmeasured extrapolations**. Do not publish them as capacity. Operators with heavy concurrent writes should raise the container limit.
- **When the budget is exhausted:** the request waits at most 1 second (design call), then `503 budget_exhausted` with `Retry-After: 1`. The same response applies above the concurrency cap. Memory never grows to absorb load.
- **Acquire late (design call):** the proxy reads the first bytes of each part into a small peek buffer and takes the semaphore weight only when data is arriving, so an idle connection holds nothing. Acquire honours the request context (S5 fix round).
- **No hold-and-wait (Amended 2026-12-12, Phase 2, C28):** an upload that holds a part buffer never waits for a second one. The second in-flight part is a non-blocking try (`TryAcquire`). Without a free second buffer, the upload sends one part at a time. This amends the "at most 2 parts in flight" rule of section 1: two is a ceiling, not a promise, so a saturated budget cannot deadlock uploads that each hold one buffer and wait for another.

### 4. Slow clients (not measured in S5)

S5 ran no slow-client case. As built in M3, a client that trickles bytes holds an 8 MiB buffer for as long as the part takes to fill; eight such clients hold the whole 64 MiB. Required for Phase 1:

- a **per-part read deadline** via `http.ResponseController.SetReadDeadline` before each part read; default 60 seconds per part (design call; about 1.1 Mbit/s for 8 MiB), configurable;
- on timeout: abort the multipart upload (section 1) and answer `408 client_timeout` ([ADR 0017](0017-state-rule-and-errors.md));
- a Phase 1 test with trickling clients, and one for a client that cancels while waiting on the semaphore (also untested in S5).

**Slow readers on GET (R78, closed 2026-12-12, Phase 2, C7).** Phase 1 left GET without a write deadline, and the deployment notes told operators to set idle and send timeouts on the proxy. alpha.2 closes this: GET has no total deadline, but each write to the client must finish within a **60 s write-idle deadline** (`RUMBUFS_SERVER__TIMEOUTS__WRITE_IDLE`), renewed after every write. A client that stops reading is cut off. A failed write to the client counts as client gone (499; [ADR 0016](0016-audit-record.md)). **Amended 2026-12-12:** a classified read is still audited when the client drops part-way, because bytes had left the proxy; a read of class none is audited only on a mid-stream store failure. Uploads keep the per-part read deadline above.

### 5. Form uploads

- Streamed with `multipart.Reader`, never `ParseMultipartForm`. **Form fields must come before the file part**; a field after the file returns `400 form_field_after_file` ([ADR 0017](0017-state-rule-and-errors.md)), so metadata is known before the first byte of the file is read.
- **One file per request in v0.1**; a second file part returns `400 multiple_files` ([ADR 0017](0017-state-rule-and-errors.md)).
- Non-file fields are capped in total size (64 KiB, design call); over the cap is `413 payload_too_large`.
- The file part goes through the same path as section 1 and counts against the same budget. Form parsing itself was not spiked.

### 6. CI

- **CI keeps the HTTP-only Garage and SeaweedFS backends.** M3 needs neither TLS nor a trailing checksum, so no coverage of the chosen path is lost (S5 real-provider findings, CI over HTTP).
- Compat cases S5-MP-1GiB, 4x256, 16x64, abort and the guard S5-HTTP-unseekable run on every PR; the guard stops anyone replacing M3 with M1.
- A 1 GiB real-provider run is a scheduled or manual job: it took 11 to 46 minutes from the test machine (S5 real-provider findings). Concurrency and abort were not run on a real provider.

## Consequences

- **Positive:** the 1 GiB gate is met with 60 MiB or more of headroom for one upload; one budget bounds buffers across all uploads; CI needs no TLS.
- **Negative:** a lower default budget than the plan proposed, so heavy concurrent writers wait or get 503 sooner; more code to own than the SDK's transfer manager; two backend calls per ranged public GET is a separate cost (ADR 0011).
- **Overview section 7, items 3 and 4,** described the 128 MiB proposal, the SDK default concurrency and the transfer-manager option. They were updated to match this record in fix round 1.

## Alternatives considered

- **SDK `transfermanager`:** fails the 4-upload gate and has no shared budget.
- **Require `Content-Length` on raw PUT and cap form uploads:** the plan's fallback, not triggered (S5 conclusion).
- **128 MiB budget:** does not fit a 128 MiB container.
