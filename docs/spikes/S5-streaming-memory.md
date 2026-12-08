# S5: bounded memory for unknown-length (chunked) uploads

## Question

A proxied upload can arrive with a chunked request body of unknown length. Can Rumbu stream it to S3 within a fixed memory budget? The Phase 1 gate is a 1 GiB proxied upload under a 128 MiB container limit. Five cases were measured: M1 (PutObject, non-seekable body, no `ContentLength`), M1b (M1 plus unsigned payload with a trailing checksum), M2 (PutObject, `ContentLength` taken from a header), M3 (hand-rolled multipart) and M4 (`feature/s3/transfermanager`).

## Setup

- Date: 2026-12-08. Code: `spikes/s5memory/main.go`, `spikes/s5memory/Dockerfile` (+ `Dockerfile.dockerignore`). Throwaway, no unit tests.
- Tools: Go 1.27.4, `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, `feature/s3/transfermanager` v0.6.3 (latest at the time of the run; the root module's SDK versions are unchanged), `golang.org/x/sync` v0.25.0 (semaphore).
- Image: build stage `golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34`, runtime `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5`, `CGO_ENABLED=0`. The image was removed after the run.
- Backends: local Garage v2.6.0 and SeaweedFS 4.56 (compose project `rumbu-backends`, HTTP only). The spike container joined the compose network and used the service names. aws, r2, b2 and gcs were not run.
- Two limits are separate: the **container limit** is 128 MiB (`--memory=128m`) and the **part-buffer budget** is 64 MiB (the semaphore; overview section 7 proposes 128 MiB as the production container limit). Every container: `docker run --memory=128m --memory-swap=128m -e GOMEMLIMIT=100MiB`, one **fresh container per case, target and load** (so `/sys/fs/cgroup/memory.peak` starts at zero). `RequestChecksumCalculation: WhenRequired` on the S3 client and in transfermanager. Path-style addressing.
- Proxy and client: inside the container, `s5memory` is the tiny proxy (an `http.Server` on loopback) and it starts itself as a **separate client process** that sends the chunked PUT bodies (`ContentLength = -1`, hidden reader type so net/http cannot learn a length; `X-Upload-Length` header carries the size for M2). The client is **not negligible but small**: its max RSS was 8.5 to 10.1 MiB in every run, and it is inside the cgroup peak (so the cgroup numbers include roughly 9 to 10 MiB that is not the proxy). The proxy's own `ru_maxrss` is in the raw files too. The client does not set `GOMEMLIMIT`.
- Bodies: ChaCha8 PRNG readers with fixed seeds, never held in memory and never written to disk. The client hashes what it sends (MD5, SHA-256) as it streams.
- Load: one 1 GiB body, then four concurrent 256 MiB bodies (two separate containers). Fix round 1 added **M3-sixteen** (16 concurrent 64 MiB bodies, same limits) and **M3-abort** (one chunked body whose client breaks the connection after 20 MiB, by returning a read error so net/http closes the socket without the final chunk).
- M3: 8 MiB part buffers, one `semaphore.Weighted` of 64 MiB shared by all uploads, at most two parts in flight per upload, `UploadPart` with a `bytes.Reader` over the buffer, abort on error. M4: `PartSizeBytes` 8 MiB, `Concurrency` 2, `Body` a plain reader.
- M1b: M1 plus `ChecksumAlgorithm: CRC32` and `v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware`, over HTTP. TLS was not stood up on the backends, so the TLS path was **not tested**.
- Integrity (every successful upload): after the cgroup peak is read, HeadObject size must equal the bytes sent, a single-part ETag must equal the MD5 sent, and the stored object is streamed back and its SHA-256 must equal the SHA-256 sent. A truncated or altered object would be a FAIL; none occurred. All objects and multipart uploads under the run prefix were deleted afterwards.
- M3 read loop (fix round 1): it fills each buffer with its own `readFill`, not `io.ReadFull`. `io.EOF` means the body ended cleanly (a short last part is valid); `io.ErrUnexpectedEOF` or any other error from the request body means it broke, and then M3 stops reading, calls `AbortMultipartUpload` and answers 502, never `CompleteMultipartUpload`. `Acquire` uses `r.Context()` and the S3 calls use it too, so a cancelled request stops waiting; the abort call uses a fresh context. Raw output: `docs/spikes/S5-raw/<case>-<target>-<load>.txt`, one JSON object per run followed by a line with the container exit code and the OOM flag. `*-diag-256m.txt` are two extra diagnostic runs of M4 4x256MiB with `--memory=256m`.

## Results

Cell encoding: `ok <peak MiB> / <wall s> / <n>p` = every upload succeeded and passed the integrity check; the peak is the container's `memory.peak` (includes the 8 to 12 MiB client process and the Go binary), the wall time is the whole upload phase, and `<n>p` is the part count per upload (from the ETag `-N` suffix; 128 = 1 GiB in 8 MiB parts, 32 = 256 MiB, 8 = 64 MiB). `ERR-a` = the proxy answered 502 with `operation error S3: PutObject, failed to compute payload hash: failed to seek body to start, request stream is not seekable`. `ERR-b` = 502 with `operation error S3: PutObject, compute input header checksum failed, unseekable stream is not supported without TLS and trailing checksum`. The raw files show no object listing for ERR cells, only the 502; wall times of failed cases are not meaningful. `OOM` = the container was OOM-killed at the 128 MiB limit (exit 137, no output). `ok ... / aborted` (M3-abort only) = the proxy answered 502, HeadObject found no object, and ListMultipartUploads under the run prefix was empty (all three checked before cleanup). "not run" cells are for providers without credentials or an account yet.

| Case | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- |
| M1 1x1GiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M1 4x256MiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M1b 1x1GiB | ERR-b | ERR-b | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M1b 4x256MiB | ERR-b | ERR-b | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M2 1x1GiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M2 4x256MiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M3 1x1GiB | ok 40 MiB / 2.8 s / 128p | ok 32 MiB / 3.6 s / 128p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M3 4x256MiB | ok 92 MiB / 1.4 s / 32p | ok 85 MiB / 1.4 s / 32p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M3-sixteen 16x64MiB | ok 94 MiB / 1.5 s / 8p | ok 90 MiB / 2.0 s / 8p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M3-abort (drop at 20 MiB) | ok 23 MiB / 0.06 s / aborted | ok 23 MiB / 0.08 s / aborted | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M4 1x1GiB | ok 67 MiB / 2.7 s / 128p | ok 59 MiB / 4.1 s / 128p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M4 4x256MiB | OOM | OOM | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |

Per-run detail for the M3 and M4 runs (all from the raw files; GC CPU fraction is `runtime.MemStats.GCCPUFraction`, the proxy-side proxy for GC thrash):

| Run | peak cgroup MiB | proxy max RSS MiB | client max RSS MiB | wall s | GCs | GC CPU fraction | parts per upload |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M3-abort-garage-abort | 22.7 | 27.6 | 8.5 | 0.06 | 2 | 0.0030 | aborted (no object) |
| M3-abort-seaweedfs-abort | 22.6 | 27.6 | 8.5 | 0.08 | 2 | 0.0039 | aborted (no object) |
| M3-garage-four | 91.9 | 94.5 | 10.1 | 1.38 | 4 | 0.0040 | 32 x4 |
| M3-garage-single | 40.0 | 43.3 | 8.7 | 2.76 | 3 | 0.0007 | 128 x1 |
| M3-seaweedfs-four | 84.7 | 88.6 | 9.6 | 1.39 | 3 | 0.0575 | 32 x4 |
| M3-seaweedfs-single | 31.6 | 36.7 | 8.6 | 3.60 | 2 | 0.0034 | 128 x1 |
| M3-sixteen-garage-sixteen | 93.7 | 94.8 | 11.9 | 1.52 | 5 | 0.0042 | 8 x16 |
| M3-sixteen-seaweedfs-sixteen | 89.6 | 90.8 | 12.2 | 2.03 | 4 | 0.2018 | 8 x16 |
| M4-garage-four-diag-256m | 170.7 | 173.6 | 9.8 | 1.41 | 200 | 0.1150 | 32 x4 |
| M4-garage-four | OOM-killed, no output | | | | | | |
| M4-garage-single | 66.8 | 70.6 | 9.0 | 2.68 | 5 | 0.0009 | 128 x1 |
| M4-seaweedfs-four-diag-256m | 170.2 | 173.4 | 9.5 | 1.53 | 138 | 0.1105 | 32 x4 |
| M4-seaweedfs-four | OOM-killed, no output | | | | | | |
| M4-seaweedfs-single | 59.5 | 62.7 | 9.1 | 4.07 | 5 | 0.0004 | 128 x1 |

M3-abort detail (both targets, identical): the proxy log reads `... 502 request body broke after 2 parts: unexpected EOF (parts started 2)` (two full 8 MiB parts uploaded, the third, 4 MiB, was cut by the drop), the client saw a transport error, `HeadObject: not found`, and `ListMultipartUploads under prefix: 0 in progress`. In the first version of the loop (`io.ReadFull`) the `io.ErrUnexpectedEOF` of a broken body was treated as a short final part, which would have completed a truncated object; the fixed loop was the only one run and recorded.

Findings:

- **Unseekable streams fail over HTTP on both backends.** M1 and M2 fail with `failed to compute payload hash: failed to seek body to start, request stream is not seekable`. This is the SigV4 payload hash needing to seek the body; setting `ContentLength` (M2) does not help. The error text expected from the brief ("unseekable stream is not supported without TLS and trailing checksum") appears only in M1b, where the SDK refuses to use the trailing checksum over plain HTTP. So unsigned payload with a trailing checksum needs TLS; over HTTP it is not available. TLS path not tested.
- **M3 stays under the 128 MiB container limit on both targets at every load**: 40 / 32 MiB for 1 GiB, 92 / 85 MiB for four concurrent 256 MiB bodies, 94 / 90 MiB for sixteen concurrent 64 MiB bodies, all with `GOMEMLIMIT=100MiB`. The 64 MiB semaphore caps part buffers; the rest of the peak (about 28 to 30 MiB at four and sixteen uploads, garage; 21 to 26 MiB seaweedfs) is the client process, Go runtime, HTTP and SDK buffers.
- **Per-upload overhead, measured, with a caveat.** Going from 4 to 16 concurrent uploads (the semaphore is saturated at both) raised the peak by only 2 MiB (garage) and 5 MiB (seaweedfs), about 0.2 to 0.4 MiB per extra upload, with the client's own RSS rising 10 to 12 MiB. This is lower than the 2 to 3 MiB per upload a reviewer estimated, but the run is close to `GOMEMLIMIT`: the seaweedfs sixteen run had GC CPU fraction 0.20 (garage 0.004), so the soft limit was probably holding the heap down at the cost of CPU, and the true unconstrained overhead per upload could be higher. Peak RSS here is therefore a **lower bound on demand and an upper bound only because of GOMEMLIMIT**. More than 16 concurrent uploads were not tested.
- **M4 passes the single 1 GiB gate (67 / 60 MiB) but is OOM-killed on the four-body load at 128 MiB.** The diagnostic run at 256 MiB (still `GOMEMLIMIT=100MiB`) peaked at about 170 MiB, so that figure is measured under a memory limit that was already being exceeded and is a lower bound; the Go GC ran 200 and 138 times (about 11% of CPU). transfermanager has no shared budget across uploads. M3 did not thrash on garage (GC CPU 0.4% or less); on seaweedfs the four-body and sixteen-body runs show 5.8% and 20% GC CPU, so the 100 MiB soft limit was biting there (wall time was still 1.4 s and 2.0 s) and wall time for 4x256 MiB is about half of the 1 GiB run.
- **Stalled clients (not tested).** M3 reads into a buffer after acquiring the semaphore weight, so a client that trickles bytes holds an 8 MiB buffer (and one in-flight slot) for as long as the part takes to fill; eight such clients would hold the whole 64 MiB budget and every other upload would wait. `Acquire` honours `r.Context()` now, so a waiting request is released when its client goes away, but a connected, slow client is not limited. No slow-client case was run.
- All successful runs (M3 at 1 GiB, four-body and sixteen-body loads on both targets, M4 at 1 GiB on both targets, and the two M4 diagnostic runs) passed the size, ETag and SHA-256 checks. For M3 the proxy's own part count matched the ETag `-N` suffix.
- Not covered: more than 16 concurrent uploads, TLS, real providers (aws, r2, b2, gcs), a slow-client case, and client cancellation while the proxy is waiting on `Acquire`.

## Conclusion (for Task 14)

- **Chosen path: own multipart (M3).** It is the only path that works over plain HTTP and the only one that stayed under 128 MiB on the 4x256 MiB load. Do not use M1 or M2 (HTTP fails), M1b (needs TLS), or M4 (fails the 128 MiB gate at four concurrent uploads, though it passes the single 1 GiB gate).
- **Part size: 8 MiB**, at most 2 parts in flight per upload. 1 GiB is 128 parts, far below the 10,000-part limit; the largest object this size supports is about 78 GiB, so Task 14 must grow the part size for larger declared sizes (not measured here).
- **Default budget: 64 MiB part-buffer budget** (one process-wide semaphore) inside a **128 MiB container limit** with `GOMEMLIMIT=100MiB`. Measured peak 92 MiB at four and 94 MiB at sixteen concurrent uploads, so 128 MiB holds with 34 MiB headroom at 16. The budget bounds buffers, not total memory: additional uploads wait on the semaphore but still cost non-buffer overhead.
- **Concurrency recommendation:** cap concurrent part-uploading requests at 16 for a 128 MiB container (measured), and plan roughly 2 MiB of non-buffer overhead per extra concurrent upload beyond that (the measured 0.2 to 0.4 MiB is probably flattered by `GOMEMLIMIT`). Above about 32 concurrent uploads, raise the container limit (or lower the budget) rather than relying on the semaphore.
- **Broken bodies:** M3 must treat any non-`io.EOF` read error as a failure, abort the multipart upload, return an error status and never complete (verified with M3-abort on both targets: no object, no leftover upload).
- **Slow clients, for Task 14:** the production design needs a per-part read deadline (for example `http.ResponseController.SetReadDeadline` before each part read) or a minimum-rate check, so a trickling client cannot pin 8 MiB of the budget indefinitely; also acquire part buffers as late as possible.
- **CI over HTTP:** M3 needs neither TLS nor a trailing checksum, because each part is a seekable in-memory slice and is signed with a SHA-256 payload hash. CI can keep the HTTP-only Garage and SeaweedFS backends. The unsigned-payload-with-trailing-checksum route is not available over HTTP (M1b) and was not tried over TLS.
- The plan's fallback (require `Content-Length` on raw PUT and cap form uploads) is not triggered.

## Compat-test cases

| ID | Steps | Expected |
| --- | --- | --- |
| S5-MP-1GiB | Chunked PUT of a 1 GiB PRNG body through the proxy using the M3 path, container `--memory=128m`, `GOMEMLIMIT=100MiB`, 8 MiB parts, 64 MiB semaphore | 200; stored size 1073741824; SHA-256 matches; 128 parts; container `memory.peak` under 128 MiB |
| S5-MP-4x256 | Four concurrent chunked PUTs of 256 MiB each, same limits | All 200; sizes and SHA-256 match; 32 parts each; `memory.peak` under 128 MiB (measured 85 to 92 MiB) |
| S5-MP-16x64 | Sixteen concurrent chunked PUTs of 64 MiB each, same limits | All 200; sizes and SHA-256 match; 8 parts each; `memory.peak` under 128 MiB (measured 90 to 94 MiB) |
| S5-MP-abort | Chunked PUT whose client drops the connection after about 20 MiB | Proxy answers 5xx (never 200); HeadObject of the key is 404; ListMultipartUploads under the prefix is empty |
| S5-HTTP-unseekable | PutObject with a non-seekable body over HTTP (M1) | Fails with `failed to seek body to start, request stream is not seekable` (guards against anyone replacing M3 with M1) |
| S5-cleanup | After each case, list the run prefix and in-progress multipart uploads | Nothing left |
