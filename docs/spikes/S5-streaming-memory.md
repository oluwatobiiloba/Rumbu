# S5: bounded memory for unknown-length (chunked) uploads

## Question

A proxied upload can arrive with a chunked request body of unknown length. Can Rumbu stream it to S3 within a fixed memory budget? The Phase 1 gate is a 1 GiB proxied upload under a 128 MiB container limit. Five cases were measured: M1 (PutObject, non-seekable body, no `ContentLength`), M1b (M1 plus unsigned payload with a trailing checksum), M2 (PutObject, `ContentLength` taken from a header), M3 (hand-rolled multipart) and M4 (`feature/s3/transfermanager`).

## Setup

- Date: 2026-12-08. Code: `spikes/s5memory/main.go`, `spikes/s5memory/Dockerfile` (+ `Dockerfile.dockerignore`). Throwaway, no unit tests.
- Tools: Go 1.27.4, `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, `feature/s3/transfermanager` v0.6.3 (latest at the time of the run; the root module's SDK versions are unchanged), `golang.org/x/sync` v0.25.0 (semaphore).
- Image: build stage `golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34`, runtime `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5`, `CGO_ENABLED=0`. The image was removed after the run.
- Backends: local Garage v2.6.0 and SeaweedFS 4.56 (compose project `rumbu-backends`, HTTP only). The spike container joined the compose network and used the service names. aws, r2, b2 and gcs were not run.
- Every container: `docker run --memory=128m --memory-swap=128m -e GOMEMLIMIT=100MiB`, one **fresh container per case, target and load** (so `/sys/fs/cgroup/memory.peak` starts at zero). `RequestChecksumCalculation: WhenRequired` on the S3 client and in transfermanager. Path-style addressing.
- Proxy and client: inside the container, `s5memory` is the tiny proxy (an `http.Server` on loopback) and it starts itself as a **separate client process** that sends the chunked PUT bodies (`ContentLength = -1`, hidden reader type so net/http cannot learn a length; `X-Upload-Length` header carries the size for M2). The client is **not negligible but small**: its max RSS was 8.5 to 10.1 MiB in every run, and it is inside the cgroup peak (so the cgroup numbers include roughly 9 to 10 MiB that is not the proxy). The proxy's own `ru_maxrss` is in the raw files too. The client does not set `GOMEMLIMIT`.
- Bodies: ChaCha8 PRNG readers with fixed seeds, never held in memory and never written to disk. The client hashes what it sends (MD5, SHA-256) as it streams.
- Load: one 1 GiB body, then four concurrent 256 MiB bodies (two separate containers).
- M3: 8 MiB part buffers, one `semaphore.Weighted` of 64 MiB shared by all uploads, at most two parts in flight per upload, `UploadPart` with a `bytes.Reader` over the buffer, abort on error. M4: `PartSizeBytes` 8 MiB, `Concurrency` 2, `Body` a plain reader.
- M1b: M1 plus `ChecksumAlgorithm: CRC32` and `v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware`, over HTTP. TLS was not stood up on the backends, so the TLS path was **not tested**.
- Integrity (every successful upload): after the cgroup peak is read, HeadObject size must equal the bytes sent, a single-part ETag must equal the MD5 sent, and the stored object is streamed back and its SHA-256 must equal the SHA-256 sent. A truncated or altered object would be a FAIL; none occurred. All objects and multipart uploads under the run prefix were deleted afterwards.
- Raw output: `docs/spikes/S5-raw/<case>-<target>-<load>.txt`, one JSON object per run followed by a line with the container exit code and the OOM flag. `*-diag-256m.txt` are two extra diagnostic runs of M4 4x256MiB with `--memory=256m`.

## Results

Cell encoding: `ok <peak MiB> / <wall s> / <n>p` = every upload succeeded and passed the integrity check; the peak is the container's `memory.peak` (includes the ~9 to 10 MiB client process and the Go binary), the wall time is the whole upload phase, and `<n>p` is the part count per upload (from the ETag `-N` suffix; 128 = 1 GiB in 8 MiB parts, 32 = 256 MiB). `ERR-a` = the proxy answered 502 with `operation error S3: PutObject, failed to compute payload hash: failed to seek body to start, request stream is not seekable`. `ERR-b` = 502 with `operation error S3: PutObject, compute input header checksum failed, unseekable stream is not supported without TLS and trailing checksum`. The raw files show no object listing for ERR cells, only the 502; wall times of failed cases are not meaningful. `OOM` = the container was OOM-killed at the 128 MiB limit (exit 137, no output). "not run" cells are for providers without credentials or an account yet.

| Case | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- |
| M1 1x1GiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M1 4x256MiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M1b 1x1GiB | ERR-b | ERR-b | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M1b 4x256MiB | ERR-b | ERR-b | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M2 1x1GiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M2 4x256MiB | ERR-a | ERR-a | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M3 1x1GiB | ok 40 MiB / 2.7 s / 128p | ok 31 MiB / 3.6 s / 128p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M3 4x256MiB | ok 89 MiB / 1.4 s / 32p | ok 85 MiB / 1.6 s / 32p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M4 1x1GiB | ok 61 MiB / 2.6 s / 128p | ok 59 MiB / 3.1 s / 128p | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |
| M4 4x256MiB | OOM | OOM | not run (credentials pending) | not run (credentials pending) | not run (no account yet) | not run (no account yet) |

Per-run detail for the cases that completed or were killed (all from the raw files; GC CPU fraction is `runtime.MemStats.GCCPUFraction`, the proxy-side proxy for GC thrash):

| Run | peak cgroup MiB | proxy max RSS MiB | client max RSS MiB | wall s | GCs | GC CPU fraction | parts per upload |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M3-garage-four | 88.7 | 91.5 | 10.1 | 1.37 | 5 | 0.0022 | [32, 32, 32, 32] |
| M3-garage-single | 39.9 | 44.4 | 8.6 | 2.73 | 3 | 0.0001 | [128] |
| M3-seaweedfs-four | 84.7 | 87.9 | 9.6 | 1.58 | 4 | 0.0023 | [32, 32, 32, 32] |
| M3-seaweedfs-single | 31.4 | 36.6 | 8.5 | 3.61 | 2 | 0.0090 | [128] |
| M4-garage-four-diag-256m | 169.6 | 173.5 | 9.4 | 1.53 | 229 | 0.0994 | [32, 32, 32, 32] |
| M4-garage-four | OOM-killed, no output | | | | | | |
| M4-garage-single | 61.1 | 62.8 | 8.9 | 2.59 | 5 | 0.0010 | [128] |
| M4-seaweedfs-four-diag-256m | 170.2 | 173.2 | 9.6 | 1.85 | 150 | 0.1114 | [32, 32, 32, 32] |
| M4-seaweedfs-four | OOM-killed, no output | | | | | | |
| M4-seaweedfs-single | 58.9 | 62.6 | 9.1 | 3.08 | 5 | 0.0005 | [128] |

Findings:

- **Unseekable streams fail over HTTP on both backends.** M1 and M2 fail with `failed to compute payload hash: failed to seek body to start, request stream is not seekable`. This is the SigV4 payload hash needing to seek the body; setting `ContentLength` (M2) does not help. The error text expected from the brief ("unseekable stream is not supported without TLS and trailing checksum") appears only in M1b, where the SDK refuses to use the trailing checksum over plain HTTP. So unsigned payload with a trailing checksum needs TLS; over HTTP it is not available. TLS path not tested.
- **M3 stays under 128 MiB on both targets at both loads**: 40 / 31 MiB for 1 GiB and 89 / 85 MiB for the four concurrent bodies, with `GOMEMLIMIT=100MiB`. The 64 MiB semaphore is a hard cap on part buffers: with four uploads each wanting up to three buffers (one being read, two in flight) the excess waits. Roughly 25 MiB of the four-body peak is not part buffers (client process, runtime, HTTP buffers).
- **M4 passes the single 1 GiB upload (61 / 59 MiB) but is OOM-killed on the four-body load at 128 MiB.** The diagnostic run with 256 MiB shows it needs about 170 MiB there, and because that exceeds `GOMEMLIMIT` the Go GC ran 229 and 150 times (about 10 to 11% of CPU), so under a 128 MiB limit it is both too big and GC-thrashing. transfermanager has no shared budget across uploads. M3 did not thrash: GC CPU fraction 0.2% or less in the four-body runs, and wall time for 4x256 MiB (1.4 to 1.6 s) is about half of the 1 GiB run (2.7 to 3.6 s).
- All 6 successful runs (M3 at both loads and M4 at 1 GiB, on both targets) and the 2 diagnostic runs passed the size, ETag and SHA-256 checks. For M3 the proxy's own part count matched the ETag `-N` suffix (128 and 32).
- Not covered: more than four concurrent uploads, TLS, real providers (aws, r2, b2, gcs), and request cancellation mid-upload (the abort path only ran on the error branch, which no case reached).

## Conclusion (for Task 14)

- **Chosen path: own multipart (M3).** It is the only path that works over plain HTTP and the only one that stayed under 128 MiB on the 4x256 MiB load. Do not use M1 or M2 (HTTP fails), M1b (needs TLS), or M4 (fails the 128 MiB gate at four concurrent uploads).
- **Part size: 8 MiB**, at most 2 parts in flight per upload. 1 GiB is 128 parts, far below the 10,000-part limit; the largest object this size supports is about 78 GiB, so Task 14 must grow the part size for larger declared sizes (not measured here).
- **Default budget: 64 MiB** of part buffers in one process-wide semaphore, inside a 128 MiB container with `GOMEMLIMIT=100MiB`. Measured peak 89 MiB at four concurrent uploads, so the 128 MiB proposal in overview section 7 holds with about 39 MiB headroom. The budget, not the number of requests, bounds memory: additional uploads wait on the semaphore.
- **CI over HTTP:** M3 needs neither TLS nor a trailing checksum, because each part is a seekable in-memory slice and is signed with a SHA-256 payload hash. CI can keep the HTTP-only Garage and SeaweedFS backends. The unsigned-payload-with-trailing-checksum route is not available over HTTP (M1b) and was not tried over TLS.
- The plan's fallback (require `Content-Length` on raw PUT and cap form uploads) is not triggered.

## Compat-test cases

| ID | Steps | Expected |
| --- | --- | --- |
| S5-MP-1GiB | Chunked PUT of a 1 GiB PRNG body through the proxy using the M3 path, container `--memory=128m`, `GOMEMLIMIT=100MiB`, 8 MiB parts, 64 MiB semaphore | 200; stored size 1073741824; SHA-256 matches; 128 parts; container `memory.peak` under 128 MiB |
| S5-MP-4x256 | Four concurrent chunked PUTs of 256 MiB each, same limits | All 200; sizes and SHA-256 match; 32 parts each; `memory.peak` under 128 MiB (measured 85 to 89 MiB) |
| S5-HTTP-unseekable | PutObject with a non-seekable body over HTTP (M1) | Fails with `failed to seek body to start, request stream is not seekable` (guards against anyone replacing M3 with M1) |
| S5-cleanup | After each case, list the run prefix and in-progress multipart uploads | Nothing left |
