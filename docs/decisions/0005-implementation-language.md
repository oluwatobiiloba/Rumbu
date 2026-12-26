# ADR 0005: Implementation language is Go, not Rust

- **Status:** Accepted, 2026-12-07.
- **Related:** [Delivery plan](../delivery-plan.md) · [Architecture overview](../architecture/overview.md) (sections 7 and 8 answer the reasons Rust was considered)

## Context

The source spec says "Build it in Go". The approved delivery plan's technology choices (chi, koanf, `modernc.org/sqlite`, goose, tusd) all assume Go.

Before any code exists, the owner asked whether Rust would be better, for two reasons:
1. **Performance and memory**: no garbage collector, a smaller memory floor.
2. **Safety and security**: a stronger story for a service that holds PII.

Two facts weigh heavily:
- RumbuFS is built by **one person, full-time, over about 50 weeks**.
- The builder is **new to both languages**.

## What RumbuFS's workload is

The language matters only where the service spends its effort.
- **Network-bound.** Every request waits on an object store: tens of milliseconds to S3 or R2, more on a cold connection. Proxying copies bytes from one socket to another through a fixed buffer. RumbuFS does almost no CPU work per byte: no transcoding, no image processing (delegated to imgproxy), no encryption (deferred by [ADR 0002](0002-envelope-encryption-and-key-management.md)).
- **Memory is set by design, not by the language.** Memory use is buffer size × concurrent streams, plus multipart part buffers. A careless design in either language buffers whole bodies. A careful design in either language stays flat (overview, section 7).
- **The serious risks are logic bugs.** The v0.1 security blockers are: a private object served publicly, forged visibility on a presigned PUT, PII in logs, download XSS, SSRF. No language rules these out. Types, tests, fuzzing and exit gates do.

## Comparison

Figures marked *est.* are judgement, not measurements. The Phase 1 benchmark replaces them with numbers for Go.

| Dimension | Go | Rust | Weight for RumbuFS |
| --- | --- | --- | --- |
| Idle memory | *est.* 20–40 MB RSS with the AWS SDK loaded | *est.* 5–15 MB | Low: the gate is 128 MiB under a 1 GiB proxy |
| Memory per stream | One pooled 32 KiB copy buffer; part buffers under a global budget | Same design, same numbers | None: set by design |
| Latency | GC pauses typically well under 1 ms (*est.*), small against 20–100 ms backend round trips | No GC | Low; the benchmark watches p99 |
| Throughput | Network-bound | Network-bound | None |
| Memory safety | Safe (no `unsafe`, `CGO_ENABLED=0`) | Safe (no `unsafe`) | Equal |
| Data races | Found at test time by `-race` on every CI run | Ruled out at compile time | Rust ahead; Go's gap narrowed by keeping shared state small (overview, section 8) |
| Fail-closed states | Integer enums whose zero value is the safe one; the `exhaustive` linter checks every switch over them | The compiler forces every enum case to be handled | Rust somewhat ahead |
| Logic bugs (the main risk) | Not prevented | Not prevented | Equal |
| Resumable uploads (v0.5) | [tusd](https://github.com/tus/tusd) embeds as a library; mature, the reference tus server | [fileloft](https://docs.rs/crate/fileloft-core/0.3.0) v0.3 or [tus-protocol](https://docs.rs/tus-protocol); young | High: the spec says embed, never reimplement |
| S3 access | [AWS SDK for Go v2](https://github.com/aws/aws-sdk-go-v2) | [AWS SDK for Rust](https://github.com/awslabs/aws-sdk-rust) | Equal |
| Storage abstraction | Own `Backend` interface (the plan already chose this) | [Apache OpenDAL](https://opendal.apache.org/), pre-1.0, breaking changes between releases ([v0.56](https://newreleases.io/project/github/apache/opendal/release/v0.56.0)); hides S3 details RumbuFS needs (signed metadata headers, copy-with-replace, conditional copy) | Low: RumbuFS would use the SDK directly either way |
| Static builds | [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite) is pure Go, so `CGO_ENABLED=0` holds | SQLite through a bundled C build needs a C toolchain per target | Medium: the multi-arch distroless image |
| Azure (v0.6) | `azblob`, mature | Azure's Rust SDK is younger; check when v0.6 starts | Medium |
| Image size | *est.* 20–30 MB (spec's figure) | *est.* 10–20 MB | Low: the gate is 30 MB or less |
| Learning curve, new to both | Small language; productive in weeks | Ownership, lifetimes and async streaming (`Body`, `Stream`, pinning) are the hardest parts of the language, and proxy streaming lives there | **High** |
| Schedule (solo, ~50 weeks) | As planned | *est.* +3 to +5 months while learning | **High**: the open-source launch is the goal |
| Peers and contributors | Gotenberg, tusd, rclone and SeaweedFS are all Go | Smaller pool for this kind of tool | Medium |

## Decision

**Go.** Rust's real advantages, a lower memory floor and compile-time race and enum checks, matter little for a network-bound proxy. They cost the most where RumbuFS is most exposed: one builder, new to both languages, a 50-week plan, and a tus dependency that only Go has in mature form.

Both motivations are met by design instead:
- **Performance and memory:** streaming only, pooled buffers, a global part-buffer budget, `GOMEMLIMIT`, and a CI benchmark (overview, section 7).
- **Safety:** fail-closed enums, self-redacting keys, the `exhaustive` linter, no `unsafe` or cgo, `-race` everywhere, fuzzing, `govulncheck` (overview, section 8).

## Revisit if

- the Phase 1 gate (1 GiB proxied under a 128 MiB limit, image of 30 MB or less) fails after tuning;
- the CI benchmark shows p99 overhead that profiling traces to the garbage collector;
- a CPU-bound feature (in-process image work, service-side encryption, compression beyond streaming zip) enters scope. Even then, the first option is a separate Rust worker, not a rewrite;
- a group of contributors who would only work in Rust appears.

## Consequences

- The delivery plan's technology choices stand unchanged.
- The overview's performance and safety sections are commitments, checked by exit gates, not advice.
- The Phase 1 implementation plan adds a CI benchmark next to the existing memory gate. It records peak RSS, throughput and p99 overhead against direct S3, so the estimates here become measurements.
