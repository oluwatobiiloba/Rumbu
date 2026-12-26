# Phase 5: Hardening and release (`0.1.0-rc.1`, then `v0.1.0`) Implementation Plan

> **For agentic workers:** implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a stranger can run Rumbu from the public docs alone, and the release is one that later versions can keep compatible with. This phase adds few features. It adds proof, a frozen contract, a signed release and the docs.

**Exit gate** ([delivery plan](../../delivery-plan.md), Phase 5 row; every point must pass in GitHub Actions):
1. Every spec operation is exercised and no route lacks a spec entry.
2. The fuzzers are clean for 14 nights, counted from `rc.1` (R221).
3. A canary secret never reaches a log or an error body.
4. A fresh machine reaches a first upload in five minutes from the docs alone.

**Owner rulings, approved with the phase plan on 2026-12-24:** R216 (v0.1 ships without B2), R217 (public at `rc.1`, moved forward by R231; commit addresses stay), R218 (U11, U12 and U14 accepted for v0.1), R219 (API-key rate limits stay the proxy's job), R220 (the problem `type` is permanent), R221 (14 new fuzz nights), R222 (mdBook on GitHub Pages).

## Context

Phase 4 is complete on branch `phase-4` (PR #27) and not merged. No GitHub Actions job runs before January 2027. Branch `phase-5` starts from `phase-4`, so this work does not wait. After PR #27 is merged, `phase-5` is rebased onto `main` only if the merge changed the commits.

Order of releases: `v0.1.0-rc.1`, which contains Phase 4 (R233), then `v0.1.0` at least 14 nights later.

## Global Constraints

Everything in the earlier plans' Global Constraints still holds. Additions:

- **No new behaviour without a reason from the gate.** A change to a handler, a header or a code in this phase is a bug fix with a test, or it waits.
- **From Task 2 the contract is frozen.** A change to a golden file needs an owner ruling and a line in the upgrade note.
- **Each task ends with the full local check:** race tests on all packages, lint, vet with no tag and with `compat`, `gate`, `bench` and `browser`, `govulncheck`, `scripts/check-pinned.sh`, and deliberate breaks of the new code.
- **Local container runs do not prove the memory limit.** OrbStack boots with `cgroup.memory=nokmem,nosocket` (R79). The 128 MiB gate counts only when it passes on GitHub's runners.
- **Process:** signed commits on `phase-5`; a push only with the owner's approval; the owner pushes a change under `.github/workflows/`; real credentials are never printed. The stop after each task was dropped by the owner on 2026-12-24.

## Task 1: Records and branch

- [x] Branch `phase-5` from `phase-4`.
- [x] Rulings R216 to R222, the amended rows in the delivery plan, ADRs 0001, 0006 and 0017, and the threat model (U2, U11, U12, U14).
- [x] Triage of "Carried to Phase 5" in [rulings.md](../../decisions/rulings.md) against the code.

## Task 2: Freeze the contract

**Files:** `internal/httpapi/{routes,contract}_test.go`, golden files under each package's `testdata/`, `internal/frozen`, `test/specdiff`, ADRs 0014, 0015 and 0017.

- [x] **Operation coverage.** `checkContract` records the operation and status of every response it checks. After an unfiltered run the package fails if any of the 27 operations has no 2xx, 3xx or documented success. `TestRoutesMatchSpec` already covers the other direction.
- [x] **Golden files**, one test per package, for everything that becomes permanent: problem codes with status and title; config names from `internal/config/fields.go`; `rumbu-*` metadata names and values; token claim names; audit events, fields and outcomes; metric names; CLI commands and exit codes. The failure message says that a change is breaking and needs a ruling.
- [x] **Breaking-change check** of `api/openapi.yaml` against the last release tag with oasdiff, pinned by version. Try its OpenAPI 3.1 support first, with a removed field, a new required field and a removed code; if it misses one, say so and choose another tool. It reports only until `rc.1` and fails from then on.
- [x] **Open ADR questions.** Each gets an answer and a ruling: an `ordered_listing` flag for r2 (ADR 0014 question 2); an `allow_insecure_endpoint` setting per store (ADR 0015 question 1); `EncodingType=url` (R151), which needs a compat run on all four stores and moves to Task 7 if the code is ready before the credentials. Answered in R224 and R226; `EncodingType=url` waits for AWS and R2 (R225).

## Task 3: Close the security blockers

**Files:** `docs/security/threat-model.md`, `cmd/rumbu/serve_test.go`, `internal/httpapi`, `internal/transfer`, `internal/listing`, `cmd/rumbu/probe.go`.

- [x] **Blocker table.** Each v0.1 security blocker of the delivery plan gets a row with the tests that prove it. A row without a test gets one.
- [x] **Canary secrets, end to end.** One running server where every secret has its own marker: API key, store access key and secret, signing keys, cursor key, log key, upload and download tokens, presigned signatures. Drive all 27 operations, a failing store and the startup failures. No marker may appear in stdout, stderr, `/metrics`, a header or a body, except where the API returns that secret on purpose.
- [x] **Outbound addresses.** A recording transport proves that every backend call of the same run goes to the configured host, with hostile keys, `Host`, `X-Forwarded-Host` and copy sources.
- [x] **Carried correctness items**, each with a test that fails first:
  - a panic in a `DeleteMany` worker stops the process; recover it as an internal error for that key;
  - a client reset while a JSON body is read answers 400; record it as 499;
  - a download that the backend breaks off is audited but not logged; log it at ERROR;
  - a listing whose next cursor would pass 4,096 bytes answers 500; give it a documented answer;
  - a continuation token of Rumbu's own that the provider rejects mid-walk answers `cursor_invalid`; it is a backend failure, 503;
  - `createObject` uses the first of several `prefix` values silently; refuse it;
  - `bytes=-0` with a stale `If-Range`: check it on both routes, and fix it if it is a 416;
  - `rumbu probe` can report a difference on a store that normalises headers;
  - a batch delete during an outage writes one error line per key; write one per request with a count.
- [x] **Carried tests:** an HTTP-level sorted page, check-order interleavings, copy and move route timeouts, the real 5 GiB copy limit, per-key internal errors, and the `PatchHeaders` HEAD comparison.

## Task 4: Fuzzing

**Files:** `.github/workflows/nightly.yml`, `Makefile`, `internal/listing`.

- [x] A matrix job per fuzzer with `fail-fast: false`: `FuzzParse`, `FuzzParseRange`, `FuzzResolve`, `FuzzVerify`, `FuzzOverlap`, and a new `FuzzDecodeCursor`.
- [x] A test that fails when a `Fuzz` function in the repository is missing from the nightly matrix.
- [x] `make fuzz-short` runs all of them.
- [x] Run each for 10 minutes locally once, in parallel.

## Task 5: Release pipeline

**Files:** `.github/workflows/release.yml`, `.goreleaser.yaml`, `scripts/{check-pinned,image-check}.sh`, `docs/verify-a-release.md`.

- [x] Order: build and push the image, check it, then create the GitHub release. A failed image check leaves no release.
- [x] An SBOM for each archive and for the image; build provenance for both, as GitHub attestations; a step that verifies them with `gh attestation verify` and fails the release.
- [x] `check-pinned.sh` asks for `@sha256:` and 64 hex characters in compose files and Dockerfiles, with a test of a short digest.
- [x] Attestations need a public repository on GitHub's Free, Pro and Team plans, so everything up to signing is tried with a snapshot, and `rc.1` is the first real run.

## Task 6: Docs for a stranger

**Files:** `README.md`, `docs/`, `book.toml`, a generator for the config reference.

- [x] **Trial first:** build the existing docs with mdBook and count broken links, including those that leave `docs/`. If they cannot be kept working both on GitHub and on the site, stop and ask the owner (R222).
- [x] `README.md`: what it is, a first upload, what it does not do, links. No comparison that was not measured.
- [x] Config reference generated from `internal/config/fields.go`, with a test that fails when it is stale. API reference built from the spec with the `@redocly/cli` version CI already pins.
- [x] Access model ("controls, not compliance") and the compliance skeleton: what exists today, said plainly.
- [x] Guides for Garage, SeaweedFS, AWS and R2, each with the smallest permission set that passes `rumbu probe` (U9). One paragraph for B2 and GCS: not tested, features off by default (R216).
- [x] The deployment guide states U2, U3, U5, U6, U7, U8, U11, U12 and U14 in one place.
- [x] The site leaves rulings, handovers, spikes and plans out of its navigation.

## Task 7: Provider proof

- [x] The full suite on Garage, SeaweedFS, AWS and R2 at the release commit; the matrix is published from it. Done for `rc.1` on 2026-12-26 at `54eda6e`; only docs changed between it and the tag. The one failure is `LC-MUT` on R2, the known deviation. The 6 GiB case ran on 2026-12-25 at `eae6efe` and passes on AWS and R2. A code change before `v0.1.0` needs another run.
- [x] `LC-URLENC` on AWS and R2: form decoding is exact on all four stores.
- [x] The owner decides on `EncodingType=url` (R225): adopted, for files and for open uploads (R235).
- [x] The key grammar refuses U+FFFE and U+FFFF (R236, owner), before it becomes permanent. All four stores ran with it at the release commit.
- [ ] `rumbufs probe` and `/ready` under the smallest permission set on AWS and R2 (U9). The suite does it as `MIN-PERM` once `SPIKE_{AWS,R2}_MIN_{ACCESS_KEY,SECRET_KEY}` are set; Garage and SeaweedFS pass.
- [ ] CP6 on a versioned AWS bucket (U8). Without it the guide says "unsupported".
- [x] `run.sh` exits non-zero after a signal, and a filtered run no longer overwrites a full report.
- Needs the owner and real credentials.

## Task 8: Stranger test

- [x] A script starts from a clean Linux machine with only Docker and `curl`, follows `README.md` word for word and fails after five minutes. It runs in CI in place of a marker-based copy of the steps.
- [ ] One person who has never seen RumbuFS follows the docs. Every place they stop is a docs bug.

## Task 9: Public, and `rc.1`

- [x] gitleaks over the full history, and a scan of everything else that becomes visible: the internal docs, the logs of every past Actions run and the files they uploaded, and the text of the pull requests and releases. Clean on 2026-12-25, and again on 2026-12-26 (175 commits, 122 runs, 87 files, 27 pull requests, 3 releases). Neither the AWS nor the R2 keys are anywhere in it. Only what comes after needs another look.
- [x] The owner settles the name: RumbuFS stays (R237, ADR 0006).
- [x] The owner works through the steps below and tags `v0.1.0-rc.1`. Tagged and released on 2026-12-26.
- [ ] From the public release, on a machine that never built RumbuFS: [verify a binary and the image](../../verify-a-release.md), then `PUBLISHED=1 bash test/readme/run.sh`. Passed on 2026-12-26 from downloaded files and a freshly pulled image (first upload in 12 seconds, a changed file is refused), but on the machine that also builds RumbuFS. The person of Task 8 closes this one.
- [x] CI on the tag failed in the memory comparison by chance (+16.1% of 15%); the same commit passed on `main`. The check now measures more containers before it fails (R238).

### Going public, in this order

The repository becomes public first, and `rc.1` follows (R231, R233). The order matters: signing and the docs site work only in a public repository, and the README pulls the image without a login.

1. **Ready (done 2026-12-26):** the name is settled (R237), the storage tests on AWS and R2 are done and their results committed, and the two scans at the top of this task are clean.
2. **Make the repository public (done 2026-12-26):** Settings, General, Danger Zone. The logs of all past Actions runs become visible with it. Until step 7 visitors see `main` without a README, so go on the same day.
3. **Private vulnerability reporting (done):** Settings, Security. `SECURITY.md` sends people there, so turn it on at once.
4. **Actions, General (done):** approval for the workflows of every outside contributor.
5. **A rule for `main` (done):** pull request required, no force push, no deletion, and these checks: `lint`, `test`, `vuln`, `browser`, `spec`, `spikes`, `image`, `gate`, `compat`, `quickstart`, `docs`, `release-check`, `pinned`, `secrets`.
6. **A rule for tags `v*` (done, as two rules):** only the owner creates them, and nobody moves or deletes them. Release signatures name the tag.
7. **Phases 4 and 5 (done, pull request 28):** open one pull request from `phase-5` to `main`. It contains `phase-4`, so pull request 27 is merged with it. When its checks are green, merge it with a merge commit, as before. `README.md` and `docs/quickstart.md` name `0.1.0-rc.1`, which exists after step 10, and can be pulled after step 11.
8. **Pages (done):** source "GitHub Actions". `docs.yml` publishes by itself once the release has succeeded. It runs from `main`, which the `github-pages` environment allows by default.
9. **Tag (done 2026-12-26):** `git tag -s v0.1.0-rc.1 -m v0.1.0-rc.1`, then `git push origin v0.1.0-rc.1`.
10. **Watch the `release` workflow (done, it passed on the first try).** It is the first real run of the signing. If it fails before "Tag the image", nothing with a version name was published: fix it on `main` and use the next number, `rc.2`.
11. **The image (done, it can be pulled without a login):** this release creates the package `rumbufs`. Look at its settings and make it public if it is not. GitHub says that a public package cannot be made private again. The package `rumbu` with the alpha images stays private.

## Task 10: Soak and release

- [ ] 14 clean nights of every fuzzer from the `rc.1` commit; the first is 2026-12-27. A fix to code that a fuzzer covers starts its count again.
- [ ] Whole-branch review, one fix wave. Done early for `phase-4...phase-5` on 2026-12-25 (five findings, all fixed), so that a fix does not restart the nights. Before `v0.1.0`, review only what came after.
- [ ] `docs/upgrade/0.1.0.md`, the delivery plan's status, and the owner's tag `v0.1.0`.

## Not in this phase

`audit-public`, redirect mode, the index, webhooks, a limiter for the API-key routes, SDKs, Helm, a main launch.
