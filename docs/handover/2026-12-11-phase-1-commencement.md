# Handover: starting Phase 1 (walking skeleton, `alpha.1`)

Written 2026-12-11 at the end of the Phase 0 session. Read this first, then the documents it links. Nothing in Phase 1 has started; it starts only on the owner's go-ahead.

## 1. Where things stand

- **Phase 0 is merged.** Merge commit `94ee081` on `main` (PR #1, from branch `phase-0`).
- **The design is recorded** in decision records 0001 and 0003–0017, all Accepted. 0002 is deferred until after v1.0.
- **Also in the repo:**
  - the v0.1 API contract;
  - threat model v1;
  - spike reports S1–S6.
- **One exit-gate line is unconfirmed: CI green on `main`.** The owner checks the Actions run for `94ee081`, including the new `spec` and `spikes` jobs. `gh` is not logged in on this machine, so Claude cannot see CI results.
- **Local state:** `main` is checked out and up to date, and `make test` passes. The `phase-0` branch still exists locally and on GitHub; it can be deleted.

## 2. What Phase 1 must deliver

From [the delivery plan](../delivery-plan.md), Phase 1 row.

**Scope:**
- one-store env config;
- backend interface, S3 driver and an in-memory fake;
- one fuzzed `Key` constructor;
- API keys with scopes and prefix limits;
- proxy PUT, GET (Range, conditional), HEAD and DELETE;
- problem responses;
- `/health`, `/ready`, `/version`, `/metrics`;
- JSON logs;
- graceful shutdown;
- the `healthcheck` subcommand;
- the release pipeline.

**Exit gate:**
- the quickstart `docker run` passes in CI against Garage;
- 1 GiB proxied under a 128 MiB container memory limit, with a part-buffer budget of 64 MiB per [ADR 0013](../decisions/0013-streaming.md);
- a multi-arch, non-root image of 30 MB or less.

**Contract operations in scope:** these come from [`api/openapi.yaml`](../../api/openapi.yaml) and its [operation table](../../api/README.md).
- `putObject`, `getObject`, `headObject`, `deleteObject`
- `getHealth`, `getReady`, `getVersion`, `getMetrics`

Every handler is validated against the contract. Phase 0 dropped `libopenapi-validator`; Phase 1 decides how handler responses are checked against the spec.

**Packages that start in `alpha.1`** (see [the overview](../architecture/overview.md) §3):
- `cmd/rumbu`
- `internal/key`
- `internal/config`
- `internal/backend` with `s3` and `memfake`
- `internal/auth` (API keys)
- `internal/transfer` (proxy streaming)
- `internal/httpapi`
- `internal/audit` and `internal/obs`

## 3. Records that bind Phase 1

| Record | What Phase 1 takes from it |
| --- | --- |
| [0005](../decisions/0005-implementation-language.md) | Go; `CGO_ENABLED=0`; no `unsafe`; race detector; fuzzing |
| [0007](../decisions/0007-url-shape.md) | Paths, encoded-slash policy, deployment requirements (no path-rewriting proxy) |
| [0008](../decisions/0008-key-grammar.md) | The one `Key` constructor: UTF-8, 1–1,024 bytes, NFC only and never normalised (R24), no `.` or `..` segments (R23), no control bytes, reserved store-root `.rumbu/` |
| [0009](../decisions/0009-metadata-format.md) | Metadata names and the fail-closed reader. Client metadata is never forwarded |
| [0011](../decisions/0011-overwrite-and-copy.md) | PUT resets visibility. Backend error bodies are never relayed |
| [0013](../decisions/0013-streaming.md) | Own multipart, 8 MiB parts, 16 MiB cap, 64 MiB global budget, `503 budget_exhausted`, 60 s per-part deadline, `408 client_timeout` |
| [0015](../decisions/0015-config-health-capabilities.md) | Store-name grammar, env mapping, strict config, dev mode, the three secrets, API key format `rmb_<id>_<secret>` stored as SHA-256, `/ready` with `degraded`, `server.allow_plain_http` startup warning (U10) |
| [0016](../decisions/0016-audit-record.md) | Audit record schema. `config.load` is audited from `alpha.1` |
| [0017](../decisions/0017-state-rule-and-errors.md) | Problem responses (RFC 9457), the 32-code catalogue, check order |

The [threat model](../security/threat-model.md) assigns these mitigations to `alpha.1`: B1-1, B1-2, B1-12, B1-17, B1-18, B3-1, B3-5, B3-6, B3-7, B3-8, B4-1, B4-3, B4-4, B4-6, B4-7, and U10. The Phase 1 plan must cover each of them with a test.

The section "Carried forward from Phase 0" in [rulings.md](../decisions/rulings.md) has five items marked Phase 1. Four are test-backend and harness hygiene; the fifth is checking the nginx wording when the deployment guide is written. Fold them into the Phase 1 plan.

## 4. How to start (process the owner has agreed)

1. **Wait for the owner's go-ahead.** Then read the delivery plan, this note and the records above.
2. **Write the detailed Phase 1 implementation plan** with the Superpowers writing-plans skill. Save it as `docs/superpowers/plans/<date>-phase-1-walking-skeleton.md`. The owner approves it before any code is written.
3. **Work on a branch named `phase-1`.** Execute with subagent-driven development:
   - Sonnet implementers and reviewers.
   - Implementers stage only; the controller commits.
   - One task review per task, and fix rounds by resuming the implementer.
   - A final review of the whole branch, then a PR that the owner merges.

## 5. Standing rules from the owner

- **Usage budget:** stay under 50% of the weekly limit. Use Sonnet for subagents. Put usage checkpoints in the plan where work stops and the owner checks `/usage`.
- **Commits:** `git commit -s` (DCO sign-off as the owner), signed by the owner's signing agent. If the signer refuses ("failed to write commit object"), never bypass signing. Ask the owner to approve, then retry.
- **Pushing:** push only the phase branch. `main` changes only through a PR the owner merges.
- **Credentials:**
  - Provider credentials (AWS, R2) live only in `spikes/.env.spikes`, which is git-ignored.
  - Never ask for them in chat, never print or `cat` them, and never let output show access keys, secrets or presigned signatures.
- **Containers:** containers run on OrbStack. Never modify `~/.docker`; use a throwaway `DOCKER_CONFIG` in the session scratchpad.
- **Design changes:** decisions in the records are settled. Changing one needs the owner. Record new decisions in the relevant record, and add any ruling to `docs/decisions/rulings.md`.

## 6. Owner to-dos

- Confirm that CI on `main` (`94ee081`) is green, including `spec` and `spikes`.
- Run and record the name checks in [ADR 0006](../decisions/0006-project-name.md): registries, domain, npm, PyPI and trademarks.
- Get a B2 account before `alpha.3`: the Phase 3 exit gate runs on AWS, R2 and B2. Run spikes S1–S4 on B2 and GCS before either is listed as supported (R40).
- Optional:
  - run `gh auth login`, so Claude can open PRs and read CI;
  - delete the `phase-0` branch;
  - enable private vulnerability reporting when the repo goes public.
