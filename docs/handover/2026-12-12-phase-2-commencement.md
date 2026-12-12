# Handover: starting Phase 2 (object operations, `alpha.2`)

Written 2026-12-12 at the end of the Phase 1 session. Read this first, then the documents it links. Phase 2 has not started. It starts only when the owner says so.

## 1. Where things stand

- **Phase 1 is merged.**
  - PR #7 from branch `phase-1` (merge commit `d003f18`) carries the walking skeleton.
  - PR #8 from branch `phase-1-ci-fixes` (merge commit `78a02a3`) fixed the two CI failures that showed up after the merge. **CI on `main` is green.**
  - The plan that was executed is [`docs/superpowers/plans/2026-12-11-phase-1-walking-skeleton.md`](../superpowers/plans/2026-12-11-phase-1-walking-skeleton.md).
- **The release is tagged but not confirmed.** The owner pushed the signed tag `v0.1.0-alpha.1` on `78a02a3`, which started the `release` workflow. Still unconfirmed:
  - **Environment.** The `release` environment needs the owner as a required reviewer and only `v*` tags allowed. If it did not exist when the tag was pushed, GitHub created it with no protection, and the run went ahead without approval.
  - **Run result.** The run publishes the binaries and `ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.1`, then runs `scripts/image-check.sh` against the pushed image. That remote mode has never run against a real registry, so check it.
  - **Image check.** `docker run --rm ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.1 version` should print `0.1.0-alpha.1`.
  - **Visibility.** The GHCR package is private until the owner makes it public. The repository is private, so the GitHub release and its binaries are private too.
- **Decisions.** All decisions so far are in [rulings.md](../decisions/rulings.md), R1 to R79 and N1 to N6:
  - R43–R59 are the Phase 1 plan's calls C1–C17.
  - R60–R79 were made during execution. R68 added a key-limit note to ADR 0008, and R79 an amendment line to ADR 0013.
- **Evidence.** The threat model's §11 maps every alpha.1 mitigation to its test.
- **Local state.**
  - `main` is checked out and matches `origin/main`.
  - The branches `phase-1` and `phase-1-ci-fixes` still exist locally and on GitHub; both can be deleted.
  - The Phase 1 working ledger (`.superpowers/sdd/…`) was deleted after the merge. Git history and `rulings.md` are the record.
- **This note is uncommitted on `main`.** Commit it on the `phase-2` branch as part of the first task.

## 2. What Phase 2 must deliver

From [the delivery plan](../delivery-plan.md), Phase 2 row.

**Scope:**
- YAML multi-store config;
- provider presets and capability flags, with `501 capability_not_supported`;
- checksum defaults;
- list with delimiter, cursor and folder-level sort;
- same-store copy and move;
- batch delete by keys;
- metadata PATCH;
- form upload;
- per-route timeouts and body limits.

**Exit gate:**
- the compat suite is green on both CI backends (Garage and SeaweedFS);
- the first weekly real-provider run is recorded.

The compat JSON report and published matrix start in alpha.2 (R58, plan call C16).

**Contract operations to implement.** Their target is `0.1.0-alpha.2` in `notYetImplemented` in `internal/httpapi/routes_test.go`. Move each one out of that list when it is registered.
- `listObjects`
- `copyObject`
- `moveObject`
- `batchDeleteObjects`
- `patchObjectMetadata`

**Open question for the plan: form upload.**
- In the contract, form upload is `createObject` (`POST /v1/stores/{store}/objects?prefix=`), and that operation also mints generated keys.
- In Phase 1, `createObject` was moved to `alpha.3` to match delivery-plan decision 12: opaque generated keys arrive in alpha.3.
- The delivery plan still lists form upload under Phase 2.
- The Phase 2 plan must settle this with the owner. One way is a client-keyed form upload in alpha.2 with generated keys in alpha.3. The other is all of `createObject` in alpha.3.

**Threat-model mitigations assigned to `alpha.2`.** Each needs a test in the plan.

| ID | Mitigation |
| --- | --- |
| B1-6 | The list cursor's MAC, under `RUMBU_CURSOR_KEY` |
| B1-10 / SP18 | Copy and move need `objects:read` on the source (the class rules are alpha.3) |
| B1-13 | Fan-out limits: 1,000 keys per batch delete, 64 KiB of form fields, one file per form |
| B3-7 | The list part: per-route timeouts and the repeat-token guard on list walks |
| B4-8 | Presets as declared truth, plus `501 capability_not_supported` |
| SP13 / SP14 | r2 cursor loops and incomplete listings |
| B1-18 | The list-cursor part |

## 3. Records that bind Phase 2

Read each in full. This table only says where to look.

| Record | What Phase 2 takes from it |
| --- | --- |
| [0014](../decisions/0014-listing.md) | Listing: the order Rumbu promises, the cursor (§2), provider calls, sorted mode and folders (§3), and reserved and invalid keys omitted with a metric (§4, R31) |
| [0015](../decisions/0015-config-health-capabilities.md) | Store names and env layout (§1, extended to YAML), strict unknown keys (§2), and capabilities (§6) |
| [0011](../decisions/0011-overwrite-and-copy.md) | Copy and move semantics, and copy-to-self |
| [0009](../decisions/0009-metadata-format.md) | Metadata names and the fail-closed reader, which metadata PATCH must keep |
| [0012](../decisions/0012-tokens-and-key-ring.md) | The key ring behind the cursor MAC |
| [0013](../decisions/0013-streaming.md) | Streaming, checksums and the memory budget, including R79's 256 KiB socket buffers |
| [0007](../decisions/0007-url-shape.md), [0008](../decisions/0008-key-grammar.md) | Query parameters, the prefix form and key limits. Garage and SeaweedFS have lower limits than the grammar (R68), and the compat matrix should record them |
| [0016](../decisions/0016-audit-record.md), [0017](../decisions/0017-state-rule-and-errors.md) | Audit events for the new operations; the problem catalogue and check order |
| [Architecture overview](../architecture/overview.md) | §2 (`internal/backend` gains capability flags and presets; `internal/httpapi` gains per-route timeouts and body limits), §6 (per-store config: preset, bucket, limits) and §7 (backend connections, checksums under S5) |

**Carried items for Phase 2** ("Carried forward from Phase 0" in `rulings.md`):
- An authenticated `not_found` may reveal that a store exists to a scoped caller. Decide this with store scoping in `auth`, which is needed once there are several stores.
- Add a HEAD-and-resend case for `Expires` (string versus time) in copy-to-self.

**Deferred from the Phase 1 final review.** These are recorded here because the working ledger is gone.

- **For alpha.2:**
  - **GET write deadline (R78).** Ship it with per-route timeouts; the deployment notes tell operators to rely on proxy timeouts until then.
  - **Backend throttling.** A 429 or `SlowDown` from the backend maps to `500`; it should be `503` with `Retry-After`.
  - **Overwrite race.** HEAD-then-PUT is not atomic, so concurrent writers can lower an explicit class (last writer wins). Revisit this when conditional writes arrive.
  - **Response headers.**
    - A stale `If-Range` combined with an unsatisfiable Range answers 416; it should answer a full 200.
    - A 304 omits `Last-Modified`.
    - A 416 lacks `Content-Range: bytes */N`.
  - **Status and audit outcomes.**
    - A client that drops mid-PUT is logged and counted as `400 invalid_request` instead of the client-gone 499.
    - A GET copy failure is audited as `backend_unavailable`.
    - The audit outcome for 408 and 413 should be settled.
  - **Post-write HEAD failure.** When the HEAD after a successful PUT or complete fails, the client gets 503 even though the object is stored, and a pointless abort is counted.
  - **Backend connections.**
    - The S3 transport sets no `MaxConnsPerHost`, so connections to a backend are unbounded under load.
    - The driver never calls `CloseIdleConnections` on shutdown.
  - **Read deadlines.** `SetReadDeadline` errors are ignored; log the first one.
  - **Budget hold-and-wait.** At saturation, each upload can hold one part while waiting for a second, so after 1 s several can fail with 503 at once. One fix is to reserve the first parts before `CreateMultipart`.
  - **API key prefixes.** `PREFIXES` are byte prefixes (documented). Consider requiring a trailing `/` in config.
- **For Phase 5 (release hardening):**
  - **Release ordering.** The GitHub release is created before the image is pushed.
  - **Pinning.** `check-pinned.sh` accepts any `@sha256:` in compose files instead of requiring 64 hex characters.
  - **Nightly fuzzing.** `FuzzParseRange` is skipped when `FuzzParse` fails.
  - **Memory.** Look at the RSS taken by the part-buffer pool.
- **Test polish:** `TestS5Abort` calls `t.Fatalf` from its poller goroutine. A list error there hangs the test until its 120 s limit instead of failing fast.

## 4. How to start (process the owner has agreed)

1. **Wait for the owner's go-ahead.** Then read the delivery plan, this note and the records above.
2. **Write the detailed Phase 2 implementation plan** with the Superpowers writing-plans skill. Save it as `docs/superpowers/plans/<date>-phase-2-object-operations.md`. Settle the form-upload question in it. The owner approves the plan before any code.
3. **Work on a branch named `phase-2`.** Execute with subagent-driven development, as in Phase 1:
   - Sonnet implementers and reviewers.
   - Implementers stage only; the controller commits.
   - One task review per task, with fix rounds resuming the implementer.
   - Usage checkpoints between parts.
   - A final whole-branch review, one fix wave, then a PR the owner merges.

**Phase 1 lessons:**
- **OrbStack hides kernel memory.** It boots with `cgroup.memory=nokmem,nosocket`, so a local container run does not count kernel or socket memory. A local memory gate cannot prove the 128 MiB limit; CI on GitHub's Ubuntu runners is the authority (R79).
- **Check free disk space before running the gate.** The gate writes about 3 GiB to Garage. The Mac's disk was nearly full (about 2 GiB free) at the end of Phase 1. When Garage runs out of space it drops off the network, and Rumbu then logs `dns lookup failed`.
- **The Mac's network times out talking to some hosts.**
  - Docker Hub's registry API (`buildx imagetools`) and `vuln.go.dev` gave TLS timeouts.
  - Image pulls through the OrbStack daemon worked.
  - To get an image digest, run `curl` against the registry from inside a container.
- **Tools live in the session scratchpad.** Phase 1 used goreleaser v2.20.6 and gitleaks 8.30.1 there, so they are gone. Reinstall with `GOBIN=<scratchpad> go install …`.
- **The final review mattered.** It caught operability gaps the per-task reviews could not see: unlogged backend failures, an unusable budget value, and worker panics. Put operator-facing logging and config validation in the plan from the start.

## 5. Standing rules from the owner

- **Usage budget:** stay under 50% of the weekly limit. Use Sonnet for subagents. Put usage checkpoints in the plan where work stops and the owner checks `/usage`.
- **Commits:** `git commit -s` (DCO sign-off as the owner), signed by the owner's SSH signing agent.
  - **If the signer refuses** ("agent refused operation", "failed to write commit object"), never bypass signing. Ask the owner, then retry.
  - **Batch signing.** The owner may ask to sign everything at the end. Then commit with `git -c commit.gpgsign=false commit -s` and never push those commits. Before pushing, re-sign with `git rebase -f -S <last signed commit>`.
  - **Verifying signatures.** `git log --show-signature` errors because no allowed-signers file is set. Instead, write `<email> <public key from user.signingkey>` to a scratch file and run `git -c gpg.ssh.allowedSignersFile=<file> verify-commit <sha>`.
- **Git network access:** every fetch, push and `ls-remote` goes through the SmartSort Pro credential helper. It refuses until the owner approves each request. On a refusal, ask the owner, then retry. Never switch to another way of authenticating.
- **Pushing:** push only the phase branch. `main` changes only through a PR the owner merges. `gh` is not logged in, so give the owner the compare URL and a PR body file. The repository is private, so CI results cannot be read without `gh`.
- **Credentials:**
  - Provider credentials (AWS, R2) live only in `spikes/.env.spikes`, which is git-ignored.
  - Never ask for them in chat, never print or `cat` them, and never let output show access keys, secrets or presigned signatures.
  - `test/backends/.env.backends` is sourced, never displayed.
- **Containers:** containers run on OrbStack. Never modify `~/.docker`; use a throwaway `DOCKER_CONFIG` in the session scratchpad. Use `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock`.
- **Pinning:** every new GitHub Action is pinned to a 40-hex SHA found with `git ls-remote`, and every image is pinned by `@sha256:`.
- **Design changes:** decisions in the records are settled. Changing one needs the owner. Record new decisions in the relevant record, and add any ruling to `docs/decisions/rulings.md`.

## 6. Owner to-dos

- Finish the `alpha.1` release:
  - approve and check the `release` run;
  - confirm the image check against GHCR;
  - decide whether the package is public.
- Free disk space on the Mac before the next local gate run. `docker builder prune` reclaims about 10 GB.
- Set up the real-provider credentials for the weekly run that the Phase 2 exit gate needs (AWS and R2 in `spikes/.env.spikes`).
- Still open from Phase 0:
  - run and record the name checks in [ADR 0006](../decisions/0006-project-name.md);
  - get a B2 account before `alpha.3` (R40).
- Optional:
  - run `gh auth login`, so Claude can read CI and open PRs;
  - delete the `phase-1` and `phase-1-ci-fixes` branches;
  - enable private vulnerability reporting when the repo goes public.
