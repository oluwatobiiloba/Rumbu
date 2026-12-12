# Handover: starting Phase 3 (access, privacy and PII defaults, `alpha.3`)

Written 2026-12-12 at the end of the Phase 2 session. Read this first, then the documents it links. Phase 3 has not started. It starts only when the owner says so.

## 1. Where things stand

- **Phase 2 is merged.**
  - PR #9 from branch `phase-2` (merge commit `432e276`) carries object operations: YAML and multi-store config, presets and capability flags, `rumbu probe`, listing with signed cursors, copy, move, batch delete, metadata PATCH, `createObject`, per-route timeouts and the alpha.1 deferred fixes.
  - The `gate` job on `main` then failed its memory comparison with alpha.1 (+17.1%). The cause was the check, not the server: it took the median of a figure that only grows within one container, and garbage-collector timing moves that figure by up to 25 MB. PR #10 from `fix/gate-rss-peak` (merge commit `6f392be`) compares the peak over the runs instead (R156). Real growth against alpha.1 is about −3% to +6%.
  - The plan that was executed is [`docs/superpowers/plans/2026-12-12-phase-2-object-operations.md`](../superpowers/plans/2026-12-12-phase-2-object-operations.md).
- **The release is tagged.** The owner pushed the signed tag `v0.1.0-alpha.2` on `6f392be`, which starts the `release` workflow. The release run finished, and the GHCR package is public (made public 2026-12-12; it cannot be made private again). An anonymous `docker run --rm ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.2 version` prints `rumbu 0.1.0-alpha.2`.
- **Decisions.** All decisions so far are in [rulings.md](../decisions/rulings.md), R1 to R156 and N1 to N6:
  - R80–R83 are owner rulings from planning.
  - R84–R117 are the Phase 2 plan's calls C1–C34.
  - R118–R155 were made during execution and the final review.
  - R156 is the gate fix.
  - The section "Carried to Phase 5" lists what the Phase 2 final review left open.
- **Evidence.**
  - The threat model's §12 maps every alpha.2 mitigation to its test.
  - [`docs/compat/matrix.md`](../compat/matrix.md) and `docs/compat/history/` hold the compat results, including the first weekly real-provider run (AWS and R2, 2026-12-12).
- **Local state.**
  - `main` is checked out at `6f392be`.
  - The branches `phase-2` and `fix/gate-rss-peak` still exist locally and on GitHub; both can be deleted.
  - The Phase 2 working ledger was deleted after the merge. Git history and `rulings.md` are the record.
- **This note is uncommitted on `main`.** Commit it on the `phase-3` branch as part of the first task.

## 2. What Phase 3 must deliver

The delivery plan's Phase 3 row is the scope. In short:

- **Rule engine** (`internal/access`, ADR 0010).
  - Defaults versus ceilings; every matching rule applies and the strictest wins.
  - `default_classification: auto`: private objects are `pii` and public objects are `none`. The derived class is never stamped.
  - Explicit classes are stamped, carried on copy and move, and never lowered.
- **Access operations.**
  - `getObjectAccess` and `patchObjectAccess`. `PATCH access` works up to 5 GB, using copy-to-self.
  - `include=access` on list, with `classification` and `classification_source`. It answers `400 invalid_request` today (Phase 2 call C12).
- **Public route** (`internal/publicroute`, `getPublicObject`).
  - One backend call per request, and only objects stamped exactly `public` are served.
  - Missing, unstamped and private objects return byte-identical 404s.
  - Rate limiting (`internal/ratelimit`), a bounded negative cache and safe-serving headers.
- **Public PII.**
  - Opaque generated keys are required. They moved here from v0.7 (delivery plan change 12).
  - `noindex` and `no-store` by default.
  - `public_cache_ttl` is at most 1 hour.
  - Inline serving only for raster images.
  - `sensitive` is never public.
  - Today every request for public visibility is refused with `409 visibility_above_ceiling` (R80). alpha.3 replaces that.
- **Operator tools.** `rumbu policy explain <store> <key>`. Its format in ADR 0010 §7 is still marked "proposed", so the plan must settle it.
- **Classification rules.** Per-class TTL, no CDN caching, and keyed-HMAC key hashing in logs.
- **Audit.** Audit records are zero-PII log lines.

**Exit gate** (delivery plan):
- On AWS, R2 **and B2**, no non-public object is ever served publicly, including through conditional and Range requests.
- Missing, unstamped and private objects return byte-identical 404s.
- The six zero-rules cases in ADR 0001 pass.
- A canary PII key never appears in logs or error bodies.

**Questions the plan must settle with the owner:**
1. **B2 for the exit gate.**
   - Phase 0 closed with B2 untested (R40: "B2 must still be run before alpha.3").
   - `spikes/.env.spikes` has only AWS and R2, and `test/realprovider/run.sh` maps only those two.
   - The `b2` preset declares none of the four capability flags, so list, copy, move and PATCH answer `501` on B2. The public route and the access PATCH must be planned with that in mind.
2. **The `policy explain` output format** (ADR 0010 §7, proposed).
3. **The overwrite race against "never lowered."** HEAD-then-PUT is not atomic, so two concurrent writers can lower an explicit class (last writer wins, documented since Phase 1). Phase 2's `CPUT-OBS` shows AWS, R2 and SeaweedFS honour `If-None-Match: *` and `If-Match` on PutObject and on CompleteMultipartUpload, while Garage ignores them. Decide whether alpha.3 uses conditional writes where the store supports them (ADR 0011 §1).

## 3. Records that bind Phase 3

Read each in full. This table only says where to look.

| Record | What Phase 3 takes from it |
| --- | --- |
| [0001](../decisions/0001-classification-defaults-and-public-pii.md) | Classification defaults, public PII rules, safe serving (§3), the six zero-rules cases |
| [0010](../decisions/0010-rule-semantics.md) | Rules: defaults versus ceilings, matching, `access:write` for raising visibility (§6), `policy explain` (§7) |
| [0009](../decisions/0009-metadata-format.md) | The six stamped names and the fail-closed reader. Unknown visibility counts as `private` and unknown class as `sensitive` |
| [0011](../decisions/0011-overwrite-and-copy.md) | Copy-to-self for access changes, conditional copy, `copy_conflict`; the §7 compat results (`CP-ATTRS`, `CPUT-OBS`) |
| [0007](../decisions/0007-url-shape.md), [0008](../decisions/0008-key-grammar.md) | The access route (`/access/{key}`, R36), the public route, generated keys |
| [0012](../decisions/0012-tokens-and-key-ring.md) | Key ring for keyed HMAC in logs |
| [0013](../decisions/0013-streaming.md) | Streaming and Range serving that the public route reuses |
| [0016](../decisions/0016-audit-record.md), [0017](../decisions/0017-state-rule-and-errors.md) | Audit events for access changes; the 409 rules (`class_cannot_lower`, `visibility_above_ceiling`, `public_pii_needs_opaque_key`), identical 404s, the check order |
| [Threat model](../security/threat-model.md) | 34 rows marked `alpha.3`: B1 (client), B4 (operator config), B5 and §5 (public route, P-1 to P-14). Its §12 shows how alpha.2 mapped each row to a test, and alpha.3 adds §13 |
| [Architecture overview](../architecture/overview.md) | §2 (`internal/access`, `internal/ratelimit`, `internal/publicroute`, `cmd/rumbu policy explain`), §3.1 and §3.2 (access rules on proxy upload and download), §3.6 (public route) |
| [`api/openapi.yaml`](../../api/openapi.yaml), [`api/README.md`](../../api/README.md) | `getObjectAccess`, `patchObjectAccess`, `getPublicObject`, and `include=access` on `listObjects` |

**Carried into Phase 3 from Phase 2** (from the "Carried to Phase 5" list in `rulings.md`; these touch alpha.3 code, so plan them here):
- **Copy and move must also require `copy_replace_metadata`.** They rely on a metadata-replacing copy to stamp access. With an override of `server_side_copy=true` and `copy_replace_metadata=false`, the stamps could silently not apply. No preset has that combination.
- **OpenAPI.** The 304 and 200 header lists trail the code. The `putObject` 409 text names `public_pii_needs_opaque_key`, but alpha.2 answers `visibility_above_ceiling` for every public request.
- **Audit a move cut short by a client going away.** The destination stays and no audit line is written.

## 4. How to start (process the owner has agreed)

1. **Wait for the owner's go-ahead.** Then read the delivery plan, this note and the records above.
2. **Write the detailed Phase 3 implementation plan** with the Superpowers writing-plans skill. Save it as `docs/superpowers/plans/<date>-phase-3-access-privacy.md`. Settle the three questions in §2. The owner approves the plan before any code.
3. **Work on a branch named `phase-3`.** Execute with subagent-driven development, as in Phases 1 and 2:
   - Sonnet implementers and reviewers.
   - Implementers stage only; the controller commits.
   - One task review per task, with fix rounds resuming the implementer.
   - Usage checkpoints between parts.
   - A final whole-branch review, one fix wave, then a PR the owner merges.
   - Real-provider runs are done by the controller only; subagents never see real credentials.

**Phase 2 lessons:**
- **Measure what the gate means.**
  - A per-process peak only grows within a container, so repeated runs in one container are not independent samples (R156).
  - Go's peak RSS under `GOMEMLIMIT=100MiB` moves by up to 25 MB with GC timing.
  - Before trusting a new gate, run it against the old image several times.
- **The final review caught what task reviews could not.** Three examples:
  - a handler that wrote nothing on "client gone" became net/http's implicit empty `200`;
  - an unverified copy returned a blank ETag;
  - new WARN lines lacked `request_id`.
  Plan operator logging and wire-level status tests from the start.
- **Split the final review package.** The Phase 2 branch diff was 738 KB. Split it into production code, docs and tests, and have the reviewer read tests only to check specific behaviour.
- **Providers differ, so test them.**
  - AWS issues a fresh continuation token on every response.
  - R2 rejects a bad token with `InvalidContinuation`, has a documented listing deviation, and stores NFC and NFD spellings as one object.
  - On Garage, AWS and R2, a key with control bytes makes listing of its folder fail; `EncodingType=url` was not adopted (R151).
  - Garage ignores conditional PUT.
  - The compat matrix records all of this; check it before relying on a provider behaviour.
- **Real-provider runs.**
  - `bash test/realprovider/run.sh` gives every run its own `rp/<date>-<hex>/` prefix and sweeps it at the end.
  - Its leak check covers access keys, secrets and endpoints (R150).
  - It never overwrites `docs/compat/history/`; a same-day rerun gets `-2`.
  - Run the matrix tool and commit the results with the records they answer.
- **Pushes that change workflow files.** SmartSort Pro holds back any push that changes `.github/workflows/*`, and retrying does not help. Say so up front, and let the owner push with `! git push -u origin <branch>`.
- **`govulncheck` cannot reach `vuln.go.dev`.** Go's HTTP client times out there, although `curl` works. Download `https://vuln.go.dev/vulndb.zip` with `curl` into the scratchpad, unzip it, and run `go tool govulncheck -db file://<dir> ./...`.
- **Verifying signatures.** `user.signingkey` has the form `key::ssh-ed25519 …`. Strip `key::` when writing the allowed-signers file.
- **Tools live in the session scratchpad.** Reinstall goreleaser v2.20.6 and gitleaks 8.30.1 with `GOBIN=<scratchpad> go install …`.

## 5. Standing rules from the owner

- **Usage budget:** stay under 50% of the weekly limit. Use Sonnet for subagents. Put usage checkpoints in the plan where work stops and the owner checks `/usage`.
- **Commits:** `git commit -s` (DCO sign-off as the owner), signed by the owner's SSH signing agent.
  - **If the signer refuses** ("agent refused operation", "failed to write commit object"), never bypass signing. Keep the work staged, ask the owner, then retry. This happened several times in Phase 2.
  - **Batch signing.** The owner may ask to sign everything at the end. Then commit with `git -c commit.gpgsign=false commit -s` and never push those commits. Before pushing, re-sign with `git rebase -f -S <last signed commit>`.
  - **Verifying signatures.** Write `<email> <public key from user.signingkey, without key::>` to a scratch file and run `git -c gpg.ssh.allowedSignersFile=<file> verify-commit <sha>`.
- **Git network access:** every fetch, push and `ls-remote` goes through the SmartSort Pro credential helper. It refuses until the owner approves each request. On a refusal, ask the owner, then retry. Never switch to another way of authenticating.
- **Pushing:** push only the phase branch. `main` changes only through a PR the owner merges. `gh` is not logged in, so give the owner the compare URL and a PR body file. The repository is private, so CI results cannot be read without `gh`; the owner pastes failing logs.
- **Credentials:**
  - Provider credentials (AWS, R2, and B2 when added) live only in `spikes/.env.spikes`, which is git-ignored.
  - Never ask for them in chat, never print or `cat` them, and never let output show access keys, secrets, endpoints or presigned signatures.
  - List variable names only with `sed 's/=.*//'`.
  - `test/backends/.env.backends` is sourced, never displayed.
- **Containers:** containers run on OrbStack. Never modify `~/.docker`; use a throwaway `DOCKER_CONFIG` in the session scratchpad. Use `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock`. Leave containers you did not start alone.
- **Pinning:** every new GitHub Action is pinned to a 40-hex SHA found with `git ls-remote`, and every image is pinned by `@sha256:`.
- **Design changes:** decisions in the records are settled. Changing one needs the owner. Record new decisions in the relevant record, and add any ruling to `docs/decisions/rulings.md`.

## 6. Owner to-dos

- **Before Phase 3 ends:** get a B2 account and add its bucket and keys to `spikes/.env.spikes` under the same names as AWS and R2 (`SPIKE_B2_ENDPOINT`, `_REGION`, `_BUCKET`, `_ACCESS_KEY`, `_SECRET_KEY`, `_VERSIONED`). The plan then extends `run.sh` to B2 (R40).
- **Next weekly real-provider run: 2026-12-19** (owner's date; R81). The first was 2026-12-12. Run `bash test/realprovider/run.sh` from the Mac. Claude triages the result and commits the matrix and history.
- **Still open from Phase 0:** run and record the name checks in [ADR 0006](../decisions/0006-project-name.md).
- **Optional:**
  - run `gh auth login`, so Claude can read CI and open PRs;
  - delete the `phase-2` and `fix/gate-rss-peak` branches;
  - free disk space with `docker builder prune` before long local gate runs;
  - enable private vulnerability reporting when the repo goes public.
