# Rulings map

Committed docs cite decisions as R1 to R40 and N1 to N6. N2 has no row: no ruling was recorded under that label, and no document cites it. These labels came from the Phase 0 working ledger, which is not part of the repository. This file maps each one to a one-line decision and to where the substance is recorded.

- "Owner" means the project owner decided. "Controller" means the person or agent coordinating the Phase 0 work decided, within the owner's standing instructions. Controller rulings that the owner later accepted wholesale (R35) are still listed as controller rulings.
- "Task N" labels in the docs refer to the tasks of [the Phase 0 plan](../superpowers/plans/2026-12-07-phase-0-bootstrap-decisions-spikes.md).
- Dates are the day the ruling was made. Where the ledger gave no exact day, the date of the surrounding work is used.
- Where a ruling is a process or housekeeping choice with no document of its own, the last column says so.

## Rulings

| ID | Date | Decided by | Decision | Where recorded |
| --- | --- | --- | --- | --- |
| R1 | 2026-12-07 | Controller | The Go module path is `github.com/oluwatobiiloba/rumbu` (lowercase), following Go convention. | [go.mod](../../go.mod) |
| R2 | 2026-12-07 | Controller | The Code of Conduct contact is the maintainer's GitHub handle, reached through the address on their profile, so no personal email is published. | [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md) |
| R3 | 2026-12-07 | Controller | The name Rumbu is treated as confirmed because the owner created the repository. The remaining availability checks stay owner items. | [ADR 0006](0006-project-name.md) |
| R4 | 2026-12-07 | Controller | Tasks that need no `gh`, Docker or provider credentials proceed while the owner finishes the Task 0 setup. | Process only. |
| R5 | 2026-12-07 | Controller | Work happens on branch `phase-0`, never directly on `main`, and merges to `main` need the owner's consent. | Process only; git history. |
| R6 | 2026-12-07 | Controller | `.gitignore` also ignores `.superpowers/`, the working directory of the Phase 0 process, so it is never committed. | [.gitignore](../../.gitignore) |
| R7 | 2026-12-07 | Controller | While Docker was not yet installed, the docs-only Task 16 ran early. Once Docker was available, Task 3 ran next with no reorder. | Process only. |
| R8 | 2026-12-07 | Controller | Task 4 adds the existing repository as `origin` and pushes branch `phase-0`, instead of running `gh repo create`. | Process only. |
| R9 | 2026-12-07 | Controller | Private vulnerability reporting is not enabled while the repository is private. It is enabled when the repository goes public. | [SECURITY.md](../../SECURITY.md) |
| R10 | 2026-12-07 | Controller | Spikes run on the available targets. Providers without credentials are recorded "not run", and a later pass fills them in. | [Spike reports](../spikes/S1-presign-signed-headers.md) |
| R11 | 2026-12-07 | Controller | ADR 0006 records the repository's creation as evidence and lists the unconfirmed name checks as owner items. | [ADR 0006](0006-project-name.md) |
| R12 | 2026-12-07 | Controller | To honour the owner's usage limit, implementers and reviewers run on the cheaper model, there are no extra review seats, and work stops at checkpoints for the owner to check usage. | Process only. |
| R13 | 2026-12-07 | Controller | Commits from Task 16 on carry a `Co-Authored-By` trailer. Two earlier commits lack it and are not rewritten. | Process only; git history. |
| R14 | 2026-12-07 | Controller | The audit log hashes the JWT `sub` by default. `audit.raw_subject: true` opts out, fail-closed like `raw_ip`. | [ADR 0016](0016-audit-record.md) |
| R15 | 2026-12-08 | Controller | Tasks 4 onward continue on a fresh `phase-0` branch from `main` at the commit the owner pushed, and the owner merges. | Process only. |
| R16 | 2026-12-08 | Controller | Task 4 pins action SHAs with `git ls-remote` (no auth needed). The CI result is confirmed by the owner, not the agent, while `gh` is not authenticated. | [CI workflow](../../.github/workflows/ci.yml) |
| R17 | 2026-12-08 | Controller | The spike output redactor must also cover signatures and keys outside `X-Amz-*` query parameters, and escaped forms of registered secrets. | [spikes/harness](../../spikes/harness/) |
| R18 | 2026-12-08 | Controller | S1-T10 stays "expected Rejected" and its FAIL is recorded honestly. Whether Rumbu must enforce size on a presigned PUT was deferred to the transfer and overwrite ADR. | [S1 report](../spikes/S1-presign-signed-headers.md); [ADR 0011](0011-overwrite-and-copy.md) section 5 |
| R19 | 2026-12-08 | Controller | The public route does a HEAD first for every Range request, so private and missing objects cost the same number of backend calls. Only 200 and 206 for verified-public objects are relayed. | [ADR 0011](0011-overwrite-and-copy.md) section 6; [S2 report](../spikes/S2-conditional-responses.md) |
| R20 | 2026-12-08 | Controller | S4 keeps the path form, judged on raw bytes. The keys `''`, `.` and `..` get a server 400 so the generated client cannot reach the wrong route. | [ADR 0007](0007-url-shape.md); [S4 report](../spikes/S4-key-round-trip.md) |
| R21 | 2026-12-08 | Controller | The Task 11 run includes the AWS and R2 targets, and cleanup of noncurrent versions is mandatory. | [S6 report](../spikes/S6-list-cursors.md) |
| R22 | 2026-12-08 | Controller | One real-provider pass re-runs S1 to S5 on AWS and R2. On real providers S5 runs only the TLS and trailing-checksum case and the single 1 GiB case. | [S5 report](../spikes/S5-streaming-memory.md) |
| R23 | 2026-12-09 | Owner | Key names with `.` or `..` path segments are rejected with 400 on every provider. | [ADR 0008](0008-key-grammar.md) |
| R24 | 2026-12-09 | Owner | Key names must already be in Unicode NFC. Non-NFC names get 400, and Rumbu never normalises. | [ADR 0008](0008-key-grammar.md) |
| R25 | 2026-12-09 | Controller | Public route: 200 or 206 (and locally built 304, 412, 416) only for verified-public objects. Private and missing objects get an identical 404. Any backend failure gets an identical 503. | [ADR 0011](0011-overwrite-and-copy.md) section 6; [ADR 0017](0017-state-rule-and-errors.md) |
| R26 | 2026-12-09 | Controller | Scopes: the access-change API always needs `access:write`. A content PUT needs `objects:write`, and widening above the rule default also needs `access:write`. | [ADR 0010](0010-rule-semantics.md); [API README](../../api/README.md) |
| R27 | 2026-12-09 | Controller | A visibility flip or class change keeps `rumbu-id`, `rumbu-key` and `rumbu-v`. Only copy or move to a new key changes identity. | [ADR 0009](0009-metadata-format.md); [ADR 0011](0011-overwrite-and-copy.md) |
| R28 | 2026-12-09 | Controller | Direct (presigned) uploads are stamped `private`. The requested visibility is an upload-token claim (`vis`) applied at `complete`. | [ADR 0011](0011-overwrite-and-copy.md); [ADR 0012](0012-tokens-and-key-ring.md) |
| R29 | 2026-12-09 | Controller | New error codes are appended to the 0017 catalogue and named in the ADRs that use them: `copy_conflict`, `client_timeout`, `form_field_after_file`, `multiple_files`, `bound_meta_too_large`. | [ADR 0017](0017-state-rule-and-errors.md) |
| R30 | 2026-12-09 | Controller | `RUMBU_DEV=true` may generate the log HMAC key, signing keys and cursor key. Outside dev mode any missing one refuses startup, and all replicas share all three. | [ADR 0015](0015-config-health-capabilities.md); [ADR 0012](0012-tokens-and-key-ring.md) |
| R31 | 2026-12-09 | Controller | Listings never return `.rumbu/` entries, a `prefix` under `.rumbu/` gives 403 `reserved_prefix`, and keys that break the grammar are omitted and counted. | [ADR 0014](0014-listing.md); [ADR 0008](0008-key-grammar.md) |
| R32 | 2026-12-09 | Controller | Token redemption re-checks the current rule ceilings and the class TTL cap, and rejects a token that now exceeds them. | [ADR 0012](0012-tokens-and-key-ring.md) |
| R33 | 2026-12-09 | Owner | New code `presign_not_allowed` (409) for sensitive objects, `presign_direct: false`, and presign GET of PII. | [ADR 0017](0017-state-rule-and-errors.md); [API README](../../api/README.md) |
| R34 | 2026-12-09 | Owner | Request visibility and class travel in `Rumbu-Visibility` and `Rumbu-Classification` headers on PUT and generated-key POST, and as form fields on form upload. | [API README](../../api/README.md); [ADR 0010](0010-rule-semantics.md) |
| R35 | 2026-12-09 | Owner | The owner accepts every item on the Phase 0 veto list with no vetoes, and approves the API contract table. | [API README](../../api/README.md); [threat model](../security/threat-model.md) |
| R36 | 2026-12-09 | Owner | Add `GET /v1/stores/{store}/access/{key}`, needing `objects:read`. | [ADR 0007](0007-url-shape.md); [ADR 0001](0001-classification-defaults-and-public-pii.md) |
| R37 | 2026-12-09 | Owner | Upload-token minting is intake-only. Direct-upload tokens come only from presign PUT and multipart create. | [ADR 0012](0012-tokens-and-key-ring.md) |
| R38 | 2026-12-09 | Owner | `/metrics` is unauthenticated and must be network-restricted. | [ADR 0015](0015-config-health-capabilities.md) |
| R39 | 2026-12-09 | Owner | The owner adopts the ten suggested decisions (U1 to U10) for risks that had no mitigation. | [Threat model](../security/threat-model.md) section 9 |
| R40 | 2026-12-09 | Owner | Phase 0 closes with Backblaze B2 and Google Cloud Storage not tested and the design unchanged. B2 must still be run before alpha.3. | [Delivery plan](../delivery-plan.md); [S1 report](../spikes/S1-presign-signed-headers.md) |
| R41 | 2026-12-11 | Owner | Append `invalid_request` (400, "Invalid request") to the error catalogue, for a malformed header, parameter or body that no more specific code covers. | [ADR 0017](0017-state-rule-and-errors.md); [Phase 1 plan](../superpowers/plans/2026-12-11-phase-1-walking-skeleton.md) |
| R42 | 2026-12-11 | Owner | In alpha.1, PUT treats `Rumbu-Visibility` absent or `private` as private and `public` as `409 visibility_above_ceiling`, because alpha.1 has no rules and its ceiling is private. A valid `Rumbu-Classification` is stamped explicit and can only be raised (`409 class_cannot_be_lowered`). | [Phase 1 plan](../superpowers/plans/2026-12-11-phase-1-walking-skeleton.md) |
| N1 | 2026-12-09 | Controller | An absent `vis` claim resolves to the rule default at mint time, with the ADR 0010 section 3 clamping. | [ADR 0012](0012-tokens-and-key-ring.md) |
| N3 | 2026-12-09 | Controller | `complete` re-evaluates rules. If the requested visibility is now illegal, the object stays private with a matching 409. A failed flip gives `copy_conflict` or `backend_unavailable`, and `complete` is retryable and idempotent. | [ADR 0011](0011-overwrite-and-copy.md); [ADR 0012](0012-tokens-and-key-ring.md) |
| N4 | 2026-12-09 | Controller | `visibility_above_ceiling` (409) is added for a requested visibility above the rule ceiling. | [ADR 0017](0017-state-rule-and-errors.md) |
| N5 | 2026-12-09 | Controller | The cursor wire form carries no key id, signing and cursor key ids use separate namespaces, and duplicate or malformed ring entries refuse startup. | [ADR 0014](0014-listing.md); [ADR 0015](0015-config-health-capabilities.md) |
| N6 | 2026-12-09 | Controller | Only the store-root `.rumbu/` prefix is reserved. | [ADR 0008](0008-key-grammar.md) |

## Carried forward from Phase 0

The final whole-branch review triaged every deferred minor. These are the ones marked "Carry". Items already fixed or resolved are not listed. The dependabot and `cancel-in-progress` items were fixed in the final-review fixes and are no longer open.

| Phase | Item |
| --- | --- |
| 1 | `test/backends/setup.sh` hides a SeaweedFS bucket-create failure with `\|\| true`. It now waits for the weed master first, so the first compat test catches a failure. Tighten it. |
| 1 | `test/compat/smoke_test.go` deletes its object inline. Delete through `t.Cleanup` so a mid-test failure does not leak it. |
| 1 | `setup.sh` does not wait for SeaweedFS on :8333 and the smoke test has no retry. Becomes must-fix if the CI `compat` job flakes. |
| 1 | `WriteTable` in the spike harness is untested, and the escaped-secret test checks only a prefix. Add tests now that CI runs the harness tests. |
| 1 | Verify the nginx `proxy_pass` wording, written from memory in ADR 0007, when writing the deployment guide. |
| 2 | An authenticated `not_found` may reveal store existence to a scoped caller. Decide with store scoping in the auth package. |
| 2 | Add a HEAD-and-resend case for `Expires` (string versus time) in the copy-to-self handling. |
| 3 | `actor.id` may be absent for the `public` actor. Say so in the audit record section 2 when implementing ADR 0016. |
| 3 | Settle which 404 and 501 outcomes are audited (audit record section 5) when writing the audit lines. |
| 3 | Name the class and visibility fields on `policy.deny` for a missing object and on `auth.fail`. |
| 3 | The untested public-route Range cases (zero-byte object, start beyond end) listed in ADR 0011 section 6. |
| 4 | Multipart `AbortMultipartUpload` must use a background context with its own deadline in the transfer code (ADR 0013). |
