# ADR 0006: Project name is Rumbu

- **Status:** Accepted, 2026-12-09.
- **Related:** [Delivery plan](../delivery-plan.md) (change 1) · [Architecture overview](../architecture/overview.md) (metadata names, config)

## Context

The delivery plan (change 1) names the project **Rumbu**, taken from the folder name. The name fixes three formats that cannot change after the first public release without breaking users:

- the `RUMBU_` environment prefix;
- the `rumbu-*` metadata names stored on every object (`rumbu-visibility`, `rumbu-classification`, `rumbu-key`);
- the `rumbu` binary name.

The plan's Task 0, Step 1 asks the owner to check availability before anything is built: GitHub repo, `ghcr.io/<login>/rumbu`, Docker Hub `rumbu`, a domain, npm `rumbu` and the `@rumbu` scope, PyPI `rumbu`, same-named software, and trademarks (USPTO, EUIPO).

## Name-check results

Only one check was recorded as done when this was written; the third row was added on 2026-12-24:

| Check | Result |
| --- | --- |
| GitHub repo `rumbu` under the owner's account | Done. The owner created `oluwatobiiloba/Rumbu` (private). The owner supplied the repo, not a checklist of results. |
| `ghcr.io/<login>/rumbu`, the npm scope `@rumbu`, same-named software, USPTO and EUIPO trademarks | **Not recorded.** No result exists in the repo or the project ledger. This ADR does not claim any of them is free. |
| npm and PyPI `rumbu`, Docker Hub `rumbu`, domains (2026-12-24) | npm and PyPI have no package of that name. Docker Hub has an account named `rumbu`; whose it is was not checked. `rumbu.com` and `rumbu.io` are registered. |

The ledger treated the name as confirmed because the owner created the repo (ruling R3, with R11 recording that the remaining checks are owner items). Those checks are on the Task 18 veto list. If one fails, the cost is a rename before v0.1, while no external user exists.

## Decision

The project is named **Rumbu**. The following are permanent formats from v0.1:

- Environment variables use the `RUMBU_` prefix (for example `RUMBU_LOG_HMAC_KEY`).
- Object metadata names start with `rumbu-` (on S3 they travel as `x-amz-meta-rumbu-*`).
- The binary is `rumbu`.
- Go module path `github.com/oluwatobiiloba/rumbu` (ruling R1, lowercase).

## Consequences

- A rename after v0.1 would orphan existing objects (their `rumbu-*` metadata would stop being read) and break every deployment's environment. The remaining checks must therefore finish before v0.1.
- Owner to-do: run and record the unrecorded checks above, then replace the "Not recorded" row with the results. Due before `rc.1` (Phase 5 plan, Task 9).
- Reserved key prefix `.rumbu/` ([ADR 0008](0008-key-grammar.md)) and the problem-type namespace use the same name.
