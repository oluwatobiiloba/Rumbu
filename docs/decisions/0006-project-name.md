# ADR 0006: Project name is RumbuFS

- **Status:** Accepted, 2026-12-09. Amended 2026-12-25 (R232): the name was **Rumbu** until then.
- **Related:** [Delivery plan](../delivery-plan.md) (change 1) · [Architecture overview](../architecture/overview.md) (metadata names, config)

## Context

The delivery plan (change 1) names the project **Rumbu**, taken from the folder name. The name fixes three formats that cannot change after the first public release without breaking users:

- the `RUMBU_` environment prefix;
- the `rumbu-*` metadata names stored on every object (`rumbu-visibility`, `rumbu-classification`, `rumbu-key`);
- the `rumbu` binary name.

The plan's Task 0, Step 1 asks the owner to check availability before anything is built: GitHub repo, `ghcr.io/<login>/rumbu`, Docker Hub `rumbu`, a domain, npm `rumbu` and the `@rumbu` scope, PyPI `rumbu`, same-named software, and trademarks (USPTO, EUIPO).

## Name-check results

Only one check was recorded as done when this was written. The later rows carry their dates:

| Check | Result |
| --- | --- |
| GitHub repo `rumbu` under the owner's account | Done. The owner created `oluwatobiiloba/Rumbu` (private). The owner supplied the repo, not a checklist of results. |
| Trademark registers (USPTO, EUIPO, WIPO, Nigeria) | **Not checked.** On 2026-12-25 the registers could not be read by a script, and a web search found no mark of that name. That is not evidence that the name is free: a person has to search them. |
| The npm scope `@rumbu` | **Not recorded.** |
| `ghcr.io/oluwatobiiloba/rumbu` | Ours. It holds the images of the alpha releases. |
| Same-named software (2026-12-25) | **One live product:** [rumbu.io](https://rumbu.io) is an online platform of another company, where people practise running a business. It is not a file service. On GitHub at least nine other small repositories have the name, all without stars. pkg.go.dev and crates.io have none. |
| npm and PyPI `rumbu`, Docker Hub `rumbu`, domains (2026-12-24) | npm and PyPI have no package of that name. Docker Hub has an account named `rumbu`, with no public image. It is not ours (owner, 2026-12-25). `rumbu.com` and `rumbu.io` are registered by others; `rumbu.com` shows an empty page. |

The ledger treated the name as confirmed because the owner created the repo (ruling R3, with R11 recording that the remaining checks are owner items). Those checks are on the Task 18 veto list. If one fails, the cost is a rename before v0.1, while no external user exists.

## Decision

The project is named **RumbuFS** (R232, 2026-12-25). It was called Rumbu before. The suffix sets it apart from the product at rumbu.io, at a time when nobody outside depends on the name. The other ADRs were changed with it. Rulings, spikes, test results, handovers, old plans and the upgrade notes up to beta.1 keep the old name, because they say what was true then.

The following are permanent formats from v0.1:

- Environment variables use the `RUMBUFS_` prefix (for example `RUMBUFS_LOG_HMAC_KEY`).
- Object metadata names start with `rumbufs-` (on S3 they travel as `x-amz-meta-rumbufs-*`).
- HTTP headers start with `Rumbufs-`, metrics with `rumbufs_`, and a problem `type` with `urn:rumbufs:problem:`.
- The binary is `rumbufs`.
- The GitHub repository stays `oluwatobiiloba/Rumbu` (owner, 2026-12-25), so the Go module path stays `github.com/oluwatobiiloba/rumbu` (ruling R1, lowercase): Go finds a module by the address of its repository.

On 2026-12-25 `rumbufs` was free on npm, PyPI, Docker Hub and as a GitHub account, no GitHub repository had the name, and `rumbufs.com`, `.io` and `.dev` had no name servers.

## Consequences

- A rename after v0.1 would orphan existing objects (their `rumbufs-*` metadata would stop being read) and break every deployment's environment. The remaining checks must therefore finish before v0.1.
- A suffix does not settle a trademark question by itself. Owner to-do: search the registers for "Rumbu" and "RumbuFS" and record the results above. Due before the repository becomes public (R231; Phase 5 plan, Task 9).
- Reserved key prefix `.rumbufs/` ([ADR 0008](0008-key-grammar.md)) and the problem-type namespace use the same name.
