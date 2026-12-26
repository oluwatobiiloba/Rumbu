# Contributing to RumbuFS

Thanks for helping. RumbuFS is licensed under Apache-2.0 and has no CLA.

## Developer Certificate of Origin

Contributions are accepted under the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
Every commit must carry a `Signed-off-by` line. Add it with `git commit -s`.

## Commit messages

Use [Conventional Commits 1.0](https://www.conventionalcommits.org/en/v1.0.0/).
Allowed types: `feat`, `fix`, `docs`, `test`, `build`, `ci`, `refactor`, `perf`, `chore`.

## Before you open a pull request

Run `make check` and make sure it passes.

## Names and formats that are permanent

Problem codes, config names, stored metadata, token claims, audit fields, metrics, commands and exit codes are listed in
`testdata/frozen/` next to the code. A test fails when one goes or changes, because that breaks someone's client, config
or archive. Such a change needs the owner's decision first. For an addition, check the name, then record it:

```sh
UPDATE_FROZEN=1 go test -run Frozen ./internal/... ./cmd/...
```

## Releasing

Only the owner releases. First set the new version in `README.md` and `docs/quickstart.md`. Releases are cut from `main` by pushing a signed tag that starts with `v`,
for example `v0.1.0-rc.1`. The `release` workflow then builds the binaries (linux and darwin, amd64
and arm64) with an SBOM each, pushes the image without a tag, checks it, signs and verifies
everything, and only then tags the image and creates the GitHub release. If a step before that fails,
nothing with a version name has been published (R230). A pre-release image gets only its full-version
tag. `X.Y.Z`, `X.Y` and `X` tags start at `v0.1.0`. Signing needs a public repository. The
`release-check` CI job builds a snapshot on every push, so a broken release config shows up before
the tag.

## Docs

Write for someone who has never seen RumbuFS. `README.md` and `docs/quickstart.md` are run word for word
in CI. `docs/configuration.md` is generated: change `internal/config/reference_test.go`. A page on the
docs site needs a line in `docs/SUMMARY.md`. `scripts/docs-site.sh` builds the site and checks every
link.
