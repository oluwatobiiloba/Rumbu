# Contributing to Rumbu

Thanks for helping. Rumbu is licensed under Apache-2.0 and has no CLA.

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

Only the owner releases. Releases are cut from `main` by pushing a signed tag that starts with `v`,
for example `v0.1.0-alpha.1`. The `release` workflow then runs goreleaser (binaries for linux and
darwin on amd64 and arm64, `checksums.txt`, changelog and the GitHub release, marked pre-release for
tags such as `-alpha.1`) and pushes the image to `ghcr.io/oluwatobiiloba/rumbu` for `linux/amd64` and
`linux/arm64`. A pre-release image gets only its full-version tag. `X.Y.Z`, `X.Y` and `X` tags start
at `v0.1.0`. A final step runs `scripts/image-check.sh` against the pushed tag. The `release-check`
CI job runs `goreleaser check` and a snapshot build on every push, so a broken release config shows up
before the tag.
