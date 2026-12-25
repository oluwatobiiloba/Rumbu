# Verify a release

From `v0.1.0-rc.1` on, every file of a release and the container image carry signed build provenance: a statement, signed by GitHub's build machine, of which repository, workflow, tag and commit made them. There is no key of ours to trust or to leak. Older releases have checksums only.

You need the [GitHub CLI](https://cli.github.com/) (`gh`), signed in to any account.

## A binary

Download the archive for your platform and `checksums.txt` from the release page, then:

```sh
VERSION=0.1.0-rc.1
FILE=rumbufs_${VERSION}_linux_amd64.tar.gz

sha256sum --check --ignore-missing checksums.txt
gh attestation verify "$FILE" --repo oluwatobiiloba/RumbuFS \
  --signer-workflow oluwatobiiloba/RumbuFS/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

On macOS, use `shasum -a 256` in place of `sha256sum`. The second command prints `Verification succeeded!` and exits 0. Anything else means that the file is not what the release workflow built from that tag: do not run it.

## The image

The only official image is `ghcr.io/oluwatobiiloba/rumbufs`. There is no official image on Docker Hub.

```sh
gh attestation verify "oci://ghcr.io/oluwatobiiloba/rumbufs:$VERSION" --repo oluwatobiiloba/RumbuFS \
  --signer-workflow oluwatobiiloba/RumbuFS/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

A tag can be moved later, a digest cannot. In production, run the digest you verified:

```sh
docker buildx imagetools inspect "ghcr.io/oluwatobiiloba/rumbufs:$VERSION" --format '{{.Manifest.Digest}}'
# then: ghcr.io/oluwatobiiloba/rumbufs@sha256:...
```

## What is inside (SBOM)

Each archive has a `.sbom.json` next to it on the release page: an SPDX 2.3 list of the Go modules in the binary, with versions. It is signed like the archive. The image carries one per platform:

```sh
docker buildx imagetools inspect "ghcr.io/oluwatobiiloba/rumbufs:$VERSION" \
  --format '{{json (index .SBOM "linux/amd64").SPDX}}'
```

## What this does not tell you

The signature says where a file came from. It does not say that the code is free of faults. How releases are tested is in the [delivery plan](delivery-plan.md), and what is still open is in the [threat model](security/threat-model.md).
