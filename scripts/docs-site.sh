#!/usr/bin/env bash
# Builds the docs site into a new folder: the pages in docs/SUMMARY.md, their
# diagrams and the API reference. Fails on a broken link. The tools are pinned:
# mdBook and Mermaid are fetched once into test/docsite/.cache, and Redocly comes
# from the lockfile in api/ts-check.
#
#   scripts/docs-site.sh [folder]   default: dist/site
#   REF=v0.1.0                      the git ref that links to GitHub use
#
# To move a pin: https://github.com/rust-lang/mdBook/releases shows the sha256
# of each file; for Mermaid check the npm integrity value, then take the sha256.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-dist/site}
REF=${REF:-main}
MDBOOK=0.5.4
MERMAID=13.0.0
MERMAID_SHA256=b53f1c4cf2da9c6c17fc1f09c47e5468a53df95b946bf971de53fcd675e0400f
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=x86_64-unknown-linux-gnu sum=3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7 ;;
  Darwin-arm64) platform=aarch64-apple-darwin sum=03e8a6d8b13a2971e0b3280affd03b388373c1485e26f73407c3a76b0b1838df ;;
  *) echo "docs-site: no pinned mdBook for this system" >&2; exit 2 ;;
esac

# fetch <url> <sha256> <folder> [member]: unpacks a checked .tar.gz once.
fetch() {
  [ ! -d "$3" ] || return 0
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$1"
  if command -v sha256sum >/dev/null; then got=$(sha256sum "$tmp/a.tgz"); else got=$(shasum -a 256 "$tmp/a.tgz"); fi
  if [ "${got%% *}" != "$2" ]; then
    echo "docs-site: $1 does not match its pinned checksum" >&2
    exit 1
  fi
  mkdir "$tmp/x"
  tar -xzf "$tmp/a.tgz" -C "$tmp/x" "$4"
  mkdir -p "$(dirname "$3")"
  mv "$tmp/x" "$3"
}

if [ -e "$OUT" ]; then
  echo "docs-site: $OUT is already there; remove it or name another folder" >&2
  exit 2
fi
cache=$PWD/test/docsite/.cache
fetch "https://github.com/rust-lang/mdBook/releases/download/v$MDBOOK/mdbook-v$MDBOOK-$platform.tar.gz" "$sum" "$cache/mdbook-$MDBOOK" mdbook
fetch "https://registry.npmjs.org/mermaid/-/mermaid-$MERMAID.tgz" "$MERMAID_SHA256" "$cache/mermaid-$MERMAID" package/dist/mermaid.min.js

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
"$cache/mdbook-$MDBOOK/mdbook" build --dest-dir "$OUT" .
# mdBook copies everything under docs that is not Markdown. These are not on the site.
rm -rf "$OUT/spikes" "$OUT/archive" "$OUT/handover" "$OUT/superpowers"
cp "$cache/mermaid-$MERMAID/package/dist/mermaid.min.js" "$OUT/"
npm --prefix api/ts-check ci --ignore-scripts --no-audit --no-fund
# inlineBundle: the page then loads nothing from another server.
api/ts-check/node_modules/.bin/redocly build-docs api/openapi.yaml --config .redocly.yaml --inlineBundle -o "$OUT/api.html"
go run ./test/docsite . "$OUT" "$REF"
echo "docs-site: $OUT/index.html"
