#!/usr/bin/env bash
# Runs the browser tests of cmd/rumbufs in a pinned headless Chrome. They need no
# container and no storage: RumbuFS runs on its in-memory store.
#
#   test/browser/run.sh                              fetches the pinned build once
#   RUMBUFS_BROWSER=/path/to/chrome test/browser/run.sh   uses that browser
#
# To move the pin, take a version from
# https://googlechromelabs.github.io/chrome-for-testing/ and its four checksums.
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION=159.0.8154.112
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=linux64 sum=698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802 ;;
  Linux-aarch64) platform=linux-arm64 sum=c9133d3f2ab193c266b6b5611e65d30813c8168896e15d00440df4030757bd00 ;;
  Darwin-arm64) platform=mac-arm64 sum=8f64b835cbc04ab0a6f6cf014fcf5b1acd97bc386045e96d5e3d8fddc9714a54 ;;
  Darwin-x86_64) platform=mac-x64 sum=07deeee4d25bd2e561f7c5c215dd777e0d691f2088956f73d473323a8d3075a8 ;;
  *) platform= sum= ;;
esac

if [ -z "${RUMBUFS_BROWSER:-}" ]; then
  if [ -z "$platform" ]; then
    echo "run.sh: no pinned browser for this system; set RUMBUFS_BROWSER" >&2
    exit 2
  fi
  dir=$PWD/test/browser/.cache/$VERSION
  name=chrome-headless-shell-$platform
  if [ ! -x "$dir/$name/chrome-headless-shell" ]; then
    mkdir -p "$dir"
    curl -fsSL --retry 3 -o "$dir/$name.zip" "https://storage.googleapis.com/chrome-for-testing-public/$VERSION/$platform/$name.zip"
    if command -v sha256sum >/dev/null; then got=$(sha256sum "$dir/$name.zip"); else got=$(shasum -a 256 "$dir/$name.zip"); fi
    if [ "${got%% *}" != "$sum" ]; then
      rm -f "$dir/$name.zip"
      echo "run.sh: the browser archive does not match its pinned checksum" >&2
      exit 1
    fi
    unzip -q -o "$dir/$name.zip" -d "$dir"
    rm -f "$dir/$name.zip"
  fi
  export RUMBUFS_BROWSER=$dir/$name/chrome-headless-shell
fi

go test -tags browser -race -count=1 -v -run '^TestBrowser' ./cmd/rumbufs
