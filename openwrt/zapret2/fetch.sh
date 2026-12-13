#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Download the pinned upstream zapret2 release, verify its checksum and stage the
# files the package installs into OUTPUT_DIR.
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "usage: $0 OUTPUT_DIR" >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/upstream.env"
[[ $ZAPRET2_TAG =~ ^v[0-9]+(\.[0-9]+)+$ && $ZAPRET2_SHA256 =~ ^[0-9a-f]{64}$ ]]

output=$1
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
archive="$tmp/zapret2.tar.gz"
curl --fail --location --retry 3 -o "$archive" \
    "https://github.com/bol-van/zapret2/releases/download/$ZAPRET2_TAG/zapret2-$ZAPRET2_TAG.tar.gz"
printf '%s  %s\n' "$ZAPRET2_SHA256" "$archive" | sha256sum --check --strict

top="zapret2-$ZAPRET2_TAG"
mkdir -p -- "$output" "$tmp/x"
tar xzf "$archive" -C "$tmp/x" \
    "$top/binaries/linux-arm64/nfqws2" "$top/docs/LICENSE.txt" \
    "$top/lua/zapret-lib.lua" "$top/lua/zapret-antidpi.lua" "$top/lua/zapret-auto.lua"
install -m755 "$tmp/x/$top/binaries/linux-arm64/nfqws2" "$output/nfqws2"
install -m644 "$tmp/x/$top/docs/LICENSE.txt" "$output/LICENSE.txt"
install -m644 "$tmp/x/$top"/lua/zapret-{lib,antidpi,auto}.lua "$output/"
