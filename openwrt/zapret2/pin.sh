#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Pin a new upstream zapret2 release: pin.sh vX.Y.Z rewrites upstream.env with
# the tag and the SHA-256 of its release tarball. Review the upstream changelog,
# then bump VERSION_ENGINE in .env so a new package version is published.
set -euo pipefail

if [[ $# != 1 || ! $1 =~ ^v[0-9]+(\.[0-9]+)+$ ]]; then
    echo "usage: $0 vX.Y.Z" >&2
    exit 2
fi
tag=$1
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl --fail --location --retry 3 -o "$tmp/zapret2.tar.gz" \
    "https://github.com/bol-van/zapret2/releases/download/$tag/zapret2-$tag.tar.gz"
sum=$(sha256sum "$tmp/zapret2.tar.gz")
sum=${sum%% *}
cat > "$here/upstream.env" <<ENV
# Pinned upstream zapret2 release consumed by fetch.sh. Renovate tracks the tag;
# the checksum must change with it: run \`bash openwrt/zapret2/pin.sh vX.Y.Z\`.
ZAPRET2_TAG=$tag
ZAPRET2_SHA256=$sum
ENV
echo "pinned $tag $sum"
