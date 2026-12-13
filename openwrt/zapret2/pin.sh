#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Pin a new upstream zapret2 release: pin.sh vX.Y.Z rewrites upstream.env with
# the tag and the SHA-256 of its release tarball, checked against the digest
# GitHub publishes for the asset. Review the upstream changelog,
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
curl --fail --silent --show-error --location --retry 3 -o "$tmp/zapret2.tar.gz" \
    "https://github.com/bol-van/zapret2/releases/download/$tag/zapret2-$tag.tar.gz"
sum=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$tmp/zapret2.tar.gz")
# Cross-check with the digest GitHub computed for the release asset.
published=$(curl --fail --silent --location --retry 3 \
    "https://api.github.com/repos/bol-van/zapret2/releases/tags/$tag" |
    python3 -c 'import json,sys
name = "zapret2-" + sys.argv[1] + ".tar.gz"
print(next(a.get("digest") or "" for a in json.load(sys.stdin)["assets"] if a["name"] == name))' "$tag")
if [[ $published != "sha256:$sum" ]]; then
    echo "downloaded sha256 $sum does not match the GitHub release asset digest '$published'" >&2
    exit 1
fi
cat > "$here/upstream.env" <<ENV
# Pinned upstream zapret2 release consumed by fetch.sh. Renovate updates both
# lines; or run \`bash openwrt/zapret2/pin.sh vX.Y.Z\`.
ZAPRET2_TAG=$tag
ZAPRET2_SHA256=$sum
ENV
echo "pinned $tag $sum"
