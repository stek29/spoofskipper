#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [[ $# != 7 ]]; then
    echo "usage: $0 APK VERSION INPUT_DIR NEW_RELEASE_DIR PRIVATE_PEM PUBLIC_PEM ASSET_BASE_URL" >&2
    exit 2
fi
apk=$1 version=$2 input=$3 release=$4 private=$5 public=$6 url=$7
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
mkdir "$release"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/keys"
cp "$public" "$work/keys/spoofskipper.pem"
openssl pkey -in "$private" -pubout -out "$work/derived.pem"
cmp "$work/derived.pem" "$public"

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
zapret2_tag=$(sed -nE 's/^ZAPRET2_TAG=v([0-9]+(\.[0-9]+)+)$/\1/p' "$repo/openwrt/zapret2/upstream.env")
[[ -n $zapret2_tag ]]
for name in spoofskipper spoofskipper-nowarp spoofskipper-ui zapret2; do
    pkgversion="$version-r1"
    [[ $name != zapret2 ]] || pkgversion="$zapret2_tag-r${version%%.*}"
    file="$name-$pkgversion.apk"
    arch=aarch64_cortex-a53
    [[ $name != spoofskipper-ui ]] || arch=noarch
    cp "$input/$file" "$release/$file"
    "$apk" adbdump --format json "$release/$file" > "$work/package.json"
    jq -e --arg name "$name" --arg version "$pkgversion" --arg arch "$arch" \
        '.info | .name == $name and .version == $version and .arch == $arch' "$work/package.json" >/dev/null
    # The SDK's mkpkg produces unsigned files. Only this first-signature
    # operation accepts them; verify the complete signed payload before indexing.
    "$apk" adbsign --allow-untrusted --reset-signatures --sign-key "$private" "$release/$file"
    "$apk" verify --keys-dir "$work/keys" "$release/$file"
done
"$apk" mkndx --keys-dir "$work/keys" --sign-key "$private" \
    --pkgname-spec "$url/\${name}-\${version}.apk" \
    --output "$release/packages.adb" "$release/"*.apk
"$apk" verify --keys-dir "$work/keys" "$release/packages.adb"
cp "$public" "$release/spoofskipper.pem"
cp "$input/build-info.txt" "$release/build-info.txt"
(cd "$release" && sha256sum ./*.apk packages.adb spoofskipper.pem build-info.txt > SHA256SUMS)
