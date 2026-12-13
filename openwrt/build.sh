#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

if [[ $# != 5 && ( $# != 6 || ${6-} != --without-ui ) ]]; then
    echo "usage: $0 SDK_DIR VERSION LINUX_ARM64_BINARY_DIR OUTPUT_DIR SOURCE_DATE_EPOCH [--without-ui]" >&2
    echo "LINUX_ARM64_BINARY_DIR holds spoofskipper, spoofskipper-capture-cleanup, nowarp/spoofskipper" >&2
    echo "and zapret2/ (staged by openwrt/zapret2/fetch.sh)" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
sdk=$(realpath -- "$1")
version=$2
binary_dir=$(realpath -- "$3")
output=$(realpath -m -- "$4")
epoch=$5
packages=(spoofskipper spoofskipper-nowarp)
if [[ $# == 5 ]]; then
    packages+=(spoofskipper-ui)
fi
# zapret2 is versioned by its pinned upstream release; the package revision is
# the feed's major version so each published release names a unique file.
zapret2_tag=$(sed -nE 's/^ZAPRET2_TAG=v([0-9]+(\.[0-9]+)+)$/\1/p' "$repo/openwrt/zapret2/upstream.env")

if [[ -z $zapret2_tag ]]; then
    echo 'openwrt/zapret2/upstream.env has no valid ZAPRET2_TAG' >&2
    exit 2
fi
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! $epoch =~ ^[1-9][0-9]*$ ]]; then
    echo 'expected an X.Y.Z version and a positive source timestamp' >&2
    exit 2
fi
# The zapret2 file name is upstream version plus the major here. A minor or patch
# version would republish that name with other contents.
if [[ $version != *.0.0 ]]; then
    echo 'the package version must be X.0.0 while zapret2 is in the feed' >&2
    exit 2
fi
if [[ ! -x "$sdk/staging_dir/host/bin/apk" || ! -d "$sdk/package" ]]; then
    echo 'an extracted APK-capable OpenWrt SDK is required' >&2
    exit 2
fi
for name in spoofskipper spoofskipper-capture-cleanup nowarp/spoofskipper zapret2/nfqws2; do
    binary="$binary_dir/$name"
    if ! LC_ALL=C readelf -h "$binary" | grep -E 'Machine:[[:space:]]+AArch64' >/dev/null; then
        echo "$name must be Linux ARM64 ELF" >&2
        exit 2
    fi
    if LC_ALL=C readelf -l "$binary" | grep 'INTERP' >/dev/null; then
        echo "$name must be statically linked" >&2
        exit 2
    fi
done

package_dir="$sdk/package/spoofskipper"
mkdir -- "$package_dir"
trap 'rm -rf -- "$package_dir"' EXIT
cp -R -- "$repo/openwrt/package/." "$package_dir/"
mkdir "$package_dir/src"
install -m755 "$binary_dir/spoofskipper" "$binary_dir/spoofskipper-capture-cleanup" "$package_dir/src/"
install -Dm755 "$binary_dir/nowarp/spoofskipper" "$package_dir/src/nowarp/spoofskipper"
install -Dm644 "$repo/engine/LICENSE" "$package_dir/src/LICENSE"
zapret2_dir="$sdk/package/zapret2"
mkdir -- "$zapret2_dir"
trap 'rm -rf -- "$package_dir" "$zapret2_dir"' EXIT
mkdir "$zapret2_dir/src"
cp -R -- "$repo/openwrt/zapret2/Makefile" "$repo/openwrt/zapret2/files" "$zapret2_dir/"
install -m755 "$binary_dir/zapret2/nfqws2" "$zapret2_dir/src/"
install -m644 "$binary_dir"/zapret2/zapret-{lib,antidpi,auto}.lua "$binary_dir/zapret2/LICENSE.txt" "$zapret2_dir/src/"
if [[ $# == 5 ]]; then
    python3 "$repo/openwrt/stage-clash-ui.py" "$package_dir/src"
fi

export LC_ALL=C SOURCE_DATE_EPOCH="$epoch" SPOOFSKIPPER_VERSION="$version"
export ZAPRET2_VERSION="$zapret2_tag" ZAPRET2_RELEASE="${version%%.*}"
# Keep the SDK target and toolchain while selecting only this package and its
# dependencies. The release SDK otherwise defaults to packaging all kmods.
if [[ -f "$sdk/.config" ]]; then
    sed -i -E '/^(# )?CONFIG_(ALL|ALL_KMODS|ALL_NONSHARED|PACKAGE_[^ =]+)(=| is not set)/d' "$sdk/.config"
fi
cat >> "$sdk/.config" <<'CONFIG'
# CONFIG_ALL is not set
# CONFIG_ALL_KMODS is not set
# CONFIG_ALL_NONSHARED is not set
CONFIG
printf 'CONFIG_PACKAGE_%s=m\n' "${packages[@]}" zapret2 >> "$sdk/.config"
make -C "$sdk" defconfig
if ! grep -qx 'CONFIG_USE_APK=y' "$sdk/.config" ||
   ! grep -Eq '^CONFIG_TARGET_ARCH_PACKAGES="aarch64(_[^"]*)?"$' "$sdk/.config" ||
   grep -Eq '^CONFIG_(ALL|ALL_KMODS|ALL_NONSHARED)=y$' "$sdk/.config"; then
    echo 'expected an ARM64 OpenWrt SDK with APK packaging enabled' >&2
    exit 2
fi
for name in "${packages[@]}" zapret2; do
    if ! grep -Fxq "CONFIG_PACKAGE_$name=m" "$sdk/.config"; then
        echo "the SDK did not select $name" >&2
        exit 2
    fi
done
make -C "$sdk" package/spoofskipper/clean package/zapret2/clean
make -C "$sdk" package/spoofskipper/compile package/zapret2/compile V=s

for name in "${packages[@]}" zapret2; do
    package="$name-$version-r1.apk"
    [[ $name != zapret2 ]] || package="zapret2-$zapret2_tag-r${version%%.*}.apk"
    mapfile -t artifacts < <(find "$sdk/bin/packages" -type f -name "$package")
    if [[ ${#artifacts[@]} != 1 ]]; then
        echo "expected one $package from the SDK" >&2
        exit 1
    fi
    install -Dm644 "${artifacts[0]}" "$output/$package"
done
