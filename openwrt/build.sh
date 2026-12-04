#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

if [[ $# != 5 && ( $# != 6 || ${6-} != --without-ui ) ]]; then
    echo "usage: $0 SDK_DIR VERSION LINUX_ARM64_BINARY_DIR OUTPUT_DIR SOURCE_DATE_EPOCH [--without-ui]" >&2
    echo "LINUX_ARM64_BINARY_DIR holds spoofskipper, spoofskipper-capture-cleanup and nowarp/spoofskipper" >&2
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

if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! $epoch =~ ^[1-9][0-9]*$ ]]; then
    echo 'expected an X.Y.Z version and a positive source timestamp' >&2
    exit 2
fi
if [[ ! -x "$sdk/staging_dir/host/bin/apk" || ! -d "$sdk/package" ]]; then
    echo 'an extracted APK-capable OpenWrt SDK is required' >&2
    exit 2
fi
for name in spoofskipper spoofskipper-capture-cleanup nowarp/spoofskipper; do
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
if [[ $# == 5 ]]; then
    python3 "$repo/openwrt/stage-clash-ui.py" "$package_dir/src"
fi

export LC_ALL=C SOURCE_DATE_EPOCH="$epoch" SPOOFSKIPPER_VERSION="$version"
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
printf 'CONFIG_PACKAGE_%s=m\n' "${packages[@]}" >> "$sdk/.config"
make -C "$sdk" defconfig
if ! grep -qx 'CONFIG_USE_APK=y' "$sdk/.config" ||
   ! grep -Eq '^CONFIG_TARGET_ARCH_PACKAGES="aarch64(_[^"]*)?"$' "$sdk/.config" ||
   grep -Eq '^CONFIG_(ALL|ALL_KMODS|ALL_NONSHARED)=y$' "$sdk/.config"; then
    echo 'expected an ARM64 OpenWrt SDK with APK packaging enabled' >&2
    exit 2
fi
for name in "${packages[@]}"; do
    if ! grep -Fxq "CONFIG_PACKAGE_$name=m" "$sdk/.config"; then
        echo "the SDK did not select $name" >&2
        exit 2
    fi
done
make -C "$sdk" package/spoofskipper/clean
make -C "$sdk" package/spoofskipper/compile V=s

for name in "${packages[@]}"; do
    package="$name-$version-r1.apk"
    mapfile -t artifacts < <(find "$sdk/bin/packages" -type f -name "$package")
    if [[ ${#artifacts[@]} != 1 ]]; then
        echo "expected one $package from the SDK" >&2
        exit 1
    fi
    install -Dm644 "${artifacts[0]}" "$output/$package"
done
