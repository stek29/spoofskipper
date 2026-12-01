#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
archive="$RUNNER_TEMP/openwrt-sdk.tar.zst"
sdk_dir="$RUNNER_TEMP/openwrt-sdk"
curl --fail --location --retry 3 "$OPENWRT_SDK_URL" -o "$archive"
printf '%s  %s\n' "$OPENWRT_SDK_SHA256" "$archive" | sha256sum --check
mkdir "$sdk_dir"
tar --zstd -xf "$archive" -C "$sdk_dir" --strip-components=1
rm "$archive"
printf 'OPENWRT_SDK_DIR=%s\n' "$sdk_dir" >> "$GITHUB_ENV"
