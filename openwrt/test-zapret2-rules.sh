#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Check rules.nft with the real nft: syntax, idempotent loading, empty WAN set
# and that a broken file fails validation. Needs nft and, for the load tests,
# network namespaces (sudo on the CI runner).
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
files="$repo/openwrt/zapret2/files"
work=$(mktemp -d)
priv=()
if [[ $EUID != 0 ]]; then
    priv=(sudo)
fi
# The namespace test creates root-owned files.
trap '"${priv[@]}" rm -rf -- "$work"' EXIT

# The file stands alone: it never needs fw4 or any define.
"${priv[@]}" nft -c -f "$files/rules.nft"

cp "$files/rules.nft" "$work/broken.nft"
echo 'this is not nft' >> "$work/broken.nft"
if "${priv[@]}" nft -c -f "$work/broken.nft" 2>/dev/null; then
    echo 'a broken rules.nft passed validation' >&2
    exit 1
fi
if "${priv[@]}" nft -c -f "$work/missing.nft" 2>/dev/null; then
    echo 'a missing rules file passed validation' >&2
    exit 1
fi

# Load into a private network namespace: twice (idempotent), with an empty WAN
# set, then fill it the way the init script does, and check the other tables.
cat > "$work/load.sh" <<'LOAD'
set -eu
files=$1 zbin=$2
nft add table inet fw4
nft -f "$files/rules.nft"
nft -f "$files/rules.nft"
[ -z "$(nft list set inet zapret2 zapret2_wan_ifs | grep elements)" ]
mkdir -p "$zbin"
cat > "$zbin"/fw4 <<'FW4'
#!/bin/sh
printf 'wan0\npppoe-wan\n'
FW4
chmod +x "$zbin"/fw4
PATH=$zbin:$PATH sh "$files/zapret2-wan-ifs"
nft list set inet zapret2 zapret2_wan_ifs | grep -q '"wan0"'
nft list set inet zapret2 zapret2_wan_ifs | grep -q '"pppoe-wan"'
nft list ruleset | grep -q 'queue flags bypass to 200'
# Deleting our table leaves other tables alone.
nft delete table inet zapret2
nft list table inet fw4 >/dev/null
if nft list table inet zapret2 2>/dev/null; then exit 1; fi
LOAD
if ! "${priv[@]}" unshare -n true 2>/dev/null; then
    echo 'network namespaces unavailable; skipping load tests' >&2
    exit 0
fi
"${priv[@]}" unshare -n sh "$work/load.sh" "$files" "$work/zbin"
