#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Check the zapret2 fw4 include with the real nft inside a minimal fw4 table.
# Needs nft and privileges to run a dry-run transaction (sudo on the CI runner).
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
files="$repo/openwrt/zapret2/files"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
nft=(nft)
if [[ $EUID != 0 ]]; then
    nft=(sudo nft)
fi

mkdir "$work/etc"
cp "$files/rules.nft" "$work/etc/rules.nft"
# Same shape as fw4: defines first, then the table-post includes at the end.
wrapper() {
    cat <<WRAPPER
define wan_devices = { "wan0" }
define lan_devices = { "br-lan" }
table inet fw4 {
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
	include "$1"
}
WRAPPER
}
sed "s|/etc/zapret2/|$work/etc/|" "$files/zapret2.nft" > "$work/include.nft"
wrapper "$work/include.nft" > "$work/ruleset.nft"
"${nft[@]}" -c -f "$work/ruleset.nft"

# A broken rules file must fail the check, and a missing one must not.
cp "$work/etc/rules.nft" "$work/good.nft"
echo 'this is not nft' >> "$work/etc/rules.nft"
if "${nft[@]}" -c -f "$work/ruleset.nft" 2>/dev/null; then
    echo 'a broken rules.nft passed the check' >&2
    exit 1
fi
rm "$work/etc/rules.nft"
"${nft[@]}" -c -f "$work/ruleset.nft"

# The shipped stub must be only the glob include.
grep -qxF 'include "/etc/zapret2/*.nft"' "$files/zapret2.nft"
