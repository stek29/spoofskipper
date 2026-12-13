#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Check rules.nft, wrapped as the init script does (with its queue number and
# mark defines), with the real nft: syntax, idempotent loading, empty WAN set,
# no IPv6 call policy, the defines reaching the rules and that broken files fail
# validation. Needs nft and, for the load tests,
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

# rules.nft is only the table body; the init script wraps it. Use that wrapper.
# shellcheck source=openwrt/zapret2/files/zapret2.init
source "$files/zapret2.init"
logger() { :; }
# Same two steps as load_rules: the guard, then nft's own validation.
check() { RULES_FILE=$1 rules_guard && RULES_FILE=$1 rules_script | "${priv[@]}" nft -c -f - 2>/dev/null; }
check "$files/rules.nft"

# Broken input fails validation, including top-level statements that would
# take the firewall down if the file were loaded as a complete script.
i=0
for bad in 'this is not nft' 'flush ruleset' 'delete table inet fw4' 'table inet fw4 { }' '} table ip x {' $'chain a { }\n}\ndelete table inet fw4\ntable inet zapret2 {'; do
    i=$((i + 1))
    { cat "$files/rules.nft"; echo "$bad"; } > "$work/bad$i.nft"
    if check "$work/bad$i.nft"; then
        echo "rules.nft accepted: $bad" >&2
        exit 1
    fi
done
if check "$work/missing.nft"; then
    echo 'a missing rules file passed validation' >&2
    exit 1
fi

# Load into a private network namespace: twice (idempotent), with an empty WAN
# set, then fill it the way the init script does, and check the other tables.
cat > "$work/load.sh" <<'LOAD'
set -eu
files=$1 zbin=$2 wrapper=$3 other=$4
nft add table inet fw4
nft -f "$wrapper"
nft -f "$wrapper"
[ -z "$(nft list set inet zapret2 zapret2_wan_ifs | grep elements)" ]
mkdir -p "$zbin"
cat > "$zbin"/jsonfilter <<'JF'
#!/bin/sh
printf 'wan0\npppoe-wan\n'
JF
chmod +x "$zbin"/jsonfilter
PATH=$zbin:$PATH sh "$files/zapret2-wan-ifs"
nft list set inet zapret2 zapret2_wan_ifs | grep -q '"wan0"'
nft list set inet zapret2 zapret2_wan_ifs | grep -q '"pppoe-wan"'
nft list ruleset | grep -q 'queue flags bypass to 200'
[ "$(nft list ruleset | grep -c 'meta mark & 0x40000000 ')" = 2 ]
# Site policy is not the package's: no forward hook, no reject.
if nft list table inet zapret2 | grep -Eq 'reject|hook forward|ipv6'; then exit 1; fi
# The init script's values are the only source of the queue number and mark.
nft -f "$other"
nft list ruleset | grep -q 'queue flags bypass to 321'
[ "$(nft list ruleset | grep -c 'meta mark & 0x20000000 ')" = 2 ]
if nft list ruleset | grep -Eq 'to 200|0x40000000'; then exit 1; fi
# Deleting our table leaves other tables alone.
nft delete table inet zapret2
nft list table inet fw4 >/dev/null
if nft list table inet zapret2 2>/dev/null; then exit 1; fi
LOAD
if ! "${priv[@]}" unshare -n true 2>/dev/null; then
    echo 'network namespaces unavailable; skipping load tests' >&2
    exit 0
fi
RULES_FILE="$files/rules.nft" rules_script > "$work/wrapper.nft"
RULES_FILE="$files/rules.nft" QNUM=321 FWMARK=0x20000000 rules_script > "$work/other.nft"
"${priv[@]}" unshare -n sh "$work/load.sh" "$files" "$work/zbin" "$work/wrapper.nft" "$work/other.nft"
