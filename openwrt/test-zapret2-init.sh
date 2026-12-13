#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercises the init script, the WAN set helper and the hotplug script with
# stubbed nft, fw4 and logger. Also runs under busybox ash when available.

set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
files="$repo/openwrt/zapret2/files"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

mkdir "$work/bin"
cat > "$work/bin/nft" <<'STUB'
#!/bin/sh
printf '%s\n' "nft $*" >> "$TEST_DIR/calls"
case "$*" in
"-c -f"*) [ ! -e "$TEST_DIR/fail-check" ] || { echo 'syntax error' >&2; echo line2 >&2; exit 1; } ;;
"-f -") cat >> "$TEST_DIR/stdin" ;;
"-f"*) [ ! -e "$TEST_DIR/fail-load" ] || { echo 'kernel said no' >&2; exit 1; } ;;
"list set"*) [ -e "$TEST_DIR/table" ] || exit 1 ;;
esac
STUB
cat > "$work/bin/fw4" <<'STUB'
#!/bin/sh
printf '%s\n' "fw4 $*" >> "$TEST_DIR/calls"
[ ! -e "$TEST_DIR/zone-missing" ] || exit 1
[ ! -e "$TEST_DIR/zone" ] || cat "$TEST_DIR/zone"
STUB
cat > "$work/bin/logger" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_DIR/log"
STUB
chmod +x "$work/bin/"*
export TEST_DIR="$work" PATH="$work/bin:$PATH"
reset() { rm -f "$work"/{calls,stdin,log,procd,fail-check,fail-load,zone,zone-missing,table}; }

procd_open_instance() { printf 'open\n' >> "$work/procd"; }
procd_close_instance() { printf 'close\n' >> "$work/procd"; }
procd_set_param() { printf '%s\n' "$*" >> "$work/procd"; }
procd_append_param() { shift; printf 'arg %s\n' "$*" >> "$work/procd"; }

# shellcheck source=openwrt/zapret2/files/zapret2.init
source "$files/zapret2.init"
[[ $USE_PROCD == 1 && $PROG == /usr/bin/nfqws2 && $RUN_USER == daemon && $FWMARK == 0x40000000 ]]
[[ $CONFIG_FILE == /etc/zapret2/nfqws2.conf && $RULES_FILE == /etc/zapret2/rules.nft ]]
[[ $LUA_DIR == /usr/share/zapret2/lua && $WAN_IFS == /usr/libexec/zapret2-wan-ifs ]]
grep -qxF '/etc/zapret2/' "$files/zapret2.keep"
grep -qxF -- '--qnum=200' "$files/nfqws2.conf"
grep -qxF -- '--blob=quic_dbank:@/usr/share/zapret2/files/quic_initial_dbankcloud_ru.bin' "$files/nfqws2.conf"

RULES_FILE="$work/rules.nft"
CONFIG_FILE="$work/nfqws2.conf"
WAN_IFS="$files/zapret2-wan-ifs"
printf 'table inet zapret2\n' > "$RULES_FILE"
printf '# comment\n\n  --qnum=200  \n\t# indented comment\r\n--lua-desync=fake:blob=x:repeats=6\r\n--blob=x:"@a b" # kept\n--filter-l7=discord,stun' > "$CONFIG_FILE"

expected_procd() {
    cat <<EXPECTED
open
command $PROG --user=daemon --fwmark=0x40000000 --lua-init=@$LUA_DIR/zapret-lib.lua --lua-init=@$LUA_DIR/zapret-antidpi.lua --lua-init=@$LUA_DIR/zapret-auto.lua
arg --qnum=200
arg --lua-desync=fake:blob=x:repeats=6
arg --blob=x:"@a b" # kept
arg --filter-l7=discord,stun
file $CONFIG_FILE $PROG $LUA_DIR/zapret-lib.lua $LUA_DIR/zapret-antidpi.lua $LUA_DIR/zapret-auto.lua
stdout 1
stderr 1
respawn 3600 5 5
close
EXPECTED
}

# Start: validate, load, fill the WAN set, then run nfqws2.
reset
printf 'eth0\npppoe-wan\n' > "$work/zone"
start_service
diff -u <(cat <<EOF
nft -c -f $RULES_FILE
nft -f $RULES_FILE
fw4 -q zone wan
nft -f -
EOF
) "$work/calls"
diff -u <(printf '%s\n' 'flush set inet zapret2 zapret2_wan_ifs' \
    'add element inet zapret2 zapret2_wan_ifs { "eth0", "pppoe-wan" }') "$work/stdin"
[[ ! -e "$work/log" ]]
diff -u <(expected_procd) "$work/procd"

# Repeating start is safe: it loads the same file again.
rm "$work/calls"
start_service
[[ $(grep -c -- '-f '"$RULES_FILE" "$work/calls") == 2 ]]

# A rejected file is logged, never loaded, and nfqws2 still starts (fail-open).
reset
touch "$work/fail-check"
start_service
[[ $(grep -c . "$work/calls") == 1 ]]
grep -q 'daemon.err.*failed validation.*syntax error line2' "$work/log"
diff -u <(expected_procd) "$work/procd"
if reload_service; then
    echo 'reload must report a rejected file' >&2
    exit 1
fi
[[ ! -e "$work/stdin" ]]

# A load failure after validation is reported too.
reset
touch "$work/fail-load"
if load_rules; then exit 1; fi
grep -q 'daemon.err.*loading.*kernel said no' "$work/log"

# Empty or missing wan zone: warn and leave the set empty.
for case_file in zone-missing zone; do
    reset
    if [[ $case_file == zone-missing ]]; then touch "$work/zone-missing"; else : > "$work/zone"; fi
    start_service
    diff -u <(printf '%s\n' 'flush set inet zapret2 zapret2_wan_ifs') "$work/stdin"
    grep -q 'daemon.warn.*zone wan has no devices' "$work/log"
done
reset
printf 'ok0\nbad"name\nwlan*\n' > "$work/zone"
sh "$WAN_IFS" -q
diff -u <(printf '%s\n' 'flush set inet zapret2 zapret2_wan_ifs' 'add element inet zapret2 zapret2_wan_ifs { "ok0" }') "$work/stdin"
[[ $(grep -c 'ignoring wan device' "$work/log") == 2 ]]

# Missing nfqws2.conf: not started, reported.
reset
CONFIG_FILE="$work/none.conf"
if start_service; then exit 1; fi
grep -q 'none.conf is missing' "$work/log"
[[ ! -e "$work/procd" ]]

# Stop deletes only our table.
reset
stop_service
diff -u <(echo 'nft delete table inet zapret2') "$work/calls"

# Hotplug refreshes only the set, only for ifup/ifdown and only when loaded.
export ZAPRET2_WAN_IFS="$files/zapret2-wan-ifs" ZAPRET2_HOTPLUG_DELAY=0 ZAPRET2_HOTPLUG_LOCK="$work/lock"
printf 'eth1\n' > "$work/zone"
hotplug() { ACTION=$1 sh "$files/zapret2.hotplug"; for _ in $(seq 100); do [[ -d $work/lock ]] || break; sleep .05; done; }
reset
hotplug ifup
diff -u <(echo 'nft list set inet zapret2 zapret2_wan_ifs') "$work/calls"
touch "$work/table"
rm "$work/calls"
hotplug ifstatus
diff -u <(true) <(cat "$work/calls" 2>/dev/null || true)
hotplug ifdown
[[ $(grep -c '^nft -f -$' "$work/calls") == 2 ]]
if grep -qE 'nft (-c|-f /|delete)' "$work/calls" || grep -q 'daemon.warn' "$work/log" 2>/dev/null; then
    echo 'hotplug must only refresh the set, quietly' >&2
    exit 1
fi
[[ ! -d $work/lock ]]

# The same checks under busybox ash, as on the router.
if [[ -z ${ZAPRET2_TEST_ASH:-} ]] && command -v busybox >/dev/null && busybox ash -c : 2>/dev/null; then
    printf '# c\n  --a=1 \r\n\n--b=2' > "$work/ash.conf"
    # shellcheck disable=SC2016
    out=$(busybox ash -c '
        procd_open_instance() { :; }; procd_close_instance() { :; }; procd_set_param() { :; }
        procd_append_param() { shift; printf "%s\n" "$*"; }
        . "$1"; CONFIG_FILE=$2; RULES_FILE=$3; WAN_IFS=/bin/true; start_service' ash "$files/zapret2.init" "$work/ash.conf" "$RULES_FILE")
    [[ $out == $'--a=1\n--b=2' ]]
fi
echo ok
