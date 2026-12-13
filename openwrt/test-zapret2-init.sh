#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercises the init script, the WAN set helper, the hotplug script and the fw4
# include with stubbed nft, jsonfilter and logger. Also runs the conffile parser
# under busybox ash when available.

set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
files="$repo/openwrt/zapret2/files"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

mkdir "$work/bin"
# nft logs its arguments and stdin. A table "exists" while $work/table does.
cat > "$work/bin/nft" <<'STUB'
#!/bin/sh
printf '%s\n' "nft $*" >> "$TEST_DIR/calls"
case "$*" in
"-c -f -")
	sed 's/^/| /' >> "$TEST_DIR/calls"
	[ ! -e "$TEST_DIR/fail-check" ] || { echo 'syntax error' >&2; echo line2 >&2; exit 1; } ;;
"-f -")
	in=$(cat)
	printf '%s\n' "$in" | sed 's/^/| /' >> "$TEST_DIR/calls"
	case $in in
	*include*)
		[ ! -e "$TEST_DIR/fail-load" ] || { echo 'kernel said no' >&2; exit 1; }
		touch "$TEST_DIR/table" ;;
	esac ;;
"list table"* | "list set"*) [ -e "$TEST_DIR/table" ] || exit 1 ;;
"delete table"*) rm -f "$TEST_DIR/table" ;;
esac
STUB
cat > "$work/bin/jsonfilter" <<'STUB'
#!/bin/sh
printf '%s\n' "jsonfilter $*" >> "$TEST_DIR/calls"
[ ! -e "$TEST_DIR/zone" ] || cat "$TEST_DIR/zone"
STUB
cat > "$work/bin/logger" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_DIR/log"
STUB
chmod +x "$work/bin/"*
export TEST_DIR="$work" PATH="$work/bin:$PATH"
reset() { rm -f "$work"/{calls,log,procd,fail-check,fail-load,zone,table,disabled,running}; }

procd_open_instance() { printf 'open\n' >> "$work/procd"; }
procd_close_instance() { printf 'close\n' >> "$work/procd"; }
procd_set_param() { printf '%s\n' "$*" >> "$work/procd"; }
procd_append_param() { shift; printf 'arg %s\n' "$*" >> "$work/procd"; }
# rc.common provides these.
enabled() { [[ ! -e "$work/disabled" ]]; }
running() { [[ -e "$work/running" ]]; }

# shellcheck source=openwrt/zapret2/files/zapret2.init
source "$files/zapret2.init"
[[ $USE_PROCD == 1 && $PROG == /usr/bin/nfqws2 && $RUN_USER == daemon && $FWMARK == 0x40000000 && $QNUM == 200 ]]
[[ $CONFIG_FILE == /etc/zapret2/nfqws2.conf && $RULES_FILE == /usr/share/zapret2/rules.nft ]]
[[ $OLD_RULES_FILE == /etc/zapret2/rules.nft ]]
[[ $LUA_DIR == /usr/share/zapret2/lua && $WAN_IFS == /usr/libexec/zapret2-wan-ifs ]]
grep -qxF '/etc/zapret2/' "$files/zapret2.keep"
grep -qxF -- '--blob=quic_dbank:@/usr/share/zapret2/files/quic_initial_dbankcloud_ru.bin' "$files/nfqws2.conf"
# The conffile is only the strategy; the init script owns the rest.
if grep -qE -- '^[[:space:]]*--(user|uid|qnum|fwmark|bind-fix4|bind-fix6)([=[:space:]]|$)' "$files/nfqws2.conf"; then
    echo 'nfqws2.conf must not set options the init script owns' >&2
    exit 1
fi
# The rules take the queue number and mark from the init script's defines, and
# carry no site policy (IPv6 call rejection lives in the site's firewall).
# shellcheck disable=SC2016
grep -q 'queue flags bypass to \$ZAPRET2_QNUM$' "$files/rules.nft"
# shellcheck disable=SC2016
[[ $(grep -c 'meta mark & \$ZAPRET2_MARK ' "$files/rules.nft") == 2 ]]
if grep -vE '^[[:space:]]*#' "$files/rules.nft" | grep -qE '0x40000000|to [0-9]|reject|ipv6|v6_|hook forward'; then
    echo 'rules.nft must use the defines and carry no IPv6 call policy' >&2
    exit 1
fi
# owned_opt matches the option itself and its =value form only.
for o in --user=daemon --qnum=200 --qnum --fwmark=0x1 --bind-fix4 --bind-fix6 --uid=0:0 --uid; do owned_opt "$o" >/dev/null; done
for o in --qnum2=1 --users --uids=1 --qn=200 --fwm=0x1 --filter-udp=1-65535 --lua-desync=fake ' --qnum=1' --qnum\ 200; do
    if owned_opt "$o" >/dev/null; then echo "owned_opt matched $o" >&2; exit 1; fi
done
# rules.nft is the table body: it must not carry the table statements itself.
if grep -qE '^(table|delete|flush)' "$files/rules.nft"; then
    echo 'rules.nft must contain only the table body' >&2
    exit 1
fi

RULES_FILE="$work/rules.nft"
OLD_RULES_FILE="$work/old-rules.nft"
CONFIG_FILE="$work/nfqws2.conf"
WAN_IFS="$files/zapret2-wan-ifs"
echo 'set s { type ifname }' > "$RULES_FILE"
printf '# comment\n\n  --filter-udp=1-65535  \n\t# indented comment\r\n--lua-desync=fake:blob=x:repeats=6\r\n--blob=x:"@a b" # kept\n--filter-l7=discord,stun' > "$CONFIG_FILE"

expected_procd() {
    cat <<EXPECTED
open
command $PROG --user=daemon --qnum=200 --fwmark=0x40000000 --bind-fix4 --bind-fix6 --lua-init=@$LUA_DIR/zapret-lib.lua --lua-init=@$LUA_DIR/zapret-antidpi.lua --lua-init=@$LUA_DIR/zapret-auto.lua
arg --filter-udp=1-65535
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
wrapper() {
    printf '| define ZAPRET2_QNUM = 200\n| define ZAPRET2_MARK = 0x40000000\n'
    printf '| table inet zapret2\n| delete table inet zapret2\n| table inet zapret2 {\n| include "%s"\n| }\n' "$RULES_FILE"
}
STATE_ARGS='-q -i /var/run/fw4.state -e @.zones[@.name="wan"].match_devices[*]'

# Start: wrap, validate, load, fill the WAN set, then run nfqws2.
reset
printf 'eth0\npppoe-wan\n' > "$work/zone"
start_service
diff -u <(
    echo 'nft -c -f -'; wrapper
    echo 'nft -f -'; wrapper
    echo 'nft list table inet zapret2'
    echo "jsonfilter $STATE_ARGS"
    echo 'nft -f -'
    echo '| flush set inet zapret2 zapret2_wan_ifs'
    echo '| add element inet zapret2 zapret2_wan_ifs { "eth0", "pppoe-wan" }'
) "$work/calls"
[[ ! -e "$work/log" ]]
diff -u <(expected_procd) "$work/procd"

# The shipped strategy passes through unchanged and quietly.
reset
printf 'eth0\n' > "$work/zone"
CONFIG_FILE="$files/nfqws2.conf" start_service
[[ ! -e "$work/log" ]]
diff -u <(grep -vE '^(#|$)' "$files/nfqws2.conf" | sed 's/^/arg /') <(grep '^arg ' "$work/procd")

# Upgrade from r35: a kept nfqws2.conf that still sets the options the init
# script now owns starts with the strategy only, one warning per dropped line.
# A leftover /etc/zapret2/rules.nft is ignored with a notice.
reset
printf 'eth0\n' > "$work/zone"
# The r35 default nfqws2.conf, minus its comments:
printf '%s\n' '--qnum=200' '--bind-fix4' '--bind-fix6' \
    '--blob=quic_dbank:@/usr/share/zapret2/files/quic_initial_dbankcloud_ru.bin' \
    '--filter-udp=1-65535' '--filter-l7=discord,stun' '--lua-desync=fake:blob=quic_dbank:repeats=6' > "$work/r35.conf"
printf '%s\n' '--user=root' '  --fwmark=0x1 ' >> "$work/r35.conf"
grep -qxF -- '--qnum=200' "$work/r35.conf"
echo 'chain v6_reject { }' > "$OLD_RULES_FILE"
CONFIG_FILE="$work/r35.conf" start_service
diff -u <(grep -vE '^(#|$)' "$files/nfqws2.conf" | sed 's/^/arg /') <(grep '^arg ' "$work/procd")
[[ $(sed -n 2p "$work/procd") == "$(expected_procd | sed -n 2p)" ]]
for o in --qnum --bind-fix4 --bind-fix6 --user --fwmark; do
    grep -q "daemon.warn.*ignoring '$o.*r35.conf: $o is set by the init script" "$work/log"
done
[[ $(grep -c 'daemon.warn' "$work/log") == 5 ]]
[[ $(grep -c "daemon.notice.*$OLD_RULES_FILE is no longer used" "$work/log") == 1 ]]
if grep -q "$OLD_RULES_FILE" "$work/calls"; then
    echo 'the old rules file must not be loaded' >&2
    exit 1
fi
grep -qF "include \"$RULES_FILE\"" "$work/calls"
rm "$OLD_RULES_FILE"

# A value-taking owned option with its value on the next line (as nfqws2's
# getopt_long would read it) drops both lines with one warning, skipping
# comments and blank lines in between; a bare one at the end is dropped alone.
# --uid is owned too: it would override --user.
reset
printf 'eth0\n' > "$work/zone"
printf '%s\n' '--qnum' '200' '--filter-udp=1' '--uid=0:0' '--fwmark' '# c' '' '0x1' '--bind-fix4' '--uid' '1:1' \
    '--lua-desync=x' '--user' > "$work/split.conf"
CONFIG_FILE="$work/split.conf" start_service
diff -u <(printf 'arg %s\n' '--filter-udp=1' '--lua-desync=x') <(grep '^arg ' "$work/procd")
diff -u <(grep 'daemon.warn' "$work/log" | sed "s|$work/split.conf|CONF|") - <<'WARN'
-t zapret2 -p daemon.warn ignoring '--qnum' '200' in CONF: --qnum is set by the init script; remove the lines
-t zapret2 -p daemon.warn ignoring '--uid=0:0' in CONF: --uid is set by the init script; remove the line
-t zapret2 -p daemon.warn ignoring '--fwmark' '0x1' in CONF: --fwmark is set by the init script; remove the lines
-t zapret2 -p daemon.warn ignoring '--bind-fix4' in CONF: --bind-fix4 is set by the init script; remove the line
-t zapret2 -p daemon.warn ignoring '--uid' '1:1' in CONF: --uid is set by the init script; remove the lines
-t zapret2 -p daemon.warn ignoring '--user' in CONF: --user is set by the init script; remove the line
WARN

# Repeating start is safe: it loads the same file again.
rm "$work/calls"
start_service
[[ $(grep -c '^nft -f -$' "$work/calls") == 2 ]]

# Upgrade of a disabled service: nothing starts, nothing is loaded.
reset
touch "$work/disabled"
PKG_UPGRADE=1 start_service
[[ ! -e "$work/calls" && ! -e "$work/procd" && ! -e "$work/table" ]]
# Disabled but running: procd must keep an instance, so start proceeds.
reset
touch "$work/disabled" "$work/running"
PKG_UPGRADE=1 start_service
diff -u <(expected_procd) "$work/procd"
# An upgrade of an enabled service, and a manual start of a disabled one, start.
reset
touch "$work/disabled"
start_service
diff -u <(expected_procd) "$work/procd"
reset
PKG_UPGRADE=1 start_service
diff -u <(expected_procd) "$work/procd"

# A rejected file is logged, never loaded, and nfqws2 still starts (fail-open).
reset
touch "$work/fail-check"
start_service
[[ $(grep -c '^nft ' "$work/calls") == 1 ]]
grep -q 'daemon.err.*failed validation.*syntax error line2' "$work/log"
diff -u <(expected_procd) "$work/procd"
touch "$work/running"
if reload_service; then
    echo 'reload must report a rejected file' >&2
    exit 1
fi
[[ ! -e "$work/table" ]]

# Top-level commands in rules.nft are refused before nft sees the file.
for bad in $'flush ruleset' $'  delete table inet fw4' $'add table ip x' $'chain a { }\n}\ndelete table inet fw4\ntable inet zapret2 {' $'chain a { } ; delete table inet fw4' $'} include "/x"'; do
    reset
    { cat "$files/rules.nft"; printf '%s\n' "$bad"; } > "$RULES_FILE"
    if load_rules; then
        echo "rules guard accepted: $bad" >&2
        exit 1
    fi
    grep -q 'daemon.err.*top-level command' "$work/log"
    [[ ! -e "$work/calls" ]]
done
cp "$files/rules.nft" "$RULES_FILE"
reset
load_rules

# A load failure after validation is reported too.
reset
touch "$work/fail-load"
if load_rules; then exit 1; fi
grep -q 'daemon.err.*loading.*kernel said no' "$work/log"

# Reload while stopped must not create the table.
reset
if reload_service; then exit 1; fi
grep -q 'reload ignored' "$work/log"
[[ ! -e "$work/calls" && ! -e "$work/table" ]]
# Reload while running loads it.
touch "$work/running"
reload_service
[[ -e "$work/table" ]]

# Empty zone: warn and leave the set empty. -q stays quiet.
reset
touch "$work/table"
sh "$WAN_IFS"
diff -u <(echo '| flush set inet zapret2 zapret2_wan_ifs') <(grep '^| ' "$work/calls")
grep -q 'daemon.warn.*zone wan has no devices' "$work/log"
rm "$work/log"
sh "$WAN_IFS" -q
[[ ! -e "$work/log" ]]
# Unusable names are skipped.
reset
touch "$work/table"
printf 'ok0\nbad"name\nwlan*\n' > "$work/zone"
sh "$WAN_IFS" -q
diff -u <(printf '%s\n' '| flush set inet zapret2 zapret2_wan_ifs' '| add element inet zapret2 zapret2_wan_ifs { "ok0" }') <(grep '^| ' "$work/calls")
[[ $(grep -c 'ignoring wan device' "$work/log") == 2 ]]
# No table: exit quietly without touching anything.
reset
sh "$WAN_IFS"
diff -u <(echo 'nft list table inet zapret2') "$work/calls"
[[ ! -e "$work/log" ]]

# Missing nfqws2.conf: reported, and nothing is loaded.
reset
CONFIG_FILE="$work/none.conf"
if start_service; then exit 1; fi
grep -q 'none.conf is missing' "$work/log"
[[ ! -e "$work/procd" && ! -e "$work/calls" && ! -e "$work/table" ]]
CONFIG_FILE="$work/nfqws2.conf"

# Stop removes only our table.
reset
touch "$work/table"
stop_service
diff -u <(echo 'nft delete table inet zapret2') "$work/calls"

# Hotplug: only ifup/ifdown, and only the set (the helper does nothing without a table).
export ZAPRET2_WAN_IFS="$files/zapret2-wan-ifs"
hotplug() { ACTION=$1 sh "$files/zapret2.hotplug"; }
reset
printf 'eth1\n' > "$work/zone"
hotplug ifup
diff -u <(echo 'nft list table inet zapret2') "$work/calls"
touch "$work/table"
rm "$work/calls"
hotplug ifstatus
[[ ! -e "$work/calls" ]]
hotplug ifdown
if grep -qE 'nft (-c|delete)' "$work/calls" || grep -q 'include' "$work/calls" || [[ -e "$work/log" ]]; then
    echo 'hotplug must only refresh the set, quietly' >&2
    exit 1
fi
grep -q '"eth1"' "$work/calls"

# fw4 include: nothing when stopped; refresh when running with a table;
# reload (recreate) when running without one. It never calls fw4.
mkdir "$work/etc-init"
cat > "$work/etc-init/zapret2" <<'STUB'
#!/bin/sh
printf '%s\n' "init $*" >> "$TEST_DIR/calls"
case $1 in running) [ -e "$TEST_DIR/running" ] ;; reload) touch "$TEST_DIR/table" ;; esac
STUB
chmod +x "$work/etc-init/zapret2"
include() { sed "s|/etc/init.d/zapret2|$work/etc-init/zapret2|; s|/usr/libexec/zapret2-wan-ifs|$WAN_IFS|" "$files/zapret2.fw4include" > "$work/include.sh"; sh -c ". '$work/include.sh'"; }
reset
printf 'eth1\n' > "$work/zone"
include
diff -u <(echo 'init running') "$work/calls"
touch "$work/running" "$work/table"
rm "$work/calls"
include
grep -q '"eth1"' "$work/calls"
if grep -q 'init reload' "$work/calls"; then exit 1; fi
rm "$work/table" "$work/calls"
include
diff -u <(printf '%s\n' 'init running' 'nft list table inet zapret2' 'init reload') "$work/calls"
if grep -hv '^#' "$files/zapret2.fw4include" "$files/zapret2-wan-ifs" "$files/zapret2.init" | grep -qE '(^|[|;&(])[[:space:]]*fw4 '; then
    echo 'nothing the include runs may call fw4 (its lock is held)' >&2
    exit 1
fi
grep -q 'path=/usr/share/zapret2/fw4-include' "$files/zapret2.uci-defaults"

# The conffile parser under busybox ash, as on the router. CI installs busybox;
# elsewhere a missing one is reported as skipped.
if ! command -v busybox >/dev/null || ! busybox ash -c : 2>/dev/null; then
    if [[ -n ${CI:-} ]]; then
        echo 'busybox ash is required in CI' >&2
        exit 1
    fi
    echo 'SKIP: busybox ash unavailable; conffile parser not tested under ash' >&2
else
    reset
    printf '# c\n  --a=1 \r\n--qnum=7\n--fwmark\n0x1\n\n--b=2' > "$work/ash.conf"
    # shellcheck disable=SC2016
    out=$(busybox ash -c '
        procd_open_instance() { :; }; procd_close_instance() { :; }; procd_set_param() { :; }
        logger() { printf "%s\n" "$*" >> "$TEST_DIR/log"; }
        procd_append_param() { shift; printf "%s\n" "$*"; }
        . "$1"; CONFIG_FILE=$2; RULES_FILE=$3; OLD_RULES_FILE=$2.none; WAN_IFS=/bin/true; start_service' ash "$files/zapret2.init" "$work/ash.conf" "$RULES_FILE")
    [[ $out == $'--a=1\n--b=2' ]]
    grep -q "daemon.warn.*ignoring '--qnum=7'" "$work/log"
    grep -q "daemon.warn.*ignoring '--fwmark' '0x1'" "$work/log"
fi
echo ok
