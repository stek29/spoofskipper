#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

procd_open_instance() { printf 'open\n' >> "$work/procd"; }
procd_close_instance() { printf 'close\n' >> "$work/procd"; }
procd_set_param() { printf '%s\n' "$*" >> "$work/procd"; }
procd_append_param() { shift; printf 'arg %s\n' "$*" >> "$work/procd"; }
logger() { printf '%s\n' "$*" >> "$work/log"; }

# shellcheck source=openwrt/zapret2/files/zapret2.init
source "$repo/openwrt/zapret2/files/zapret2.init"
[[ $USE_PROCD == 1 && $PROG == /usr/bin/nfqws2 && $RUN_USER == daemon && $FWMARK == 0x40000000 ]]
[[ $CONFIG_FILE == /etc/zapret2/nfqws2.conf && $LUA_DIR == /usr/share/zapret2/lua ]]

# The shipped defaults are what the init script reads on a fresh install.
default_conf="$repo/openwrt/zapret2/files/nfqws2.conf"
grep -qxF -- '--qnum=200' "$default_conf"
grep -qxF -- '--blob=quic_dbank:@/usr/share/zapret2/files/quic_initial_dbankcloud_ru.bin' "$default_conf"
grep -qxF '/etc/zapret2/' "$repo/openwrt/zapret2/files/zapret2.keep"

CONFIG_FILE="$work/missing.conf"
if start_service; then
    echo 'start_service must fail without a configuration' >&2
    exit 1
fi
[[ ! -e "$work/procd" ]]
grep -q 'missing.conf is missing' "$work/log"

# Comments, blank lines, surrounding whitespace, CRLF and a missing final newline.
CONFIG_FILE="$work/nfqws2.conf"
printf '# comment\n\n  --qnum=200  \n\t# indented comment\r\n--lua-desync=fake:blob=x:repeats=6\r\n--filter-l7=discord,stun' > "$CONFIG_FILE"
start_service
cat > "$work/expected" <<EXPECTED
open
command $PROG --user=daemon --fwmark=0x40000000 --lua-init=@$LUA_DIR/zapret-lib.lua --lua-init=@$LUA_DIR/zapret-antidpi.lua --lua-init=@$LUA_DIR/zapret-auto.lua
arg --qnum=200
arg --lua-desync=fake:blob=x:repeats=6
arg --filter-l7=discord,stun
file $CONFIG_FILE
stdout 1
stderr 1
respawn 3600 5 5
close
EXPECTED
diff -u "$work/expected" "$work/procd"

# The shipped configuration yields exactly its non-comment lines.
rm "$work/procd"
CONFIG_FILE=$default_conf
start_service
grep -c '^arg ' "$work/procd" | grep -qx 7
