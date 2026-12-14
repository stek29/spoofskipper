#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

extra_command() { printf '%s\n' "$1" >> "$work/extra-command"; }
procd_open_instance() { printf 'open\n' >> "$work/procd"; }
procd_close_instance() { printf 'close\n' >> "$work/procd"; }
procd_set_param() { printf '%s\n' "$*" >> "$work/procd"; }
service_running() { [[ ${fixture_running:-0} == 1 ]]; }

# shellcheck source=openwrt/package/files/spoofskipper.init
source "$repo/openwrt/package/files/spoofskipper.init"
[[ $USE_PROCD == 1 && $PROG == /usr/bin/spoofskipper ]]
[[ $CLEANUP == /usr/libexec/spoofskipper-capture-cleanup ]]
[[ $CONFIG_DIR == /etc/spoofskipper && $CONFIG_FILE == spoofskipper.jsonnet ]]
[[ $STATE_DIR == /etc/spoofskipper/state && $RUNTIME_DIR == /var/run/spoofskipper ]]
[[ $SOCKET == "$RUNTIME_DIR/manager.sock" ]]
grep -qxF refresh "$work/extra-command"
grep -qxF resync "$work/extra-command"
grep -qxF rebench "$work/extra-command"
grep -qxF '/etc/spoofskipper/' "$repo/openwrt/package/files/spoofskipper.keep"

PROG="$work/bin"
CLEANUP="$work/bin"
CONFIG_DIR="$work/config"
STATE_DIR="$CONFIG_DIR/state"
RUNTIME_DIR="$work/run"
SOCKET="$RUNTIME_DIR/manager.sock"
export TEST_CTL_LOG="$work/ctl"
cat > "$PROG" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CTL_LOG"
STUB
chmod +x "$PROG"

start_service
[[ ! -e "$work/procd" && ! -d "$STATE_DIR" && ! -d "$RUNTIME_DIR" ]]
mkdir "$CONFIG_DIR"
touch "$CONFIG_DIR/$CONFIG_FILE"
(PKG_UPGRADE=1 start_service)
[[ ! -e "$work/procd" && ! -d "$STATE_DIR" && ! -d "$RUNTIME_DIR" ]]
start_service
[[ "$(find "$STATE_DIR" "$RUNTIME_DIR" -type d -perm 0700 | wc -l)" -eq 2 ]]
cat > "$work/expected" <<EXPECTED
open
command $CLEANUP -socket $SOCKET -supervise $PROG serve -config-dir $CONFIG_DIR -config $CONFIG_FILE -state-dir $STATE_DIR -socket $SOCKET -measurements-path $RUNTIME_DIR/measurements.json -syslog
file $PROG $CLEANUP
stdout 1
stderr 1
term_timeout 20
respawn 3600 5 5
close
EXPECTED
diff -u "$work/expected" "$work/procd"
rm "$work/procd"
fixture_running=1 PKG_UPGRADE=1 start_service
diff -u "$work/expected" "$work/procd"
service_stopped
reload_service
refresh
resync
rebench
[[ ! -S "$SOCKET" ]]
mkdir -p "$RUNTIME_DIR"
python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$SOCKET"
rebench --provider main --selector pick
cat > "$work/expected" <<EXPECTED
-socket $SOCKET -wait 22s
ctl reload -socket $SOCKET
ctl refresh -socket $SOCKET
ctl rebench -socket $SOCKET --provider main --selector pick
EXPECTED
diff -u "$work/expected" "$TEST_CTL_LOG"
