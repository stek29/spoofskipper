#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run in an offline, disposable Linux container with NET_ADMIN, SYS_ADMIN,
# /dev/net/tun, ip-full, nft, Python 3 and IPv4/IPv6 forwarding enabled.
# Pass an official OpenWrt rootfs tarball matching the container architecture.
set -eu
if [ "${SS_TEST_FAKEIP_SANDBOX:-}" != disposable ] || [ "$#" -ne 1 ]; then
    echo "Use a disposable container and pass an OpenWrt rootfs tarball." >&2
    exit 2
fi

fixture=$(dirname "$0")/testdata/fakeip-network
root=$(mktemp -d)
socket=/var/run/ubus/ubus.sock
fake4=198.18.0.10
fake6=2001:db8:18::10
control4=203.0.113.10
control6=2001:db8:30::10
tun_pid=
ubus_pid=
netifd_pid=

cleanup() {
    for pid in "$tun_pid" "$netifd_pid" "$ubus_pid"; do
        [ -z "$pid" ] || kill "$pid" 2>/dev/null || :
    done
    ip netns del ss-lan 2>/dev/null || :
    ip netns del ss-wan 2>/dev/null || :
    # The disposable container removes the rootfs and its bind mounts.
}
trap cleanup EXIT

wait_for() {
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if "$@"; then return 0; fi
        sleep .2
    done
    echo "Timed out waiting for $*" >&2
    return 1
}

for side in lan wan; do
    ip netns add "ss-$side"
    ip link add "ss-$side" type veth peer name eth0 netns "ss-$side"
    ip link set "ss-$side" up
    ip -n "ss-$side" link set eth0 up
    ip -n "ss-$side" link set lo up
done
ip addr add 192.0.2.1/24 dev ss-lan
ip addr add 2001:db8:10::1/64 dev ss-lan nodad
ip -n ss-lan addr add 192.0.2.2/24 dev eth0
ip -n ss-lan addr add 2001:db8:10::2/64 dev eth0 nodad
ip -n ss-lan route add default via 192.0.2.1
ip -n ss-lan -6 route add default via 2001:db8:10::1

ip addr add 198.51.100.1/24 dev ss-wan
ip addr add 2001:db8:20::1/64 dev ss-wan nodad
ip -n ss-wan addr add 198.51.100.2/24 dev eth0
ip -n ss-wan addr add 2001:db8:20::2/64 dev eth0 nodad
ip -n ss-wan route add default via 198.51.100.1
ip -n ss-wan -6 route add default via 2001:db8:20::1
ip -n ss-wan addr add "$fake4/32" dev lo
ip -n ss-wan addr add "$fake6/128" dev lo nodad
ip -n ss-wan addr add "$control4/32" dev lo
ip -n ss-wan addr add "$control6/128" dev lo nodad
for table in main 181; do
    ip route add default via 198.51.100.2 table "$table"
    ip -6 route add default via 2001:db8:20::2 table "$table"
done

# Give the ordinary WAN policy a matching fwmark and an upstream default.
nft -f - <<'RULES'
table inet lab {
    chain prerouting {
        type filter hook prerouting priority mangle;
        iifname "ss-lan" meta mark set 0x40
    }
}
RULES
ip netns exec ss-wan nft -f - <<RULES
table inet received {
    counter fake4 {}
    counter fake6 {}
    chain input {
        type filter hook input priority filter;
        ip daddr $fake4 counter name fake4
        ip6 daddr $fake6 counter name fake6
    }
}
RULES

probe() {
    ip netns exec ss-lan ping "-$1" -W 1 -c 1 "$2" >/dev/null 2>&1
}

wait_for probe 4 "$fake4"
wait_for probe 6 "$fake6"
for name in fake4 fake6; do
    ip netns exec ss-wan nft list counter inet received "$name" | grep -Eq 'packets [1-9]'
    ip netns exec ss-wan nft reset counter inet received "$name" >/dev/null
done
echo "Both FakeIP targets answered via the ordinary WAN path before netifd started."

tar -xzf "$1" -C "$root"
for path in dev sys proc; do
    mount --bind "/$path" "$root/$path"
done
mkdir -p "$root/var/run/ubus"
cat > "$root/etc/config/network" <<'NETWORK'
config interface 'loopback'
    option proto 'static'
    option device 'lo'
    option ipaddr '127.0.0.1/8'

config rule 'wan4'
    option mark '0x40/0x40'
    option priority '500'
    option lookup '181'

config rule6 'wan6'
    option mark '0x40/0x40'
    option priority '500'
    option lookup '181'
NETWORK
cat "$fixture" >> "$root/etc/config/network"
chroot "$root" /sbin/ubusd -s "$socket" &
ubus_pid=$!
wait_for test -S "$root$socket"
chroot "$root" /sbin/netifd -s "$socket" -h /bin/true -S &
netifd_pid=$!

fallback_ready() {
    ip "-$1" route show table 180 2>/dev/null | grep -F "unreachable $2 " | grep -q 'metric 32760'
}

verify_blocked() {
    wait_for fallback_ready 4 198.18.0.0/15
    wait_for fallback_ready 6 2001:db8:18::/48
    for family in 4 6; do
        if [ "$family" = 4 ]; then
            fake=$fake4 control=$control4 source=192.0.2.2
        else
            fake=$fake6 control=$control6 source=2001:db8:10::2
        fi
        ip "-$family" route get "$control" from "$source" iif ss-lan mark 0x40 | grep -q 'dev ss-wan table 181'
        if ip "-$family" route get "$fake" from "$source" iif ss-lan mark 0x40 >/dev/null 2>&1; then
            echo "Expected an unreachable FakeIP route for IPv$family" >&2
            return 1
        fi
        if probe "$family" "$fake" || ping "-$family" -W 1 -c 1 "$fake" >/dev/null 2>&1; then
            echo "FakeIP traffic escaped to the WAN for IPv$family" >&2
            return 1
        fi
        probe "$family" "$control"
        ip netns exec ss-wan nft list counter inet received "fake$family" | grep -q 'packets 0 bytes 0'
    done
}

start_tun() {
    # The descriptor owns the TUN. Process exit removes it, as with sing-box.
    python3 - <<'PYTHON' &
import fcntl
import os
import signal
import struct
import subprocess

fd = os.open("/dev/net/tun", os.O_RDWR)
tunsetiff, iff_tun_no_pi = 0x400454CA, 0x1001
fcntl.ioctl(fd, tunsetiff, struct.pack("16sH22x", b"ss-tun", iff_tun_no_pi))
subprocess.run(["ip", "addr", "add", "192.0.2.5/30", "dev", "ss-tun"], check=True)
subprocess.run(["ip", "addr", "add", "2001:db8:40::1/126", "dev", "ss-tun", "nodad"], check=True)
subprocess.run(["ip", "link", "set", "ss-tun", "up"], check=True)
signal.pause()
PYTHON
    tun_pid=$!
}

tun_selected() {
    ip "-$1" route get "$2" from "$3" iif ss-lan mark 0x40 2>/dev/null | grep -q 'dev ss-tun table 180'
}

verify_tun() {
    wait_for tun_selected 4 "$fake4" 192.0.2.2
    wait_for tun_selected 6 "$fake6" 2001:db8:10::2
    fallback_ready 4 198.18.0.0/15
    fallback_ready 6 2001:db8:18::/48
    ip -4 addr show dev ss-tun | grep -q '192.0.2.5/30'
    ip -6 addr show dev ss-tun | grep -q '2001:db8:40::1/126'
}

stop_tun() {
    kill "-$1" "$tun_pid"
    wait "$tun_pid" 2>/dev/null || :
    tun_pid=
    if ip link show ss-tun >/dev/null 2>&1; then
        echo "The TUN survived the death of its owner" >&2
        return 1
    fi
}

verify_blocked
start_tun
verify_tun
stop_tun KILL
verify_blocked
start_tun
verify_tun
stop_tun TERM
verify_blocked
echo "Both FakeIP families fell back to unreachable on stop and crash. Marked dual-stack control traffic reached the WAN throughout."
