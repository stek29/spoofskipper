#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run inside a disposable Linux container with no external network. Mount the
# Linux engine test binary at /egress.test and disable IPv4 reverse-path checks.
set -eu
if [ "${SS_TEST_EGRESS_RPDB_SANDBOX:-}" != disposable ] || [ ! -x /egress.test ]; then
    echo 'The RPDB fixture requires a disposable namespace and /egress.test.' >&2
    exit 2
fi
ip netns add cpeer
ip link set lo up
ip -n cpeer link set lo up
ip -n cpeer addr add 192.0.2.53/32 dev lo
ip link add ca type veth peer name pa
ip link add cb type veth peer name pb
ip link set pa netns cpeer
ip link set pb netns cpeer
ip addr add 198.51.100.1/30 dev ca
ip addr add 198.51.100.5/30 dev cb
ip -n cpeer addr add 198.51.100.2/30 dev pa
ip -n cpeer addr add 198.51.100.6/30 dev pb
ip link set ca up
ip link set cb up
ip -n cpeer link set pa up
ip -n cpeer link set pb up
ip route add blackhole 192.0.2.53/32
ip rule add pref 900 fwmark 0x40000000/0x40000000 lookup 198
ip rule add pref 901 fwmark 0x40000000/0x40000000 lookup 199
ip route add 192.0.2.53 via 198.51.100.2 dev ca src 198.51.100.1 table 198
ip route add 192.0.2.53 via 198.51.100.6 dev cb src 198.51.100.5 table 199
ip route get 192.0.2.53 mark 0x40000000
SS_TEST_EGRESS_RPDB=isolated /egress.test -test.v -test.run 'TestSystemBootstrap' -test.timeout 30s
