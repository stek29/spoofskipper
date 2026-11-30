// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package engine

import (
	"net"
	"testing"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func TestBootstrapChoosesDefaultRoute(t *testing.T) {
	_, partial, _ := net.ParseCIDR("0.0.0.0/1")
	_, defaultDst, _ := net.ParseCIDR("0.0.0.0/0")
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, LinkIndex: 2, Dst: partial},
		{Type: unix.RTN_BLACKHOLE, LinkIndex: 3},
		{Type: unix.RTN_UNICAST, LinkIndex: 4, Priority: 50},
		{Type: unix.RTN_UNICAST, LinkIndex: 5, Dst: defaultDst, Priority: 10},
	}
	if index := defaultInterface(routes); index != 5 {
		t.Fatalf("main default index %d, want 5", index)
	}
	if index := defaultInterface(routes[:2]); index != 0 {
		t.Fatal("accepted a partial or non-unicast route")
	}
}
