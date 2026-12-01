// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package engine

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func socketMarkControl(mark uint32) (func(string, string, syscall.RawConn) error, error) {
	if mark == 0 {
		return nil, nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return sockErr
	}, nil
}

// BootstrapDialer reaches providers before an instance is available. The
// container uses its main-table default interface. With a mark configured,
// policy routing on the host chooses the interface.
func BootstrapDialer(mark uint32) (*net.Dialer, error) {
	control := func(network, address string, raw syscall.RawConn) error {
		var device string
		if mark == 0 {
			target, err := netip.ParseAddrPort(address)
			if err != nil {
				return errors.New("bootstrap dial requires a resolved address")
			}
			if target.Addr().IsLoopback() {
				return nil
			}
			family := netlink.FAMILY_V4
			if target.Addr().Is6() && !target.Addr().Is4In6() {
				family = netlink.FAMILY_V6
			}
			routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
			if err != nil {
				return err
			}
			index := defaultInterface(routes)
			if index == 0 {
				return errors.New("no main-table default route for bootstrap")
			}
			iface, err := net.InterfaceByIndex(index)
			if err != nil {
				return err
			}
			device = iface.Name
		}
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			if mark != 0 {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			} else {
				sockErr = unix.BindToDevice(int(fd), device)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
	// DNS lookups need the same routing policy as the subsequent HTTP dial.
	resolverDialer := &net.Dialer{Control: control}
	return &net.Dialer{Control: control, Resolver: &net.Resolver{PreferGo: true, Dial: resolverDialer.DialContext}}, nil
}

func defaultInterface(routes []netlink.Route) int {
	var index, metric int
	for _, route := range routes {
		if route.Dst != nil {
			ones, _ := route.Dst.Mask.Size()
			if ones != 0 {
				continue
			}
		}
		if route.Type != unix.RTN_UNICAST || route.LinkIndex == 0 {
			continue
		}
		if index == 0 || route.Priority < metric {
			index, metric = route.LinkIndex, route.Priority
		}
	}
	return index
}
