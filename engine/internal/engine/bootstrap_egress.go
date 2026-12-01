// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"net"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/settings"
)

// SystemBootstrapDialer uses one socket policy for DNS and provider HTTP.
// The resolver's UDP and TCP connections go to the configured endpoint even
// when the system's resolver points at a stopped local service.
func SystemBootstrapDialer(policy settings.EgressPolicy) (*net.Dialer, error) {
	control, err := socketMarkControl(policy.BypassMark)
	if err != nil {
		return nil, err
	}
	const dialTimeout = 10 * time.Second
	resolverDialer := &net.Dialer{Control: control, Timeout: dialTimeout}
	endpoint := policy.DNSServer.String()
	return &net.Dialer{
		Control: control,
		Timeout: dialTimeout,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return resolverDialer.DialContext(ctx, network, endpoint)
			},
		},
	}, nil
}
