//go:build !with_quic

// SPDX-License-Identifier: GPL-3.0-or-later

package links

import C "github.com/sagernet/sing-box/constant"

func init() {
	quicIncluded = false
	for _, kind := range []string{C.TypeHysteria, C.TypeHysteria2, C.TypeTUIC} {
		unsupportedOutboundTypes[kind] = true
	}
}
