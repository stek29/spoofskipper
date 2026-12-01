//go:build !with_naive_outbound

// SPDX-License-Identifier: GPL-3.0-or-later

package links

import C "github.com/sagernet/sing-box/constant"

func init() {
	unsupportedOutboundTypes[C.TypeNaive] = true
}
