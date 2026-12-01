// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"context"
	stdjson "encoding/json"
	"errors"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

var ErrUnsupportedOutbound = errors.New("outbound is not supported by this runtime")

// The runtime registry includes constructors that only report a removed or
// uncompiled protocol. Options being registered does not imply runtime support.
var unsupportedOutboundTypes = map[string]bool{
	C.TypeShadowsocksR: true,
	C.TypeWireGuard:    true,
}

var quicIncluded = true

var outboundOptionsContext = service.ContextWith[option.OutboundOptionsRegistry](context.Background(), include.OutboundRegistry())

// ValidateOutbound checks build support and the runtime's option schema without
// constructing a client, reading local files or contacting a proxy. Call it again
// after transformations, before accepting a provider snapshot. Errors never
// contain the outbound's fields or the runtime decoder's private diagnostics.
func ValidateOutbound(outbound map[string]any) error {
	kind, ok := outbound["type"].(string)
	if !ok || kind == "" || unsupportedOutboundTypes[kind] {
		return ErrUnsupportedOutbound
	}
	if transport, ok := outbound["transport"].(map[string]any); ok && transport["type"] == "quic" && !quicIncluded {
		return ErrUnsupportedOutbound
	}
	data, err := stdjson.Marshal(outbound)
	if err != nil {
		return errInvalidLink
	}
	var decoded option.Outbound
	if err := json.UnmarshalContext(outboundOptionsContext, data, &decoded); err != nil {
		return errInvalidLink
	}
	return nil
}
