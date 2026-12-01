// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"bytes"
	"encoding/json"
	"errors"

	singjson "github.com/sagernet/sing/common/json"
	"github.com/stek29/spoofskipper/engine/internal/subs/sharelink"
)

var (
	ErrXHTTP        = errors.New("the xhttp transport is not supported by this sing-box")
	ErrHTTPNotProxy = errors.New("HTTP link is a web page, not a proxy")
	errInvalidLink  = errors.New("invalid or unsupported proxy link")
)

// ParseLink parses one share link into a sing-box outbound.
func ParseLink(link string) (map[string]any, error) {
	outbound, _, err := ParseLinkWithWarnings(link)
	return outbound, err
}

// ParseLinkWithWarnings also returns the number of ignored settings. Warning
// text can contain secrets.
func ParseLinkWithWarnings(link string) (map[string]any, int, error) {
	outbound, warnings, err := sharelink.Decode(link)
	if err != nil {
		var refusal *sharelink.Refusal
		if errors.As(err, &refusal) {
			switch refusal.ID {
			case "xhttp":
				return nil, 0, ErrXHTTP
			case "http-not-a-proxy":
				return nil, 0, ErrHTTPNotProxy
			case "vless-encryption", "certificate-pin", "reality-pqv":
				return nil, 0, errors.New(sharelink.PlainMessage(err.Error(), nil))
			}
		}
		// Decoder diagnostics can include untrusted parameter names and values.
		return nil, 0, errInvalidLink
	}
	data, err := singjson.Marshal(outbound)
	if err != nil {
		return nil, 0, errInvalidLink
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var result map[string]any
	if err := decoder.Decode(&result); err != nil {
		return nil, 0, errInvalidLink
	}
	result["tag"] = outbound.Tag
	if err := ValidateOutbound(result); err != nil {
		return nil, 0, err
	}
	return result, len(warnings), nil
}
