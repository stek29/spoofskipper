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
	parsed, err := ParseProviderLink(link)
	return parsed.Outbound, parsed.Warnings, err
}

// Parsed is one share link parsed for a provider.
type Parsed struct {
	Outbound map[string]any
	// Warnings is the number of ignored settings.
	Warnings int
	// SuppliedFingerprint reports that the link named its uTLS fingerprint by a
	// name sing-box knows.
	SuppliedFingerprint bool
}

// ParseProviderLink is ParseLinkWithWarnings that also reports whether the
// link supplied its own uTLS fingerprint.
func ParseProviderLink(link string) (Parsed, error) {
	outbound, warnings, err := sharelink.Decode(link)
	if err != nil {
		var refusal *sharelink.Refusal
		if errors.As(err, &refusal) {
			switch refusal.ID {
			case "xhttp":
				return Parsed{}, ErrXHTTP
			case "http-not-a-proxy":
				return Parsed{}, ErrHTTPNotProxy
			case "vless-encryption", "certificate-pin", "reality-pqv":
				return Parsed{}, errors.New(sharelink.PlainMessage(err.Error(), nil))
			}
		}
		// Decoder diagnostics can include untrusted parameter names and values.
		return Parsed{}, errInvalidLink
	}
	data, err := singjson.Marshal(outbound)
	if err != nil {
		return Parsed{}, errInvalidLink
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var result map[string]any
	if err := decoder.Decode(&result); err != nil {
		return Parsed{}, errInvalidLink
	}
	result["tag"] = outbound.Tag
	if err := ValidateOutbound(result); err != nil {
		return Parsed{}, err
	}
	return Parsed{Outbound: result, Warnings: len(warnings), SuppliedFingerprint: outbound.SuppliedFingerprint}, nil
}
