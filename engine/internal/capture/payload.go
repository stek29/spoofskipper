// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"encoding/hex"
	"fmt"
	"slices"
	"time"
)

// NFTExtra narrows initial kernel admission only. The TUN route sees the
// transport and destination scope, including for packets after the handshake.
type NFTExtra struct {
	Payload     []PayloadCheck
	FlowTimeout time.Duration
}

type PayloadCheck struct {
	Offset uint32
	Bytes  []byte
}

func (n *NFTExtra) equal(o *NFTExtra) bool {
	if n == nil || o == nil {
		return n == o
	}
	return n.FlowTimeout == o.FlowTimeout && slices.EqualFunc(n.Payload, o.Payload, func(a, b PayloadCheck) bool {
		return a.Offset == b.Offset && slices.Equal(a.Bytes, b.Bytes)
	})
}

func parseNFTExtra(raw any, where string) (*NFTExtra, error) {
	obj, ok := raw.(object)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", where)
	}
	if err := objectFields(obj, where, "payload", "flow_timeout"); err != nil {
		return nil, err
	}
	value, _ := obj["flow_timeout"].(string)
	ttl, err := time.ParseDuration(value)
	if err != nil || ttl < time.Second || ttl > time.Hour || ttl%time.Second != 0 {
		return nil, fmt.Errorf("%s.flow_timeout must be 1s to 1h in whole seconds", where)
	}
	items, _ := obj["payload"].([]any)
	if len(items) == 0 || len(items) > 16 {
		return nil, fmt.Errorf("%s.payload requires 1 to 16 checks", where)
	}
	n := &NFTExtra{FlowTimeout: ttl}
	for i, item := range items {
		check, _ := item.(object)
		path := fmt.Sprintf("%s.payload[%d]", where, i)
		if err := objectFields(check, path, "offset", "hex"); err != nil {
			return nil, err
		}
		off, ok := uintValue(check["offset"], 255-8)
		encoded, _ := check["hex"].(string)
		if !ok || len(encoded) == 0 || len(encoded) > 32 {
			return nil, fmt.Errorf("%s requires UDP byte offset 0..247 and 1..16 hex-encoded bytes", path)
		}
		data, err := hex.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("%s.hex must contain complete hexadecimal bytes", path)
		}
		n.Payload = append(n.Payload, PayloadCheck{uint32(off), data})
	}
	return n, nil
}
