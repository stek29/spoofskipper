// SPDX-License-Identifier: GPL-3.0-or-later

// Package sharelink turns share links of proxy servers ("vless://...") into
// the options of sing-box outbounds.
//
// There is no single specification of these links. The VLESS and Trojan forms
// follow the proposal the Xray project keeps (XTLS/Xray-core discussion #716)
// and the links the common panels generate; where the generators disagree, the
// behaviour of Xray-core decides.
//
// Source: https://github.com/podkop-net/podkop-engine at commit 32bd083,
// patches/v1.14/0307-tools-decode-link-share-links-to-outbounds.patch,
// by FiyeroT, licensed under GPL-3.0-or-later.
//
// Local patches: HTTP authority/path disambiguation; case-insensitive fallback
// field validation and type ordering; final runtime option-schema validation;
// normalization of concrete Hysteria fallback ports to singleton ranges.
// The links adapter separately enforces the compiled runtime's protocol support.
//
// This package imports sing-box as an exception to the phase 0 import rule.
package sharelink
