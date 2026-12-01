package sharelink

// The policy of the decoder: what a link may ask for that sing-box does not do.
//
// A link is refused when it would not work in sing-box or when a requested server
// identity check cannot be preserved. Client preferences such as a fingerprint or packet
// fragmentation can be reported as warnings when the outbound can still connect.
//
// refusals lists every refusal by its ID with what it rests on. "lab" is the interop
// stand against Xray-core 26.9.9 of 2026-10-08 (research_notes/r13/a1-lab.md in the
// repository of podkop-engine's sources).
var refusals = map[string]string{
	"no-link-form":          "tor, ssh, shadowtls and snell are configured as outbounds: nothing generates links for them",
	"security":              "a value of security other than none, tls and reality names a transport security sing-box does not have (xtls)",
	"fingerprint-reality":   "REALITY is built on uTLS: Xray refuses a fingerprint it does not know too",
	"reality-pqv":           "sing-box cannot preserve the requested ML-DSA-65 verification of the REALITY server",
	"vless-encryption":      "upstream sing-box does not support VLESS encryption",
	"certificate-pin":       "sing-box pins public keys, not whole certificates; replacing or ignoring the certificate hash would weaken the requested server identity check",
	"xhttp":                 "upstream sing-box does not support the xhttp transport",
	"flow":                  "a flow other than xtls-rprx-vision is not in sing-box; Xray has removed the older ones",
	"flow-transport":        "lab: with the flow over ws and grpc sing-box fails every connection itself, over httpupgrade Xray answers \"XTLS only supports TLS and REALITY directly\"; over xhttp Xray takes a flow only with VLESS Encryption, and with it the flow is taken over every transport; the http transport fails as ws does",
	"flow-no-tls":           "Vision works on a TLS connection: without TLS, REALITY or VLESS Encryption there is none",
	"finalmask":             "a mask of finalmask other than fragment and noise changes what goes over the wire, and the server expects it",
	"tcp-http-header-tls":   "lab: the HTTP header of the TCP transport works as the http transport of sing-box without TLS; with TLS that transport speaks HTTP/2",
	"tcp-header":            "a header type of the TCP transport other than none and http does not exist in Xray either",
	"grpc-mode":             "a gRPC mode other than gun and multi does not exist in Xray either",
	"grpc-custom-path":      "lab: sing-box makes the gRPC path /<escaped name>/Tun; a path of several segments or another stream name is not reached",
	"quic-security":         "the packet encryption of V2Ray's QUIC transport is not in sing-box",
	"quic-header":           "the packet headers of V2Ray's QUIC transport are not in sing-box",
	"kcp":                   "the mKCP transport is not in sing-box",
	"shadowsocks-transport": "Xray carries Shadowsocks over its transports, TLS and headers; sing-box speaks it only as it is",
	"http-not-a-proxy":      "an http or https address with a path, or without a port, is the address of a page or of a subscription; as a proxy it would send the traffic to a web server",
	"hysteria-protocol":     "the faketcp and wechat-video modes of Hysteria are not in sing-box",
	"hysteria-obfs":         "the first Hysteria has one obfuscation, xplus",
	"tuic-v4":               "TUIC v4 authenticates by a token; sing-box speaks v5, with a UUID and a password",
	"ports":                 "sing-box writes a list of ports out port by port when it builds the outbound; a list that repeats ranges would take the memory of the router",
	"spoof-fast-open":       "tls.spoof forges a ClientHello on an established connection; with tcp_fast_open the connection is made by the write of the real one, and every connection of the outbound fails",
	"sb-denied":             "a link may tune how its own server is reached; other objects of the configuration, the local route, local files, the limits of this host and features of the system are not its to set",
	"sb-unknown":            "the option named after sb. is not one this sing-box has for the outbound",
	"sb-value":              "the value does not read as the type the option has",
}
