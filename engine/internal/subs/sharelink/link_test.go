package sharelink

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

const testUUID = "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"

func decodeJSON(t *testing.T, link string) (string, []string) {
	t.Helper()
	outbound, warnings, err := Decode(link)
	require.NoError(t, err)
	content, err := json.Marshal(outbound)
	require.NoError(t, err)
	return string(content), warnings
}

// uriComponent encodes as JavaScript's encodeURIComponent does: no "+".
func uriComponent(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func TestOtherTransports(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ link, want string }{
		"reality vision": {
			"vless://" + testUUID + "@192.0.2.1:443?security=reality&sni=www.example.com&pbk=KEY&sid=0123&spx=%2F&flow=xtls-rprx-vision&type=tcp&encryption=none#%D0%B8%D0%BC%D1%8F%20100%",
			`{"type":"vless","tag":"%D0%B8%D0%BC%D1%8F%20100%","server":"192.0.2.1","server_port":443,"uuid":"` + testUUID + `","flow":"xtls-rprx-vision",
			"tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"KEY","short_id":"0123"}}}`,
		},
		"name": {
			"vless://" + testUUID + "@192.0.2.1:443?security=none#%D0%B8%D0%BC%D1%8F%201",
			`{"type":"vless","tag":"имя 1","server":"192.0.2.1","server_port":443,"uuid":"` + testUUID + `"}`,
		},
		"ws early data in the path": {
			"vless://" + testUUID + "@example.org:443/?security=tls&type=ws&host=h.example.org&path=%2Fws%3Fa%3D1%26ed%3D2560&allowInsecure=1&packetEncoding=xudp",
			`{"type":"vless","server":"example.org","server_port":443,"uuid":"` + testUUID + `","packet_encoding":"xudp","tls":{"enabled":true,"insecure":true,"utls":{"enabled":true,"fingerprint":"chrome"}},
			"transport":{"type":"ws","path":"/ws?a=1","headers":{"Host":"h.example.org"},"max_early_data":2560,"early_data_header_name":"Sec-WebSocket-Protocol"}}`,
		},
		"grpc": {
			"vless://" + testUUID + "@example.org:443?security=tls&type=grpc&serviceName=svc&mode=gun",
			`{"type":"vless","server":"example.org","server_port":443,"uuid":"` + testUUID + `","tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"grpc","service_name":"svc"}}`,
		},
		"httpupgrade": {
			"vless://" + testUUID + "@example.org:80?type=httpupgrade&host=h&path=%2Fu",
			`{"type":"vless","server":"example.org","server_port":80,"uuid":"` + testUUID + `","transport":{"type":"httpupgrade","host":"h","path":"/u"}}`,
		},
		"trojan": {
			"trojan://pass%3Aw%40rd@example.org:443?sni=s.example.org&type=http&host=a,b&path=%2Fh",
			`{"type":"trojan","server":"example.org","server_port":443,"password":"pass:w@rd","tls":{"enabled":true,"server_name":"s.example.org","utls":{"enabled":true,"fingerprint":"chrome"}},
			"transport":{"type":"http","host":["a","b"],"path":"/h"}}`,
		},
	} {
		content, warnings := decodeJSON(t, test.link)
		require.Empty(t, warnings, name)
		require.JSONEq(t, test.want, content, name)
	}
}

func TestWarnings(t *testing.T) {
	t.Parallel()
	_, warnings := decodeJSON(t, "vless://"+testUUID+"@example.org:443?security=reality&pbk=K&ech=E&fm=F&type=grpc&authority=a")
	require.Len(t, warnings, 3)
}

func TestRealityPQV(t *testing.T) {
	t.Parallel()
	base := "vless://" + testUUID + "@example.org:443?security=reality&pbk=K"
	for _, parameter := range []string{
		"&pqv=private-canary",
		"&PQV=private-canary",
		"&pqv=&PQV=private-canary",
		"&PQV=private-canary&pqv=",
	} {
		outbound, warnings, err := Decode(base + parameter)
		require.Nil(t, outbound)
		require.Empty(t, warnings)
		var refusal *Refusal
		require.ErrorAs(t, err, &refusal)
		require.Equal(t, "reality-pqv", refusal.ID)
		require.EqualError(t, err, "REALITY ML-DSA-65 server verification (pqv) is not supported")
	}
	for _, parameter := range []string{"", "&pqv="} {
		outbound, warnings, err := Decode(base + parameter)
		require.NoError(t, err)
		require.NotNil(t, outbound)
		require.Empty(t, warnings)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	for name, link := range map[string]string{
		"empty":            "",
		"not a link":       "hello",
		"scheme":           "gopher://example.org:70",
		"no user":          "vless://example.org:443",
		"empty user":       "vless://@example.org:443",
		"no port":          "vless://" + testUUID + "@example.org",
		"bad port":         "vless://" + testUUID + "@example.org:70000",
		"zero port":        "vless://" + testUUID + "@example.org:0",
		"no host":          "vless://" + testUUID + "@:443",
		"bad ipv6":         "vless://" + testUUID + "@[::1:443",
		"encryption":       "vless://" + testUUID + "@example.org:443?encryption=mlkem768x25519plus.native.0rtt.KEY",
		"security":         "vless://" + testUUID + "@example.org:443?security=xtls",
		"reality no key":   "vless://" + testUUID + "@example.org:443?security=reality",
		"kcp":              "vless://" + testUUID + "@example.org:443?type=kcp",
		"tcp http header":  "vless://" + testUUID + "@example.org:443?security=tls&type=tcp&headerType=http",
		"tcp other header": "vless://" + testUUID + "@example.org:443?type=tcp&headerType=srtp",
		"grpc mode":        "vless://" + testUUID + "@example.org:443?type=grpc&mode=other",
		"bad escape":       "vless://" + testUUID + "@example.org:443?type=ws&path=%zz",
	} {
		outbound, _, err := Decode(link)
		require.Error(t, err, name)
		require.Nil(t, outbound, name)
		// a link is a secret: the error does not repeat it
		require.NotContains(t, err.Error(), testUUID, name)
	}
}

// deniedIn finds an option a link may not set in what the decoder made of one.
func deniedIn(value any) string {
	node, isObject := value.(*object)
	if !isObject {
		return ""
	}
	for _, key := range node.keys {
		if reason := deniedOption(key, nil); reason != "" {
			return key
		}
		if found := deniedIn(node.values[key]); found != "" {
			return found
		}
	}
	return ""
}

func FuzzDecode(f *testing.F) {
	const canary = "5ec2e7aa-cana-4000-8000-5ec2e7000000"
	f.Add("trojan://p@example.org:443?type=ws&path=%2Fws%3Fed%3D2560#n")
	f.Add("vless://u@[::1]:1?security=reality&pbk=k&type=grpc")
	f.Add("vless://" + testUUID + "@h:1?security=tls&sb.tls.fragment=1&sb.multiplex.protocol=h2mux&sb.detour=x&sb.transport.type=ws&sb.transport.headers.A=b,c")
	f.Add("ss://" + b64url("aes-256-gcm:p") + "@h:1/?plugin=obfs-local%3Bobfs%3Dhttp&uot=1#n")
	f.Add("ss://" + b64("aes-256-gcm:p@h:1") + "#n")
	f.Add("socks://" + b64("u:p") + "@h:1")
	f.Add("hysteria2://p@h:1,2-3/?obfs=salamander&obfs-password=x&fm=" + uriComponent(`{"udp":[{"type":"salamander","settings":{"password":"p"}}],"quicParams":{"udpHop":{"ports":"1-2","interval":"3-4"}}}`))
	f.Add("tuic://" + testUUID + ":p@h:1?congestion_control=bbr&heartbeat_interval=10")
	f.Add("vmess://" + b64(`{"add":"h","port":"1","id":"`+testUUID+`","net":"ws","tls":"tls","path":"/p?ed=1","host":"x","type":"none"}`))
	f.Add("vmess://" + testUUID + "@h:1?type=grpc&mode=multi&serviceName=%2Fa%2FTun")
	f.Add("https://u:p@h:1?sni=s&fp=chrome")
	f.Add("vless://" + testUUID + "@h:1?security=tls&sb.tls=" + uriComponent(`{"enabled":true,"certificate_path":"/etc/passwd"}`) + "&sb.tls.alpn=" + uriComponent(`["h2"]`))
	f.Add("vless://" + testUUID + "@h:1?security=tls&type=xhttp&sb.transport.download=" + uriComponent(`{"server":"a","server_port":1,"detour":"x"}`) + "&sb.flow=xtls-rprx-vision")
	f.Add("hysteria://h:1?auth=a&obfs=xplus&obfsParam=p&mport=1-2")
	f.Add("anytls://p@h/?sni=s&insecure=1")
	f.Add("naive+https://u:p@h?extra-headers=A%3A%20b%0D%0AC%3A%20d")
	f.Fuzz(func(t *testing.T, link string) {
		// the user of the link is a secret: no message repeats it
		if strings.Count(link, "://") == 1 && !strings.Contains(link, canary) {
			scheme, rest, _ := strings.Cut(link, "://")
			_, warnings, err := Decode(scheme + "://" + canary + "@" + strings.TrimLeft(rest, "@"))
			if err != nil && strings.Contains(err.Error(), canary) {
				t.Fatalf("the error repeats the user of the link: %v", err)
			}
			for _, warning := range warnings {
				if strings.Contains(warning, canary) {
					t.Fatalf("a warning repeats the user of the link: %s", warning)
				}
			}
		}
		outbound, _, err := Decode(link)
		if err != nil {
			return
		}
		content, err := json.Marshal(outbound)
		if err != nil {
			t.Fatal(err)
		}
		// what is written is JSON that reads back, and has nothing a link may not set
		parsed, err := parseObject(content)
		if err != nil {
			t.Fatalf("the outbound does not read back: %v", err)
		}
		for _, key := range outbound.options.keys {
			if found := deniedIn(outbound.options.values[key]); found != "" {
				t.Fatalf("the outbound has the option %s, which a link may not set", found)
			}
			if deniedOption(key, nil) != "" {
				t.Fatalf("the outbound has the option %s, which a link may not set", key)
			}
		}
		if parsed.text("type") != outbound.Type {
			t.Fatal("the type of the outbound is not the type of the scheme")
		}
		// the options read into the structure of the type, with no option it does not have
		target := reflect.New(optionTypes[outbound.Type]).Interface()
		options, err := json.Marshal(outbound.options)
		if err != nil {
			t.Fatal(err)
		}
		err = json.UnmarshalContextDisallowUnknownFields(context.Background(), options, target)
		if err != nil && strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("the outbound has an option its type does not have: %v", err)
		}
	})
}
