// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func vmess(payload string) string {
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))
}

func TestParseLink(t *testing.T) {
	const uuid = "00000000-0000-4000-8000-000000000001"
	for link, want := range map[string]string{
		"vless://" + uuid + "@Example.COM:8443?security=reality&sni=sni.test&fp=chrome&pbk=KEY&sid=ab&flow=xtls-rprx-vision&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20DE":
		/**/ `{"type":"vless","tag":"🇩🇪 DE","server":"Example.COM","server_port":8443,"uuid":"` + uuid + `","flow":"xtls-rprx-vision",` +
			`"tls":{"enabled":true,"server_name":"sni.test","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"KEY","short_id":"ab"}}}`,
		"vless://" + uuid + "@[2001:db8::1]:443?type=ws&path=%2Fws&host=h.test&security=tls#%20a+b%20":
		/**/ `{"type":"vless","tag":" a+b ","server":"2001:db8::1","server_port":443,"uuid":"` + uuid + `",` +
			`"tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"ws","path":"/ws","headers":{"Host":"h.test"}}}`,
		"vless://" + uuid + "@h.test:443?type=http&host=a.test,+b.test&security=none":
		/**/ `{"type":"vless","tag":"","server":"h.test","server_port":443,"uuid":"` + uuid + `","transport":{"type":"http","host":["a.test","b.test"]}}`,
		"trojan://pa%40ss@h.test:443?type=grpc&serviceName=svc&security=tls&sni=s.test#t":
		/**/ `{"type":"trojan","tag":"t","server":"h.test","server_port":443,"password":"pa@ss",` +
			`"tls":{"enabled":true,"server_name":"s.test","utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"grpc","service_name":"svc"}}`,
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret")) + "@h.test:8388?plugin=obfs-local%3Bobfs%3Dhttp#s":
		/**/ `{"type":"shadowsocks","tag":"s","server":"h.test","server_port":8388,"method":"aes-128-gcm","password":"secret","plugin":"obfs-local","plugin_opts":"obfs=http"}`,
		"ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p:w@h.test:1")) + "#whole":
		/**/ `{"type":"shadowsocks","tag":"whole","server":"h.test","server_port":1,"method":"chacha20-ietf-poly1305","password":"p:w"}`,
		vmess(`{"v":"2","ps":" vm ","add":"h.test","port":"443","id":"` + uuid + `","aid":"0","net":"ws","path":"/p","host":"h.test","tls":"tls","sni":"s.test"}`):
		/**/ `{"type":"vmess","tag":" vm ","server":"h.test","server_port":443,"uuid":"` + uuid + `","security":"auto",` +
			`"transport":{"type":"ws","path":"/p","headers":{"Host":"h.test"}},"tls":{"enabled":true,"server_name":"s.test","utls":{"enabled":true,"fingerprint":"chrome"}}}`,
		vmess(`{"ps":"n","add":"h.test","port":8080,"id":"` + uuid + `","aid":0,"scy":"none","net":"tcp","tls":""}`):
		/**/ `{"type":"vmess","tag":"n","server":"h.test","server_port":8080,"uuid":"` + uuid + `","security":"auto"}`,
		"hy2://pw@h.test:8443?insecure=1&obfs=salamander&obfs-password=o#h":
		/**/ `{"type":"hysteria2","tag":"h","server":"h.test","server_port":8443,"password":"pw","tls":{"enabled":true,"insecure":true},` +
			`"obfs":{"type":"salamander","password":"o"}}`,
		"hysteria2://pw@h.test?sni=s.test&insecure=1":
		/**/ `{"type":"hysteria2","tag":"","server":"h.test","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"s.test","insecure":true}}`,
	} {
		got, err := ParseLink(link)
		if !quicIncluded && (strings.HasPrefix(link, "hy2://") || strings.HasPrefix(link, "hysteria2://")) {
			if !errors.Is(err, ErrUnsupportedOutbound) {
				t.Errorf("uncompiled protocol: want ErrUnsupportedOutbound, got %v", err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%.20s: %v", link, err)
			continue
		}
		var expected map[string]any
		if err := json.Unmarshal([]byte(want), &expected); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(got)
		var normalized map[string]any
		_ = json.Unmarshal(data, &normalized)
		if !reflect.DeepEqual(normalized, expected) {
			t.Errorf("%.20s:\n got %s\nwant %s", link, data, want)
		}
	}
}

// Errors are constant: links carry credentials.
func TestParseLinkErrors(t *testing.T) {
	for _, link := range []string{
		"socks://secret@h.test:99999", "vless://secret@h.test:99999", "vless://secret@[h.test",
		"ss://secret@h.test", "vless://uuid@h.test:443?type=secret",
		"vless://uuid@h.test:443?sb.secret=value", "ss://c2VjcmV0", "vmess://secret", vmess(`{"add":"h","id":"secret"}`),
		vmess(`{"add":"h","id":"secret","port":"x"}`), vmess(`{"add":"h","id":"secret","port":1,"ps":[1]}`),
	} {
		_, err := ParseLink(link)
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "h.test") {
			t.Errorf("%.12s: want a constant error, got %v", link, err)
		}
	}
}

func TestParseLinkRejectsRealityPQV(t *testing.T) {
	outbound, warnings, err := ParseLinkWithWarnings("vless://synthetic-user@h.test:443?security=reality&pbk=K&pqv=&PQV=synthetic-key")
	if outbound != nil || warnings != 0 || err == nil || err.Error() != "REALITY ML-DSA-65 server verification (pqv) is not supported" {
		t.Fatalf("want a constant refusal with no outbound or warnings, got warnings=%d, error=%v", warnings, err)
	}
}

func TestBody(t *testing.T) {
	plain := "vless://a@h\r\n  trojan://b@h  \nclash://x\n\nss://c"
	for _, body := range []string{plain, base64.StdEncoding.EncodeToString([]byte(plain)),
		" " + base64.RawURLEncoding.EncodeToString([]byte(plain)) + "\n"} {
		decoded := DecodeBody(body)
		if got := ExtractLinks(decoded); !reflect.DeepEqual(got, []string{"vless://a@h", "trojan://b@h", "ss://c"}) {
			t.Errorf("links %q", got)
		}
		if CountUnsupported(decoded) != 1 {
			t.Error("unsupported count")
		}
	}
	// Plain text that happens to be valid base64 stays as it is.
	if DecodeBody("abcd") != "abcd" {
		t.Error("decoded a body without links")
	}
}
