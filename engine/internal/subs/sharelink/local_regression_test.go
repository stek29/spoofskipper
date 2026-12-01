package sharelink

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPPathDoesNotBecomeProxyAuthority(t *testing.T) {
	for _, link := range []string{
		"https://web.test/path@proxy.test:443",
		"http://user:pass@web.test:80/path@proxy.test:8080",
	} {
		_, _, err := Decode(link)
		var refusal *Refusal
		require.ErrorAs(t, err, &refusal)
		require.Equal(t, "http-not-a-proxy", refusal.ID)
	}
	_, _, err := Decode("https://user:p%40ss@proxy.test:443/")
	require.NoError(t, err)
	_, _, err = Decode("trojan://unescaped/password@proxy.test:443")
	require.NoError(t, err)
}

func TestFallbackTransportValidation(t *testing.T) {
	base := "vless://" + testUUID + "@proxy.test:443?"
	for _, query := range []string{
		"sb.transport.type=bogus",
		"sb.transport.type=tcp",
		"sb.transport.type=WS",
		"type=ws&path=%2Fws&sb.transport.type=grpc",
		"type=grpc&sb.Transport.path=%2Fwrong",
		"sb.transport.type=grpc&sb.Transport.path=%2Fwrong",
	} {
		_, _, err := Decode(base + query)
		require.Error(t, err, query)
	}
	content, _ := decodeJSON(t, base+"sb.Transport.TYPE=grpc&sb.Transport.service_name=service")
	require.Contains(t, content, `"transport":{"type":"grpc","service_name":"service"}`)
	content, _ = decodeJSON(t, base+"type=ws&sb.Transport.Headers.X-Custom=kept")
	require.Contains(t, content, `"X-Custom":"kept"`)
}

func TestFallbackHysteriaSinglePorts(t *testing.T) {
	for _, scheme := range []string{"hysteria", "hysteria2"} {
		content, _ := decodeJSON(t, scheme+"://proxy.test:443?sb.server_ports=8443")
		require.Contains(t, content, `"server_ports":["8443:8443"]`)
		content, _ = decodeJSON(t, scheme+"://proxy.test:443?sb.server_ports=%228443%22")
		require.Contains(t, content, `"server_ports":"8443:8443"`)
		content, _ = decodeJSON(t, scheme+"://proxy.test:443?sb.server_ports="+url.QueryEscape(`["8443","9000:9001"]`))
		require.Contains(t, content, `"server_ports":["8443:8443","9000:9001"]`)
	}
}
