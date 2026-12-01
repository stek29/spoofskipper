// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestSystemBootstrapDNSAndTLS(t *testing.T) {
	for _, fixture := range []struct{ network, address, qtype string }{
		{"4", "127.0.0.1", "A"}, {"6", "::1", "AAAA"},
	} {
		t.Run("IPv"+fixture.network, func(t *testing.T) {
			endpoint, udp, tcp := bootstrapDNSFixture(t, fixture.network, fixture.address, fixture.qtype)
			const hostname = "example.com" // Covered by the standard httptest certificate.
			var names atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.ServerName == hostname && r.URL.Host == "" {
					names.Add(1)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			_ = server.Listener.Close()
			listener, err := net.Listen("tcp"+fixture.network, net.JoinHostPort(fixture.address, "0"))
			if err != nil {
				t.Fatal(err)
			}
			server.Listener = listener
			server.StartTLS()
			t.Cleanup(server.Close)
			_, port, _ := net.SplitHostPort(listener.Addr().String())
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			dialer, err := SystemBootstrapDialer(settings.EgressPolicy{Mode: "system", DNSServer: endpoint})
			if err != nil {
				t.Fatal(err)
			}
			transport := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			for _, host := range []string{hostname, "wrong-name.invalid"} {
				res, err := client.Get("https://" + net.JoinHostPort(host, port))
				if err == nil {
					res.Body.Close()
				}
				if (err == nil) != (host == hostname) || err != nil && !strings.Contains(err.Error(), "certificate") {
					t.Fatalf("TLS hostname verification for %s: %v", host, err)
				}
			}
			if names.Load() != 1 || udp.Load() < 1 || tcp.Load() < 2 {
				t.Fatalf("unexpected SNI, UDP query, TCP query counts: %d, %d, %d", names.Load(), udp.Load(), tcp.Load())
			}
		})
	}
}

func bootstrapDNSFixture(t *testing.T, family, address, qtype string) (netip.AddrPort, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp"+family, net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packetConn.Close() })
	listener, err := net.Listen("tcp"+family, packetConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var udp, tcp atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg).SetReply(request)
		q := request.Question[0]
		if w.LocalAddr().Network() == "udp" {
			udp.Add(1)
			response.Truncated = true
		} else {
			tcp.Add(1)
			if dns.TypeToString[q.Qtype] == qtype {
				rr, err := dns.NewRR(fmt.Sprintf("%s 10 IN %s %s", q.Name, qtype, address))
				if err != nil {
					t.Error(err)
					return
				}
				response.Answer = []dns.RR{rr}
			}
		}
		_ = w.WriteMsg(response)
	})
	for _, srv := range []*dns.Server{{PacketConn: packetConn, Handler: handler}, {Listener: listener, Handler: handler}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return netip.MustParseAddrPort(packetConn.LocalAddr().String()), &udp, &tcp
}

func TestSystemBootstrapDNSCancellation(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	dialer, err := SystemBootstrapDialer(settings.EgressPolicy{Mode: "system", DNSServer: netip.MustParseAddrPort(socket.LocalAddr().String())})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := dialer.DialContext(ctx, "tcp", "unanswered.invalid:443")
		done <- err
	}()
	_ = socket.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := socket.ReadFrom(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("expected DNS cancellation, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DNS dial ignored cancellation")
	}
}
