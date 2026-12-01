// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

type bootstrapResource struct {
	origin          string
	ruleSet         *option.RuleSet
	ruleTag         string
	httpOptions     *option.HTTPClientOptions
	detour          string
	defaultOutbound bool
	clash           bool
}

func bootstrapResources(ctx context.Context, options option.Options) ([]bootstrapResource, error) {
	var resources []bootstrapResource
	if options.Route != nil {
		for _, set := range options.Route.RuleSet {
			if set.Type != C.RuleSetTypeRemote {
				continue
			}
			remote := set.RemoteOptions
			for _, tag := range set.Tag {
				origin, err := bootstrapOrigin(strings.ReplaceAll(remote.URL, C.RuleSetTagPlaceholder, tag))
				if err != nil {
					return nil, err
				}
				resource := bootstrapResource{origin: origin, ruleSet: &set, ruleTag: tag, httpOptions: remote.HTTPClient}
				if remote.DownloadDetour != "" {
					if resource.httpOptions != nil && !resource.httpOptions.IsEmpty() {
						return nil, errors.New("conflicting rule-set download detour and HTTP client")
					}
					resource.httpOptions = &option.HTTPClientOptions{
						DialerOptions:           option.DialerOptions{Detour: remote.DownloadDetour},
						DisableEmptyDirectCheck: true,
					}
				}
				path := resource.effectiveHTTPOptions(options)
				resource.detour, resource.defaultOutbound = path.Detour, path.DefaultOutbound
				resources = append(resources, resource)
			}
		}
	}
	if options.Experimental != nil && options.Experimental.ClashAPI != nil {
		clash := options.Experimental.ClashAPI
		if clash.ExternalController != "" && clash.ExternalUI != "" {
			entries, _ := filemanager.ReadDir(ctx, filemanager.BasePath(ctx, os.ExpandEnv(clash.ExternalUI)))
			if len(entries) == 0 {
				raw := clash.ExternalUIDownloadURL
				if raw == "" {
					raw = "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"
				}
				origin, err := bootstrapOrigin(raw)
				if err != nil {
					return nil, err
				}
				resources = append(resources, bootstrapResource{
					origin: origin, clash: true, detour: clash.ExternalUIDownloadDetour,
					defaultOutbound: clash.ExternalUIDownloadDetour == "",
				})
			}
		}
	}
	return resources, nil
}

func (r bootstrapResource) effectiveHTTPOptions(options option.Options) option.HTTPClientOptions {
	tag := ""
	if r.httpOptions != nil && !r.httpOptions.IsEmpty() {
		if r.httpOptions.Tag == "" {
			return *r.httpOptions
		}
		tag = r.httpOptions.Tag
	} else if options.Route != nil {
		tag = options.Route.DefaultHTTPClient
	}
	if tag == "" {
		if len(options.HTTPClients) == 0 {
			return option.HTTPClientOptions{DefaultOutbound: true}
		}
		return options.HTTPClients[0].Options()
	}
	for _, client := range options.HTTPClients {
		if client.Tag == tag {
			return client.Options()
		}
	}
	// The same client manager will reject a missing tag when making a gate.
	return option.HTTPClientOptions{}
}

func bootstrapOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("invalid bootstrap resource URL")
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/"}).String(), nil
}

func (r bootstrapResource) check(ctx context.Context, instance *Instance) error {
	boxCtx := instance.Context()
	var transport adapter.HTTPTransport
	var roundTripper http.RoundTripper
	if r.clash {
		outbounds := instance.box.Outbound()
		outbound := outbounds.Default()
		if r.detour != "" {
			var ok bool
			outbound, ok = outbounds.Outbound(r.detour)
			if !ok {
				return errors.New("bootstrap resource detour unavailable")
			}
		}
		uiTransport := &http.Transport{
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return outbound.DialContext(ctx, network, M.ParseSocksaddr(address))
			},
			TLSClientConfig: &tls.Config{RootCAs: adapter.RootPoolFromContext(boxCtx), Time: ntp.TimeFuncFromContext(boxCtx)},
		}
		defer uiTransport.CloseIdleConnections()
		roundTripper = uiTransport
	} else {
		manager := service.FromContext[adapter.HTTPClientManager](boxCtx)
		if r.httpOptions != nil && !r.httpOptions.IsEmpty() {
			var err error
			transport, err = manager.ResolveTransport(boxCtx, logger.NOP(), *r.httpOptions)
			if err != nil {
				return err
			}
		} else {
			transport = manager.DefaultTransport()
		}
		if transport == nil {
			return errors.New("bootstrap resource HTTP transport unavailable")
		}
		roundTripper = transport
		defer transport.CloseIdleConnections()
	}
	// Exercise the configured dial path and TLS handshake, with no request for
	// the rule-set or archive itself. Any HTTP response proves connectivity.
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, r.origin, nil)
	if err != nil {
		return err
	}
	response, err := roundTripper.RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusProxyAuthRequired || response.StatusCode >= 500 {
		return errors.New("bootstrap resource origin returned a proxy or server error")
	}
	return nil
}
