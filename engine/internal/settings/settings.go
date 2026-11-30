// SPDX-License-Identifier: GPL-3.0-or-later

package settings

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	ActiveScoreMaxAge         = 2 * time.Hour
	ScoreMaxAge               = 48 * time.Hour
	ChallengeRetry            = 30 * time.Minute
	FreshSample               = 30 * time.Second
	InspectInterval           = 5 * time.Second
	UplinkFresh               = 30 * time.Second
	UplinkRetry               = 10 * time.Second
	SchedulerErrorLogInterval = time.Minute
	Hold                      = 5 * time.Minute
	Margin                    = 1.15
)

type Settings struct {
	RefreshSeconds             float64                       `json:"refresh_seconds"`
	RevisionTimeout            float64                       `json:"revision_timeout"`
	ShutdownTimeout            float64                       `json:"shutdown_timeout"`
	BootstrapBackoffSeconds    float64                       `json:"bootstrap_backoff_seconds"`
	BootstrapBackoffMaxSeconds float64                       `json:"bootstrap_backoff_max_seconds"`
	GateActiveSeconds          float64                       `json:"gate_active_seconds"`
	GateStandbySeconds         float64                       `json:"gate_standby_seconds"`
	ThrottleSeconds            float64                       `json:"throttle_seconds"`
	ThroughputActiveSeconds    float64                       `json:"throughput_active_seconds"`
	ThroughputShortlistSeconds float64                       `json:"throughput_shortlist_seconds"`
	ThroughputRotationSeconds  float64                       `json:"throughput_rotation_seconds"`
	ProbeTimeout               float64                       `json:"probe_timeout"`
	ProbeStallTimeout          float64                       `json:"probe_stall_timeout"`
	ThroughputSeconds          float64                       `json:"throughput_seconds"`
	RateCapMbps                float64                       `json:"rate_cap_mbps"`
	ThroughputSkipMiB          float64                       `json:"throughput_skip_mib"`
	ThroughputEvidenceMiB      float64                       `json:"throughput_evidence_mib"`
	ThroughputMaxMiB           float64                       `json:"throughput_max_mib"`
	ShortlistSize              int                           `json:"shortlist_size"`
	ProviderShortlistSizes     map[string]int                `json:"provider_shortlist_sizes"`
	ProviderRotationSeconds    map[string]float64            `json:"provider_rotation_seconds"`
	ProbeWorkers               int                           `json:"probe_workers"`
	ProbePort                  int                           `json:"probe_port"`
	ClashAPIPort               int                           `json:"clash_api_port"`
	ProbesEnabled              bool                          `json:"probes_enabled"`
	ManagedSelectors           []string                      `json:"managed_selectors"`
	ProviderWeights            map[string]float64            `json:"provider_weights"`
	OutboundProviders          map[string]string             `json:"outbound_providers"`
	SelectorProviderWeights    map[string]map[string]float64 `json:"selector_provider_weights"`
	SelectorPriorities         map[string][][]string         `json:"selector_priorities"`
	ProbeURLs                  []string                      `json:"probe_urls"`
	UplinkURLs                 []string                      `json:"uplink_urls"`
	ProbeCABundle              string                        `json:"probe_ca_bundle,omitempty"`
	DashboardListen            string                        `json:"dashboard_listen,omitempty"`
}

func Defaults() Settings {
	return Settings{
		RefreshSeconds:             7200,
		RevisionTimeout:            30,
		ShutdownTimeout:            10,
		BootstrapBackoffSeconds:    5,
		BootstrapBackoffMaxSeconds: 300,
		GateActiveSeconds:          60,
		GateStandbySeconds:         480,
		ThrottleSeconds:            300,
		ThroughputActiveSeconds:    3600,
		ThroughputShortlistSeconds: 21600,
		ThroughputRotationSeconds:  14400,
		ProbeTimeout:               15,
		ProbeStallTimeout:          2,
		ThroughputSeconds:          4,
		RateCapMbps:                150,
		ThroughputSkipMiB:          4,
		ThroughputEvidenceMiB:      16,
		ThroughputMaxMiB:           32,
		ShortlistSize:              3,
		ProviderShortlistSizes:     map[string]int{},
		ProviderRotationSeconds:    map[string]float64{},
		ProbeWorkers:               4,
		ProbePort:                  19090,
		ClashAPIPort:               19089,
		ManagedSelectors:           []string{},
		ProviderWeights:            map[string]float64{},
		OutboundProviders:          map[string]string{},
		SelectorProviderWeights:    map[string]map[string]float64{},
		SelectorPriorities:         map[string][][]string{},
		ProbeURLs: []string{
			"https://speed.cloudflare.com/__down?bytes={bytes}",
			"https://proof.ovh.net/files/100Mb.dat",
		},
		UplinkURLs: []string{"https://ya.ru/", "https://yastatic.net/"},
	}
}

func (s Settings) WeightFor(selector, provider string, fallback float64) float64 {
	if weight, ok := s.SelectorProviderWeights[selector][provider]; ok {
		return weight
	}
	return fallback
}

func (s Settings) ShortlistFor(provider string) int {
	if size, ok := s.ProviderShortlistSizes[provider]; ok {
		return size
	}
	return s.ShortlistSize
}

func (s Settings) RotationFor(provider string) float64 {
	if seconds, ok := s.ProviderRotationSeconds[provider]; ok {
		return seconds
	}
	return s.ThroughputRotationSeconds
}

func (s Settings) ThroughputBytes() (skip, evidence, max int64) {
	const mib = 1024 * 1024
	return int64(s.ThroughputSkipMiB * mib), int64(s.ThroughputEvidenceMiB * mib), int64(s.ThroughputMaxMiB * mib)
}

func Load(configDir string) (Settings, error) {
	data, err := os.ReadFile(filepath.Join(configDir, "local-manager.json"))
	if errors.Is(err, os.ErrNotExist) {
		return Defaults(), nil
	}
	if err != nil {
		return Settings{}, errors.New("cannot read manager settings")
	}
	return Parse(data)
}

var errInvalid = errors.New("invalid manager settings")

func Parse(data []byte) (Settings, error) {
	var values map[string]json.RawMessage
	if err := json.Unmarshal(data, &values); err != nil || values == nil {
		return Settings{}, errInvalid
	}
	s := Defaults()
	fields := reflect.ValueOf(&s).Elem()
	// Decode exact JSON names and reject null, which encoding/json can
	// silently treat as the default or as a zero-valued map entry.
	for i := range fields.NumField() {
		name, _, _ := strings.Cut(fields.Type().Field(i).Tag.Get("json"), ",")
		raw, present := values[name]
		if !present {
			continue
		}
		if containsNull(raw) || json.Unmarshal(raw, fields.Field(i).Addr().Interface()) != nil {
			return Settings{}, errInvalid
		}
	}
	_, hasCA := values["probe_ca_bundle"]
	_, hasDashboard := values["dashboard_listen"]
	if err := s.validate(hasCA, hasDashboard); err != nil {
		return Settings{}, err
	}
	return s, nil
}

func containsNull(raw json.RawMessage) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if token == nil {
			return true
		}
	}
}

func (s Settings) validate(hasCA, hasDashboard bool) error {
	if !distinct(s.ManagedSelectors) || len(s.ManagedSelectors) > 0 && !s.ProbesEnabled {
		return errInvalid
	}
	for selector, tiers := range s.SelectorPriorities {
		if selector == "" || len(tiers) == 0 {
			return errInvalid
		}
		var providers []string
		for _, tier := range tiers {
			if len(tier) == 0 {
				return errInvalid
			}
			providers = append(providers, tier...)
		}
		if !distinct(providers) {
			return errInvalid
		}
	}
	if !positiveMap(s.ProviderWeights) || !positiveMap(s.ProviderRotationSeconds) {
		return errInvalid
	}
	for selector, weights := range s.SelectorProviderWeights {
		if selector == "" || !positiveMap(weights) {
			return errInvalid
		}
	}
	for tag, provider := range s.OutboundProviders {
		if tag == "" || provider == "" {
			return errInvalid
		}
	}
	for provider, size := range s.ProviderShortlistSizes {
		if provider == "" || size < 0 {
			return errInvalid
		}
	}

	for _, value := range []float64{
		s.RefreshSeconds, s.RevisionTimeout, s.ShutdownTimeout, s.BootstrapBackoffSeconds,
		s.BootstrapBackoffMaxSeconds, s.GateActiveSeconds, s.GateStandbySeconds, s.ThrottleSeconds,
		s.ThroughputActiveSeconds, s.ThroughputShortlistSeconds, s.ThroughputRotationSeconds,
		s.ProbeTimeout, s.ProbeStallTimeout, s.ThroughputSeconds, s.RateCapMbps,
		s.ThroughputSkipMiB, s.ThroughputEvidenceMiB, s.ThroughputMaxMiB,
	} {
		if !positive(value) {
			return errInvalid
		}
	}
	if s.ProbeWorkers < 1 || s.ProbeWorkers > 4 || s.ShortlistSize < 1 || s.ShortlistSize > 1000 ||
		!validPort(s.ProbePort) || !validPort(s.ClashAPIPort) || s.ProbePort == s.ClashAPIPort ||
		s.ProbeTimeout > 15 || s.ThroughputSeconds > 4 {
		return errInvalid
	}
	if s.ThroughputEvidenceMiB > s.ThroughputMaxMiB || s.ThroughputMaxMiB < 1 ||
		s.ThroughputSkipMiB+s.ThroughputMaxMiB > 96 {
		return errInvalid
	}
	if len(s.ProbeURLs) == 0 || !distinct(s.ProbeURLs) || !distinct(s.UplinkURLs) {
		return errInvalid
	}
	if hasDashboard {
		port, ok := dashboardPort(s.DashboardListen)
		if !ok || port == s.ProbePort || port == s.ClashAPIPort {
			return errors.New("invalid dashboard address")
		}
	}
	if s.ProbesEnabled {
		for _, endpoints := range [][]string{s.ProbeURLs, s.UplinkURLs} {
			for _, endpoint := range endpoints {
				if !validHTTPS(endpoint) {
					return errors.New("invalid HTTPS measurement endpoint")
				}
			}
		}
		if hasCA {
			pem, err := os.ReadFile(s.ProbeCABundle)
			if err != nil || !x509.NewCertPool().AppendCertsFromPEM(pem) {
				return errors.New("invalid probe CA bundle")
			}
		}
	}
	return nil
}

func distinct(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func positive(v float64) bool {
	return v > 0 && !math.IsInf(v, 0)
}

func positiveMap(values map[string]float64) bool {
	for name, value := range values {
		if name == "" || !positive(value) {
			return false
		}
	}
	return true
}

func validPort(port int) bool {
	return port > 0 && port <= 65535
}

func dashboardPort(listen string) (int, bool) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" || strings.IndexFunc(port, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, false
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Is6() != strings.HasPrefix(listen, "[") {
		return 0, false
	}
	n, err := strconv.Atoi(port)
	return n, err == nil && validPort(n)
}

func validHTTPS(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.Contains(endpoint, "#") || strings.IndexFunc(endpoint, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		address, err := netip.ParseAddr(u.Hostname())
		if err != nil || !address.Is6() {
			return false
		}
	} else if strings.Contains(u.Hostname(), ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && validPort(n)
	}
	return !strings.HasSuffix(u.Host, ":")
}
