// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Metadata contains only accepted subscription response fields, never raw headers.
// A nil total is unknown. A reported total of zero indicates unlimited quota,
// which has no numeric remaining byte count.
type Metadata struct {
	ProfileRefreshSeconds float64 `json:"profile_refresh_seconds"`
	ProfileTitle          string  `json:"profile_title"`
	Announcement          string  `json:"announcement"`
	UploadBytes           *uint64 `json:"upload_bytes"`
	DownloadBytes         *uint64 `json:"download_bytes"`
	TotalBytes            *uint64 `json:"total_bytes"`
	UsedBytes             *uint64 `json:"used_bytes"`
	RemainingBytes        *uint64 `json:"remaining_bytes"`
	ExpireUnix            *uint64 `json:"expire_unix"`
	QuotaExceeded         *bool   `json:"quota_exceeded"`
}

func parseMetadata(headers http.Header, requestURL string, requestHeaders map[string]string) Metadata {
	var m Metadata
	if hours := singleHeader(headers, "profile-update-interval"); digits.MatchString(hours) {
		if value, err := strconv.ParseFloat(hours, 64); err == nil && value > 0 && value*3600 <= maxFloat {
			m.ProfileRefreshSeconds = value * 3600
		}
	}
	m.ProfileTitle = metadataText(singleHeader(headers, "profile-title"), 256)
	m.Announcement = metadataText(singleHeader(headers, "announce"), 200)
	fields := map[string]*uint64{}
	seen := map[string]bool{}
	for _, part := range strings.Split(singleHeader(headers, "subscription-userinfo"), ";") {
		key, value, ok := strings.Cut(part, "=")
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		if key != "upload" && key != "download" && key != "total" && key != "expire" {
			continue
		}
		if seen[key] {
			fields[key] = nil
			continue
		}
		seen[key] = true
		if !ok || !digits.MatchString(value) {
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err == nil && (key != "expire" || n <= 253402300799) {
			fields[key] = &n
		}
	}
	m.UploadBytes, m.DownloadBytes, m.TotalBytes, m.ExpireUnix = fields["upload"], fields["download"], fields["total"], fields["expire"]
	return m.Safe(requestURL, requestHeaders)
}

func singleHeader(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 || len(values[0]) > 4096 {
		return ""
	}
	return strings.TrimSpace(values[0])
}

func metadataText(value string, limit int) string {
	if len(value) > 4096 {
		return ""
	}
	if strings.HasPrefix(value, "base64:") {
		encoded := strings.TrimSpace(strings.TrimPrefix(value, "base64:"))
		var decoded []byte
		var err error
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			decoded, err = encoding.Strict().DecodeString(encoded)
			if err == nil {
				break
			}
		}
		if err != nil {
			return ""
		}
		value = string(decoded)
	}
	return boundedMetadataText(value, limit)
}

func boundedMetadataText(value string, limit int) string {
	if !utf8.ValidString(value) {
		return ""
	}
	value = strings.TrimSpace(value)
	for _, r := range value {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return ""
		}
	}
	if utf8.RuneCountInString(value) > limit {
		return ""
	}
	if strings.Contains(value, "://") {
		return ""
	}
	return value
}

// Safe returns an owned projection. Recheck persisted text against the current
// request identity as well as fetched text; do not retain secret echoes.
func (m Metadata) Safe(requestURL string, headers map[string]string) Metadata {
	m.ProfileTitle = boundedMetadataText(m.ProfileTitle, 256)
	m.Announcement = boundedMetadataText(m.Announcement, 200)
	secrets := []string{requestURL}
	if u, err := url.Parse(requestURL); err == nil {
		if u.User != nil {
			secrets = append(secrets, u.User.Username())
			if password, ok := u.User.Password(); ok {
				secrets = append(secrets, password)
			}
		}
		for key, value := range u.Query() {
			if key != "format" {
				secrets = append(secrets, value...)
			}
		}
		for _, part := range strings.Split(u.Path, "/") {
			// These exact conventional route components do not identify an
			// account. Unknown components remain sensitive, even when short.
			switch strings.ToLower(part) {
			case "", "api", "sub", "subscription", "v1", "v2":
				continue
			}
			secrets = append(secrets, part)
		}
	}
	for name, value := range headers {
		switch strings.ToLower(name) {
		case "user-agent", "accept", "accept-encoding", "accept-language":
			continue
		}
		secrets = append(secrets, value)
		if _, token, ok := strings.Cut(value, " "); ok {
			secrets = append(secrets, token)
		}
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(m.ProfileTitle, secret) {
			m.ProfileTitle = ""
		}
		if strings.Contains(m.Announcement, secret) {
			m.Announcement = ""
		}
	}
	if m.ProfileRefreshSeconds < 0 || math.IsInf(m.ProfileRefreshSeconds, 0) || math.IsNaN(m.ProfileRefreshSeconds) {
		m.ProfileRefreshSeconds = 0
	}
	m.UploadBytes, m.DownloadBytes, m.TotalBytes, m.ExpireUnix = copyUint(m.UploadBytes), copyUint(m.DownloadBytes), copyUint(m.TotalBytes), copyUint(m.ExpireUnix)
	if m.ExpireUnix != nil && *m.ExpireUnix > 253402300799 {
		m.ExpireUnix = nil
	}
	m.UsedBytes, m.RemainingBytes, m.QuotaExceeded = nil, nil, nil
	if m.UploadBytes != nil && m.DownloadBytes != nil && *m.UploadBytes <= math.MaxUint64-*m.DownloadBytes {
		used := *m.UploadBytes + *m.DownloadBytes
		m.UsedBytes = &used
	}
	if m.TotalBytes == nil {
		return m
	}
	if *m.TotalBytes == 0 {
		exceeded := false
		m.QuotaExceeded = &exceeded
	} else if m.UsedBytes != nil {
		exceeded := *m.UsedBytes > *m.TotalBytes
		remaining := uint64(0)
		if !exceeded {
			remaining = *m.TotalBytes - *m.UsedBytes
		}
		m.RemainingBytes, m.QuotaExceeded = &remaining, &exceeded
	}
	return m
}

func copyUint(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	n := *p
	return &n
}
