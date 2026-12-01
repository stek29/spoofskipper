// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const dashboardCSP = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox allow-same-origin"

//go:embed dashboard.html
var dashboardTemplates embed.FS

//go:embed dashboard.css
var dashboardCSS string

var statusPage = template.Must(template.New("dashboard.html").Funcs(template.FuncMap{
	"text":      dashboardText,
	"number":    dashboardNumber,
	"timestamp": dashboardTimestamp,
	"expiry":    dashboardExpiry,
	"bytes":     dashboardBytes,
	"probes":    dashboardProbes,
	"age":       dashboardAge,
	"members":   dashboardMembers,
	"label":     func(value any) string { return strings.ReplaceAll(dashboardText(value), "_", " ") },
	"inc":       func(n int) int { return n + 1 },
	"unlimited": func(total any) bool { return total == json.Number("0") },
	"positive": func(value any) bool {
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		v, err := n.Float64()
		return err == nil && v > 0
	},
	"duration": func(value any) string {
		n, ok := value.(json.Number)
		if !ok {
			return "-"
		}
		ns, err := n.Int64()
		if err != nil {
			return "-"
		}
		return time.Duration(ns).String()
	},
}).ParseFS(dashboardTemplates, "dashboard.html"))

func dashboardMembers(value any) []any {
	items, _ := value.([]any)
	ordered := slices.Clone(items)
	current := func(item any) bool {
		candidate, _ := item.(map[string]any)
		policy, _ := candidate["policy"].(map[string]any)
		selected, _ := policy["current"].(bool)
		return selected
	}
	slices.SortStableFunc(ordered, func(a, b any) int {
		if current(a) == current(b) {
			return 0
		}
		if current(a) {
			return -1
		}
		return 1
	})
	return ordered
}

func dashboardAge(value, captured any) string {
	stamp, _ := value.(string)
	reference, _ := captured.(string)
	at, err := time.Parse(time.RFC3339Nano, stamp)
	now, nowErr := time.Parse(time.RFC3339Nano, reference)
	if err != nil || nowErr != nil || at.IsZero() || now.IsZero() {
		return "-"
	}
	if at.After(now) {
		return "in " + at.Sub(now).Round(time.Second).String()
	}
	return now.Sub(at).Round(time.Second).String() + " ago"
}

func dashboardText(value any) string {
	if value == nil || value == "" {
		return "-"
	}
	return fmt.Sprint(value)
}

func dashboardNumber(value any, digits int) string {
	n, ok := value.(json.Number)
	if !ok {
		return "-"
	}
	f, err := n.Float64()
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%.*f", digits, f)
}

func dashboardTimestamp(value any) string {
	s, _ := value.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func dashboardExpiry(value any) string {
	n, ok := value.(json.Number)
	if !ok {
		return "-"
	}
	seconds, err := n.Int64()
	if err != nil || seconds <= 0 || seconds > 253402300799 {
		return "-"
	}
	return time.Unix(seconds, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

func dashboardBytes(value any) string {
	n, ok := value.(json.Number)
	if !ok {
		return "-"
	}
	count, err := strconv.ParseUint(string(n), 10, 64)
	if err != nil {
		return "-"
	}
	if count < 1024 {
		return fmt.Sprintf("%d B", count)
	}
	size, unit := float64(count), 0
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	for size >= 1024 && unit < len(units)-1 {
		size /= 1024
		unit++
	}
	return fmt.Sprintf("%.2f %s", size, units[unit])
}

type dashboardProbe struct {
	Kind          string
	Last, Outcome any
}

func dashboardProbes(candidate map[string]any) []dashboardProbe {
	last, _ := candidate["last"].(map[string]any)
	outcomes, _ := candidate["outcomes"].(map[string]any)
	kinds := []string{"gate", "throttle", "throughput"}
	for _, fields := range []map[string]any{last, outcomes} {
		for kind := range fields {
			if !slices.Contains(kinds, kind) {
				kinds = append(kinds, kind)
			}
		}
	}
	slices.Sort(kinds[3:])
	result := make([]dashboardProbe, 0, len(kinds))
	for _, kind := range kinds {
		result = append(result, dashboardProbe{kind, last[kind], outcomes[kind]})
	}
	return result
}

func (s *Server) serveDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", dashboardCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/", "/status", "/style.css":
		if !allowRequest(w, r, http.MethodGet) {
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case "/status":
		s.serveStatus(w)
	case "/style.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = io.WriteString(w, dashboardCSS)
	case "/":
		s.servePage(w)
	}
}

func (s *Server) servePage(w http.ResponseWriter) {
	data, ok := s.statusJSON()
	if !ok {
		http.Error(w, "status unavailable", http.StatusServiceUnavailable)
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var snapshot map[string]any
	if err := decoder.Decode(&snapshot); err != nil {
		http.Error(w, "status unavailable", http.StatusServiceUnavailable)
		return
	}
	var page bytes.Buffer
	if err := statusPage.Execute(&page, snapshot); err != nil {
		http.Error(w, "status unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}
