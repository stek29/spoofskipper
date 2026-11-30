// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
)

const dashboardCSP = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox allow-same-origin"

const dashboardCSS = `
:root { color-scheme: light dark; --line: light-dark(#c7d0cf, #445856); --ink: light-dark(#172c2a, #e1efed); --page: light-dark(#edf3ef, #152320); --card: light-dark(#fff, #20332f); --accent: light-dark(#165d54, #8ee1c9); }
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 1rem/1.5 Georgia, serif; }
main { max-width: 62rem; margin: auto; padding: 2rem clamp(1rem, 4vw, 3rem); }
header { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: .75rem; border-bottom: .2rem solid var(--accent); margin-bottom: 1.25rem; }
h1, h2 { margin: 0 0 .4rem; line-height: 1.2; }
a { color: var(--accent); }
section { margin: 1rem 0; padding: 1rem; border: 1px solid var(--line); background: var(--card); }
dt { font-weight: bold; color: var(--accent); }
dd { margin: 0 0 .65rem 1rem; }
dd, li, code { overflow-wrap: anywhere; }
code { font: .9em/1.5 Menlo, "DejaVu Sans Mono", monospace; }
dl, ul { margin: .4rem 0; }
summary { cursor: pointer; }
`

var statusPage = template.Must(template.New("status").Funcs(template.FuncMap{
	"object": func(value any) map[string]any {
		object, _ := value.(map[string]any)
		return object
	},
	"list": func(value any) []any {
		list, _ := value.([]any)
		return list
	},
}).Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>spoofskipper status</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body><main>
  <header><h1>spoofskipper status</h1><a href="/status">JSON status</a></header>
  <section><h2>Engine</h2>
  {{if .}}
    <dl>{{range $key, $value := .}}{{if ne $key "measurements"}}
      <dt>{{$key}}</dt><dd>{{template "value" $value}}</dd>
    {{end}}{{end}}</dl>
  {{else}}<p>Waiting for status.</p>{{end}}
  </section>
  {{with index . "measurements"}}<section><h2>Measurements</h2>{{template "value" .}}</section>{{end}}
</main></body>
</html>
{{define "value"}}
  {{if $fields := object .}}<dl>{{range $key, $value := $fields}}<dt>{{$key}}</dt><dd>{{template "value" $value}}</dd>{{end}}</dl>
  {{else if $items := list .}}<ul>{{range $items}}<li>{{template "value" .}}</li>{{end}}</ul>
  {{else if eq . nil}}<span>Unavailable</span>
  {{else}}<code>{{.}}</code>{{end}}
{{end}}`))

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
