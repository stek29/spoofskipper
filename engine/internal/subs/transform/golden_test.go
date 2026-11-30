// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type goldenCase struct {
	Name        string         `json:"name"`
	Unsupported string         `json:"unsupported"`
	Input       any            `json:"input"`
	Spec        map[string]any `json:"spec"`
	Regex       string         `json:"regex"`
	Tags        []string       `json:"tags"`
	Template    string         `json:"template"`
	Context     map[string]string
	Fallback    string           `json:"fallback"`
	Outbounds   []map[string]any `json:"outbounds"`
	Config      map[string]any   `json:"config"`
	Output      Output           `json:"output"`
}

var sections = map[string]func(goldenCase) (any, error){
	"headers": func(c goldenCase) (any, error) { return ReadHeaders(c.Input) },
	"options": func(c goldenCase) (any, error) {
		o, err := ParseOptions(c.Spec)
		if err != nil {
			return nil, err
		}
		source := func(r *Regexp) string {
			if r == nil {
				return ""
			}
			return r.String()
		}
		exclude := slices.Compact(slices.Sorted(slices.Values(o.ExcludeTransportTypes)))
		if exclude == nil {
			exclude = []string{}
		}
		return map[string]any{
			"url": o.URL, "prefix": o.Prefix, "tag_template": o.TagTemplate,
			"group_template": o.GroupTemplate, "group_fallback": o.GroupFallback,
			"name_regex": source(o.NameRegex), "ignore_regex": source(o.IgnoreRegex),
			"group_exclude_regex":     source(o.GroupExcludeRegex),
			"exclude_transport_types": exclude,
		}, nil
	},
	"match": func(c goldenCase) (any, error) {
		pattern, err := compilePattern(c.Regex)
		if err != nil {
			return nil, err
		}
		var result []map[string]string
		for _, tag := range c.Tags {
			captures, err := matchNameParts(tag, pattern)
			if err != nil {
				return nil, err
			}
			result = append(result, captures)
		}
		return result, nil
	},
	"template": func(c goldenCase) (any, error) { return renderTemplate(c.Template, c.Context, c.Fallback) },
	"transform": func(c goldenCase) (any, error) {
		spec := map[string]any{"url": "https://invalid.test/"}
		for key, value := range c.Spec {
			spec[key] = value
		}
		o, err := ParseOptions(spec)
		if err != nil {
			return nil, err
		}
		return Transform(c.Outbounds, o)
	},
	"settings": func(c goldenCase) (any, error) {
		global, types, err := ReadOutboundSettings(c.Config)
		if err != nil {
			return nil, err
		}
		return ApplyOutboundSettings(c.Output, global, types)
	},
	"fingerprints": func(c goldenCase) (any, error) {
		pool, err := ReadFingerprints(c.Config)
		if err != nil {
			return nil, err
		}
		return map[string]any{"pool": pool, "output": AssignFingerprints(c.Output, pool)}, nil
	},
}

// decode keeps numbers as written, as the package asks of its callers.
func decode(t *testing.T, data []byte, v any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(v); err != nil {
		t.Fatal(err)
	}
}

func canonical(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var generic any
	decode(t, data, &generic)
	if data, err = json.Marshal(generic); err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readTestdata(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	decode(t, data, v)
}

func TestGolden(t *testing.T) {
	var corpus map[string][]goldenCase
	var golden map[string]map[string]any
	readTestdata(t, "corpus.json", &corpus)
	readTestdata(t, "golden.json", &golden)
	if len(corpus) != len(sections) {
		t.Fatalf("corpus has %d sections, want %d", len(corpus), len(sections))
	}
	for section, run := range sections {
		if len(corpus[section]) == 0 || len(corpus[section]) != len(golden[section]) {
			t.Fatalf("%s: corpus and golden differ in size", section)
		}
		for _, c := range corpus[section] {
			t.Run(section+"/"+c.Name, func(t *testing.T) {
				want, ok := golden[section][c.Name]
				if !ok {
					t.Fatal("no golden result")
				}
				object, _ := want.(map[string]any)
				_, pythonFails := object["error"]
				input := canonical(t, []any{c.Outbounds, c.Output, c.Config, c.Spec})
				got, err := run(c)
				if after := canonical(t, []any{c.Outbounds, c.Output, c.Config, c.Spec}); after != input {
					t.Error("input was modified")
				}
				switch {
				case c.Unsupported != "":
					if pythonFails {
						t.Error("marked unsupported, but Python fails too")
					}
					if err == nil {
						t.Errorf("unsupported (%s): want an error", c.Unsupported)
					}
				case pythonFails:
					if err == nil {
						t.Errorf("Python raises %v, Go succeeded", object["error"])
					}
				case err != nil:
					t.Errorf("Python succeeds, Go failed: %v", err)
				default:
					if g, w := canonical(t, got), canonical(t, want); g != w {
						t.Errorf("differs\n go %s\n py %s", g, w)
					}
				}
			})
		}
	}
}
