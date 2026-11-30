// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber() // 1 and 1.0 are different outputs
	if err := d.Decode(into); err != nil {
		t.Fatal(err)
	}
}

// canonical is compact JSON with sorted keys.
func canonical(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal("unmarshalable value")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var generic any
	if err := d.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// errorForm is every error ParseLink may return: constant words, nothing from
// the input.
var errorForm = regexp.MustCompile(`^(unsupported link|invalid (vless|trojan|ss|vmess|hysteria2) link: ` +
	`(invalid (URL|port|JSON|integer|vmess payload|shadowsocks URI|shadowsocks credentials)|` +
	`port out of range|payload is not an object|missing field|unencodable string|non-finite number)` +
	`(\n(missing field|unencodable string|non-finite number))*)$`)

// Failures report case indexes only: the habit matters if real links are ever
// used to reproduce a bug.
func TestGolden(t *testing.T) {
	var corpus struct{ Links, Bodies []string }
	var golden struct {
		Links []struct {
			Result map[string]any
			Error  string
		}
		Bodies []struct {
			Decoded     string
			Links       []string
			Unsupported int
		}
	}
	readJSON(t, "testdata/corpus.json", &corpus)
	readJSON(t, "testdata/golden.json", &golden)
	if len(corpus.Links) != len(golden.Links) || len(corpus.Bodies) != len(golden.Bodies) {
		t.Fatal("golden.json does not match corpus.json: run engine/scripts/links-golden.py")
	}

	for i, link := range corpus.Links {
		want := golden.Links[i]
		got, err := ParseLink(link)
		switch {
		case err != nil && !errorForm.MatchString(err.Error()):
			t.Errorf("link %d: unexpected error text", i)
		case want.Error != "" && err == nil:
			t.Errorf("link %d: Python raises %s, Go succeeded", i, want.Error)
		case want.Error == "" && err != nil:
			t.Errorf("link %d: Python succeeds, Go failed: %v", i, err)
		case want.Error == "" && canonical(t, got) != canonical(t, want.Result):
			t.Errorf("link %d: outbound differs", i)
		}
	}

	for i, body := range corpus.Bodies {
		want := golden.Bodies[i]
		decoded := DecodeBody(body)
		if decoded != want.Decoded {
			t.Errorf("body %d: decoded text differs", i)
		}
		if !reflect.DeepEqual(ExtractLinks(decoded), want.Links) {
			t.Errorf("body %d: links differ", i)
		}
		if CountUnsupported(decoded) != want.Unsupported {
			t.Errorf("body %d: unsupported count differs", i)
		}
	}
}

// The manager's fixture holds outbounds after tag_template ("{prefix}_{name}")
// and outbound settings (connect_timeout), which belong to the transform
// package; everything else must come from this one.
func TestManagerFixture(t *testing.T) {
	var fixture struct {
		Body   string
		Spec   struct{ Prefix string }
		Output struct{ Outbounds []map[string]any }
	}
	readJSON(t, "../../../../sing-box/manager/tests/fixtures/parser-golden.json", &fixture)
	links := ExtractLinks(DecodeBody(fixture.Body))
	if len(links) != len(fixture.Output.Outbounds) {
		t.Fatalf("%d links, want %d", len(links), len(fixture.Output.Outbounds))
	}
	for i, link := range links {
		got, err := ParseLink(link)
		if err != nil {
			t.Fatalf("link %d: %v", i, err)
		}
		got["tag"] = fixture.Spec.Prefix + "_" + got["tag"].(string)
		want := fixture.Output.Outbounds[i]
		delete(want, "connect_timeout")
		if canonical(t, got) != canonical(t, want) {
			t.Errorf("link %d: outbound differs", i)
		}
	}
}

// Python accepts these and then cannot write or hash the result; Go cannot
// represent them and fails at parse time. They are kept out of the corpus.
func TestUnrepresentableValues(t *testing.T) {
	for i, payload := range []string{
		`{"add":"a","id":"i","port":1,"ps":"\ud800"}`,
		`{"add":"a","id":"i","port":1,"ps":NaN}`,
		`{"add":"a","id":"i","port":1,"scy":[Infinity]}`,
		`{"add":"a","id":"i","port":1,"ps":{"\udc00":1}}`,
	} {
		_, err := ParseLink("vmess://" + base64.StdEncoding.EncodeToString([]byte(payload)))
		if err == nil || !errorForm.MatchString(err.Error()) || strings.Contains(err.Error(), payload) {
			t.Errorf("case %d: want a constant error, got %v", i, err)
		}
	}
}
