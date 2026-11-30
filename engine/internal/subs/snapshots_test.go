// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReadSpecs(t *testing.T) {
	dir := t.TempDir()
	if specs, err := ReadSpecs(dir); err != nil || specs != nil {
		t.Fatalf("missing file: %v %v", specs, err)
	}
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(dir, SpecsFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"subscriptions": [{"url": "x"}, {"prefix": "b"}]}`)
	specs, err := ReadSpecs(dir)
	if err != nil || len(specs) != 2 || specs[0].Prefix != "" || specs[1].Prefix != "b" || specs[0].Raw["prefix"] != "" {
		t.Fatalf("got %v %v", specs, err)
	}
	// Python: Providers.configured = bool(subscriptions).
	write(`{"subscriptions": []}`)
	if specs, err := ReadSpecs(dir); err != nil || specs != nil {
		t.Fatalf("empty list means no providers: %v %v", specs, err)
	}
	for _, bad := range []string{`{"subscriptions": [{"prefix": "a"}, {"prefix": "a"}]}`, `{"subscriptions": [{"prefix": 1}]}`, `{"subscriptions": [null]}`, `{"subscriptions": [{}, 1]}`, `{}`, `nope`} {
		write(bad)
		if _, err := ReadSpecs(dir); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}

func TestSpecsAndSnapshotsRejectTrailingJSON(t *testing.T) {
	dir := t.TempDir()
	const specs = `{"subscriptions":[{"prefix":"fixture","refresh_seconds":9007199254740993}]}`
	const snapshot = `{"provider":"fixture","output":{"outbounds":[{"tag":"fixture","port":9007199254740993}]}}`
	statePath := SnapshotPath(dir, "fixture")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"\n\t ", ` {"secret":"fixture"}`, " not-json", " null"} {
		if err := os.WriteFile(filepath.Join(dir, SpecsFile), []byte(specs+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, []byte(snapshot+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
		config, configErr := ReadConfig(dir)
		state, stateErr := ReadSnapshot(dir, "fixture")
		if suffix != "\n\t " {
			if configErr != errSpecs || stateErr == nil || stateErr.Error() != `invalid provider snapshot for "fixture"` {
				t.Fatal("trailing data was accepted or error was not sanitized")
			}
			continue
		}
		if configErr != nil || stateErr != nil {
			t.Fatalf("trailing whitespace rejected: %v, %v", configErr, stateErr)
		}
		const exact = json.Number("9007199254740993")
		if config.Subscriptions[0].Raw["refresh_seconds"] != exact || state.Output.Outbounds[0]["port"] != exact {
			t.Fatal("JSON number was rounded or converted")
		}
	}
}

func TestSnapshotPathMatchesPython(t *testing.T) {
	// Digests from Python: hashlib.sha256(prefix.encode()).hexdigest()
	for prefix, digest := range map[string]string{
		"":   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"pb": "3315f44da4a7aaaf8d84382c7583233f697787f5871294ed49cd41207f7375a0",
		"🇰🇿": "3aebf10176c5b8e38b168bd258e467799367a4ecc21304c99c40ae9f7d7bf0cb",
	} {
		if got, want := SnapshotPath("s", prefix), filepath.Join("s", "providers", digest+".json"); got != want {
			t.Errorf("%q: %s, want %s", prefix, got, want)
		}
	}
}

func TestLoadAndMerge(t *testing.T) {
	state := t.TempDir()
	if err := os.MkdirAll(filepath.Join(state, "providers"), 0o700); err != nil {
		t.Fatal(err)
	}
	save := func(prefix string, output string) {
		data := `{"provider": ` + quote(prefix) + `, "fetched_at": 1, "output": ` + output + `}`
		if err := os.WriteFile(SnapshotPath(state, prefix), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save("a", `{"outbounds": [{"tag": "x", "type": "vless", "server_port": 443}, {"tag": "shared", "type": "direct"}], "groups": {"g": ["x", "shared"]}}`)
	save("b", `{"outbounds": [{"tag": "shared", "type": "direct"}, {"tag": "y", "type": "trojan"}], "groups": {"g": ["shared", "y"], "h": ["y"]}}`)
	specs := []Spec{{Prefix: "a"}, {Prefix: "missing"}, {Prefix: "b"}}
	outputs, err := LoadSnapshots(state, specs)
	if err != nil || len(outputs) != 2 {
		t.Fatalf("load: %v %v", outputs, err)
	}
	merged, err := Merge(specs, outputs)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(merged)
	want := `{"groups":{"g":["x","shared","y"],"h":["y"]},"outbounds":[{"server_port":443,"tag":"x","type":"vless"},{"tag":"shared","type":"direct"},{"tag":"y","type":"trojan"}]}`
	if string(encoded) != want {
		t.Fatalf("merged %s", encoded)
	}
	save("b", `{"outbounds": [{"tag": "shared", "type": "block"}], "groups": {}}`)
	outputs, _ = LoadSnapshots(state, specs)
	if _, err := Merge(specs, outputs); err == nil {
		t.Fatal("conflicting duplicate: expected an error")
	}
	save("b", `{"outbounds": [], "groups": {}}`)
	if _, err := LoadSnapshots(state, specs); err == nil {
		t.Fatal("empty snapshot: expected an error")
	}
}

func quote(s string) string {
	data, _ := json.Marshal(s)
	return string(data)
}
