package kernelcapture

import (
	"strings"
	"testing"
)

func TestLiteralSetOrderInVerification(t *testing.T) {
	const members = `"br-lan","wghome"`
	const reversed = `"wghome","br-lan"`
	const match = `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":[` + members + `]}}}`
	const jump = `{"jump":{"target":"classify"}}`
	const hook = `{"chain":"ingress","expr":[` + match + `,` + jump + `]}`
	const first = `{"chain":"classify","comment":"first","expr":[` + match + `,{"return":null}]}`
	const second = `{"chain":"classify","comment":"second","expr":[{"return":null}]}`
	const echo = `{"nftables":[{"add":{"rule":` + first + `}},{"add":{"rule":` + second + `}},{"add":{"rule":` + hook + `}}]}`
	const inventory = `{"nftables":[
		{"table":{"name":"capture","comment":"ss-owner-test"}},
		{"counter":{"name":"captured","packets":1}},
		{"chain":{"name":"classify"}},
		{"chain":{"name":"owner_test"}},
		{"chain":{"name":"ingress","hook":"prerouting","type":"filter","prio":-99,"policy":"accept"}},
		{"set":{"name":"lease","type":"nf_proto","timeout":60,"flags":["timeout"],"elem":[
			{"elem":{"val":2,"expires":60}},{"elem":{"val":10,"expires":60}}]}},
		{"rule":` + first + `},{"rule":` + second + `},{"rule":` + hook + `}]}`

	program := &program{
		table:     "capture",
		token:     "test",
		rules:     []string{"first", "second"},
		hookRules: map[string][32]byte{},
	}
	if err := program.recordEcho([]byte(echo), true); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		actual string
		equal  bool
	}{
		{"reordered literal sets", strings.ReplaceAll(inventory, members, reversed), true},
		{"different member", strings.Replace(inventory, members, `"br-lan","guest"`, 1), false},
		{"missing member", strings.ReplaceAll(inventory, members, `"br-lan"`), false},
		{"reordered statements", strings.Replace(inventory, match+`,`+jump, jump+`,`+match, 1), false},
		{"reordered rules", strings.Replace(inventory, first+`},{"rule":`+second, second+`},{"rule":`+first, 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := program.verifyInventory([]byte(test.actual), true); (err == nil) != test.equal {
				t.Fatalf("inventory verification: %v, want equal %v", err, test.equal)
			}
			for _, live := range []bool{false, true} {
				want, err := inventoryDigest([]byte(inventory), live)
				if err != nil {
					t.Fatal(err)
				}
				got, err := inventoryDigest([]byte(test.actual), live)
				if err != nil {
					t.Fatal(err)
				}
				if (got == want) != test.equal {
					t.Errorf("inventory digests equal = %v, want %v (live=%v)", got == want, test.equal, live)
				}
			}
		})
	}
}
