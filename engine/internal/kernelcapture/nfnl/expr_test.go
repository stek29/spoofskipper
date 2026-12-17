// SPDX-License-Identifier: GPL-3.0-or-later

package nfnl

import (
	"bytes"
	"testing"

	"github.com/mdlayher/netlink"
)

func TestExprRoundTrip(t *testing.T) {
	exprs := []Expr{
		MetaLoad(MetaNFProto), Cmp(CmpEq, []byte{2}), Payload(BaseNetwork, 16, 4),
		Bitwise(4, []byte{255, 255, 255, 0}, make([]byte, 4)), Lookup("s1"), Update("flows"),
		Range(0, []byte{0, 10}, []byte{0, 20}), Counter(), ObjRef(1, "captured"),
		MetaStore(MetaMark), Verdict(VerdictRet, ""), Verdict(VerdictJump, "classify"),
	}
	var list []netlink.Attribute
	for _, e := range exprs {
		list = append(list, nest(listElem, e.marshal()...))
	}
	got, err := DecodeExprs(attrs(list...))
	if err != nil || len(got) != len(exprs) {
		t.Fatalf("decode: %v %d", err, len(got))
	}
	for i := range exprs {
		if !bytes.Equal(got[i].Marshal(), exprs[i].Marshal()) {
			t.Errorf("expression %d (%s) changed across decode: %+v vs %+v", i, exprs[i].Name, got[i], exprs[i])
		}
	}
}

func TestUserdata(t *testing.T) {
	if s, ok := untlv(tlv(0, "ss-owner-abc"), 0); !ok || s != "ss-owner-abc" {
		t.Fatal(s, ok)
	}
}
