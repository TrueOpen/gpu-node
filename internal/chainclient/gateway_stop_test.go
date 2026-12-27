package chainclient

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func gatewayStakeAnswer(address string, stopped uint64) []byte {
	penalty := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), address)
	penalty = protowire.AppendVarint(protowire.AppendTag(penalty, 2, protowire.VarintType), 1)
	if stopped != 0 {
		penalty = protowire.AppendVarint(protowire.AppendTag(penalty, 9, protowire.VarintType), stopped)
	}
	b := protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.VarintType), 1)
	return protowire.AppendBytes(protowire.AppendTag(b, 5, protowire.BytesType), penalty)
}

func TestDecodeGatewayStoppedSince(t *testing.T) {
	for name, c := range map[string]struct {
		payload []byte
		want    uint64
		fails   bool
	}{
		"empty":                        {},
		"no penalty":                   {payload: protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.VarintType), 1)},
		"a penalty, not stopped":       {payload: gatewayStakeAnswer("gw", 0)},
		"stopped":                      {payload: gatewayStakeAnswer("gw", 300), want: 300},
		"about another Builder":        {payload: gatewayStakeAnswer("other", 300), fails: true},
		"cut off":                      {payload: gatewayStakeAnswer("gw", 300)[:7], fails: true},
		"a penalty that is no message": {payload: protowire.AppendBytes(protowire.AppendTag(nil, 5, protowire.BytesType), []byte{0xff}), fails: true},
	} {
		if got, err := decodeGatewayStoppedSince(c.payload, "gw"); got != c.want || (err != nil) != c.fails {
			t.Errorf("%s: %d, %v; want %d, failure %v", name, got, err, c.want, c.fails)
		}
	}
}
