package chainclient

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
)

const gatewayStakeQuery = "/stakebook.v1.Query/GatewayStake"

// GatewayStoppedSinceAt reads the height at which a penalty stopped a Builder
// from dispatching, zero while none does (stakebook.v1 Query/GatewayStake,
// decoded by hand: Cortex carries no stakebook bindings). A chain without the
// module answers with an error.
func (c *KeeperABCIClient) GatewayStoppedSinceAt(ctx context.Context, builder string, height uint64) (uint64, error) {
	if builder == "" || height == 0 {
		return 0, fmt.Errorf("gateway stake query needs a Builder and a height")
	}
	request := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), builder)
	payload, _, err := c.queryBytes(ctx, gatewayStakeQuery, height, request)
	if err != nil {
		return 0, err
	}
	return decodeGatewayStoppedSince(payload, builder)
}

// decodeGatewayStoppedSince reads QueryGatewayStakeResponse{penalty = 5:
// GatewayPenaltyState{gateway_address = 1, stopped_since_height = 9}}.
func decodeGatewayStoppedSince(payload []byte, builder string) (uint64, error) {
	penalty, found, err := lastField(payload, 5, protowire.BytesType)
	if err != nil || !found {
		return 0, err
	}
	body, n := protowire.ConsumeBytes(penalty)
	if n < 0 {
		return 0, fmt.Errorf("decode gateway penalty: %w", protowire.ParseError(n))
	}
	address, _, err := lastField(body, 1, protowire.BytesType)
	if err != nil {
		return 0, err
	}
	if got, _ := protowire.ConsumeBytes(address); string(got) != builder {
		return 0, fmt.Errorf("gateway stake answered for %q, asked for %q", got, builder)
	}
	since, found, err := lastField(body, 9, protowire.VarintType)
	if err != nil || !found {
		return 0, err
	}
	height, _ := protowire.ConsumeVarint(since)
	return height, nil
}

// lastField returns the encoded value of the last field want of a message.
func lastField(b []byte, want protowire.Number, wantType protowire.Type) (value []byte, found bool, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false, fmt.Errorf("decode gateway stake: %w", protowire.ParseError(n))
		}
		m := protowire.ConsumeFieldValue(num, typ, b[n:])
		if m < 0 {
			return nil, false, fmt.Errorf("decode gateway stake: %w", protowire.ParseError(m))
		}
		if num == want && typ == wantType {
			value, found = b[n:n+m], true
		}
		b = b[n+m:]
	}
	return value, found, nil
}
