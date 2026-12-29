package chainclient

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// Reads of `cortexctl join`.

// ClaimableTaskFee is what the address can claim now, 0 when it has no ledger.
func (c *KeeperABCIClient) ClaimableTaskFee(ctx context.Context, address string) (uint64, error) {
	var response hubv1.QueryEarningsResponse
	err := c.query(ctx, hubQuery+"Earnings", 0, &hubv1.QueryEarningsRequest{Address: address}, &response)
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if response.GetEarnings().GetAddress() != address {
		return 0, fmt.Errorf("Keeper earnings response does not match query identity")
	}
	return strconv.ParseUint(response.GetEarnings().GetClaimableTaskFee().GetAtomicUnits(), 10, 64)
}

// ModelSupportLive reports whether the operator's declaration of inference for
// the model stands, and with verification also that capability: the chain drops
// the declaration from support_fresh_until_epoch on.
func (c *KeeperABCIClient) ModelSupportLive(ctx context.Context, operator, modelID string, verification bool) (bool, error) {
	capability, err := c.ModelCapability(ctx, operator, modelID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	support, err := c.ModelSupport(ctx, operator, modelID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var params hubv1.QueryHubParamsResponse
	if err := c.query(ctx, hubQuery+"Params", 0, &hubv1.QueryHubParamsRequest{}, &params); err != nil {
		return false, err
	}
	length := params.GetParams().GetEpoch().GetEpochLengthBlocks()
	if length == 0 {
		return false, fmt.Errorf("Keeper epoch length is required")
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return false, err
	}
	return capability.InferenceCapability && (!verification || capability.VerificationCapability) && support.DeclaredSupport && height/length < support.SupportFreshUntilEpoch.Uint64(), nil
}

// Wire returns the published endpoints in the chain's order.
func (s ServiceDescriptorSnapshot) Wire() []*hubv1.ServiceEndpointV1 {
	out := make([]*hubv1.ServiceEndpointV1, 0, len(s.endpoints))
	for _, kind := range s.Kinds() {
		e := s.endpoints[kind]
		w := &hubv1.ServiceEndpointV1{EndpointKind: hubv1.ServiceEndpointKind(serviceEndpointKindOrder[kind]), Uri: e.URI, ProtocolVersion: e.ProtocolVersion}
		if hash, ok := e.TLSPubkeyHash.Hash(); ok {
			w.TlsPubkeyHash = append([]byte(nil), hash[:]...)
		}
		out = append(out, w)
	}
	return out
}
