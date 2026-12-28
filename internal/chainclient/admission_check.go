package chainclient

import (
	"bytes"
	"context"
	"fmt"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// AdmissionCheckView is where an operator and a model stand in the admission
// check. Rule 0 means that a Worker needs none.
type AdmissionCheckView struct {
	Rule uint32
	// State is nil when no check was asked for.
	State *hubv1.AdmissionCheckState
	// InForce: a passed check counts, which it does from the epoch after it.
	InForce bool
	// Retry: a failed check may be asked for again.
	Retry bool
}

// AdmissionCheck reads the check. A chain without the query needs no check only
// if its params do not ask for one either; any other failure is an error, never
// "not needed".
func (c *KeeperABCIClient) AdmissionCheck(ctx context.Context, operator string, modelID []byte) (AdmissionCheckView, error) {
	var view AdmissionCheckView
	var response hubv1.QueryAdmissionCheckResponse
	err := c.query(ctx, hubQuery+"AdmissionCheck", 0, &hubv1.QueryAdmissionCheckRequest{OperatorAddress: operator, ModelId: bytes.Clone(modelID)}, &response)
	if err != nil && !IsUnknownQueryPath(err) {
		return view, err
	}
	var params hubv1.QueryHubParamsResponse
	if perr := c.query(ctx, hubQuery+"Params", 0, &hubv1.QueryHubParamsRequest{}, &params); perr != nil {
		return view, perr
	}
	length := params.GetParams().GetEpoch().GetEpochLengthBlocks()
	if length == 0 {
		return view, fmt.Errorf("Keeper epoch length is required")
	}
	rule := params.GetParams().GetNoBond().GetAdmissionCheckRule()
	if err != nil {
		if rule != 0 {
			return view, fmt.Errorf("the chain asks for an admission check and does not serve its state: %w", err)
		}
		return view, nil
	}
	if response.GetRule() != rule {
		return view, fmt.Errorf("Keeper admission check rule %d differs from the params' %d", response.GetRule(), rule)
	}
	view.Rule = rule
	state := response.GetCheck()
	if state == nil || rule == 0 {
		return view, nil
	}
	if state.GetOperatorAddress() != operator || !bytes.Equal(state.GetModelId(), modelID) {
		return view, fmt.Errorf("Keeper admission check does not match query identity")
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return view, err
	}
	view.State = state
	view.InForce = state.GetStatus() == hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PASSED && height/length > state.GetUpdatedHeight()/length
	view.Retry = state.GetStatus() == hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_FAILED && height >= state.GetRetryHeight()
	return view, nil
}
