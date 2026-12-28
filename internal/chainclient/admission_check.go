package chainclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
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
	if err != nil && !unsupportedQuery(err) {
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

// AdmissionCheckRefusal is why the chain would refuse a request for the check, or "": it takes
// one only of an operator in service that takes orders, serves the model and declared an
// environment class the model allows. A row that is not there is a reason; a read that fails
// is an error.
func (c *KeeperABCIClient) AdmissionCheckRefusal(ctx context.Context, operator string, modelID []byte) (string, error) {
	var bond hubv1.QueryServiceBondResponse
	err := c.query(ctx, hubQuery+"ServiceBond", 0, &hubv1.QueryServiceBondRequest{OperatorAddress: operator}, &bond)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	switch bond.GetBond().GetStatus() {
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_REGISTERED, hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_ACTIVE, hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_JAILED:
	default:
		return "the operator is not in service", nil
	}
	if bond.GetBond().GetRoleLock() == hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER {
		return "the operator is locked to the Verifier role and takes no order", nil
	}
	capability, err := c.ModelCapability(ctx, operator, hex.EncodeToString(modelID))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	if err != nil || !capability.InferenceCapability {
		return "the operator does not serve the model", nil
	}
	class, err := c.OperatorEnvClass(ctx, operator, modelID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	if err != nil || !class.GetDeclared() || !class.GetAllowedForModel() {
		return "the operator declared no environment class that the model allows", nil
	}
	return "", nil
}

// AwaitedAdmission reports whether the admission check kept operator out of the draw
// of (modelID, profileVersion) in candidate pool snapshot snapshotID. Such a node is in
// the pool and in no roster, and a ticket of that snapshot is its check order. The
// answer is frozen with the snapshot. Without the rule it is false.
func (c *KeeperABCIClient) AwaitedAdmission(ctx context.Context, snapshotID []byte, operator string, modelID []byte, profileVersion uint32) (bool, error) {
	if len(snapshotID) != 32 || len(modelID) != 32 || operator == "" || profileVersion == 0 {
		return false, fmt.Errorf("snapshot id, operator, model id and profile version are required")
	}
	var params hubv1.QueryHubParamsResponse
	if err := c.query(ctx, hubQuery+"Params", 0, &hubv1.QueryHubParamsRequest{}, &params); err != nil {
		return false, err
	}
	if params.GetParams().GetNoBond().GetAdmissionCheckRule() == 0 {
		return false, nil
	}
	var r hubv1.QueryCandidatePoolSnapshotMemberResponse
	req := &hubv1.QueryCandidatePoolSnapshotMemberRequest{SnapshotId: snapshotID, OperatorAddress: operator, ModelId: modelID, ProfileVersion: &profileVersion}
	if err := c.query(ctx, hubQuery+"CandidatePoolSnapshotMember", 0, req, &r); err != nil {
		return false, err
	}
	m := r.GetMember()
	if !m.GetInPool() || m.GetWeightInputs() == nil {
		return false, nil
	}
	for _, p := range m.GetWeightInputs().GetProfiles() {
		if bytes.Equal(p.GetModelId(), modelID) && p.GetProfileVersion() == profileVersion {
			return !p.GetInferenceCapable(), nil
		}
	}
	return false, nil
}
