package txclient

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/signer"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// Msgs of `cortexctl join`, signed by the operator key and never by the daemon.
// A code-0 inclusion is their confirmation.
const (
	MsgStakeService            Kind = "/hub.v1.MsgStakeService"
	MsgUpdateServiceDescriptor Kind = "/hub.v1.MsgUpdateServiceDescriptor"
	MsgClaimEarnings           Kind = "/hub.v1.MsgClaimEarnings"
	MsgRequestAdmissionCheck   Kind = "/hub.v1.MsgRequestAdmissionCheck"
	// MsgBankSend moves claimed earnings to the payout address. Its payload is
	// a signer.BankSend.
	MsgBankSend Kind = signer.BankSendTypeURL
)

func init() {
	dispatchKinds[MsgStakeService] = func() proto.Message { return &hubv1.MsgStakeService{} }
	dispatchKinds[MsgUpdateServiceDescriptor] = func() proto.Message { return &hubv1.MsgUpdateServiceDescriptor{} }
	dispatchKinds[MsgRequestAdmissionCheck] = func() proto.Message { return &hubv1.MsgRequestAdmissionCheck{} }
	dispatchKinds[MsgClaimEarnings] = func() proto.Message { return &hubv1.MsgClaimEarnings{} }
}

// validateJoinMessage checks the join Msgs; ok is false for any other message.
func validateJoinMessage(msg proto.Message) (bool, error) {
	switch m := msg.(type) {
	case *hubv1.MsgStakeService:
		r := m.GetAction().GetRegister()
		if m.GetOperatorAddress() == "" || len(r.GetServicePubkey()) != 33 || len(r.GetServiceKeyProof()) != 64 || r.GetAmount().GetAtomicUnits() == "" {
			return true, fmt.Errorf("registration needs operator_address, a 33-byte service key, its 64-byte proof and an amount")
		}
		return true, nil
	case *hubv1.MsgUpdateServiceDescriptor:
		if m.GetOperatorAddress() == "" || m.GetParticipantType() != sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX || len(m.GetDescriptor_().GetEndpoints()) == 0 {
			return true, fmt.Errorf("service descriptor needs operator_address, the Cortex participant type and an endpoint")
		}
		return true, nil
	case *hubv1.MsgRequestAdmissionCheck:
		if m.GetSubmitterAddress() == "" || m.GetOperatorAddress() == "" || len(m.GetModelId()) != 32 {
			return true, fmt.Errorf("an admission check needs submitter_address, operator_address and a 32-byte model_id")
		}
		return true, nil
	case *hubv1.MsgClaimEarnings:
		if m.GetSignerAddress() == "" || m.GetClaimClass() == hubv1.ClaimClassV1_CLAIM_CLASS_V1_UNSPECIFIED {
			return true, fmt.Errorf("a claim needs signer_address and a class")
		}
		return true, nil
	}
	return false, nil
}
