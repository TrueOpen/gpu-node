package txclient

// V1 protocol fee exemption (product decision 2026-12-15). On a chain that charges fees, the
// chain lets the V1 protocol transactions of the system's own Workers and Verifiers carry no fee
// (node app/v1_fee_exemption.go): one message of one of these kinds, signed by the current service
// address of an operator with a live service bond whose role lock fits the message (Verifier for
// the panel and reference messages, not Verifier for the Worker's receipts), gas_wanted at most
// exemptMaxGas, and within the signer's per-block allowance. The broadcaster signs such a transaction
// with no fee first; a node that refuses it for its fee gets it again paying gas × price (and a
// warning is logged). Every other kind pays as before.
var protocolFeeExemptKinds = map[Kind]bool{
	MsgSubmitSignedMaterialReceipt: true,
	MsgRegisterAuditMaterial:       true,
	MsgSubmitInferReceipt:          true,
	MsgSubmitVerifyCommit:          true,
	MsgSubmitVerifyResult:          true,
	MsgSubmitReferenceVerdict:      true,
	MsgReportDataUnavailable:       true,
	MsgRequestAdmissionCheck:       true,
	MsgClaimDispatchCompensation:   true,
	// The node's own renewal, once in an epoch.
	MsgBatchConfirmModelSupport: true,
	// While the model is still declared.
	MsgWithdrawModelSupport: true,
	// Free only on a chain whose transaction policy is on, within the node's challenge allowance.
	MsgChallengeDispatchOmission:       true,
	MsgChallengeDispatchDraw:           true,
	MsgReportDispatchRosterUnavailable: true,
	// Signed by the operator, once a suspension has run out.
	MsgReactivateVerifier: true,
}

// ProtocolFeeExemptMaxGas is the chain's gas_wanted bound of an exempt Worker or Verifier
// transaction; one signed with more pays.
const ProtocolFeeExemptMaxGas = 1_000_000

// challengeExemptMaxGas is that bound for a dispatch challenge, whose evidence is larger, and for
// the renewal of model support, which grows with the models it names (max_challenge_tx_gas of the
// chain's recommended transaction policy).
const challengeExemptMaxGas = 12_000_000

// exemptMaxGas is the gas_wanted bound of an exempt transaction of kind.
func exemptMaxGas(kind Kind) uint64 {
	switch kind {
	case MsgChallengeDispatchOmission, MsgChallengeDispatchDraw, MsgReportDispatchRosterUnavailable, MsgBatchConfirmModelSupport:
		return challengeExemptMaxGas
	}
	return ProtocolFeeExemptMaxGas
}

// ProtocolFeeExempt reports whether a transaction of kind is a V1 protocol transaction the chain
// may let carry no fee.
func ProtocolFeeExempt(kind Kind) bool {
	return protocolFeeExemptKinds[kind]
}
