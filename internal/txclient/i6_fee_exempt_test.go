package txclient

import (
	"context"
	"math/big"
	"strings"
	"testing"
	"time"
)

// I6 (product decision 2026-12-15): the V1 protocol kinds of a Worker and a Verifier.
func TestI6ProtocolFeeExemptKinds(t *testing.T) {
	for _, kind := range []Kind{MsgSubmitSignedMaterialReceipt, MsgSubmitInferReceipt, MsgSubmitVerifyCommit,
		MsgSubmitVerifyResult, MsgSubmitReferenceVerdict, MsgReportDataUnavailable, MsgRequestAdmissionCheck, MsgClaimDispatchCompensation, MsgBatchConfirmModelSupport, MsgWithdrawModelSupport,
		MsgChallengeDispatchOmission, MsgChallengeDispatchDraw, MsgReportDispatchRosterUnavailable, MsgReactivateVerifier} {
		if !ProtocolFeeExempt(kind) {
			t.Fatalf("%s is not exempt", kind)
		}
	}
	for _, kind := range []Kind{MsgDeclareModelSupport,
		MsgSettleTask, MsgSweepDeadline, MsgSubmitAnchorOpening, MsgSwitchServiceRoleLock, MsgSetVerifierCapacity,
		MsgDeclareOperatorEnvClass} {
		if ProtocolFeeExempt(kind) {
			t.Fatalf("%s is exempt", kind)
		}
	}
}

// At a price above 0 a protocol transaction is signed with no fee (before and after its gas is
// sized from the simulation) and observed with fee 0; an ordinary one pays ceil(gas × price).
func TestI6ProtocolTransactionsCarryNoFee(t *testing.T) {
	for _, kind := range []Kind{MsgSubmitVerifyCommit, MsgSubmitVerifyResult} {
		signer, rpc, obs := pricedSubmit(t, kind, 150_000, "0.005", "", 1_000_000)
		// The first signing, at tx.gas_limit 2,000,000 (over the exempt bound), only feeds the
		// simulation; the transaction broadcast is the one signed with its simulated gas.
		if r := signer.requests[len(signer.requests)-1]; r.Fee.Amount != 0 || r.Fee.Denom != "uusdc" {
			t.Fatalf("%s: broadcast transaction carries fee %+v, want none", kind, r.Fee)
		}
		if obs.Fee.Amount != 0 || len(rpc.broadcasts) != 1 {
			t.Fatalf("%s: observed fee %d, %d broadcasts", kind, obs.Fee.Amount, len(rpc.broadcasts))
		}
		if last := signer.requests[len(signer.requests)-1]; last.GasLimit != (150_000+requestGasReserve(feeRequest(t, kind, 1)))*13/10+20_000 {
			t.Fatalf("%s: gas %d is not the simulated gas with margin and reserve", kind, last.GasLimit)
		}
	}
	signer, _, obs := pricedSubmit(t, MsgDeclareModelSupport, 150_000, "0.005", "", 1_000_000)
	last := signer.requests[len(signer.requests)-1]
	if want := (last.GasLimit*5 + 999) / 1000; last.Fee.Amount != want || obs.Fee.Amount != want {
		t.Fatalf("ordinary tx: fee %d (observed %d), want ceil(%d × 0.005) = %d", last.Fee.Amount, obs.Fee.Amount, last.GasLimit, want)
	}
}

// A zero-fee protocol transaction the chain refuses for its fee (insufficient fee, 13) is signed
// again paying ceil(gas × price) within the cap, whatever amount the refusal names, and lands.
func TestI6RefusedZeroFeeFallsBackToPaying(t *testing.T) {
	for _, tc := range []struct {
		name, log string
		want      func(gas uint64) uint64
	}{
		{"node names more than the price", "insufficient fees; got:  required: 1500uusdc: insufficient fee", func(gas uint64) uint64 { return (gas*5 + 999) / 1000 }},
		{"no amount in the log", "insufficient fee", func(gas uint64) uint64 { return (gas*5 + 999) / 1000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
			rpc := &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
				results: []BroadcastResult{{Code: CodeInsufficientFee, Log: tc.log}, {Code: CodeOK, TxHash: "0xpaid"}}}, used: 150_000},
				price: big.NewRat(1, 200), known: true}
			b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
				FeeDenom: "uusdc", GasLimit: 400_000, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
			obs, err := b.Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 1_000_000))
			if err != nil || obs.Rejected {
				t.Fatalf("Submit = %+v, %v", obs, err)
			}
			if len(rpc.broadcasts) != 2 {
				t.Fatalf("broadcasts = %d, want the refused zero-fee one and the paying one", len(rpc.broadcasts))
			}
			last := signer.requests[len(signer.requests)-1]
			if want := tc.want(last.GasLimit); last.Fee.Amount != want || obs.Fee.Amount != want {
				t.Fatalf("fallback fee %d (observed %d) for %d gas, want %d", last.Fee.Amount, obs.Fee.Amount, last.GasLimit, want)
			}
		})
	}
}

// No price (0 or unknown): nothing changes, the fee is 0 and nothing falls back.
func TestI6NothingChangesAtPriceZero(t *testing.T) {
	signer, rpc, obs := pricedSubmit(t, MsgSubmitVerifyResult, 150_000, "0", "", 1_000_000)
	if obs.Fee.Amount != 0 || len(rpc.broadcasts) != 1 || signer.requests[len(signer.requests)-1].Fee.Amount != 0 {
		t.Fatalf("fee %d, broadcasts %d", obs.Fee.Amount, len(rpc.broadcasts))
	}
}

// A protocol transaction whose gas is above the chain's exempt bound pays from the start.
func TestI6ProtocolTransactionOverTheExemptGasPays(t *testing.T) {
	signer, _, obs := pricedSubmit(t, MsgSubmitVerifyResult, 900_000, "0.005", "", 1_000_000)
	last := signer.requests[len(signer.requests)-1]
	if last.GasLimit <= ProtocolFeeExemptMaxGas {
		t.Fatalf("gas %d is not above the exempt bound", last.GasLimit)
	}
	if want := (last.GasLimit*5 + 999) / 1000; last.Fee.Amount != want || obs.Fee.Amount != want {
		t.Fatalf("fee %d, want %d", last.Fee.Amount, want)
	}
}

// A dispatch challenge is free up to the chain's larger bound for one.
func TestChallengeCarriesNoFeeUpToItsOwnGasBound(t *testing.T) {
	for _, tc := range []struct {
		used uint64
		free bool
	}{{2_000_000, true}, {9_000_000, true}, {9_300_000, false}} {
		signer, _, obs := pricedSubmit(t, MsgChallengeDispatchOmission, tc.used, "0.005", "", 1_000_000)
		last := signer.requests[len(signer.requests)-1]
		if free := last.Fee.Amount == 0 && obs.Fee.Amount == 0; free != tc.free || (last.GasLimit <= challengeExemptMaxGas) != tc.free {
			t.Fatalf("used %d: gas %d, fee %d", tc.used, last.GasLimit, last.Fee.Amount)
		}
	}
}

// tx.gas_limit above the exempt bound does not make a protocol transaction pay: the copy that is
// simulated carries no fee, so a signer without money learns the gas and sends it free.
func TestI6ConfiguredGasAboveTheExemptBoundIsNotPaidFor(t *testing.T) {
	for _, used := range []uint64{150_000, 0} { // 0: the node could not simulate it
		signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
		rpc := &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
			results: []BroadcastResult{{Code: CodeOK, TxHash: "0xfree"}}}, used: used}, price: big.NewRat(1, 200), known: true}
		b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
			FeeDenom: "uusdc", GasLimit: 2 * ProtocolFeeExemptMaxGas, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
		if obs, err := b.Submit(context.Background(), feeRequest(t, MsgSubmitVerifyCommit, 1_000_000)); err != nil || obs.Rejected {
			t.Fatalf("Submit = %+v, %v", obs, err)
		}
		for i, r := range signer.requests {
			if r.Fee.Amount != 0 || r.GasLimit > ProtocolFeeExemptMaxGas {
				t.Fatalf("used %d: signature %d has fee %d and gas %d", used, i, r.Fee.Amount, r.GasLimit)
			}
		}
	}
}

// What a node keeps its own standing with goes without a fee. A chain that does not know that yet
// refuses it for its fee: the node then pays, and one that cannot is told so after that one try.
func TestNodeUpkeepOnAChainWithAndWithoutTheExemption(t *testing.T) {
	noFee := BroadcastResult{Code: CodeInsufficientFee, Log: "insufficient fees; got:  required: 1500uusdc: insufficient fee"}
	noFunds := BroadcastResult{Code: CodeInsufficientFunds, Log: "spendable balance 0uusdc is smaller than 1075uusdc: insufficient funds"}
	ok := BroadcastResult{Code: CodeOK, TxHash: "0xrenewed"}
	for name, tc := range map[string]struct {
		results []BroadcastResult
		refused bool
		paid    bool
	}{
		"exempt":                    {[]BroadcastResult{ok}, false, false},
		"not exempt, with money":    {[]BroadcastResult{noFee, ok}, false, true},
		"not exempt, without money": {[]BroadcastResult{noFee, noFunds}, true, true},
	} {
		for _, kind := range []Kind{MsgBatchConfirmModelSupport, MsgWithdrawModelSupport, MsgReactivateVerifier} {
			t.Run(name+string(kind), func(t *testing.T) {
				signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
				rpc := &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
					results: tc.results}, used: 150_000}, price: big.NewRat(1, 200), known: true}
				b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
					FeeDenom: "uusdc", GasLimit: 400_000, FundsWait: time.Hour, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
				req := feeRequest(t, kind, 1_000_000)
				req.CallerRetries = true
				obs, err := b.Submit(context.Background(), req)
				if err != nil || obs.Rejected != tc.refused || obs.FeeRefused() != tc.refused || len(rpc.broadcasts) != len(tc.results) {
					t.Fatalf("Submit = %+v, %v after %d broadcasts, want %d", obs, err, len(rpc.broadcasts), len(tc.results))
				}
				if tc.refused && !strings.Contains(obs.RejectReason, "insufficient funds") {
					t.Fatalf("reason = %q", obs.RejectReason)
				}
				if last := signer.requests[len(signer.requests)-1]; (last.Fee.Amount > 0) != tc.paid {
					t.Fatalf("last fee %d, want paid = %v", last.Fee.Amount, tc.paid)
				}
			})
		}
	}
}
