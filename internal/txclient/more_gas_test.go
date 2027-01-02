package txclient

import (
	"context"
	"math/big"
	"testing"
)

// growingRPC simulates with the next of its amounts each time, and keeps the last.
type growingRPC struct {
	*pricedRPC
	uses []uint64
}

func (r *growingRPC) Simulate(ctx context.Context, tx []byte) (uint64, error) {
	r.used = r.uses[0]
	if len(r.uses) > 1 {
		r.uses = r.uses[1:]
	}
	return r.pricedRPC.Simulate(ctx, tx)
}

const outOfGasLog = "out of gas in location: ReadFlat; gasWanted: 300000, gasUsed: 301000: out of gas"

func submitGrowing(t *testing.T, kind Kind, uses []uint64, results []BroadcastResult, inclusions []InclusionResult) (*recordingSigner, *growingRPC, Observation) {
	t.Helper()
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &growingRPC{uses: uses, pricedRPC: &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{
		account: Account{Address: "cortex1operator", Sequence: 7}, results: results, inclusions: inclusions}}, price: big.NewRat(1, 200), known: true}}
	b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
		FeeDenom: "uusdc", GasLimit: 400_000, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
	req := feeRequest(t, kind, 1_000_000)
	req.CallerRetries = true
	obs, err := b.Submit(context.Background(), req)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	return signer, rpc, obs
}

func inBlock(code uint32, log string, height uint64) InclusionResult {
	return InclusionResult{Code: code, Height: height, TxHash: "0xtx", Log: log}
}

// A renewal, a withdrawal or a reactivation that ran out of gas in its block is sent again with
// more, still without a fee.
func TestUpkeepThatRanOutOfGasIsSentAgainWithMore(t *testing.T) {
	ok := BroadcastResult{Code: CodeOK, TxHash: "0xtx"}
	for _, kind := range []Kind{MsgBatchConfirmModelSupport, MsgWithdrawModelSupport, MsgReactivateVerifier} {
		signer, rpc, obs := submitGrowing(t, kind, []uint64{215_000}, []BroadcastResult{ok, ok},
			[]InclusionResult{inBlock(CodeOutOfGas, outOfGasLog, 100), inBlock(CodeOK, "", 101)})
		first := uint64(215_000*13/10 + 20_000)
		if last := signer.requests[len(signer.requests)-1]; !obs.Accepted || len(rpc.broadcasts) != 2 || last.GasLimit != 2*first || last.Fee.Amount != 0 {
			t.Fatalf("%s: %+v, broadcasts %d, gas %d, fee %d", kind, obs, len(rpc.broadcasts), last.GasLimit, last.Fee.Amount)
		}
	}
}

// Another failure is returned as it is, and so is another kind that ran out of gas.
func TestOnlyUpkeepOutOfGasIsSentAgain(t *testing.T) {
	ok := BroadcastResult{Code: CodeOK, TxHash: "0xtx"}
	for name, tc := range map[string]struct {
		kind Kind
		code uint32
		log  string
	}{
		"another module's error 11": {MsgBatchConfirmModelSupport, CodeOutOfGas, "invalid support batch"},
		"another code":              {MsgBatchConfirmModelSupport, 4, outOfGasLog},
		"another kind":              {MsgDeclareModelSupport, CodeOutOfGas, outOfGasLog},
	} {
		_, rpc, obs := submitGrowing(t, tc.kind, []uint64{215_000}, []BroadcastResult{ok, ok}, []InclusionResult{inBlock(tc.code, tc.log, 100)})
		if !obs.Rejected || len(rpc.broadcasts) != 1 {
			t.Fatalf("%s: %+v, broadcasts %d", name, obs, len(rpc.broadcasts))
		}
	}
	// It ends after the attempts of one Submit; the renewer tries again later.
	again := inBlock(CodeOutOfGas, outOfGasLog, 100)
	_, rpc, obs := submitGrowing(t, MsgBatchConfirmModelSupport, []uint64{215_000}, []BroadcastResult{ok, ok, ok, ok}, []InclusionResult{again, again, again, again})
	if !obs.Rejected || !obs.OutOfGas || len(rpc.broadcasts) != 3 {
		t.Fatalf("%+v, broadcasts %d", obs, len(rpc.broadcasts))
	}
}

// The chain refuses a free renewal that takes more than it asks for. It is not paid for with too
// little gas: it asks for what it takes now, free up to the bound and for a fee above it.
func TestARefusedRenewalAsksForWhatItTakesNow(t *testing.T) {
	noFee, ok := BroadcastResult{Code: CodeInsufficientFee, Log: "insufficient fees; got:  required: 1500uusdc: insufficient fee"}, BroadcastResult{Code: CodeOK, TxHash: "0xtx"}
	for _, tc := range []struct {
		now  uint64
		free bool
	}{{1_570_000, true}, {9_500_000, false}} {
		signer, rpc, obs := submitGrowing(t, MsgBatchConfirmModelSupport, []uint64{215_000, tc.now}, []BroadcastResult{noFee, ok}, []InclusionResult{inBlock(CodeOK, "", 100)})
		last := signer.requests[len(signer.requests)-1]
		if want := tc.now*13/10 + 20_000; !obs.Accepted || len(rpc.broadcasts) != 2 || last.GasLimit != want || (last.Fee.Amount == 0) != tc.free {
			t.Fatalf("%d: %+v, broadcasts %d, gas %d, fee %d", tc.now, obs, len(rpc.broadcasts), last.GasLimit, last.Fee.Amount)
		}
	}
}

func TestMoreGas(t *testing.T) {
	for _, tc := range [][2]uint64{{300_000, 600_000}, {7_000_000, 12_000_000}, {12_000_000, 20_000_000}, {19_000_000, 20_000_000}} {
		if got := moreGas(MsgBatchConfirmModelSupport, tc[0]); got != tc[1] {
			t.Fatalf("after %d: %d, want %d", tc[0], got, tc[1])
		}
	}
}
