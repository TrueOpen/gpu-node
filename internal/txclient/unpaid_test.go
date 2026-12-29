package txclient

import (
	"context"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUnpaidIsOnlyARefusalOfTheFee(t *testing.T) {
	for _, tc := range []struct {
		code uint32
		log  string
		want bool
	}{
		{13, "insufficient fees; got: 0uusdc required: 5uusdc: insufficient fee", true},
		{5, "spendable balance 0uusdc is smaller than 5uusdc: insufficient funds", true},
		{5, "failed to execute message; message index: 0: spendable balance 0uusdc is smaller than 5uusdc: insufficient funds", false},
		{13, "failed to execute message; message index: 0: insufficient fee", false},
		{5, "a module's own code 5", false},
		{34, "insufficient funds", false},
		{0, "", false},
	} {
		if got := unpaid(tc.code, tc.log); got != tc.want {
			t.Errorf("unpaid(%d, %q) = %v, want %v", tc.code, tc.log, got, tc.want)
		}
	}
}

// unpaidNode includes each broadcast at the next height with the results given, then with code 0.
func unpaidNode(results ...InclusionResult) *laggingNode {
	node := &laggingNode{sequence: 5, height: 10, visible: map[string]InclusionResult{}}
	node.onBroadcast = func(n int, tx []byte) BroadcastResult {
		node.height++
		r := InclusionResult{}
		if n <= len(results) {
			r = results[n-1]
		} else {
			node.sequence++
		}
		r.Height, r.TxHash = node.height, cosmosTxHash(tx)
		node.visible[r.TxHash] = r
		return BroadcastResult{Code: CodeOK}
	}
	return node
}

// A transaction whose fee was refused in the block had no effect: the message is signed again,
// also without AccountSequences, and at the sequence that stayed unused.
func TestATransactionUnpaidInItsBlockIsSignedAgain(t *testing.T) {
	for _, refused := range []InclusionResult{
		{Code: 13, Log: "insufficient fees; got:  required: 5utrueopen: insufficient fee"},
		{Code: 5, Log: "spendable balance is smaller than 5utrueopen: insufficient funds"},
	} {
		node, signer := unpaidNode(refused, refused, refused, refused), &seqSigner{}
		req := pendingCommitRequest(t)
		req.DeadlineHeight = 100
		obs, err := newLaggingBroadcaster(node, signer).Submit(context.Background(), req)
		if err != nil || !obs.Accepted {
			t.Fatalf("code %d: Submit = %+v, %v", refused.Code, obs, err)
		}
		if len(node.broadcasts) != 5 {
			t.Fatalf("code %d: %d broadcasts, want 5", refused.Code, len(node.broadcasts))
		}
		if last := signer.requests[len(signer.requests)-1]; last.AccountSequence != 5 {
			t.Fatalf("code %d: signed at sequence %d, want the unused 5", refused.Code, last.AccountSequence)
		}
	}
}

// The tries are bounded, and a message that ran and failed is never sent again.
func TestUnpaidInBlockIsBoundedAndAFailedMessageIsFinal(t *testing.T) {
	refused := InclusionResult{Code: 13, Log: "insufficient fee"}
	node := unpaidNode(refused, refused, refused, refused, refused, refused, refused, refused, refused, refused)
	obs, err := newLaggingBroadcaster(node, &seqSigner{}).Submit(context.Background(), pendingCommitRequest(t))
	if err != nil || !obs.Rejected || len(node.broadcasts) != 3+maxUnpaidInBlock {
		t.Fatalf("Submit = %+v, %v after %d broadcasts, want a rejection after %d", obs, err, len(node.broadcasts), 3+maxUnpaidInBlock)
	}
	node = unpaidNode(InclusionResult{Code: 5, Log: "failed to execute message; message index: 0: insufficient funds"})
	obs, err = newLaggingBroadcaster(node, &seqSigner{}).Submit(context.Background(), pendingCommitRequest(t))
	if err != nil || !obs.Rejected || len(node.broadcasts) != 1 {
		t.Fatalf("a message that failed: Submit = %+v, %v after %d broadcasts, want one", obs, err, len(node.broadcasts))
	}
}

// A protocol message whose signer has no balance waits for it within its window; the window
// ends the wait. Another kind is refused at once.
func TestProtocolMessageWaitsForItsSignersBalance(t *testing.T) {
	const refusal = "spendable balance is smaller than 5utrueopen: insufficient funds"
	broadcaster := func(node *laggingNode) *Broadcaster {
		return NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
			GasLimit: 200000, MaxAttempts: 2, PollAttempts: 3, PollInterval: time.Nanosecond, FundsWait: time.Nanosecond,
			Signer: &seqSigner{}, RPC: node, Heights: node, Confirmer: confirmAlways()})
	}
	node := &laggingNode{sequence: 5, height: 10}
	node.onBroadcast = func(n int, tx []byte) BroadcastResult {
		if n <= 6 {
			return BroadcastResult{Code: CodeInsufficientFunds, Log: refusal}
		}
		node.catchUp(tx, 12)
		return BroadcastResult{Code: CodeOK}
	}
	req := pendingCommitRequest(t)
	req.DeadlineHeight = 100
	if obs, err := broadcaster(node).Submit(context.Background(), req); err != nil || !obs.Accepted || len(node.broadcasts) != 7 {
		t.Fatalf("Submit = %+v, %v after %d broadcasts", obs, err, len(node.broadcasts))
	}

	node = &laggingNode{sequence: 5, height: 90}
	node.onBroadcast = func(int, []byte) BroadcastResult {
		node.height++
		return BroadcastResult{Code: CodeInsufficientFunds, Log: refusal}
	}
	var passed *DeadlinePassedError
	if _, err := broadcaster(node).Submit(context.Background(), req); !errors.As(err, &passed) {
		t.Fatalf("Submit past the window = %v, want DeadlinePassedError", err)
	}

	node = &laggingNode{sequence: 5, height: 10}
	node.onBroadcast = func(int, []byte) BroadcastResult {
		return BroadcastResult{Code: CodeInsufficientFunds, Log: refusal}
	}
	undated := pendingCommitRequest(t)
	if obs, err := broadcaster(node).Submit(context.Background(), undated); err != nil || !obs.Rejected || len(node.broadcasts) != maxUndatedFundsWaits+1 {
		t.Fatalf("undated: Submit = %+v, %v after %d broadcasts", obs, err, len(node.broadcasts))
	}
	node.broadcasts = nil
	other := Request{TaskID: "task-1", Kind: MsgDeclareModelSupport, Payload: validPayload(t, MsgDeclareModelSupport), FeeCap: Coin{Amount: 1, Denom: "utrueopen"}}
	if obs, err := broadcaster(node).Submit(context.Background(), other); err != nil || !obs.Rejected || len(node.broadcasts) != 1 {
		t.Fatalf("another kind: Submit = %+v, %v after %d broadcasts, want one", obs, err, len(node.broadcasts))
	}
}

// changingPriceRPC is a node whose price changed after it was cached.
type changingPriceRPC struct {
	*pricedRPC
	fresh *big.Rat
}

func (r *changingPriceRPC) ExpireGasPrice() { r.price = r.fresh }

// After an insufficient-fee refusal the chain's price, read again, decides the next fee; the
// amount in the refusal does not.
func TestRefusedFeeFollowsThePriceNotTheRefusal(t *testing.T) {
	submit := func(fresh *big.Rat) (*recordingSigner, *changingPriceRPC, Observation) {
		signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
		rpc := &changingPriceRPC{fresh: fresh, pricedRPC: &pricedRPC{price: big.NewRat(1, 200), known: true,
			simulatingRPC: &simulatingRPC{used: 150_000, scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
				results: []BroadcastResult{{Code: CodeInsufficientFee, Log: "insufficient fees; got: 1uusdc required: 900000uusdc: insufficient fee"}, {Code: CodeOK, TxHash: "0xpaid"}}}}}}
		b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
			FeeDenom: "uusdc", GasLimit: 400_000, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
		obs, err := b.Submit(context.Background(), feeRequest(t, MsgDeclareModelSupport, 1_000_000))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		return signer, rpc, obs
	}
	signer, rpc, obs := submit(big.NewRat(1, 100))
	last := signer.requests[len(signer.requests)-1]
	if want := (last.GasLimit + 99) / 100; obs.Rejected || last.Fee.Amount != want || len(rpc.broadcasts) != 2 {
		t.Fatalf("raised price: fee %d, want %d (%d broadcasts, %+v)", last.Fee.Amount, want, len(rpc.broadcasts), obs)
	}
	if _, rpc, obs := submit(big.NewRat(1, 200)); !obs.Rejected || len(rpc.broadcasts) != 1 {
		t.Fatalf("unchanged price: %d broadcasts, %+v; want the refusal to stand", len(rpc.broadcasts), obs)
	}
}

// failingSimulationRPC runs the message and fails, first times.
type failingSimulationRPC struct {
	*pricedRPC
	first int
}

func (r *failingSimulationRPC) Simulate(context.Context, []byte) (uint64, error) {
	if r.simulated++; r.simulated <= r.first {
		return 0, &HTTPStatusError{Status: http.StatusInternalServerError, Message: "failed to execute message; message index: 0: not in the reveal window"}
	}
	return r.used, nil
}

// The answers of a node's /simulate, read by the client that production uses.
func TestExecutionFailsReadsTheNodesAnswer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"the message failed", 500, `{"code":2, "message":"failed to execute message; message index: 0: not in the reveal window [x/task/keeper/panel.go:10] with gas used: '71234'", "details":[]}`, true},
		{"refused before the message", 500, `{"code":2, "message":"account sequence mismatch, expected 8, got 7: incorrect account sequence with gas used: '30000'", "details":[]}`, false},
		{"a proxy's error", 502, "<html>Bad Gateway</html>", false},
		{"it runs", 200, `{"gas_info":{"gas_wanted":"0","gas_used":"71234"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/cosmos/tx/v1beta1/simulate" {
					t.Errorf("path %s", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer node.Close()
			b := NewBroadcaster(BroadcasterConfig{RPC: NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: node.URL})})
			if got := b.executionFailure(context.Background(), Request{}, []byte("signed-tx")) != ""; got != tc.want {
				t.Fatalf("executionFailure = %v, want %v", got, tc.want)
			}
		})
	}
}

// A zero-fee protocol message the node would not run yet is tried again without a fee first.
func TestZeroFeeMessageNotDueYetIsNotPaidFor(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	refusal := BroadcastResult{Code: CodeInsufficientFee, Log: "insufficient fee"}
	// Two refused attempts, each simulated for its gas and again after the refusal.
	rpc := &failingSimulationRPC{first: 4, pricedRPC: &pricedRPC{price: big.NewRat(1, 200), known: true,
		simulatingRPC: &simulatingRPC{used: 150_000, scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
			results: []BroadcastResult{refusal, refusal, {Code: CodeOK, TxHash: "0xfree"}}}}}}
	b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
		FeeDenom: "uusdc", GasLimit: 400_000, PollInterval: time.Nanosecond, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
	obs, err := b.Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 1_000_000))
	if err != nil || obs.Rejected || obs.Fee.Amount != 0 || len(rpc.broadcasts) != 3 {
		t.Fatalf("Submit = %+v, %v after %d broadcasts; want the third, free", obs, err, len(rpc.broadcasts))
	}
	// The gas is the simulated one, not tx.gas_limit, once the message may run.
	if last := signer.requests[len(signer.requests)-1]; last.GasLimit == 400_000 || last.GasLimit < 150_000 {
		t.Fatalf("gas limit %d, want the simulated 150000 with its margin", last.GasLimit)
	}
}

// A caller that sends again itself is not held up by a refusal that may pass.
func TestARefusalIsReturnedAtOnceToACallerThatRetries(t *testing.T) {
	submit := func(rpc RPC) (Observation, error) {
		b := NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000, FeeDenom: "uusdc",
			GasLimit: 400_000, FundsWait: time.Hour, PollInterval: time.Hour, Signer: &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")},
			RPC: rpc, Confirmer: confirmAlways()})
		req := feeRequest(t, MsgSubmitVerifyCommit, 1_000_000)
		req.CallerRetries = true
		return b.Submit(context.Background(), req)
	}
	priced := func(results ...BroadcastResult) *pricedRPC {
		return &pricedRPC{price: big.NewRat(1, 200), known: true, simulatingRPC: &simulatingRPC{used: 150_000,
			scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}, results: results}}}
	}
	noFee := BroadcastResult{Code: CodeInsufficientFee, Log: "insufficient fees; got:  required: 2000uusdc: insufficient fee"}

	noFunds := priced(noFee, BroadcastResult{Code: CodeInsufficientFunds, Log: "spendable balance 0uusdc is smaller than 2000uusdc: insufficient funds"})
	if obs, err := submit(noFunds); err != nil || !obs.Rejected || len(noFunds.broadcasts) != 2 {
		t.Fatalf("no funds: Submit = %+v, %v after %d broadcasts", obs, err, len(noFunds.broadcasts))
	}
	notDue := &failingSimulationRPC{first: 100, pricedRPC: priced(noFee)}
	if obs, err := submit(notDue); err != nil || !obs.Rejected || obs.Fee.Amount != 0 || len(notDue.broadcasts) != 1 {
		t.Fatalf("not due: Submit = %+v, %v after %d broadcasts", obs, err, len(notDue.broadcasts))
	}
}

// While the node asks for more than the price it reports, a protocol message is tried again.
func TestProtocolMessageOutlastsAPriceChange(t *testing.T) {
	refusal := BroadcastResult{Code: CodeInsufficientFee, Log: "insufficient fees; got: 1uusdc required: 900000uusdc: insufficient fee"}
	rpc := &pricedRPC{price: big.NewRat(1, 200), known: true, simulatingRPC: &simulatingRPC{used: 150_000,
		scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
			results: []BroadcastResult{refusal, refusal, refusal, refusal, {Code: CodeOK, TxHash: "0xpaid"}}}}}
	b := NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000, FeeDenom: "uusdc",
		GasLimit: 400_000, FundsWait: time.Nanosecond, Signer: &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")},
		RPC: rpc, Confirmer: confirmAlways()})
	obs, err := b.Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 1_000_000))
	if err != nil || obs.Rejected || len(rpc.broadcasts) != 5 {
		t.Fatalf("Submit = %+v, %v after %d broadcasts", obs, err, len(rpc.broadcasts))
	}
}
