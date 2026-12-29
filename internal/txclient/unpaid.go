package txclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// A transaction whose fee is refused has no effect: its messages do not run, nothing is charged
// and its sequence stays unused. That happens in CheckTx, and also in a block, when what CheckTx
// saw changed before the block. The message is still owed, so it is signed again while its
// window is open.

const (
	// DefaultFundsWait is the default BroadcasterConfig.FundsWait.
	DefaultFundsWait = 5 * time.Second
	// maxUndatedFundsWaits bounds the waits of a message that names no window; one that does is
	// tried until its window closes.
	maxUndatedFundsWaits = 24
	// maxUnpaidInBlock bounds the transactions of one Submit that were in a block unpaid and are
	// not counted as attempts.
	maxUnpaidInBlock = 3
	// maxNotDuePolls is how often a message the node would not run is tried again at
	// PollInterval, for a node just behind the chain, before the pause is FundsWait.
	maxNotDuePolls = 5
)

// errTxUnpaid is an errTxDead that was in a block and whose fee was refused there.
var errTxUnpaid = fmt.Errorf("%w: its fee was refused in the block", errTxDead)

// executionFailedLog is what baseapp puts before the error of a message that ran and failed.
const executionFailedLog = "failed to execute message"

// unpaid reports a refusal of the fee (sdk codes 5 and 13), as opposed to a message that ran and
// failed with the same code.
func unpaid(code uint32, log string) bool {
	if strings.Contains(log, executionFailedLog) {
		return false
	}
	switch code {
	case CodeInsufficientFee:
		return strings.Contains(log, "insufficient fee")
	case CodeInsufficientFunds:
		return strings.Contains(log, "insufficient funds")
	}
	return false
}

// ErrNoAccount: the signer has no account on the chain, so it never received anything to pay with.
var ErrNoAccount = errors.New("the signer has no account on the chain")

// FeeRefused reports a rejection for the fee: the signer cannot pay it, or offered too little.
func (o Observation) FeeRefused() bool { return o.Rejected && unpaid(o.Code, o.RejectReason) }

// mayWait reports whether a protocol message whose fee was refused is tried once more after waits
// waits: the chain may take it free again, or its signer may be able to pay by then.
func (b *Broadcaster) mayWait(req Request, waits int) bool {
	if req.CallerRetries || !ProtocolFeeExempt(req.Kind) {
		return false
	}
	return req.DeadlineHeight != 0 && b.cfg.Heights != nil || waits < maxUndatedFundsWaits
}

// executionFailure returns why the message of signed failed when the node, asked to simulate it,
// ran it. Any other answer, or none, is "".
func (b *Broadcaster) executionFailure(ctx context.Context, req Request, signed []byte) string {
	sim, ok := b.cfg.RPC.(GasSimulator)
	if !ok {
		return ""
	}
	simCtx, cancel := context.WithTimeout(ctx, simulateGasTimeout)
	defer cancel()
	_, err := sim.Simulate(simCtx, signed)
	reason, failed := SimulatedFailure(err)
	if failed {
		slog.Warn("the node does not run the message now; it is not paid for", "kind", string(req.Kind), "task_id", req.TaskID, "log", reason)
	}
	return reason
}

// SimulatedFailure returns the chain's text when err, from Simulate, says that a
// message ran and failed. The node's words are only in HTTPStatusError.Message.
func SimulatedFailure(err error) (string, bool) {
	var status *HTTPStatusError
	if errors.As(err, &status) && strings.Contains(status.Message, executionFailedLog) {
		return status.Message, true
	}
	return "", false
}

// gasPriceExpirer is a ChainGasPricer that can be told its price is out of date.
type gasPriceExpirer interface{ ExpireGasPrice() }

// priceAfterRefusal looks for a higher fee after an insufficient-fee refusal and reports whether
// there is one. The chain's price is read again and decides; the amount in the refusal is only a
// text of the node, so it is followed, within the cap, only while no price can be read.
func (b *Broadcaster) priceAfterRefusal(ctx context.Context, capFee, paid Coin, gasLimit uint64, log string, floor *uint64) bool {
	if pricer, ok := b.cfg.RPC.(ChainGasPricer); ok {
		if expirer, ok := pricer.(gasPriceExpirer); ok {
			expirer.ExpireGasPrice()
		}
		if _, known := pricer.ChainGasPrice(ctx, capFee.Denom); known {
			// A fee above the cap is reported by the next attempt.
			next, err := b.feeFor(capFee, gasLimit, *floor, b.gasPrice(ctx, capFee.Denom))
			return err != nil || next.Amount > paid.Amount
		}
	}
	return b.raiseFee(capFee, paid, log, floor)
}
