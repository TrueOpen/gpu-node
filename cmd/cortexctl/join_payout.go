package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// The chain credits a Worker's earnings to its operator address and lets only
// that address claim them. With the operator key on the GPU machine, `join
// payout` claims them and sends them on to the payout address. What has not
// been sent on yet is still under the key on the machine.

type payoutReader interface {
	ClaimableTaskFee(ctx context.Context, address string) (uint64, error)
	Balance(ctx context.Context, address, denom string) (*big.Int, error)
}

func newJoinPayoutCommand(stdout io.Writer) *cobra.Command {
	var f joinFlags
	var watch bool
	cmd := &cobra.Command{Use: "payout", Short: "Claim the earnings and send them to the payout address, once or with --watch", Args: cobra.NoArgs}
	f.add(cmd, false)
	_ = cmd.MarkFlagRequired("config")
	cmd.Flags().BoolVar(&watch, "watch", false, "stay and look again every payout.interval_seconds; one JSON line per look that did something or failed")
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		once := func(ctx context.Context) (*joinResult, uint64) {
			res := &joinResult{Format: joinFormat, Step: "payout"}
			ctx, cancel := context.WithTimeout(ctx, f.timeout)
			defer cancel()
			run, err := openJoinRun(f, res, keyTransfer)
			interval := uint64(600)
			if err == nil {
				if run.account.Payout != nil {
					interval = max(run.account.Payout.IntervalSeconds, 60)
				}
				err = run.payout(ctx)
			}
			res.finish(err)
			return res, interval
		}
		if !watch {
			res, _ := once(c.Context())
			if err := res.print(stdout, true); err != nil {
				return err
			}
			if code := joinExitCodes[res.State]; code != 0 {
				return &joinExit{code: code}
			}
			return nil
		}
		ctx, stop := signal.NotifyContext(c.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		for {
			res, interval := once(ctx)
			// When stopped, only a transaction that was sent is worth a line.
			if len(res.Txs) > 0 || res.State != stateDone && ctx.Err() == nil {
				if err := res.print(stdout, false); err != nil {
					return err
				}
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Duration(interval) * time.Second):
			}
		}
	}
	return cmd
}

func (j *joinRun) payout(ctx context.Context) error {
	p, op, denom := j.account.Payout, j.account.OperatorAddress, j.cfg.Tx.FeeDenom
	if p == nil {
		return refused("PAYOUT_ADDRESS_REQUIRED", "没有设置收款地址，请重新运行 cortexctl join keys", "No payout address is set; run cortexctl join keys again")
	}
	if err := p.validate(op, j.account.ServiceAddress); err != nil {
		return err
	}
	j.res.PayoutAddress = p.Address
	claimable, err := j.chain.ClaimableTaskFee(ctx, op)
	if err != nil {
		return chainErr(err)
	}
	balance, err := j.chain.Balance(ctx, op, denom)
	if err != nil {
		return chainErr(err)
	}
	// The transfer's own fee must stay too, or it fails in the block and still
	// costs that fee.
	_, fee, err := j.chain.FullFee(ctx)
	if err != nil {
		return err
	}
	keep := max(p.Reserve, fee.Amount)
	if spare(new(big.Int).Add(balance, new(big.Int).SetUint64(claimable)), keep, p.MinAmount) == 0 {
		j.message("还没有达到转出数额", "There is not enough to transfer yet")
		return nil
	}
	if claimable > 0 {
		err := j.sendMsg(ctx, "claim", txclient.MsgClaimEarnings,
			&hubv1.MsgClaimEarnings{SignerAddress: op, ClaimClass: hubv1.ClaimClassV1_CLAIM_CLASS_V1_ALL})
		var claimRefused *daemon.RefusedError
		if errors.As(err, &claimRefused) && spare(balance, keep, p.MinAmount) > 0 {
			// The chain has a least amount to claim; what lies here goes anyway.
			j.res.Warnings = append(j.res.Warnings, "CLAIM_REFUSED")
		} else if err != nil {
			return err
		}
		if balance, err = j.chain.Balance(ctx, op, denom); err != nil {
			return chainErr(err)
		}
	}
	amount := spare(balance, keep, p.MinAmount)
	if amount == 0 { // the claim's fee took it below the threshold
		j.message("已领取，还没有达到转出数额", "Claimed; not enough to transfer yet")
		return nil
	}
	payload, err := json.Marshal(signer.BankSend{FromAddress: op, ToAddress: p.Address, Amount: []signer.BankCoin{{Denom: denom, Amount: strconv.FormatUint(amount, 10)}}})
	if err != nil {
		return err
	}
	if err := j.send(ctx, "transfer", txclient.MsgBankSend, payload); err != nil {
		return err
	}
	j.res.PaidOut = strconv.FormatUint(amount, 10)
	j.message("收入已转到收款地址", "The earnings were sent to the payout address")
	return nil
}

// spare is what can be transferred of a balance: all above keep, or 0 when that
// is below the threshold.
func spare(balance *big.Int, keep, threshold uint64) uint64 {
	left := new(big.Int).Sub(balance, new(big.Int).SetUint64(keep))
	if left.Sign() <= 0 || !left.IsUint64() || left.Uint64() < threshold {
		return 0
	}
	return left.Uint64()
}
