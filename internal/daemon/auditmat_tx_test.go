package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/txclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// sequencedChain takes the transactions of one account as a node does: an
// account query answers the committed sequence, the mempool takes the next one
// only, and a transaction counts once its block is made.
type sequencedChain struct {
	mu                 sync.Mutex
	address            string
	committed, mempool uint64
	waiting            [][]byte
	included           map[string]uint64
	height, refused    uint64
}

func (c *sequencedChain) run(ctx context.Context, block time.Duration) {
	t := time.NewTicker(block)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.mu.Lock()
		c.height++
		for _, tx := range c.waiting {
			c.included[string(tx)] = c.height
		}
		c.waiting, c.committed = nil, c.mempool
		c.mu.Unlock()
	}
}

func (c *sequencedChain) Account(context.Context, string) (txclient.Account, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return txclient.Account{Address: c.address, AccountNumber: 1, Sequence: c.committed}, nil
}

func (c *sequencedChain) BroadcastTx(_ context.Context, tx []byte) (txclient.BroadcastResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := binary.BigEndian.Uint64(tx); got != c.mempool {
		c.refused++
		return txclient.BroadcastResult{Code: txclient.CodeWrongSequence, TxHash: string(tx), Log: "account sequence mismatch"}, nil
	}
	c.mempool++
	c.waiting = append(c.waiting, bytes.Clone(tx))
	return txclient.BroadcastResult{Code: txclient.CodeOK, TxHash: string(tx)}, nil
}

func (c *sequencedChain) Tx(_ context.Context, hash string) (txclient.InclusionResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.included[hash]
	if !ok {
		return txclient.InclusionResult{}, txclient.ErrTxNotFound
	}
	return txclient.InclusionResult{Code: txclient.CodeOK, Height: h, TxHash: hash}, nil
}

type sequencedSigner string

func (s sequencedSigner) Address(context.Context, txclient.Kind) (string, error) {
	return string(s), nil
}

func (s sequencedSigner) Sign(_ context.Context, r txclient.SignRequest) ([]byte, error) {
	return append(binary.BigEndian.AppendUint64(nil, r.AccountSequence), r.PayloadDigest[:]...), nil
}

// Tasks sampled together register together: every transaction of the service
// account lands, whichever path sends it.
func TestMaterialTransactionsOfOneAccountAllLand(t *testing.T) {
	addr, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	if err != nil {
		t.Fatal(err)
	}
	chain := &sequencedChain{address: addr, committed: 7, mempool: 7, included: map[string]uint64{}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go chain.run(ctx, 40*time.Millisecond)
	b := txclient.NewBroadcaster(txclient.BroadcasterConfig{ChainID: "c", GasPayer: addr, MaxFeeAmount: 1000, FeeDenom: "uusdc", GasLimit: 200000,
		PollInterval: 10 * time.Millisecond, PollAttempts: 100, Signer: sequencedSigner(addr), RPC: chain,
		Confirmer: txclient.ConfirmFunc(func(context.Context, txclient.Request, txclient.InclusionResult) (bool, error) { return true, nil })})
	rescue := auditMaterialRescuer{submitter: func() (txclient.Client, string) { return b, addr }, feeCap: txclient.Coin{Amount: 1000, Denom: "uusdc"}}

	const tasks = 8
	errs := make(chan error, 2*tasks)
	for i := range tasks {
		id := [32]byte{byte(i + 1)}
		go func() {
			errs <- rescue.RegisterAuditMaterial(ctx, id, &taskv1.MsgRegisterAuditMaterial{TaskId: id[:],
				MaterialBundleHash: bytes.Repeat([]byte{1}, 32), MaterialSizeBytes: 10, AuditKeyFingerprint: bytes.Repeat([]byte{2}, 32)}, 0)
		}()
		go func() {
			errs <- rescue.SubmitSignedMaterialReceipt(ctx, id, &taskv1.MsgSubmitSignedMaterialReceipt{
				Receipt: &taskv1.SignedMaterialReceiptV1{TaskId: id[:], MaterialBundleHash: make([]byte, 32), AuditKeyFingerprint: make([]byte, 32),
					BuilderServiceSignature: make([]byte, 64), BuilderOperatorAddress: addr}}, 0)
		}()
	}
	failed := 0
	for range 2 * tasks {
		if err := <-errs; err != nil {
			failed++
			t.Log(err)
		}
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if failed != 0 || len(chain.included) != 2*tasks || chain.refused != 0 {
		t.Fatalf("%d of %d failed, %d landed, %d refused for their sequence", failed, 2*tasks, len(chain.included), chain.refused)
	}
}

type requestRecorder struct{ requests []txclient.Request }

func (r *requestRecorder) Submit(_ context.Context, req txclient.Request) (txclient.Observation, error) {
	r.requests = append(r.requests, req)
	return txclient.Observation{Accepted: true}, nil
}

// One task's refused transaction must not hold up the rescue of the others.
func TestMaterialTransactionsDoNotWaitOutARefusal(t *testing.T) {
	tx := &requestRecorder{}
	rescue := auditMaterialRescuer{submitter: func() (txclient.Client, string) { return tx, "trueopen1service" }}
	id := [32]byte{1}
	if err := rescue.RegisterAuditMaterial(context.Background(), id, &taskv1.MsgRegisterAuditMaterial{TaskId: id[:],
		MaterialBundleHash: bytes.Repeat([]byte{1}, 32), MaterialSizeBytes: 10, AuditKeyFingerprint: bytes.Repeat([]byte{2}, 32)}, 130); err != nil {
		t.Fatal(err)
	}
	if len(tx.requests) != 1 || !tx.requests[0].CallerRetries || tx.requests[0].DeadlineHeight != 130 {
		t.Fatalf("%+v", tx.requests)
	}
}

// lostTxChain takes a transaction and never puts it in a block: a Task Builder's
// came first. Every read of the height is one block later.
type lostTxChain struct {
	sequencedChain
	height atomic.Uint64
}

func (c *lostTxChain) CommittedHeight(context.Context) (uint64, error) { return c.height.Add(1), nil }

func (c *lostTxChain) BroadcastTx(_ context.Context, tx []byte) (txclient.BroadcastResult, error) {
	return txclient.BroadcastResult{Code: txclient.CodeOK, TxHash: string(tx)}, nil
}

// The wait for a transaction that never lands ends with its height bound, not
// with the poll window.
func TestMaterialTransactionThatNeverLandsEndsAtItsBound(t *testing.T) {
	addr, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	if err != nil {
		t.Fatal(err)
	}
	chain := &lostTxChain{sequencedChain: sequencedChain{address: addr, committed: 7, mempool: 7, included: map[string]uint64{}}}
	chain.height.Store(100)
	b := txclient.NewBroadcaster(txclient.BroadcasterConfig{ChainID: "c", GasPayer: addr, MaxFeeAmount: 1000, FeeDenom: "uusdc", GasLimit: 200000,
		PollInterval: time.Millisecond, PollAttempts: 1 << 20, Signer: sequencedSigner(addr), RPC: chain, Heights: chain,
		Confirmer: txclient.ConfirmFunc(func(context.Context, txclient.Request, txclient.InclusionResult) (bool, error) { return true, nil })})
	rescue := auditMaterialRescuer{submitter: func() (txclient.Client, string) { return b, addr }, feeCap: txclient.Coin{Amount: 1000, Denom: "uusdc"}}
	id := [32]byte{1}
	err = rescue.RegisterAuditMaterial(context.Background(), id, &taskv1.MsgRegisterAuditMaterial{TaskId: id[:],
		MaterialBundleHash: bytes.Repeat([]byte{1}, 32), MaterialSizeBytes: 10, AuditKeyFingerprint: bytes.Repeat([]byte{2}, 32)}, 130)
	if !txclient.IsDeadlinePassed(err) || chain.height.Load() > 150 {
		t.Fatalf("ended at height %d: %v", chain.height.Load(), err)
	}
}
