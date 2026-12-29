package daemon

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
)

type fakeRescueTx struct {
	mu   sync.Mutex
	reqs []txclient.Request
	// refusals is how many of the next Submits are refused.
	refusals int
}

func (f *fakeRescueTx) Submit(_ context.Context, r txclient.Request) (txclient.Observation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r)
	if f.refusals > 0 {
		f.refusals--
		return txclient.Observation{TaskID: r.TaskID, Kind: r.Kind, TxHash: "CD34", Rejected: true, RejectReason: "account sequence mismatch"}, nil
	}
	return txclient.Observation{TaskID: r.TaskID, Kind: r.Kind, TxHash: "AB12"}, nil
}

func (f *fakeRescueTx) requests() []txclient.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]txclient.Request(nil), f.reqs...)
}

func dpSignedReceipt(t *testing.T, rec layout.DispatchRecord) builderclient.SignedInferReceipt {
	t.Helper()
	receipt, digest, err := builderclient.BuildInferReceipt(builderclient.InferReceiptFacts{
		ChainID: dpChainID, TaskID: codec.Hash(rec.TaskID).String(), TaskHash: codec.Hash(rec.TaskHash).String(),
		WorkerOperatorAddress: hrCortex, ServiceAuthorizationNonce: 7, GenerationParamsDigest: strings.Repeat("33", 32),
		OutputHash: codec.HashBytes([]byte("output")), OutputSizeBytes: 6, OutputLeafCount: 1, GeneratedTokenCount: 2,
		RequiredEvidenceCommitments: []builderclient.EvidenceCommitment{
			{EvidenceKind: nodewire.EvidenceKindWorkerValueOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("v")), EncodedSizeBytes: 5},
			{EvidenceKind: nodewire.EvidenceKindWorkerTokenOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("t")), EncodedSizeBytes: 7},
		},
		ProfileEvidenceRequirements: builderclient.WorkerEvidenceRequirementsV3(), ExpiryHeight: rec.InferDeadlineHeight,
		DispatchTicketHash: codec.Hash(rec.TicketHash).String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.SignDigestWithPrivateKeyHex(hrCortexKey, digest)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ServiceSignature = hex.EncodeToString(sig)
	return receipt
}

func TestRecordedReceiptIsSelfRescuedNearTheInferDeadline(t *testing.T) {
	ctx := context.Background()
	tx := &fakeRescueTx{}
	rescue := func(c *DispatcherConfig) { c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks = tx, hrCortex, 5 }
	x, _, _ := seedDispatchedInferWith(t, rescue)
	rec := x.record(t)
	receipt := dpSignedReceipt(t, rec)
	if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), receipt); err != nil {
		t.Fatal(err)
	}
	x.chain.with(func(f *fakeDispatchChain) { f.height = 129 })
	if err := x.d.Sweep(ctx); err != nil || len(tx.requests()) != 0 {
		t.Fatalf("129 + 20 < 150: not yet (%v, %d)", err, len(tx.requests()))
	}
	x.chain.with(func(f *fakeDispatchChain) { f.height = 130 })
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	reqs := tx.requests()
	if len(reqs) != 1 || reqs[0].Kind != txclient.MsgSubmitInferReceipt || reqs[0].DeadlineHeight != 150 {
		t.Fatalf("requests = %+v", reqs)
	}
	if !reqs[0].CallerRetries {
		t.Fatal("a refused rescue must not hold up the next one")
	}
	if err := txclient.ValidateMessagePayload(txclient.MsgSubmitInferReceipt, reqs[0].Payload); err != nil {
		t.Fatalf("the rescue payload is the frozen message: %v", err)
	}
	for _, field := range []string{receipt.ServiceSignature, receipt.DispatchTicketHash, receipt.OutputHash} {
		if !payloadCarriesHex(t, reqs[0].Payload, field) {
			t.Fatalf("the rescue carries the receipt exactly as signed; %s is missing", field)
		}
	}
	if err := x.d.Sweep(ctx); err != nil || len(tx.requests()) != 1 {
		t.Fatal("one rescue per receipt")
	}
	if got := x.record(t); got.RescueTxHash != "AB12" {
		t.Fatalf("record = %+v", got)
	}
	x.chain.with(func(f *fakeDispatchChain) { f.height = 151 })
	if err := x.d.Sweep(ctx); err != nil || len(tx.requests()) != 1 {
		t.Fatal("past the infer deadline nothing is submitted")
	}

	y, _, _ := seedDispatchedInferWith(t, rescue)
	yr := y.record(t)
	if err := (dispatchGate{st: y.st}).ReceiptSigned(ctx, codec.Hash(yr.TicketHash), dpSignedReceipt(t, yr)); err != nil {
		t.Fatal(err)
	}
	y.chain.with(func(f *fakeDispatchChain) { f.height, f.assignment.ReceiptAccepted = 145, true })
	if err := y.d.Sweep(ctx); err != nil || len(tx.requests()) != 1 {
		t.Fatal("an accepted receipt is not rescued")
	}
	if got := y.record(t); !got.ReceiptAccepted {
		t.Fatal("acceptance is recorded")
	}
	if c, _ := layout.ReceiptRescueCandidates(ctx, y.st); len(c) != 0 {
		t.Fatal("an accepted receipt leaves the rescue index")
	}
}

// A refused rescue is reported, not recorded as sent, and tried again.
func TestARefusedRescueIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	tx := &fakeRescueTx{refusals: 1}
	x, _, _ := seedDispatchedInferWith(t, func(c *DispatcherConfig) { c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks = tx, hrCortex, 5 })
	rec := x.record(t)
	if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), dpSignedReceipt(t, rec)); err != nil {
		t.Fatal(err)
	}
	x.chain.with(func(f *fakeDispatchChain) { f.height = 145 })
	if err := x.d.Sweep(ctx); err == nil || !strings.Contains(err.Error(), "account sequence mismatch") {
		t.Fatalf("Sweep = %v, want the refusal", err)
	}
	if got := x.record(t); got.RescueTxHash != "" {
		t.Fatalf("a refused rescue is recorded as %s", got.RescueTxHash)
	}
	if err := x.d.Sweep(ctx); err != nil || len(tx.requests()) != 2 || x.record(t).RescueTxHash != "AB12" {
		t.Fatalf("Sweep = %v, %d requests, record %+v; want the second one recorded", err, len(tx.requests()), x.record(t))
	}
}

// recordingTx takes every receipt at the chain's height without the chain
// accepting it, except that accept makes the next one accepted.
type recordingTx struct {
	x              *dispatchHarness
	sent           int
	accept, reject bool
	behind         int // reads after a receipt that still show the chain before it
}

func (f *recordingTx) Submit(_ context.Context, r txclient.Request) (txclient.Observation, error) {
	f.sent++
	obs := txclient.Observation{TaskID: r.TaskID, Kind: r.Kind, TxHash: "AB12"}
	if f.reject {
		obs.Rejected, obs.RejectReason = true, "over the quota"
		return obs, nil
	}
	f.x.chain.with(func(c *fakeDispatchChain) {
		c.earlier, c.earlierReads = c.assignment, f.behind
		c.earlier.Height = c.height - 1
		c.assignment.Height, c.assignment.ReceiptAccepted = c.height, f.accept
		obs.IncludedHeight = c.height
	})
	return obs, nil
}

// A receipt the chain recorded as refused is sent again after some blocks, until
// the chain accepts it.
func TestARecordedRefusalIsSentAgain(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTx{}
	x, _, _ := seedDispatchedInferWith(t, func(c *DispatcherConfig) { c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks = tx, hrCortex, 40 })
	tx.x = x
	rec := x.record(t)
	if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), dpSignedReceipt(t, rec)); err != nil {
		t.Fatal(err)
	}
	sweep := func(height uint64, sent int, refusedAt uint64, hash string) {
		t.Helper()
		x.chain.with(func(f *fakeDispatchChain) { f.height = height })
		_ = x.d.Sweep(ctx)
		if got := x.record(t); tx.sent != sent || got.RescueRefusedHeight != refusedAt || got.RescueTxHash != hash {
			t.Fatalf("height %d: %d sent, refused at %d, tx %q; want %d, %d, %q", height, tx.sent, got.RescueRefusedHeight, got.RescueTxHash, sent, refusedAt, hash)
		}
	}
	sweep(121, 1, 121, "")
	sweep(130, 1, 121, "")
	tx.reject = true // still no room: the chain refuses it without a second record
	sweep(131, 2, 131, "")
	sweep(140, 2, 131, "")
	tx.reject, tx.accept = false, true
	sweep(141, 3, 131, "AB12")
	sweep(149, 3, 131, "AB12")
}

// A node that has not committed the block of the receipt yet is read again; the receipt is
// not sent again.
func TestAnAcceptedRescueReadTooEarlyIsNotSentAgain(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTx{accept: true, behind: 3}
	x, _, _ := seedDispatchedInferWith(t, func(c *DispatcherConfig) { c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks = tx, hrCortex, 40 })
	tx.x = x
	rec := x.record(t)
	if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), dpSignedReceipt(t, rec)); err != nil {
		t.Fatal(err)
	}
	x.chain.with(func(f *fakeDispatchChain) { f.height = 121 })
	for range 3 {
		if err := x.d.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := x.record(t); tx.sent != 1 || got.RescueTxHash != "AB12" {
		t.Fatalf("%d sent, record %+v", tx.sent, got)
	}
}

// The receipt of an image or video order is not sent again after such a record.
func TestARecordedRefusalOfAFileIsNotSentAgain(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTx{}
	x, _, _ := seedDispatchedInferWith(t, func(c *DispatcherConfig) { c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks = tx, hrCortex, 40 })
	tx.x = x
	rec := x.record(t)
	receipt := dpSignedReceipt(t, rec)
	receipt.RequiredEvidenceCommitments = []builderclient.EvidenceCommitment{
		{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("a")), EncodedSizeBytes: 9},
	}
	if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), receipt); err != nil {
		t.Fatal(err)
	}
	// Refused altogether, it is sent again, but not by every sweep.
	for _, c := range []struct {
		height, refusedAt uint64
		sent              int
		hash              string
	}{{121, 121, 1, ""}, {122, 121, 1, ""}, {131, 131, 2, "AB12"}, {145, 131, 2, "AB12"}} {
		tx.reject = c.height < 131
		x.chain.with(func(f *fakeDispatchChain) { f.height = c.height })
		_ = x.d.Sweep(ctx)
		if got := x.record(t); tx.sent != c.sent || got.RescueRefusedHeight != c.refusedAt || got.RescueTxHash != c.hash || len(got.Receipt) == 0 || got.ReceiptAccepted {
			t.Fatalf("height %d: %d sent, record %+v", c.height, tx.sent, got)
		}
	}
}

// refusingNode takes every transaction into the block of the chain's height, with
// code 0, and never accepts the receipt.
type refusingNode struct {
	x      *dispatchHarness
	blocks map[string]txclient.InclusionResult
}

func (n *refusingNode) Address(context.Context, txclient.Kind) (string, error) { return hrCortex, nil }

func (n *refusingNode) Sign(_ context.Context, r txclient.SignRequest) ([]byte, error) {
	return []byte(fmt.Sprintf("%s-%d", r.TaskID, r.AccountSequence)), nil
}

func (n *refusingNode) Account(context.Context, string) (txclient.Account, error) {
	return txclient.Account{AccountNumber: 1, Sequence: uint64(len(n.blocks)) + 1}, nil
}

func (n *refusingNode) BroadcastTx(_ context.Context, tx []byte) (txclient.BroadcastResult, error) {
	hash := codec.HashBytes(tx).String()
	n.x.chain.with(func(c *fakeDispatchChain) {
		c.assignment.Height = c.height
		n.blocks[hash] = txclient.InclusionResult{Height: c.height, TxHash: hash}
	})
	return txclient.BroadcastResult{TxHash: hash}, nil
}

func (n *refusingNode) Tx(_ context.Context, hash string) (txclient.InclusionResult, error) {
	if r, ok := n.blocks[hash]; ok {
		return r, nil
	}
	return txclient.InclusionResult{}, txclient.ErrTxNotFound
}

// With the node's own Broadcaster and confirmer a recorded refusal is seen at once:
// a text receipt goes out in a new transaction after 10 blocks, a file's does not.
func TestARecordedRefusalThroughTheBroadcaster(t *testing.T) {
	for name, want := range map[string]int{"text": 2, "file": 1} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			node := &refusingNode{blocks: map[string]txclient.InclusionResult{}}
			tx := txclient.DefaultFeeCap(txclient.NewBroadcaster(txclient.BroadcasterConfig{ChainID: dpChainID, GasPayer: hrCortex, MaxFeeAmount: 10, FeeDenom: "uusdc",
				GasLimit: 200000, MaxAttempts: 3, PollAttempts: 3, PollInterval: time.Nanosecond, Signer: node, RPC: node,
				Confirmer: txclient.NewKeeperConfirmer(noTaskReader{})}), txclient.Coin{Amount: 10, Denom: "uusdc"})
			x, _, _ := seedDispatchedInferWith(t, func(c *DispatcherConfig) { c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks = tx, hrCortex, 40 })
			node.x = x
			rec := x.record(t)
			receipt := dpSignedReceipt(t, rec)
			if name == "file" {
				receipt.RequiredEvidenceCommitments = []builderclient.EvidenceCommitment{
					{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("a")), EncodedSizeBytes: 9},
				}
			}
			if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), receipt); err != nil {
				t.Fatal(err)
			}
			for _, height := range []uint64{121, 130, 131} {
				x.chain.with(func(f *fakeDispatchChain) { f.height = height })
				if err := x.d.Sweep(ctx); err != nil {
					t.Fatalf("height %d: %v", height, err)
				}
			}
			if got := x.record(t); len(node.blocks) != want || got.ReceiptAccepted || (got.RescueTxHash != "") != (name == "file") {
				t.Fatalf("%d transactions, want %d; record %+v", len(node.blocks), want, got)
			}
		})
	}
}

// noTaskReader fails the test's submission if the confirmer reads anything.
type noTaskReader struct {
	txclient.KeeperConfirmationReader
}

// payloadCarriesHex reports whether the base64 ProtoJSON payload carries the
// bytes of a hex field.
func payloadCarriesHex(t *testing.T, payload []byte, hexValue string) bool {
	t.Helper()
	raw, err := hex.DecodeString(hexValue)
	if err != nil {
		return false
	}
	return strings.Contains(string(payload), base64.StdEncoding.EncodeToString(raw))
}

func TestRescueNeedsAMargin(t *testing.T) {
	x := newDispatchHarness(t, 2, nil)
	cfg := x.d.cfg
	cfg.Tx, cfg.ServiceAddress = &fakeRescueTx{}, hrCortex
	if _, err := NewDispatcher(context.Background(), cfg); err == nil {
		t.Fatal("a Tx without ReceiptRescueMarginBlocks is refused (CD §15.3: no built-in margin)")
	}
	cfg.ReceiptRescueMarginBlocks, cfg.ServiceAddress = 5, ""
	if _, err := NewDispatcher(context.Background(), cfg); err == nil {
		t.Fatal("a Tx without the submitter's ServiceAddress is refused")
	}
}

func TestRescueMarginIsNeverTooSmall(t *testing.T) {
	for _, c := range []struct {
		name       string
		configured uint64
		interval   time.Duration
		want       uint64
	}{
		{"an old config", 5, time.Second, 20},
		{"interval not known", 5, 0, 20},
		{"the config asks for more", 40, time.Second, 40},
		{"ten seconds of fast blocks", 20, 200 * time.Millisecond, 50},
		{"rounded up", 20, 300 * time.Millisecond, 34},
		{"a node that catches up", 20, time.Millisecond, 100},
		{"a config above the bound of the time", 200, time.Millisecond, 200},
	} {
		if got := rescueMargin(c.configured, c.interval); got != c.want {
			t.Errorf("%s: margin = %d, want %d", c.name, got, c.want)
		}
	}
}

// slowBlockTx takes every Submit at once and answers each when the test lets it: the wait for
// the block.
type slowBlockTx struct {
	arrived chan txclient.Request
	block   chan txclient.Observation
}

func (s *slowBlockTx) Submit(ctx context.Context, r txclient.Request) (txclient.Observation, error) {
	s.arrived <- r
	select {
	case obs := <-s.block:
		return obs, nil
	case <-ctx.Done():
		return txclient.Observation{}, ctx.Err()
	}
}

// Receipts due together are all sent before any of them is in a block, no more than 16 at once
// and the nearest deadline first; offers are answered meanwhile; a receipt that is being sent is
// not sent again, and one that was refused is.
func TestReceiptsDueTogetherAreSentWithoutWaitingForEachOther(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx := &slowBlockTx{arrived: make(chan txclient.Request, 64), block: make(chan txclient.Observation)}
	x, _, _ := seedDispatchedInferWith(t, func(c *DispatcherConfig) {
		c.Tx, c.ServiceAddress, c.ReceiptRescueMarginBlocks, c.ConcurrentRescue = tx, hrCortex, 20, true
	})
	first := x.record(t)
	if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(first.TicketHash), dpSignedReceipt(t, first)); err != nil {
		t.Fatal(err)
	}
	first = x.record(t)
	// 17 more, one block later each.
	for i := range 17 {
		rec := first
		rec.TicketHash[0], rec.TaskID[0] = byte(i+1), byte(i+1)
		rec.TicketHash[1], rec.TaskID[1] = 0xee, 0xee
		rec.WinnerTicketHash, rec.InferDeadlineHeight = rec.TicketHash, rec.InferDeadlineHeight+uint64(i+1)
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := x.st.ApplyBatch(ctx, func(b *store.Batch) error {
			if err := b.Set(layout.DispatchTicketKey(rec.TicketHash), raw); err != nil {
				return err
			}
			return b.Set(layout.DispatchReceiptKey(rec.TicketHash), []byte{})
		}); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func() {
		t.Helper()
		if err := x.d.lock(ctx); err != nil {
			t.Fatalf("the work lock is held while a receipt waits for its block: %v", err)
		}
		defer x.d.unlock()
		if err := x.d.rescueReceipts(ctx, 149); err != nil {
			t.Fatal(err)
		}
	}
	take := func(n int) []uint64 {
		t.Helper()
		var deadlines []uint64
		for range n {
			select {
			case r := <-tx.arrived:
				deadlines = append(deadlines, r.DeadlineHeight)
			case <-ctx.Done():
				t.Fatalf("%d of %d receipts sent before any is in a block", len(deadlines), n)
			}
		}
		select {
		case r := <-tx.arrived:
			t.Fatalf("one receipt too many: deadline %d", r.DeadlineHeight)
		case <-time.After(50 * time.Millisecond):
		}
		return deadlines
	}
	settled := func(left int) {
		t.Helper()
		for len(x.d.rescuesInFlight()) != left {
			if ctx.Err() != nil {
				t.Fatalf("%d receipts still being sent, want %d", len(x.d.rescuesInFlight()), left)
			}
			time.Sleep(time.Millisecond)
		}
	}

	sweep()
	for _, d := range take(16) {
		if d > 165 {
			t.Fatalf("deadline %d is sent before a nearer one", d)
		}
	}
	sweep()
	take(0)

	tx.block <- txclient.Observation{Rejected: true, RejectReason: "refused"}
	tx.block <- txclient.Observation{TxHash: "AB12"}
	settled(14)
	sweep()
	take(2) // the refused one, and one of the last two

	for range 16 {
		tx.block <- txclient.Observation{TxHash: "AB12"}
	}
	settled(0)
	sweep()
	take(1)
	tx.block <- txclient.Observation{TxHash: "AB12"}
	settled(0)
	sweep()
	take(0)
	recs, err := layout.ReceiptRescueCandidates(ctx, x.st)
	if err != nil || len(recs) != 18 {
		t.Fatalf("%d records, %v", len(recs), err)
	}
	for _, r := range recs {
		if r.RescueTxHash != "AB12" {
			t.Fatalf("deadline %d has no transaction recorded", r.InferDeadlineHeight)
		}
	}

	// Stopping: the wait ends with the context, and nothing is recorded as sent.
	stop, end := context.WithCancel(ctx)
	if _, err := layout.UpdateDispatch(ctx, x.st, first.TicketHash, func(r *layout.DispatchRecord) error {
		r.RescueTxHash = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := x.d.rescueReceipts(stop, 149); err != nil {
		t.Fatal(err)
	}
	take(1)
	end()
	x.d.rescueWG.Wait()
	if got := x.record(t); got.RescueTxHash != "" {
		t.Fatalf("recorded as sent: %s", got.RescueTxHash)
	}
}
