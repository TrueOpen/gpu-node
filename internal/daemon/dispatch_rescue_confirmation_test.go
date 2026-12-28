package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/worker"
)

// waitingChain answers whether a self-submitted receipt waits for the recording Builder.
type waitingChain struct {
	DispatchChainView
	waits bool
	err   error
}

func (c waitingChain) TaskReceiptWaits(context.Context, string) (bool, error) { return c.waits, c.err }

func TestARescueCarriesTheOutputConfirmation(t *testing.T) {
	ctx := context.Background()
	good := func(rec layout.DispatchRecord, r builderclient.SignedInferReceipt) builderclient.StorageConfirmation {
		return builderclient.StorageConfirmation{SchemaVersion: 1, ChainID: dpChainID, BuilderOperator: rec.Builder, ServiceAuthorizationNonce: 9,
			Key:       builderclient.TaskDataKey{Kind: builderclient.DataKindOutput, ContentHash: r.OutputHash},
			SizeBytes: r.OutputSizeBytes, RetentionUntilHeight: 5000, Signature: make([]byte, 64)}
	}
	for _, c := range []struct {
		name  string
		waits bool
		err   error
		tweak func(*builderclient.StorageConfirmation)
		none  bool
		want  bool
	}{
		{name: "carried", waits: true, want: true},
		{name: "a receipt that does not wait"},
		{name: "unreadable parameters", waits: true, err: errors.New("no answer")},
		{name: "nothing stored", waits: true, none: true},
		{name: "another Builder", waits: true, tweak: func(c *builderclient.StorageConfirmation) { c.BuilderOperator = "other" }},
		{name: "another output", waits: true, tweak: func(c *builderclient.StorageConfirmation) { c.Key.ContentHash = codec.HashBytes([]byte("x")).String() }},
		{name: "another size", waits: true, tweak: func(c *builderclient.StorageConfirmation) { c.SizeBytes++ }},
		{name: "evidence, not output", waits: true, tweak: func(c *builderclient.StorageConfirmation) { c.Key.Kind = builderclient.DataKindEvidenceManifest }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newTestDocumentWorkerPersistence()
			tx := &fakeRescueTx{}
			x, _, _ := seedDispatchedInferWith(t, func(cfg *DispatcherConfig) {
				cfg.Tx, cfg.ServiceAddress, cfg.ReceiptRescueMarginBlocks = tx, hrCortex, 20
				cfg.Chain = waitingChain{DispatchChainView: cfg.Chain, waits: c.waits, err: c.err}
				cfg.OutputConfirmation = storedOutputConfirmation(p.evidence)
			})
			rec := x.record(t)
			receipt := dpSignedReceipt(t, rec)
			if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), receipt); err != nil {
				t.Fatal(err)
			}
			if !c.none {
				p.taskHash, p.evidenceKey = codec.Hash(rec.TaskHash), codec.Hash(layout.DispatchEvidenceScope(rec.TaskHash, rec.TicketHash))
				confirmation := good(rec, receipt)
				if c.tweak != nil {
					c.tweak(&confirmation)
				}
				if err := p.CheckpointStorageConfirmation(ctx, worker.StorageConfirmationCheckpoint{TaskID: p.task.TaskID, DataKind: confirmation.Key.Kind.String(),
					BuilderOperator: confirmation.BuilderOperator, MaterialDigest: "d", SemanticHash: confirmation.Key.ContentHash, SizeBytes: confirmation.SizeBytes,
					RetentionUntilHeight: confirmation.RetentionUntilHeight, Signature: confirmation.Signature, Confirmation: &confirmation}); err != nil {
					t.Fatal(err)
				}
			}
			x.chain.with(func(f *fakeDispatchChain) { f.height = 140 })
			if err := x.d.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			reqs := tx.requests()
			if len(reqs) != 1 {
				t.Fatalf("%d requests: the receipt goes out with or without the confirmation", len(reqs))
			}
			if err := txclient.ValidateMessagePayload(txclient.MsgSubmitInferReceipt, reqs[0].Payload); err != nil {
				t.Fatal(err)
			}
			var msg txclient.SubmitInferReceiptMessage
			if err := json.Unmarshal(reqs[0].Payload, &msg); err != nil {
				t.Fatal(err)
			}
			if got := msg.OutputConfirmation; (got != nil) != c.want || (got != nil && (got.ServiceAuthorizationNonce != 9 || got.RetentionUntilHeight != 5000)) {
				t.Fatalf("output_confirmation = %+v, want one: %v", got, c.want)
			}
		})
	}
}
