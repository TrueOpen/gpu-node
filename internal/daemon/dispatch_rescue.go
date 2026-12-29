package daemon

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
)

const (
	// minRescueMarginBlocks and minRescueMarginTime are the least a receipt is
	// sent before its deadline, whatever is configured: it waits for the blocks
	// filled before it, and the receipts of one node go out one after another.
	minRescueMarginBlocks = 20
	minRescueMarginTime   = 10 * time.Second
	// maxRescueMarginTimeBlocks bounds what minRescueMarginTime becomes in
	// blocks: a node that catches up reads heights much faster than the chain
	// makes blocks.
	maxRescueMarginTimeBlocks = 100
	// maxConcurrentRescues bounds the receipts sent at once with
	// ConcurrentRescue; the next ones follow at the next sweep. The broadcaster
	// has as many transactions of one account in flight, and the chain takes as
	// many free ones of one signer per block.
	maxConcurrentRescues = 16
	// refusedRescueRetryBlocks is how many blocks after the chain recorded a
	// receipt as refused it is sent again: room under the Worker's quota appears
	// when a Task Builder confirms one of its other receipts.
	refusedRescueRetryBlocks = 10
)

// rescueMargin is how many blocks before its deadline a receipt is
// self-submitted: the largest of the configured margin, 20 blocks, and the blocks
// made in 10 seconds. An interval of 0 is not known. The chain's
// self_rescue_margin_blocks is not part of it: that one is the handraise window
// after a receipt.
func rescueMargin(configured uint64, interval time.Duration) uint64 {
	margin := max(configured, minRescueMarginBlocks)
	if interval > 0 {
		margin = max(margin, min(uint64((minRescueMarginTime+interval-1)/interval), maxRescueMarginTimeBlocks))
	}
	return margin
}

// receiptRescueMargin is rescueMargin with the block interval as this node sees
// it. It logs a change. The caller holds the work lock.
func (d *Dispatcher) receiptRescueMargin() uint64 {
	interval, _ := d.blocks.interval()
	margin := rescueMargin(d.cfg.ReceiptRescueMarginBlocks, interval)
	if margin != d.rescueMarginLogged {
		d.rescueMarginLogged = margin
		d.cfg.Logger.Info("receipt self-rescue margin", "blocks", margin, "configured", d.cfg.ReceiptRescueMarginBlocks,
			"block_interval", interval)
	}
	return margin
}

// rescueReceipts self-submits MsgSubmitInferReceipt for a recorded ticket
// whose signed receipt the chain has not accepted once infer_deadline_height
// is within receiptRescueMargin (CD §5.2 W13, §8.2). The receipt goes
// out exactly as signed; only the outer Tx signer differs (CD §8.3). One
// rescue per receipt; one the chain or the node refused is tried again by the
// next sweep until the deadline. The chain may also take the transaction and
// record the receipt as refused; it is then sent again every
// refusedRescueRetryBlocks. The caller holds the work lock.
//
// With ConcurrentRescue each receipt is sent on its own goroutine, without the
// work lock, so neither the next receipt nor an offer waits for the block that
// takes it. The transactions then need different account sequences
// (tx.shared_sequences).
func (d *Dispatcher) rescueReceipts(ctx context.Context, height uint64) error {
	tx, addr := d.submitter()
	if tx == nil || addr == "" {
		return nil
	}
	// Read before the records: a rescue that ends in between is still in here,
	// and its record may have been read before its hash was written.
	sending := d.rescuesInFlight()
	recs, err := layout.ReceiptRescueCandidates(ctx, d.cfg.Store)
	if err != nil {
		return fmt.Errorf("dispatcher: rescue candidates: %w", err)
	}
	if len(recs) == 0 {
		return nil
	}
	margin := d.receiptRescueMargin()
	if d.cfg.ConcurrentRescue {
		slices.SortStableFunc(recs, func(a, b layout.DispatchRecord) int {
			return cmp.Compare(a.InferDeadlineHeight, b.InferDeadlineHeight)
		})
	}
	var errs []error
	for _, rec := range recs {
		if rec.RescueTxHash != "" || height > rec.InferDeadlineHeight || height+margin < rec.InferDeadlineHeight {
			continue
		}
		if rec.RescueRefusedHeight != 0 && height < rec.RescueRefusedHeight+refusedRescueRetryBlocks {
			continue
		}
		if !d.cfg.ConcurrentRescue {
			if err := d.rescueReceipt(ctx, rec, height, tx, addr); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if sending[rec.TicketHash] {
			continue
		}
		if len(sending) >= maxConcurrentRescues {
			break
		}
		sending[rec.TicketHash] = true
		d.startRescue(ctx, rec, height, tx, addr)
	}
	return errors.Join(errs...)
}

// startRescue runs rescueReceipt on its own goroutine. A failure is logged; the
// next sweep starts it again.
func (d *Dispatcher) startRescue(ctx context.Context, rec layout.DispatchRecord, height uint64, tx txclient.Client, addr string) {
	d.mu.Lock()
	d.rescuing[rec.TicketHash] = true
	d.mu.Unlock()
	d.rescueWG.Add(1)
	go func() {
		defer d.rescueWG.Done()
		defer func() {
			d.mu.Lock()
			delete(d.rescuing, rec.TicketHash)
			d.mu.Unlock()
		}()
		if err := d.rescueReceipt(ctx, rec, height, tx, addr); err != nil && ctx.Err() == nil {
			d.cfg.Logger.Warn("infer receipt self-rescue failed; the next sweep tries again", "err", err)
		}
	}()
}

// rescuesInFlight is a copy of the tickets whose receipt startRescue is sending.
func (d *Dispatcher) rescuesInFlight() map[layout.StoredHash]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return maps.Clone(d.rescuing)
}

// rescueReceipt sends one receipt unless the chain has it already, waits for the
// block that takes it, and records the result.
func (d *Dispatcher) rescueReceipt(ctx context.Context, rec layout.DispatchRecord, height uint64, tx txclient.Client, addr string) error {
	a, err := d.cfg.Chain.DispatchAssignment(ctx, rec.TaskID[:])
	if err != nil {
		return fmt.Errorf("ticket %s: %w", rec.TicketHash, err)
	}
	if a.ReceiptAccepted {
		_, err := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
			r.ReceiptAccepted = true
			return nil
		})
		return err
	}
	obs, err := d.submitRescue(ctx, rec, tx, addr)
	if err != nil {
		return fmt.Errorf("ticket %s rescue: %w", rec.TicketHash, err)
	}
	if obs.Rejected {
		err := fmt.Errorf("ticket %s rescue refused: %s", rec.TicketHash, strings.TrimSpace(obs.RejectReason))
		// The next sweep would meet the same refusal: over the quota, or an image
		// or video receipt the chain takes from a Task Builder only.
		if rec.RescueRefusedHeight != 0 || fileReceipt(rec) {
			err = errors.Join(err, d.rescueRefused(ctx, rec, height, ""))
		}
		return err
	}
	if obs.IncludedHeight != 0 {
		// A transaction that succeeded may have recorded a refusal.
		a, err := d.assignmentFrom(ctx, rec.TaskID[:], obs.IncludedHeight)
		if err != nil {
			return fmt.Errorf("ticket %s after its rescue: %w", rec.TicketHash, err)
		}
		if !a.ReceiptAccepted {
			// Only a Task Builder can deliver the receipt of an image or video
			// order now. The receipt and the output stay for it.
			final := ""
			if fileReceipt(rec) {
				final = cmp.Or(obs.TxHash, "submitted")
			}
			d.cfg.Logger.Warn("the chain recorded the self-submitted infer receipt as refused", "alert", "infer_receipt_rescue_refused",
				"ticket", rec.TicketHash.String(), "height", obs.IncludedHeight, "infer_deadline_height", rec.InferDeadlineHeight,
				"tx", obs.TxHash, "sent_again", final == "")
			return d.rescueRefused(ctx, rec, obs.IncludedHeight, final)
		}
	}
	hash := obs.TxHash
	if hash == "" {
		hash = "submitted"
	}
	_, err = layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.RescueTxHash = hash
		return nil
	})
	d.cfg.Logger.Warn("infer receipt self-rescued", "alert", "infer_receipt_self_rescue", "ticket", rec.TicketHash.String(),
		"height", height, "infer_deadline_height", rec.InferDeadlineHeight, "tx", hash)
	return err
}

const (
	rescueReads    = 10
	rescueReadWait = 100 * time.Millisecond
)

// assignmentFrom reads the assignment at height or later. A node that has not committed that
// height yet is asked a few times: a receipt that is taken for missing would be sent again.
func (d *Dispatcher) assignmentFrom(ctx context.Context, taskID []byte, height uint64) (a chainclient.DispatchAssignmentSnapshot, err error) {
	ctx = chainclient.WithMinCommittedHeight(ctx, height)
	for read := 1; ; read++ {
		a, err = d.cfg.Chain.DispatchAssignment(ctx, taskID)
		if err == nil && a.Height < height {
			err = fmt.Errorf("the chain is read at height %d, before %d", a.Height, height)
		}
		if err == nil || read == rescueReads {
			return a, err
		}
		select {
		case <-ctx.Done():
			return a, ctx.Err()
		case <-time.After(rescueReadWait):
		}
	}
}

// rescueRefused records the height a receipt was refused at. A txHash ends its
// rescue: it is not sent again.
func (d *Dispatcher) rescueRefused(ctx context.Context, rec layout.DispatchRecord, height uint64, txHash string) error {
	_, err := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.RescueRefusedHeight, r.RescueTxHash = height, txHash
		return nil
	})
	return err
}

// fileReceipt reports whether the stored receipt is that of an image or video
// order, whose only evidence commitment is the anchor opening.
func fileReceipt(rec layout.DispatchRecord) bool {
	var receipt builderclient.SignedInferReceipt
	if err := json.Unmarshal(rec.Receipt, &receipt); err != nil {
		return false
	}
	c := receipt.RequiredEvidenceCommitments
	return len(c) == 1 && c[0].EvidenceKind == nodewire.EvidenceKindWorkerAnchorOpening
}

func (d *Dispatcher) submitRescue(ctx context.Context, rec layout.DispatchRecord, tx txclient.Client, addr string) (txclient.Observation, error) {
	var receipt builderclient.SignedInferReceipt
	if err := json.Unmarshal(rec.Receipt, &receipt); err != nil {
		return txclient.Observation{}, fmt.Errorf("stored receipt: %w", err)
	}
	msg, err := inferReceiptRescueMessage(receipt, addr)
	if err != nil {
		return txclient.Observation{}, err
	}
	if mayWait, confirm := d.receiptMayWait(ctx, rec); mayWait {
		// Marked before the receipt leaves, so that a stop in between loses nothing.
		if d.cfg.AuditMaterial && d.cfg.MaterialRoom != nil {
			if err := d.cfg.MaterialRoom.MarkReceiptMayWait(rec.TaskID); err != nil {
				d.cfg.Logger.Warn("audit material room of a self-rescued receipt not marked; it ends at its height", "ticket", rec.TicketHash.String(), "error", err)
			}
		}
		if confirm {
			msg.OutputConfirmation = d.rescueConfirmation(ctx, rec, receipt)
		}
	}
	payload, err := txclient.MarshalMessage(txclient.MsgSubmitInferReceipt, msg)
	if err != nil {
		return txclient.Observation{}, err
	}
	taskID := hex.EncodeToString(rec.TaskID[:])
	return tx.Submit(ctx, txclient.Request{
		TaskID: taskID, SessionID: hex.EncodeToString(rec.SessionID[:]), Kind: txclient.MsgSubmitInferReceipt, Payload: payload,
		DeadlineHeight: rec.InferDeadlineHeight,
		// The next sweep reads the assignment again before it sends the receipt again.
		CallerRetries:  true,
		MaterialDigest: codec.HashWithDomain("TRUEOPEN_INFER_RECEIPT_SELF_RESCUE_V1", []byte(taskID), payload),
	})
}

// ReceiptWaitReader reports whether a self-submitted receipt of the task waits
// for the recording Builder's check (receipt_pending_blocks in the parameters
// frozen for it).
type ReceiptWaitReader interface {
	TaskReceiptWaits(ctx context.Context, taskID string) (bool, error)
}

var _ ReceiptWaitReader = (*chainclient.KeeperABCIClient)(nil)

// receiptMayWait reports whether the chain may have a self-submitted receipt of
// this task wait, and whether the receipt carries the output confirmation: only
// when the task's parameters say that it waits. Unreadable parameters count as
// a receipt that may wait.
func (d *Dispatcher) receiptMayWait(ctx context.Context, rec layout.DispatchRecord) (mayWait, confirm bool) {
	reader, ok := d.cfg.Chain.(ReceiptWaitReader)
	if !ok {
		return false, false
	}
	waits, err := reader.TaskReceiptWaits(ctx, hex.EncodeToString(rec.TaskID[:]))
	if err != nil {
		d.cfg.Logger.Warn("receipt self-rescue: the task's parameters are not readable", "ticket", rec.TicketHash.String(), "error", err)
		return true, false
	}
	return waits, waits
}

// rescueConfirmation is the dispatching Builder's confirmation that it stored
// the output, for a receipt that may wait for that Builder's check. It is only
// an addition: whatever keeps it from being read, the receipt goes out without it.
func (d *Dispatcher) rescueConfirmation(ctx context.Context, rec layout.DispatchRecord, receipt builderclient.SignedInferReceipt) *txclient.OutputStorageConfirmationMessage {
	if d.cfg.OutputConfirmation == nil {
		return nil
	}
	c, err := d.cfg.OutputConfirmation(ctx, rec)
	if err != nil {
		d.cfg.Logger.Warn("receipt self-rescue without the output confirmation", "ticket", rec.TicketHash.String(), "error", err)
		return nil
	}
	if c == nil || c.SizeBytes != receipt.OutputSizeBytes || c.Key.ContentHash != receipt.OutputHash ||
		c.ServiceAuthorizationNonce == 0 || c.RetentionUntilHeight == 0 || len(c.Signature) != 64 {
		return nil
	}
	return &txclient.OutputStorageConfirmationMessage{ServiceAuthorizationNonce: txclient.ProtoUint64(c.ServiceAuthorizationNonce),
		RetentionUntilHeight: txclient.ProtoUint64(c.RetentionUntilHeight), ServiceSignature: txclient.ProtoBytes(hex.EncodeToString(c.Signature))}
}

// storedOutputConfirmation reads the confirmation the infer executor checked
// and kept in the ticket's evidence scope.
func storedOutputConfirmation(ev *evidence.Store) func(context.Context, layout.DispatchRecord) (*builderclient.StorageConfirmation, error) {
	if ev == nil {
		return nil
	}
	return func(ctx context.Context, rec layout.DispatchRecord) (*builderclient.StorageConfirmation, error) {
		p := &evidenceWorkerPersistence{evidence: ev, taskHash: codec.Hash(rec.TaskHash),
			evidenceKey: codec.Hash(layout.DispatchEvidenceScope(rec.TaskHash, rec.TicketHash))}
		records, err := p.StorageConfirmations(ctx, hex.EncodeToString(rec.TaskID[:]))
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, r := range records {
			if c := r.Confirmation; c != nil && c.Key.Kind == builderclient.DataKindOutput && c.BuilderOperator == rec.Builder {
				return c, nil
			}
		}
		return nil, nil
	}
}

// inferReceiptRescueMessage maps the signed receipt onto task.v1
// MsgSubmitInferReceipt without touching a signed field.
func inferReceiptRescueMessage(r builderclient.SignedInferReceipt, submitter string) (txclient.SubmitInferReceiptMessage, error) {
	kinds := map[nodewire.EvidenceKind]string{
		nodewire.EvidenceKindWorkerValueOpening: txclient.EvidenceKindWorkerValueOpening,
		nodewire.EvidenceKindWorkerTokenOpening: txclient.EvidenceKindWorkerTokenOpening,
		// ADR-0040: a Profile requiring the anchor opening signs a third
		// commitment, which the rescue must carry unchanged.
		nodewire.EvidenceKindWorkerAnchorOpening: txclient.EvidenceKindWorkerAnchorOpening,
	}
	commitments := make([]txclient.EvidenceCommitmentMessage, len(r.RequiredEvidenceCommitments))
	for i, c := range r.RequiredEvidenceCommitments {
		kind, ok := kinds[c.EvidenceKind]
		if !ok {
			return txclient.SubmitInferReceiptMessage{}, fmt.Errorf("receipt commitment %d has evidence kind %d", i, c.EvidenceKind)
		}
		commitments[i] = txclient.EvidenceCommitmentMessage{EvidenceKind: kind, EvidenceHashOrRoot: txclient.ProtoBytes32(c.EvidenceHashOrRoot.String()), EncodedSizeBytes: txclient.ProtoUint64(c.EncodedSizeBytes)}
	}
	zero := txclient.ProtoBytes32(strings.Repeat("00", 32))
	return txclient.SubmitInferReceiptMessage{SubmitterAddress: submitter, Receipt: txclient.InferReceiptMessage{
		SchemaVersion: txclient.ProtoUint32(r.SchemaVersion), ChainID: r.ChainID,
		TaskID: txclient.ProtoBytes32(r.TaskID), TaskHash: txclient.ProtoBytes32(r.TaskHash),
		WorkerOperatorAddress: r.WorkerOperatorAddress, ServiceAuthorizationNonce: txclient.ProtoUint64(r.ServiceAuthorizationNonce),
		GenerationParamsDigest: txclient.ProtoBytes32(r.GenerationParamsDigest), OutputHash: txclient.ProtoBytes32(r.OutputHash),
		OutputSizeBytes: txclient.ProtoUint64(r.OutputSizeBytes), RequiredEvidenceCommitments: commitments,
		ExpiryHeight: txclient.ProtoUint64(r.ExpiryHeight), ServiceSignature: txclient.ProtoBytes(r.ServiceSignature),
		GeneratedTokenCount: txclient.ProtoUint64(r.GeneratedTokenCount), OutputLeafCount: txclient.ProtoUint64(r.OutputLeafCount),
		OutputKeyCommitment: zero, WorkerTokenKeyCommitment: zero, WorkerValueKeyCommitment: zero, CiphertextOutputRoot: zero,
		DispatchTicketHash: txclient.ProtoBytes32(r.DispatchTicketHash),
	}}, nil
}
