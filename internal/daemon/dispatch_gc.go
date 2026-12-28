package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// gcBatch bounds the tickets one GC pass looks at.
const gcBatch = 256

// A GC pass reads the chain for the inputs it retires, under the work lock: at
// most gcChainReads times, none after gcChainReadTime of reading, each no longer
// than gcChainReadTimeout. The tickets left are taken at the next height.
const (
	gcChainReads       = 4
	gcChainReadTime    = 250 * time.Millisecond
	gcChainReadTimeout = time.Second
)

var errGCReadLimit = errors.New("the chain reads of this GC pass are used up")

// trashSweepTimeout bounds one trash sweep.
const trashSweepTimeout = time.Minute

// retentionSpan is how long past D_ticket a settled ticket is kept: every
// window its signed material can still be asked for (claim + rebuttal;
// challenge + response, which also covers recorded_height + challenge window
// since recorded_height <= D_ticket), plus dispatch_evidence_retention_blocks
// (S6 Q9, read at GC time).
func retentionSpan(p chainclient.DispatchParamsSnapshot) uint64 {
	return hrAddSat(max(hrAddSat(p.CompensationClaimWindowBlocks, p.CompensationRebuttalBlocks),
		hrAddSat(p.ChallengeWindowBlocks, p.ChallengeResponseBlocks)), p.EvidenceRetentionBlocks)
}

// collectGarbage deletes settled tickets whose retention ended, gcBatch per
// pass every GCEveryBlocks, resuming from a cursor. The caller holds the
// work lock.
func (d *Dispatcher) collectGarbage(ctx context.Context, height uint64) error {
	d.mu.Lock()
	due := d.gcAt == 0 || height >= hrAddSat(d.gcAt, d.cfg.GCEveryBlocks)
	cursor := d.gcCursor
	d.mu.Unlock()
	if !due {
		return nil
	}
	tickets, err := layout.CollectableDispatchTickets(ctx, d.cfg.Store, cursor, gcBatch)
	if err != nil {
		return fmt.Errorf("dispatcher gc: %w", err)
	}
	var span uint64
	if len(tickets) > 0 {
		p, err := d.cfg.Chain.DispatchParamsAt(ctx, height)
		if err != nil {
			return fmt.Errorf("dispatcher gc: params: %w", err)
		}
		if span = retentionSpan(p); span == 0 {
			// Zero windows and zero retention are not a chain this node can
			// keep evidence for; deleting at D_ticket would be worse than
			// keeping everything.
			d.cfg.Logger.Warn("dispatch GC skipped: the chain's claim, challenge and retention windows are all zero")
			tickets = nil
		}
	}
	var errs []error
	next, at := layout.StoredHash{}, height
	if len(tickets) == gcBatch {
		next = tickets[len(tickets)-1]
	}
	d.gcReads, d.gcReadTime = 0, 0
	for _, t := range tickets {
		err := d.collectTicket(ctx, t, height, span)
		if errors.Is(err, errGCReadLimit) {
			// From this ticket on at the next height, or at the usual pace
			// when something failed.
			next = cursor
			if len(errs) == 0 {
				at = height - min(height, d.cfg.GCEveryBlocks-1)
			}
			break
		}
		cursor = t
		if err != nil {
			errs = append(errs, fmt.Errorf("gc ticket %s: %w", t, err))
		}
	}
	d.mu.Lock()
	d.gcAt, d.gcCursor = at, next
	d.mu.Unlock()
	d.sweepTrash()
	return errors.Join(errs...)
}

// sweepTrash deletes retired evidence on its own goroutine: deleting files
// needs no work lock. One sweep runs at a time.
func (d *Dispatcher) sweepTrash() {
	if d.cfg.Evidence == nil || !d.trashSweeping.CompareAndSwap(false, true) {
		return
	}
	d.trashWG.Add(1)
	go func() {
		defer d.trashWG.Done()
		defer d.trashSweeping.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), trashSweepTimeout)
		defer cancel()
		if n, err := d.cfg.Evidence.SweepTrash(ctx, d.cfg.TrashGrace); err != nil {
			d.cfg.Logger.Warn("dispatch GC: retired evidence not deleted; the next pass goes on", "deleted", n, "err", err)
		}
	}()
}

// dropUnusedInput retires the stored input of a ticket that was never recorded,
// once no other use of it is left: no other ticket of the task, no inference
// and no verification of this node, and no record on chain that names this
// node. In doubt the input stays.
func (d *Dispatcher) dropUnusedInput(ctx context.Context, rec layout.DispatchRecord) error {
	if ok, err := d.cfg.Evidence.HasNamespace(codec.Hash(rec.TaskHash)); err != nil || !ok {
		return err
	}
	others, err := layout.DispatchRecordsForTask(ctx, d.cfg.Store, rec.TaskID)
	if err != nil {
		return err
	}
	for _, o := range others {
		if o.TicketHash != rec.TicketHash {
			return nil // the last ticket of the task takes it along
		}
	}
	if _, err := layout.GetInferRecord(ctx, d.cfg.Store, rec.TaskHash); !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if _, err := layout.GetVerifyRecord(ctx, d.cfg.Store, rec.TaskHash); !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if d.gcReads >= gcChainReads || d.gcReadTime >= gcChainReadTime {
		return errGCReadLimit
	}
	start := time.Now()
	rctx, cancel := context.WithTimeout(ctx, gcChainReadTimeout)
	r, err := d.cfg.Chain.DispatchRecord(rctx, rec.SessionID[:], rec.OrderSequence)
	cancel()
	d.gcReads, d.gcReadTime = d.gcReads+1, d.gcReadTime+time.Since(start)
	switch {
	case err != nil && !errors.Is(err, chainclient.ErrNotFound):
		return fmt.Errorf("read the record before dropping the input: %w", err)
	case err == nil && r.Winner == d.cfg.Operator:
		return nil
	}
	_, err = d.cfg.Evidence.DropInput(ctx, codec.Hash(rec.TaskHash))
	return err
}

func (d *Dispatcher) collectTicket(ctx context.Context, ticket layout.StoredHash, height, span uint64) error {
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.State == layout.DispatchRevoked {
		// HandleRevoke stores the revoke before it stops the inference and
		// releases the leases; a failure there is finished here (all three
		// are idempotent).
		if err := d.cfg.Infer.StopDispatchedInfer(ctx, rec.TaskHash, rec.TicketHash); err != nil {
			return builderclient.Retryable(fmt.Errorf("stop inference: %w", err))
		}
		if err := d.releaseLease(ctx, rec.TicketHash); err != nil {
			return err
		}
		if err := d.releaseTaskLeaseOf(ctx, rec); err != nil {
			return err
		}
	}
	// Retention runs from D_ticket; a recorded ticket's material is asked
	// for until its infer deadline at least (M8); a tombstone has neither
	// and is anchored at the first GC pass that saw it.
	base := max(rec.ClaimFromHeight, rec.InferDeadlineHeight)
	if base == 0 {
		if rec.GCFromHeight == 0 {
			_, err := layout.UpdateDispatch(ctx, d.cfg.Store, ticket, func(r *layout.DispatchRecord) error { r.GCFromHeight = height; return nil })
			return err
		}
		base = rec.GCFromHeight
	}
	if height < hrAddSat(base, span) {
		return nil
	}
	// Deletable first: nothing outside the store is retired for a ticket
	// that still holds a lease or owns its inference.
	if err := layout.CanDeleteDispatchRecord(ctx, d.cfg.Store, ticket); errors.Is(err, layout.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		return nil // a later pass takes it
	} else if err != nil {
		return err
	}
	// A recorded ticket's scope follows the task's operator-confirmed
	// cleanup (S6 Q9), and a conflict's is kept as the evidence of the
	// disagreement; every other one was never referenced by the chain.
	if rec.State != layout.DispatchRecorded && rec.State != layout.DispatchConflict && d.cfg.Evidence != nil && !rec.TaskHash.IsZero() {
		if err := d.cfg.Evidence.DropNamespace(ctx, codec.Hash(layout.DispatchEvidenceScope(rec.TaskHash, rec.TicketHash))); err != nil {
			return err
		}
		if err := d.dropUnusedInput(ctx, rec); err != nil {
			return err
		}
	}
	if err := layout.DeleteDispatchRecord(ctx, d.cfg.Store, ticket); errors.Is(err, layout.ErrConflict) {
		return nil // took a lease or an inference since the check: a later pass takes it
	} else if err != nil {
		return err
	}
	return nil
}
