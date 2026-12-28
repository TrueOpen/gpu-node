package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	// roomQueriesPerPass and roomPassTimeout bound the tasks one pass asks the
	// chain about, and roomErrorsPerPass the failed queries after which it gives
	// up until the next.
	roomQueriesPerPass = 512
	roomErrorsPerPass  = 3
	roomPassTimeout    = time.Minute
)

// expireRoom gives back the room of orders that can no longer be sampled: an
// order is drawn soon after its receipt.
func (p *AuditMaterialPlane) expireRoom(ctx context.Context) {
	head, err := p.cfg.Keeper.CommittedHeight(ctx)
	if err != nil {
		return
	}
	n, err := p.keys.ExpireReservations(head)
	if err != nil {
		p.log.Warn("audit material: expire reservations", "error", err)
	}
	if n > 0 {
		p.log.Debug("audit material: reservations expired", "count", n, "head", head)
	}
}

// followWaitingRoom runs decideWaitingRoom every interval, beside the loop that
// uploads material so that its queries hold none of that up.
func (p *AuditMaterialPlane) followWaitingRoom(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		p.decideWaitingRoom(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// decideWaitingRoom asks the chain about the orders whose receipt this node
// submitted itself and that may wait for the recording Builder's check
// (receipt_pending_blocks). Such an order is drawn after the check, so its room
// is kept until the check is due, and the usual blocks more. Room is only given
// back on an answer of the chain; a task that cannot be read keeps it.
func (p *AuditMaterialPlane) decideWaitingRoom(ctx context.Context) {
	tasks := p.keys.WaitingReservations()
	if len(tasks) == 0 {
		p.roomAsked = nil
		return
	}
	ctx, cancel := context.WithTimeout(ctx, roomPassTimeout)
	defer cancel()
	head, err := p.cfg.Keeper.CommittedHeight(ctx)
	if err != nil {
		return
	}
	// The tasks asked longest ago come first, so that a full batch, or tasks
	// that cannot be read, do not keep the others from their turn.
	slices.SortFunc(tasks, func(a, b [32]byte) int {
		if x, y := p.roomAsked[a], p.roomAsked[b]; x != y {
			if x < y {
				return -1
			}
			return 1
		}
		return slices.Compare(a[:], b[:])
	})
	p.roomPass++
	asked, failed := make(map[[32]byte]uint64, len(tasks)), 0
	for i, id := range tasks {
		asked[id] = p.roomAsked[id]
		if i >= roomQueriesPerPass || failed >= roomErrorsPerPass || ctx.Err() != nil {
			continue
		}
		asked[id] = p.roomPass
		if err := p.decideRoom(ctx, id, head); err != nil {
			failed++
			p.log.Warn("audit material: a held reservation is kept, its task cannot be read", "task", hex.EncodeToString(id[:]), "error", err)
		}
	}
	p.roomAsked = asked
}

// decideRoom asks the chain how the receipt of a task stands and keeps its
// reservation on or drops it.
func (p *AuditMaterialPlane) decideRoom(ctx context.Context, id [32]byte, head uint64) error {
	answer, err := p.cfg.Keeper.TaskBillingAttestation(ctx, id[:])
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) && !errors.Is(err, chainclient.ErrBillingQueryMissing) {
		return err
	}
	switch answer.GetReceiptConfirmation() {
	case taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_PENDING:
		return p.keys.Extend(id, max(answer.GetCheckDueHeight(), head)+DefaultMaterialReservationGraceBlocks, true)
	case taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_CONFIRMED:
		return p.keys.Extend(id, head+DefaultMaterialReservationGraceBlocks, false)
	case taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_NOT_RECEIVED, taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_LAPSED:
		// Refunded without the check.
		_, err := p.keys.Unreserve(id)
		return err
	}
	// No receipt on chain yet, or one that did not wait: it ends at its height.
	if r, ok := p.keys.Reservation(id); ok && head > r.ExpiresHeight {
		_, err := p.keys.Unreserve(id)
		return err
	}
	return nil
}
