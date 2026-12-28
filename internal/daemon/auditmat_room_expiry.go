package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/TrueOpen/cortex/internal/chainclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	// roomQueriesPerPass bounds the tasks one pass asks the chain about, and
	// roomErrorsPerPass the failed queries after which it gives up until the next.
	roomQueriesPerPass = 512
	roomErrorsPerPass  = 3
)

// expireRoom gives back the room of orders that can no longer be sampled. An
// order is drawn soon after its receipt, except when the receipt first waits for
// the recording Builder's check (receipt_pending_blocks): it is drawn after that
// check, so its room is kept until the check is due, and the usual blocks more.
// Room is only given back on an answer of the chain; a task that cannot be read
// keeps it.
func (p *AuditMaterialPlane) expireRoom(ctx context.Context) {
	head, err := p.cfg.Keeper.CommittedHeight(ctx)
	if err != nil {
		return
	}
	tasks := p.keys.UndecidedReservations(head)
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
	asked, failed, released := make(map[[32]byte]uint64, len(tasks)), 0, 0
	for i, id := range tasks {
		asked[id] = p.roomAsked[id]
		if i >= roomQueriesPerPass || failed >= roomErrorsPerPass || ctx.Err() != nil {
			continue
		}
		asked[id] = p.roomPass
		dropped, err := p.decideRoom(ctx, id, head)
		if err != nil {
			failed++
			p.log.Warn("audit material: a held reservation is kept, its task cannot be read", "task", hex.EncodeToString(id[:]), "error", err)
		}
		if dropped {
			released++
		}
	}
	p.roomAsked = asked
	n, err := p.keys.ExpireReservations(head)
	if err != nil {
		p.log.Warn("audit material: expire reservations", "error", err)
	}
	if released+n > 0 {
		p.log.Debug("audit material: reservations expired", "count", released+n, "head", head)
	}
}

// decideRoom asks the chain how the receipt of a task stands and keeps its
// reservation on or drops it.
func (p *AuditMaterialPlane) decideRoom(ctx context.Context, id [32]byte, head uint64) (dropped bool, err error) {
	answer, err := p.cfg.Keeper.TaskBillingAttestation(ctx, id[:])
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) && !errors.Is(err, chainclient.ErrBillingQueryMissing) {
		return false, err
	}
	switch answer.GetReceiptConfirmation() {
	case taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_PENDING:
		return false, p.keys.Extend(id, max(answer.GetCheckDueHeight(), head)+DefaultMaterialReservationGraceBlocks, true, false)
	case taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_CONFIRMED:
		return false, p.keys.Extend(id, head+DefaultMaterialReservationGraceBlocks, false, true)
	}
	// No receipt, one that never waited, or one refunded without the check.
	return p.keys.Unreserve(id)
}
