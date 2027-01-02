package daemon

import (
	"context"
	"fmt"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Returning the slot of a stopped image, video or speech order.
//
// A stop cancels the running execution and does not wait for it. The ticket's
// lease goes back at once, as the record it belongs to is over, but the slot
// is offered again only when the execution has returned: an order taken while
// the engine still works on the stopped one could not run in time. A text
// engine ends a request when its connection closes and serves many at once;
// the slot of a text order goes back with its lease, as before.
//
// The execution returning is what this file can see. That the engine is idle
// by then is the generator's part: once its context is cancelled with
// worker.ErrOrderWithdrawn it returns only when the engine has stopped.

// inferStopWaiter is the TaskRunner's side of it, apart from
// DispatchInferStarter because only media orders need it.
type inferStopWaiter interface {
	// AfterInferStopped calls fn once the stopped execution for taskHash has
	// returned. running is false, and fn is not called, when there is none.
	AfterInferStopped(taskHash layout.StoredHash, fn func()) (running bool)
}

var _ inferStopWaiter = (*TaskRunner)(nil)

// intakeGated is a generator that says when this node may take new orders: not
// while its engine has gone past the limit on a withdrawn order, nor after a
// start until the engine is known to be idle. That limit is the generator's;
// there is no second one here.
type intakeGated interface {
	// GateIntake hands over the gate, once, before any offer is handled. The
	// generator closes it (true) and opens it again (false) at any time.
	GateIntake(gate func(closed bool))
}

// AfterInferStopped implements inferStopWaiter. Only a cancelled execution
// counts: the one running may be a later ticket's. One that gave its model slot
// back at delivery has no generation left to wait for and does not count.
func (r *TaskRunner) AfterInferStopped(taskHash layout.StoredHash, fn func()) bool {
	key := responsibilityKey{role: "infer", hash: codec.Hash(taskHash)}
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	if !r.withdrawn[key] {
		return false
	}
	if es := r.execSlots[key]; es != nil {
		select {
		case <-es.free:
			return false
		default:
		}
	}
	if r.afterStop == nil {
		r.afterStop = make(map[responsibilityKey][]func())
	}
	r.afterStop[key] = append(r.afterStop[key], fn)
	return true
}

// stopInfer stops the inference of rec's ticket and, for an image, video or
// speech order whose execution is still running, keeps its slot taken until
// that execution has returned. The caller holds the work lock and releases the
// lease next. Idempotent.
func (d *Dispatcher) stopInfer(ctx context.Context, rec layout.DispatchRecord) error {
	if err := d.cfg.Infer.StopDispatchedInfer(ctx, rec.TaskHash, rec.TicketHash); err != nil {
		return builderclient.Retryable(fmt.Errorf("stop inference: %w", err))
	}
	waiter, ok := d.cfg.Infer.(inferStopWaiter)
	if !ok || rec.TaskHash.IsZero() || isTextOrder(rec) {
		return nil
	}
	// Held before the execution is asked about, so that no free slot shows in
	// between.
	if !d.cfg.Leases.HoldStopping(rec.TicketHash, d.cfg.Now()) {
		return nil // held since an earlier stop of the ticket
	}
	ticket := rec.TicketHash
	if !waiter.AfterInferStopped(rec.TaskHash, func() {
		if since, held := d.cfg.Leases.EndStopping(ticket); held {
			d.cfg.Logger.Info("stopped inference has returned; its slot is free", "ticket", ticket.String(),
				"waited_ms", d.cfg.Now().Sub(since).Milliseconds())
			d.cfg.Handraise.Notify()
		}
	}) {
		d.cfg.Leases.EndStopping(ticket)
	}
	return nil
}

// isTextOrder reports whether rec's stored order is a text order. One that
// cannot be read is not taken for one.
func isTextOrder(rec layout.DispatchRecord) bool {
	so := &taskv1.SignedOrderV2{}
	if err := proto.Unmarshal(rec.SignedOrder, so); err != nil {
		return false
	}
	return dispatch.InlineInputTaskType(uint32(so.GetOrder().GetTaskType()))
}

// gateIntake closes or opens the intake of new orders for the generator
// (intakeGated). Accepted orders keep their leases and run on.
func (d *Dispatcher) gateIntake(closed bool) {
	if d.cfg.Leases.CloseIntake(closed) {
		d.cfg.Logger.Info("the media engine changed the intake of new orders", "closed", closed)
		d.cfg.Handraise.Notify()
	}
}

// CloseIntake makes every free slot unavailable (true) or available again;
// changed reports that it was not so before.
func (l *DispatchLeases) CloseIntake(closed bool) (changed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed = l.intakeClosed != closed
	l.intakeClosed = closed
	return changed
}

// HoldStopping keeps one slot taken for ticket, whose lease is about to be
// released while its stopped execution still runs. It is kept in memory only: a
// restart ends the executions with the process. held is false when the ticket
// has one already.
func (l *DispatchLeases) HoldStopping(ticket layout.StoredHash, now time.Time) (held bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.stopping[ticket]; ok {
		return false
	}
	if l.stopping == nil {
		l.stopping = map[layout.StoredHash]time.Time{}
	}
	l.stopping[ticket] = now
	return true
}

// EndStopping gives ticket's stopping slot back; held reports there was one and
// since when.
func (l *DispatchLeases) EndStopping(ticket layout.StoredHash) (since time.Time, held bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	since, held = l.stopping[ticket]
	delete(l.stopping, ticket)
	return since, held
}

// Stopping is the number of stopping slots.
func (l *DispatchLeases) Stopping() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.stopping)
}

// openLocked is the capacity left for leases next to the stopping slots: none
// while the intake is closed. The caller holds l.mu.
func (l *DispatchLeases) openLocked() uint32 {
	if l.intakeClosed {
		return 0
	}
	return l.capacity - min(l.capacity, uint32(len(l.stopping)))
}
