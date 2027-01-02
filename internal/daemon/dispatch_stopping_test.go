package daemon

import (
	"context"
	"fmt"
	"testing"

	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// stoppingInfer is a runner whose stopped execution returns when finish is
// called.
type stoppingInfer struct {
	*fakeInferStarter
	running bool
	after   []func()
}

func (s *stoppingInfer) AfterInferStopped(_ layout.StoredHash, fn func()) bool {
	if s.running {
		s.after = append(s.after, fn)
	}
	return s.running
}

func (s *stoppingInfer) finish() {
	s.running = false
	for _, fn := range s.after {
		fn()
	}
	s.after = nil
}

// The slot of a revoked media order is offered again only once its execution
// has returned; that of a text order, or of a media order that was not
// running, goes back with the lease.
func TestRevokedMediaOrderKeepsItsSlotUntilTheEngineStops(t *testing.T) {
	ctx := context.Background()
	free := func(t *testing.T, x *dispatchHarness) uint32 {
		t.Helper()
		n, ok := x.leases.FreeSlots()
		if !ok {
			t.Fatal("free slots unknown")
		}
		return n
	}
	revoke := func(t *testing.T, x *dispatchHarness) {
		t.Helper()
		if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
			t.Fatal(err)
		}
	}
	for _, running := range []bool{true, false} {
		t.Run(fmt.Sprintf("media, running %v", running), func(t *testing.T) {
			h := newMediaOfferHarness(t, nil)
			s := &stoppingInfer{fakeInferStarter: h.infer, running: running}
			h.d.cfg.Infer = s
			tx := &claimTx{}
			h.d.cfg.Tx, h.d.cfg.ServiceAddress, h.d.cfg.ReceiptRescueMarginBlocks = tx, dpServiceAddr, 5
			h.handleInline(t, h.fx.input)
			h.requireStarted(t, false)
			revoke(t, h.dispatchHarness)
			revoke(t, h.dispatchHarness) // a redelivery holds no second slot
			if !running {
				if n := free(t, h.dispatchHarness); n != 2 {
					t.Fatalf("free slots = %d, want 2", n)
				}
				return
			}
			if n := free(t, h.dispatchHarness); n != 1 {
				t.Fatalf("free slots while the engine still works = %d, want 1 of 2", n)
			}
			for i, want := range []bool{true, false} {
				ok, err := h.leases.Acquire(ctx, layout.WorkerLease{TicketHash: layout.StoredHash{byte(i + 1)}, TaskID: layout.StoredHash{byte(i + 1)},
					ModelID: hrModelAB, ProfileVersion: 1, Builder: hrBuilderA, ExpiryHeight: 200})
				if err != nil || ok != want {
					t.Fatalf("lease %d taken %v (%v), want %v", i, ok, err, want)
				}
			}
			s.finish()
			if n := free(t, h.dispatchHarness); n != 1 {
				t.Fatalf("free slots after the engine stopped = %d, want 1 (one lease is held)", n)
			}
			if n := h.leases.Stopping(); n != 0 {
				t.Fatalf("%d slots still kept", n)
			}
			// The order is over for this node: nothing more is sent, and it
			// neither claims nor submits anything for it.
			h.atHeight(t, h.record(t).ClaimFromHeight+1)
			if rec := h.record(t); rec.State != layout.DispatchRevoked || h.sent() != "DispatchAcceptV1" || len(tx.requests()) != 0 {
				t.Fatalf("after the stop: record %s, sent %s, %d transactions", rec.State, h.sent(), len(tx.requests()))
			}
		})
	}
	t.Run("text", func(t *testing.T) {
		x := newDispatchHarness(t, 2, inlineOn)
		x.d.cfg.Infer = &stoppingInfer{fakeInferStarter: x.infer, running: true}
		if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
			t.Fatal(err)
		}
		revoke(t, x)
		if n := free(t, x); n != 2 {
			t.Fatalf("free slots = %d, want 2", n)
		}
	})
}

// A stopping slot does not turn a held lease away: the redelivered offer of a
// ticket that has its lease reuses it.
func TestStoppingSlotLeavesHeldLeasesAlone(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 1, nil)
	lease := layout.WorkerLease{TicketHash: layout.StoredHash{1}, TaskID: layout.StoredHash{1}, ModelID: hrModelAB, ProfileVersion: 1, Builder: hrBuilderA, ExpiryHeight: 200}
	if ok, err := x.leases.Acquire(ctx, lease); err != nil || !ok {
		t.Fatalf("first lease: %v %v", ok, err)
	}
	if !x.leases.HoldStopping(layout.StoredHash{2}, x.now) || x.leases.HoldStopping(layout.StoredHash{2}, x.now) {
		t.Fatal("a ticket holds one stopping slot, once")
	}
	if ok, err := x.leases.Acquire(ctx, lease); err != nil || !ok {
		t.Fatalf("the held lease was refused: %v %v", ok, err)
	}
	if n, _ := x.leases.FreeSlots(); n != 0 {
		t.Fatalf("free slots = %d, want 0", n)
	}
	x.leases.EndStopping(layout.StoredHash{2})
	if _, held := x.leases.EndStopping(layout.StoredHash{2}); held {
		t.Fatal("the slot was given back twice")
	}
}

// The generator's gate takes every free slot away and gives them back; an
// accepted order keeps its lease.
func TestClosedIntakeOffersNoSlot(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	lease := layout.WorkerLease{TicketHash: layout.StoredHash{1}, TaskID: layout.StoredHash{1}, ModelID: hrModelAB, ProfileVersion: 1, Builder: hrBuilderA, ExpiryHeight: 200}
	if ok, err := x.leases.Acquire(ctx, lease); err != nil || !ok {
		t.Fatalf("first lease: %v %v", ok, err)
	}
	x.d.gateIntake(true)
	if n, ok := x.leases.FreeSlots(); n != 0 || !ok {
		t.Fatalf("free slots = %d (%v), want 0", n, ok)
	}
	if ok, err := x.leases.Acquire(ctx, lease); err != nil || !ok {
		t.Fatalf("the held lease was refused: %v %v", ok, err)
	}
	if err := x.d.HandleOffer(ctx, hrBuilderA, x.fx.offer()); err != nil {
		t.Fatal(err)
	}
	if n := len(x.infer.starts()); n != 0 {
		t.Fatalf("starts = %d while the intake is closed", n)
	}
	if rec := x.record(t); rec.State != layout.DispatchRejected {
		t.Fatalf("record = %s, want rejected", rec.State)
	}
	x.d.gateIntake(false)
	if n, _ := x.leases.FreeSlots(); n != 1 {
		t.Fatalf("free slots = %d, want 1", n)
	}
}
