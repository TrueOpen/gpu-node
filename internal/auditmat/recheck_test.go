package auditmat

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// rechecked is the fixture's task as an order whose audit was opened again: its
// material is awaited and it has no panel yet.
func (f *fixture) rechecked() *fixture {
	f.chain.mu.Lock()
	defer f.chain.mu.Unlock()
	f.chain.views[f.task.TaskID].Panel = nil
	return f
}

// lock is the chain accepting the task's material.
func (f *fixture) lock(id [32]byte, holder string, height uint64) {
	f.chain.material(id, func(m *taskv1.MaterialLockState) {
		m.Phase, m.DueHeight, m.LockedHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, 0, height
		if holder != "" {
			m.HolderBuilder, m.HolderBuilders = holder, []string{holder}
		}
	})
}

func TestRecheckedOrderIsCommittedToAtOnce(t *testing.T) {
	f := newFixture(t).rechecked()
	f.run()
	if puts, _ := f.builder.counts(); puts != 1 || len(f.builder.taken()) != 1 || f.heldReceipts() != 1 {
		t.Fatalf("at the start of the window: puts=%d commitments=%d receipts=%d", puts, len(f.builder.taken()), f.heldReceipts())
	}
	// Locked, its panel not drawn yet: nothing more to do for the Task Builder that took it.
	f.lock(f.task.TaskID, f.builder.operator, 101)
	f.run()
	if len(f.builder.taken()) != 1 || f.rescuer.count() != 0 || len(f.rescuer.registered) != 0 {
		t.Fatalf("after the lock: commitments=%d receipts=%d registrations=%d", len(f.builder.taken()), f.rescuer.count(), len(f.rescuer.registered))
	}
}

// The receipt is submitted soon, and only once, when no Task Builder locks it.
func TestRecheckedOrdersReceiptIsSubmittedEarly(t *testing.T) {
	f := newFixture(t).rechecked()
	f.received()
	f.chain.head = 109 // the Task Builders have ten blocks from 100
	f.run()
	if f.rescuer.count() != 0 {
		t.Fatal("submitted before the Task Builders had their time")
	}
	f.chain.head++
	f.run()
	f.advance(time.Minute)
	f.run()
	if f.rescuer.count() != 1 || len(f.rescuer.registered) != 0 {
		t.Fatalf("receipts=%d registrations=%d", f.rescuer.count(), len(f.rescuer.registered))
	}
}

func TestRecheckedOrderIsRegisteredWithoutATaskBuilder(t *testing.T) {
	f := newFixture(t).rechecked()
	f.builder.with(func(b *fakeBuilder) { b.unavailable = true })
	_ = f.step()
	f.chain.head = 208 // half of the window seen from 100, due 315
	f.advance(time.Minute)
	_ = f.step()
	if len(f.rescuer.registered) != 1 {
		t.Fatalf("registrations=%d", len(f.rescuer.registered))
	}
}

// A Task Builder's registration lands just before this Worker's, which the chain
// then refuses: the order is registered, nothing failed and nothing is sent again.
func TestRegistrationThatComesSecondIsDone(t *testing.T) {
	for _, byReceipt := range []bool{true, false} {
		f := newFixture(t).rechecked()
		f.builder.with(func(b *fakeBuilder) { b.unavailable = !byReceipt })
		_ = f.step()
		f.svc.offers.Wait()
		_ = f.step() // sees the receipt, if there is one
		fps, err := f.keys.Fingerprints(f.task.TaskID)
		if err != nil || len(fps) != 1 {
			t.Fatal(len(fps), err)
		}
		_, _, envelope, ok, err := f.keys.PhaseMaterial(testChain, f.task.TaskID, PhaseKey(false, 0))
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		ref := refOf(envelope, fps[0])
		f.rescuer.refuse = errors.New("rejected: already locked")
		f.rescuer.before = func() {
			f.lock(f.task.TaskID, f.builder.operator, 210)
			f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
				m.BundleHash, m.SizeBytes, m.KeyFingerprint = ref.hash[:], ref.size, ref.fp[:]
			})
		}
		f.chain.head = 210
		f.advance(time.Minute)
		if _, err := f.svc.Advance(context.Background(), f.task); err != nil {
			t.Fatalf("by receipt %v: counted as failed: %v", byReceipt, err)
		}
		f.svc.Wait()
		for range 3 {
			f.advance(time.Minute)
			f.advanceStatus()
		}
		if f.rescuer.attempts != 1 {
			t.Fatalf("by receipt %v: %d transactions", byReceipt, f.rescuer.attempts)
		}
	}
}

// Twenty orders are rechecked at once, no Task Builder locks any of them, and the
// chain takes one of the Worker's transactions every other block: each is locked
// with half of its window left.
func TestTwentyRecheckedOrdersAreLockedEarly(t *testing.T) {
	const (
		orders = 20
		start  = uint64(100)
		window = uint64(225)
	)
	f := newFixture(t).rechecked()
	var ids [][32]byte
	for i := range orders {
		id := testTask(byte(0x40 + i))
		view := proto.Clone(f.chain.views[f.task.TaskID]).(*taskv1.V1AuditMaterialViewV1)
		view.TaskId, view.Material.TaskId, view.Material.DueHeight = id[:], id[:], start+window
		f.chain.views[id], f.chain.builders[id] = view, []string{f.builder.operator}
		ids = append(ids, id)
	}
	locked := map[[32]byte]uint64{}
	for height := start; height < start+window && len(locked) < orders; height++ {
		f.chain.mu.Lock()
		f.chain.head = height
		f.chain.mu.Unlock()
		for _, id := range ids {
			if _, err := f.svc.Advance(context.Background(), TaskRef{TaskID: id, Builder: f.builder.operator}); err != nil {
				t.Fatal(err)
			}
		}
		f.svc.Wait()
		f.svc.offers.Wait()
		f.advance(400 * time.Millisecond)
		if height%2 != 0 {
			continue
		}
		ready := map[[32]byte]bool{}
		f.rescuer.mu.Lock()
		for _, m := range f.rescuer.sent {
			ready[[32]byte(m.GetReceipt().GetTaskId())] = true
		}
		f.rescuer.mu.Unlock()
		for _, id := range ids {
			if ready[id] && locked[id] == 0 {
				locked[id] = height
				f.lock(id, f.builder.operator, height)
				break
			}
		}
	}
	if len(locked) != orders {
		t.Fatalf("%d of %d orders locked in the window", len(locked), orders)
	}
	for _, id := range ids {
		if left := start + window - locked[id]; left < window/2 {
			t.Errorf("order %x locked at %d, %d blocks before the end of its window", id[:1], locked[id], left)
		}
	}
}

// A chain that keeps refusing the receipt gets it every 15 seconds, not on every
// round, until the end of the window is near.
func TestRefusedReceiptIsSentAgainAfterAWhile(t *testing.T) {
	f := newFixture(t).rechecked()
	f.received()
	f.rescuer.refuse = errors.New("rejected")
	rounds := func(n int) int {
		before := f.rescuer.attempts
		for range n {
			f.advance(time.Second)
			_, _ = f.svc.Advance(context.Background(), f.task)
			f.svc.offers.Wait()
		}
		return f.rescuer.attempts - before
	}
	f.chain.head = 110
	if n := rounds(30); n != 2 {
		t.Fatalf("%d transactions in 30 seconds", n)
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) { f.chain.head = m.DueHeight - 5 })
	if n := rounds(10); n < 10 {
		t.Fatalf("%d transactions in the last 10 rounds", n)
	}
	f.rescuer.refuse = nil
	if n := rounds(3); n != 1 || f.rescuer.count() != 1 {
		t.Fatalf("once the chain takes it: %d transactions, %d receipts", n, f.rescuer.count())
	}
}

// The ten blocks run from the receipt, not from the start of the window: a
// large bundle can take longer than that to upload.
func TestLateReceiptStillLeavesTheTaskBuildersTheirTime(t *testing.T) {
	for _, late := range []uint64{130, 220} { // before and after half of the window (100 to 315)
		f := newFixture(t).rechecked()
		f.builder.with(func(b *fakeBuilder) { b.unavailable = true })
		f.chain.head = late - 1
		_ = f.step()
		if late > 208 {
			f.svc.state(f.task.TaskID).windowSeen = 100
		}
		f.builder.with(func(b *fakeBuilder) { b.unavailable = false })
		f.advance(time.Minute)
		_ = f.step() // the upload that brings the receipt
		if f.heldReceipts() != 1 {
			t.Fatal("no receipt")
		}
		f.rescuer.registered = nil
		f.chain.head = late
		f.run()
		f.chain.head = late + 9
		f.run()
		if f.rescuer.count() != 0 || len(f.rescuer.registered) != 0 {
			t.Fatalf("receipt at %d: sent before the Task Builders had their time", late)
		}
		f.chain.head++
		f.run()
		if f.rescuer.count() != 1 {
			t.Fatalf("receipt at %d: %d receipts sent", late, f.rescuer.count())
		}
		if want := min(late+10+submitBlocks, 315); f.rescuer.until != want {
			t.Fatalf("receipt at %d: waited for until %d, want %d", late, f.rescuer.until, want)
		}
	}
}

// In the late window the receipt goes at once and on every round.
func TestReceiptInTheLateWindowIsSentOnEveryRound(t *testing.T) {
	f := newFixture(t).rechecked()
	f.run()
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.DueHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, 500
	})
	f.chain.head = 316
	f.rescuer.refuse = errors.New("rejected")
	for i := range 3 {
		before := f.rescuer.attempts
		f.advance(time.Second)
		_, _ = f.svc.Advance(context.Background(), f.task)
		if f.rescuer.attempts == before {
			t.Fatalf("round %d sent nothing", i)
		}
	}
	f.rescuer.refuse = nil
	f.advance(time.Second)
	f.run()
	if f.rescuer.count() != 1 {
		t.Fatalf("%d receipts taken", f.rescuer.count())
	}
}

// A receipt the chain keeps refusing gives way to the bare registration once half
// of the window is over.
func TestRefusedReceiptGivesWayToTheRegistration(t *testing.T) {
	f := newFixture(t).rechecked()
	f.received()
	f.rescuer.refuseReceipts = errors.New("rejected: the Task Builder's key is revoked")
	f.chain.head = 110
	_, _ = f.svc.Advance(context.Background(), f.task)
	if f.rescuer.attempts != 1 || len(f.rescuer.registered) != 0 {
		t.Fatalf("first half: %d transactions, %d registrations", f.rescuer.attempts, len(f.rescuer.registered))
	}
	f.chain.head = 208
	f.advance(time.Minute)
	_, _ = f.svc.Advance(context.Background(), f.task)
	if len(f.rescuer.registered) != 1 || f.rescuer.until != 208+submitBlocks {
		t.Fatalf("second half: %d registrations, until %d", len(f.rescuer.registered), f.rescuer.until)
	}
}
