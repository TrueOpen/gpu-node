package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// committed puts the fixture's task under material_lock_rule 1.
func (f *fixture) committed() *fixture {
	f.chain.mu.Lock()
	defer f.chain.mu.Unlock()
	f.chain.views[f.task.TaskID].Panel = &taskv1.V1PanelAssignmentState{Judge: &taskv1.V1JudgeSnapshotV1{MaterialCheckVersion: 1}}
	return f
}

func (f *fixture) run() {
	f.t.Helper()
	if err := f.step(); err != nil {
		f.t.Fatal(err)
	}
	f.svc.offers.Wait()
}

// received is the upload and the poll after it, which sees the receipt.
func (f *fixture) received() {
	f.t.Helper()
	f.run()
	f.run()
}

func (b *fakeBuilder) taken() []*taskv1.WorkerMaterialCommitmentV1 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.commitments
}

func TestCommitmentReachesEveryTaskBuilder(t *testing.T) {
	f := newFixture(t).committed()
	second, third := f.addBuilder(0x24), f.addBuilder(0x25)
	third.with(func(b *fakeBuilder) { b.unavailable = true })
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, second.operator, third.operator}
	f.run()
	if puts, _ := f.builder.counts(); puts != 1 || len(f.builder.taken()) != 1 || len(second.taken()) != 1 {
		t.Fatalf("puts=%d commitments=%d and %d", puts, len(f.builder.taken()), len(second.taken()))
	}
	sum := sha256.Sum256(f.builder.bodies[0])
	for _, c := range []*taskv1.WorkerMaterialCommitmentV1{f.builder.taken()[0], second.taken()[0]} {
		if !bytes.Equal(c.GetMaterialBundleHash(), sum[:]) || c.GetMaterialSizeBytes() != uint64(len(f.builder.bodies[0])) || c.GetServiceAuthorizationNonce() != 3 {
			t.Fatalf("commitment %v", c)
		}
	}
	// One that was down gets it later; the others are not asked again.
	third.with(func(b *fakeBuilder) { b.unavailable = false })
	f.advance(time.Minute)
	f.run()
	if len(third.taken()) != 1 || len(second.taken()) != 1 || len(f.builder.taken()) != 1 {
		t.Fatal("the missing commitment was not sent, or a taken one was sent again")
	}
	// After a key rotation the same bundle is signed again.
	f.chain.mu.Lock()
	k := f.chain.keys["CORTEX/"+f.worker]
	k.CurrentNonce = 4
	f.chain.keys["CORTEX/"+f.worker] = k
	f.chain.mu.Unlock()
	f.advance(time.Minute)
	f.run()
	if c := second.taken(); len(c) != 2 || c[1].GetServiceAuthorizationNonce() != 4 || !bytes.Equal(c[1].GetMaterialBundleHash(), sum[:]) {
		t.Fatalf("after the rotation: %v", c)
	}
}

func TestNoCommitmentUnderTheEarlierRule(t *testing.T) {
	f := newFixture(t)
	f.run()
	f.chain.head = 260
	f.run()
	if len(f.builder.taken()) != 0 || len(f.rescuer.registered) != 0 || f.rescuer.count() != 1 {
		t.Fatalf("commitments=%d registrations=%d receipts=%d", len(f.builder.taken()), len(f.rescuer.registered), f.rescuer.count())
	}
}

func TestTaskBuilderWithoutTheCallIsSkipped(t *testing.T) {
	f := newFixture(t).committed()
	second := f.addBuilder(0x24)
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, second.operator}
	f.builder.with(func(b *fakeBuilder) { b.noCommitments = true })
	f.run()
	first, _ := f.builder.counts()
	if puts, _ := second.counts(); puts != 1 || first != 0 || f.heldReceipts() != 1 {
		t.Fatalf("puts=%d and %d", first, puts)
	}
}

// The held receipt goes first, since it names a holder; then the bare
// registration, for as long as the chain shows no lock.
func TestWorkerActsAloneFromHalfTheWindow(t *testing.T) {
	f := newFixture(t).committed()
	f.received()
	f.chain.head = 207 // window seen from 100, due 315
	f.advance(time.Minute)
	f.run()
	if f.rescuer.count() != 0 || len(f.rescuer.registered) != 0 {
		t.Fatal("acted before half of the window")
	}
	f.chain.head = 208
	f.run()
	if f.rescuer.count() != 1 || len(f.rescuer.registered) != 0 {
		t.Fatalf("receipts=%d registrations=%d", f.rescuer.count(), len(f.rescuer.registered))
	}
	f.run()
	if len(f.rescuer.registered) != 0 {
		t.Fatal("registered before the receipt could show")
	}
	f.advance(DefaultRetryInterval)
	f.run()
	f.run()
	if f.rescuer.count() != 1 || len(f.rescuer.registered) != 1 {
		t.Fatalf("receipts=%d registrations=%d", f.rescuer.count(), len(f.rescuer.registered))
	}
	sum := sha256.Sum256(f.builder.bodies[0])
	if m := f.rescuer.registered[0]; !bytes.Equal(m.GetMaterialBundleHash(), sum[:]) || m.GetSubmitterAddress() != addr(t, 0x12) {
		t.Fatalf("registered %v", m)
	}
}

func TestWorkerRegistersWhatEveryTaskBuilderRefused(t *testing.T) {
	f := newFixture(t).committed()
	f.builder.with(func(b *fakeBuilder) { b.failItem = 2 })
	if err := f.step(); !errors.Is(err, errAllRefused) {
		t.Fatal(err)
	}
	f.rescuer.refuse = errors.New("chain busy")
	_ = f.step()
	if len(f.rescuer.registered) != 0 {
		t.Fatal("registered")
	}
	f.rescuer.refuse = nil
	_ = f.step()
	if len(f.rescuer.registered) != 0 {
		t.Fatal("a refused registration was repeated at once")
	}
	f.advance(time.Minute)
	_ = f.step()
	if len(f.rescuer.registered) != 1 {
		t.Fatalf("registrations=%d", len(f.rescuer.registered))
	}
}

// A bundle that fails the Verifiers' checks never leaves the node; it is built
// again.
func TestOnlyACheckedBundleIsCommittedTo(t *testing.T) {
	f := newFixture(t).committed()
	bad := fmt.Errorf("%w: input differs", ErrBundleInvalid)
	f.svc.cfg.CheckBundle = func(context.Context, [32]byte, auditmaterial.Key, []byte) error { return bad }
	f.chain.head = 300 // registration is due as well
	if err := f.step(); !errors.Is(err, ErrBundleInvalid) {
		t.Fatal(err)
	}
	if puts, _ := f.builder.counts(); puts != 0 || len(f.builder.taken()) != 0 || len(f.rescuer.registered) != 0 {
		t.Fatal("a failing bundle left the node")
	}
	if fps, _ := f.keys.Fingerprints(f.task.TaskID); len(fps) != 0 {
		t.Fatal("a failing bundle was retained")
	}
	bad = nil
	f.advance(time.Minute)
	f.run()
	if len(f.builder.taken()) != 1 || len(f.rescuer.registered) != 1 {
		t.Fatalf("commitments=%d registrations=%d", len(f.builder.taken()), len(f.rescuer.registered))
	}
}

func TestBundleWithoutAHolderIsOfferedAtOnce(t *testing.T) {
	f := newFixture(t).committed()
	f.builder.with(func(b *fakeBuilder) { b.unavailable = true })
	f.chain.head = 300
	_ = f.step()
	if len(f.rescuer.registered) != 1 {
		t.Fatal("not registered")
	}
	m := f.rescuer.registered[0]
	f.chain.material(f.task.TaskID, func(l *taskv1.MaterialLockState) {
		l.Phase, l.DueHeight, l.LockedHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, 0, 301
		l.BundleHash, l.SizeBytes, l.KeyFingerprint, l.WorkerRegistered = m.GetMaterialBundleHash(), m.GetMaterialSizeBytes(), m.GetAuditKeyFingerprint(), true
	})
	f.builder.with(func(b *fakeBuilder) { b.unavailable = false })
	f.advance(time.Minute)
	f.advanceStatus()
	if puts, _ := f.builder.counts(); puts != 1 || len(f.builder.taken()) != 1 {
		t.Fatalf("puts=%d commitments=%d", puts, len(f.builder.taken()))
	}
}
