package auditmat

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"

	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Material the Worker commits to (material_lock_rule 1).
//
// The chain locks only a bundle this Worker signed for, and never a second
// one. The Worker hands the signed commitment to the task's Task Builders,
// which submit it with their receipts; when none of them does so in time it
// registers the bundle itself, and the Verifiers fetch it from this node
// (materialserver.go). Under rule 0 nothing here is used.

const (
	commitTimeout = 10 * time.Second
	// commitParallel bounds the tasks whose commitments are sent at once.
	commitParallel = 8
	// registerAgain spaces registrations the chain took without a lock showing.
	registerAgain = time.Minute
	// maxRegisterRetry bounds the wait after a registration that failed, well
	// inside the shortest window.
	maxRegisterRetry = 15 * time.Second
)

// ErrBundleInvalid marks a bundle of this Worker that does not pass the checks
// a Verifier runs. It is not committed to.
var ErrBundleInvalid = errors.New("auditmat: this node's own bundle fails the Verifier's checks")

// byWorker reports whether the task's material is locked by the Worker's
// commitment: the chain sets the check version on such a task's panel. A sampled
// task without a panel is a rechecked order, which gets one only after its
// material is locked: the chain rechecks only orders under material_lock_rule 1,
// whatever the rule is now.
func byWorker(view *taskv1.V1AuditMaterialViewV1) bool {
	panel := view.GetPanel()
	return panel == nil || panel.GetJudge().GetMaterialCheckVersion() != 0
}

// bundleRef is what a commitment names.
type bundleRef struct {
	hash [32]byte
	size uint64
	fp   [32]byte
}

func refOf(envelope []byte, fp [32]byte) bundleRef {
	return bundleRef{hash: sha256.Sum256(envelope), size: uint64(len(envelope)), fp: fp}
}

func refOfReceipt(r *taskv1.SignedMaterialReceiptV1, fp [32]byte) bundleRef {
	ref := bundleRef{size: r.GetMaterialSizeBytes(), fp: fp}
	copy(ref.hash[:], r.GetMaterialBundleHash())
	return ref
}

func refOfLock(m *taskv1.MaterialLockState) bundleRef {
	ref := bundleRef{size: m.GetSizeBytes()}
	copy(ref.hash[:], m.GetBundleHash())
	copy(ref.fp[:], m.GetKeyFingerprint())
	return ref
}

// commitTo hands one Task Builder this Worker's commitment, unless it already
// took the one of the current service key.
func (s *Service) commitTo(ctx context.Context, st *taskState, builder string, taskID [32]byte, ref bundleRef, nonce uint64) error {
	if s.committedTo(st, builder, ref, nonce) {
		return nil
	}
	msg := &taskv1.WorkerMaterialCommitmentV1{SchemaVersion: auditmaterial.CommitmentSchemaVersion, ChainId: s.cfg.ChainID, TaskId: taskID[:],
		WorkerOperatorAddress: s.cfg.WorkerOperator, MaterialBundleHash: ref.hash[:], MaterialSizeBytes: ref.size, AuditKeyFingerprint: ref.fp[:],
		ServiceAuthorizationNonce: nonce}
	if err := s.signed(ctx, msg, func(b []byte) { msg.ServiceSignature = b }); err != nil {
		return err
	}
	err := s.within(ctx, builder, commitTimeout, func(ctx context.Context) error {
		client, err := s.builders.AuditMaterialClient(ctx, builder)
		if err == nil {
			_, err = client.SubmitMaterialCommitment(ctx, connect.NewRequest(&nexusv1.SubmitMaterialCommitmentRequestV1{Commitment: msg}))
		}
		return err
	})
	if err != nil {
		return &errBuilder{builder: builder, err: fmt.Errorf("material commitment: %w", err)}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.committedRef != ref || st.committed == nil {
		st.committedRef, st.committed = ref, map[string]uint64{}
	}
	st.committed[builder] = nonce
	return nil
}

func (s *Service) committedTo(st *taskState, builder string, ref bundleRef, nonce uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.committedRef == ref && st.committed[builder] == nonce
}

// commitToAll sends the commitment, in the background and at most once per
// RetryInterval, to every Task Builder of the task that has not taken the one
// of the current service key: each needs it to be listed as a holder.
func (s *Service) commitToAll(ctx context.Context, st *taskState, task TaskRef, ref bundleRef) {
	now := s.cfg.Now()
	s.mu.Lock()
	if now.Before(st.commitNext) {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	select {
	case s.commits <- struct{}{}:
	default:
		return // the next poll tries again
	}
	s.mu.Lock()
	st.commitNext = now.Add(s.cfg.RetryInterval)
	s.mu.Unlock()
	s.offers.Add(1)
	go func() {
		defer s.offers.Done()
		defer func() { <-s.commits }()
		nonce, err := s.ownNonce(ctx)
		if err != nil {
			s.cfg.Log.Warn("material commitment", "task", fmt.Sprintf("%x", task.TaskID), "error", err)
			return
		}
		builders, err := s.builderOrder(ctx, task)
		if err != nil {
			s.cfg.Log.Warn("material commitment", "task", fmt.Sprintf("%x", task.TaskID), "error", err)
			return
		}
		var wg sync.WaitGroup
		for _, builder := range builders {
			if s.isSlow(builder) {
				continue // asked again on a later round
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s.commitTo(ctx, st, builder, task.TaskID, ref, nonce); err != nil && ctx.Err() == nil {
					s.cfg.Log.Info("a Task Builder did not take the material commitment", "task", fmt.Sprintf("%x", task.TaskID), "error", err)
				}
			}()
		}
		wg.Wait()
	}()
}

// actAlone reports whether this Worker stops waiting for the Task Builders:
// all of them refused the bundle, the window is half over (counted from when
// this process first saw it) or nearly over, or it is the late window.
func (s *Service) actAlone(st *taskState, m *taskv1.MaterialLockState, head uint64) bool {
	due := m.GetDueHeight()
	if st.windowDue != due {
		st.windowDue, st.windowSeen = due, head
	}
	switch {
	case m.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, s.refusals(st) > 0:
		return true
	case due == 0:
		return false
	case due <= head+s.cfg.RescueMarginBlocks:
		return true
	}
	return head-min(head, st.windowSeen) >= due-head
}

// lockedMeanwhile reports whether the chain already locked this bundle, so that a
// refused transaction of this Worker only came second to a Task Builder's.
func (s *Service) lockedMeanwhile(ctx context.Context, task TaskRef, ref bundleRef) bool {
	view, err := s.chain.AuditMaterial(ctx, task.TaskID)
	if err != nil {
		return false
	}
	m := view.GetMaterial()
	return m.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED && refOfLock(m) == ref
}

// register locks the bundle on chain without a Task Builder.
func (s *Service) register(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState, head uint64, phaseKey string) error {
	now := s.cfg.Now()
	if now.Before(st.registerNext) {
		return nil
	}
	st.registerNext = now.Add(min(s.retryWait(st.registerFailures), maxRegisterRetry))
	st.registerFailures++
	fp, key, envelope, err := s.material(ctx, st, task, phaseKey, true)
	if err != nil {
		return err
	}
	key.Zero()
	ref := refOf(envelope, fp)
	msg := &taskv1.MsgRegisterAuditMaterial{TaskId: task.TaskID[:], MaterialBundleHash: ref.hash[:], MaterialSizeBytes: ref.size,
		AuditKeyFingerprint: ref.fp[:], SubmitterAddress: s.cfg.WorkerServiceAddress}
	if err := s.rescuer.RegisterAuditMaterial(ctx, task.TaskID, msg, submitUntil(m, head)); err != nil {
		if s.lockedMeanwhile(ctx, task, ref) {
			st.registerFailures = 0
			return nil
		}
		return fmt.Errorf("auditmat: register the material of task %x: %w", task.TaskID, err)
	}
	st.registerNext, st.registerFailures = s.cfg.Now().Add(registerAgain), 0
	s.cfg.Log.Warn("audit material registered by this Worker: no Task Builder locked it",
		"task", fmt.Sprintf("%x", task.TaskID), "bundle", fmt.Sprintf("%x", ref.hash), "size", ref.size)
	return nil
}

const (
	// receiptLockBlocks is how long the Task Builders have to lock a bundle from
	// when this Worker first saw their receipt for it. For a rechecked order this
	// Worker then submits the receipt itself: many orders are rechecked at once,
	// so it does not wait for half the window.
	receiptLockBlocks = 10
	// submitBlocks bounds the wait for one of this Worker's own transactions. One
	// a Task Builder's came before may never be in a block; after the wait the
	// lock is read again.
	submitBlocks = 30
)

// submitUntil is the last height a transaction of this Worker sent at head may
// be included at.
func submitUntil(m *taskv1.MaterialLockState, head uint64) uint64 {
	if due := m.GetDueHeight(); due != 0 {
		return min(head+submitBlocks, due)
	}
	return head + submitBlocks
}

// driveCommitted waits for the lock of a bundle a Task Builder signed for: the
// commitment goes to every Task Builder, and once this Worker acts alone the
// receipt is submitted first (it names a holder), then the bare registration.
func (s *Service) driveCommitted(ctx context.Context, st *taskState, task TaskRef, view *taskv1.V1AuditMaterialViewV1, head uint64, r *taskv1.SignedMaterialReceiptV1, fp [32]byte) error {
	m := view.GetMaterial()
	s.commitToAll(ctx, st, task, refOfReceipt(r, fp))
	alone := s.actAlone(st, m, head)
	if st.receiptDue != m.GetDueHeight() || st.receiptFP != fp {
		st.receiptDue, st.receiptFP, st.receiptSeen = m.GetDueHeight(), fp, head
	}
	urgent := m.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE || m.GetDueHeight() <= head+s.cfg.RescueMarginBlocks
	if !urgent && (head < st.receiptSeen+receiptLockBlocks || !alone && view.GetPanel() != nil) {
		return nil
	}
	// A receipt the chain refused goes again after a while; near the end of the
	// window and in the late window, on every round.
	now := s.cfg.Now()
	var err error
	if !st.rescued[fp] && (urgent || !now.Before(st.rescueNext)) {
		st.rescueNext = now.Add(maxRegisterRetry)
		if err = s.rescue(ctx, st, task, m, head, r, fp); err == nil {
			st.registerNext = s.cfg.Now().Add(s.cfg.RetryInterval)
			return nil
		}
	}
	if !alone {
		return err
	}
	return errors.Join(err, s.register(ctx, st, task, m, head, PhaseKey(false, 0)))
}

// offerCommitted is offerCopies for a bundle this Worker committed to. While no
// Task Builder holds it, it is offered at once.
func (s *Service) offerCommitted(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState) Status {
	if s.cfg.OfferCopiesAfter < 0 {
		return StatusIdle
	}
	s.commitToAll(ctx, st, task, refOfLock(m))
	if len(m.GetHolderBuilders()) == 0 && st.offerLock != m.GetLockedHeight() {
		st.offerLock = m.GetLockedHeight()
		s.setOfferNext(st, s.cfg.Now())
	}
	return s.offerCopies(ctx, st, task, m)
}
