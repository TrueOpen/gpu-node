package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	bustaskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// stopAfterSending is a node that stops once its hand is on the wire.
type stopAfterSending struct{ recordingFrameSender }

func (s *stopAfterSending) SendVerifierHandraise(ctx context.Context, h *bustaskv1.VerifierHandraiseV1) error {
	_ = s.recordingFrameSender.SendVerifierHandraise(ctx, h)
	return context.Canceled
}

// TestAdmissionKeepsItsBuilder reads the Builder of an admission back after a restart.
func TestAdmissionKeepsItsBuilder(t *testing.T) {
	ctx := context.Background()
	fixture := newOpenVerifyFixture(t)
	sender := &stopAfterSending{}
	fixture.runner.cfg.VerifierSender = sender
	if err := fixture.deliverOpenVerify(t, fixture.openVerifyCall()); err == nil || len(sender.handraises) != 1 {
		t.Fatalf("the hand must be out and the claim open: %v, sent %d", err, len(sender.handraises))
	}
	taskHash, ready, _ := formalVerifyReadySnapshot(t, fixture)
	if admission, err := layout.GetVerifierAdmission(ctx, fixture.runner.cfg.Store, layout.StoredHash(taskHash), 1); err != nil || admission.Completed {
		t.Fatalf("admission = %+v, %v, want a claim that suppresses nothing", admission, err)
	}
	if err := fixture.runner.ApplyReconcilerEffects(ctx, []ReconcilerEffect{{
		Type: ReconcilerEffectVerifyReady, TaskHash: taskHash, TaskID: fixture.taskID, Snapshot: ready,
	}}); err != nil {
		t.Fatal(err)
	}
	if task, err := layout.GetTaskRecord(ctx, fixture.runner.cfg.Store, layout.StoredHash(taskHash)); err != nil || task.BuilderOperatorAddress != "builder-1" {
		t.Fatalf("task record = %+v, %v", task, err)
	}
}

// TestCommitSweepKeepsTheVerifyRecord applies the events of a block that closes a commit window.
func TestCommitSweepKeepsTheVerifyRecord(t *testing.T) {
	ctx := context.Background()
	for name, readable := range map[string]bool{"task readable": true, "task not readable": false} {
		t.Run(name, func(t *testing.T) {
			revealed := 0
			runner, db, hash := revealPhaseRunner(t, layout.StageCommitted, 0, TaskRunnerConfig{
				ChainStatus: fixedChainStatus{height: 640},
				VerifyExecutor: verifyExecutorFunc(func(_ context.Context, _ codec.Hash, task store.VerifyTask) (store.VerifyTask, bool, error) {
					revealed++
					return task, false, nil
				}),
			})
			snapshot := revealPhaseSnapshot(hash, 900)
			apply := func(reader KeeperTaskReader, event chainclient.KeeperEvent) {
				t.Helper()
				event.TaskID, event.SessionID, event.Height = revealPhaseTaskID, "session-1", 633
				effects, err := NewReconciler(ReconcilerOptions{
					TaskReader:    reader,
					LocalTaskHash: func(context.Context, string) (codec.Hash, bool) { return hash, true },
				}).Apply(ctx, []chainclient.KeeperEvent{event})
				if err != nil {
					t.Fatal(err)
				}
				if err := runner.ApplyReconcilerEffects(ctx, effects); err != nil {
					t.Fatal(err)
				}
			}
			chain := staticKeeperTaskReader{snapshot: snapshot}
			sweep := chain
			if !readable {
				sweep = staticKeeperTaskReader{err: errors.New("code 6")}
			}
			apply(chain, chainclient.KeeperEvent{Type: chainclient.KeeperEventRevealPhaseStarted, Attributes: map[string]string{"reveal_deadline_height": "900"}})
			apply(sweep, chainclient.KeeperEvent{Type: chainclient.KeeperEventDeadlineSwept, Attributes: map[string]string{"deadline_kind": txclient.DeadlineKindVerifyCommit}})
			if rec, err := layout.GetVerifyRecord(ctx, db, layout.StoredHash(hash)); err != nil || rec.RevealDeadlineHeight != 900 {
				t.Fatalf("verify record = %+v, %v", rec, err)
			}
			if err := runner.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if revealed != 1 {
				t.Fatalf("the reveal ran %d times, want once", revealed)
			}

			// A sweep that fails the task still ends it.
			apply(sweep, chainclient.KeeperEvent{Type: chainclient.KeeperEventDeadlineSwept, Attributes: map[string]string{"deadline_kind": txclient.DeadlineKindVerifyOpen}})
			if _, err := layout.GetVerifyRecord(ctx, db, layout.StoredHash(hash)); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("after the end of the task: %v", err)
			}
		})
	}
}

// TestSettlementEndsTheVerifyRecord applies a commit sweep that no reveal phase follows, then the settlement.
func TestSettlementEndsTheVerifyRecord(t *testing.T) {
	ctx := context.Background()
	runner, db, hash := revealPhaseRunner(t, layout.StageCommitted, 0, TaskRunnerConfig{ChainStatus: fixedChainStatus{height: 640}})
	apply := func(event chainclient.KeeperEvent) {
		t.Helper()
		event.TaskID, event.SessionID, event.Height = revealPhaseTaskID, "session-1", 633
		effects, err := NewReconciler(ReconcilerOptions{
			TaskReader:    staticKeeperTaskReader{snapshot: revealPhaseSnapshot(hash, 0)},
			LocalTaskHash: func(context.Context, string) (codec.Hash, bool) { return hash, true },
		}).Apply(ctx, []chainclient.KeeperEvent{event})
		if err != nil {
			t.Fatal(err)
		}
		if err := runner.ApplyReconcilerEffects(ctx, effects); err != nil {
			t.Fatal(err)
		}
	}
	apply(chainclient.KeeperEvent{Type: chainclient.KeeperEventDeadlineSwept, Attributes: map[string]string{"deadline_kind": txclient.DeadlineKindVerifyCommit}})
	if _, err := layout.GetVerifyRecord(ctx, db, layout.StoredHash(hash)); err != nil {
		t.Fatalf("after the sweep: %v", err)
	}
	apply(chainclient.KeeperEvent{Type: chainclient.KeeperEventSettleAccepted, RawType: eventTaskSettled})
	if _, err := layout.GetVerifyRecord(ctx, db, layout.StoredHash(hash)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after the settlement: %v", err)
	}
}

// TestAssignmentReplacesHeldRecords applies a verifier assignment to a store that holds records of the same task.
func TestAssignmentReplacesHeldRecords(t *testing.T) {
	ctx := context.Background()
	for name, stopped := range map[string]bool{"stopped": true, "not stopped yet": false} {
		t.Run(name, func(t *testing.T) {
			db, err := store.Open(ctx, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			hash := codec.HashWithDomain("TEST_ORDER", []byte(revealPhaseTaskID))
			var refused []error
			runner := NewTaskRunner(TaskRunnerConfig{Store: db, LocalVerifierAddress: "verifier-1",
				OnQuarantinedEffect: func(_ ReconcilerEffect, err error) { refused = append(refused, err) }})
			snapshot := verifierAssignedTaskSnapshot("session-1", revealPhaseTaskID, hash, "verifier-1")
			entry := DispatchInferEntry{
				TicketHash: layout.StoredHash{1}, TaskHash: layout.StoredHash(hash), TaskID: revealPhaseTaskID, SessionID: "session-1",
				OrderSequence: 1, ModelID: snapshot.Assignment.ModelID, ProfileVersion: snapshot.Assignment.ProfileVersion.Uint32(),
				BuilderOperator: "another-builder", WorkerAddress: "verifier-1", ClaimFromHeight: 159,
			}
			if err := runner.StartDispatchedInfer(ctx, entry); err != nil {
				t.Fatal(err)
			}
			if stopped {
				if err := runner.StopDispatchedInfer(ctx, entry.TaskHash, entry.TicketHash); err != nil {
					t.Fatal(err)
				}
			}
			ready := []ReconcilerEffect{{TaskHash: hash, TaskID: revealPhaseTaskID, Type: ReconcilerEffectVerifyReady, Snapshot: snapshot}}
			for range 2 { // events are delivered again after a restart
				if err := runner.ApplyReconcilerEffects(ctx, ready); err != nil {
					t.Fatal(err)
				}
			}
			if len(refused) != 0 {
				t.Fatalf("the assignment was refused: %v", refused)
			}
			if rec, err := layout.GetVerifyRecord(ctx, db, layout.StoredHash(hash)); err != nil || rec.Stage != layout.StageQueued {
				t.Fatalf("verify record = %+v, %v", rec, err)
			}
			if task, err := layout.GetTaskRecord(ctx, db, layout.StoredHash(hash)); err != nil || task.WorkerAddress != snapshot.Assignment.SelectedWorker {
				t.Fatalf("task record = %+v, %v", task, err)
			}
			if _, err := layout.GetInferRecord(ctx, db, layout.StoredHash(hash)); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the inference of the earlier ticket is still there: %v", err)
			}
		})
	}
}
