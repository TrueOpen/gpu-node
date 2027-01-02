package v1verify

import (
	"context"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Panels of a chain without reference Verifiers (force_reference_majority off):
// drawn in rounds once the material is locked, three seats, a fourth when they do
// not settle the task, and never a reference stage. The node of these tests has no
// reference key.

const waiting = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_AWAITING_ASSIGNMENT

// unseated is the task after its sampling and before its draw: material locked, no
// seat held by anybody.
func (f *fixture) unseated() *taskv1.V1PanelAssignmentState {
	seated := f.chain.view.Panel
	f.chain.view.Panel = &taskv1.V1PanelAssignmentState{TaskId: f.taskID[:], Stage: waiting, DrawRule: 1, QueuedHeight: 100}
	return seated
}

func TestSeatOfAPanelDrawnAfterTheLock(t *testing.T) {
	f := newFixture(t)
	seated := f.unseated()
	ctx := context.Background()
	// The sampling names nobody, and the lock is no seat.
	for _, e := range []chainclient.KeeperEvent{
		{RawType: EventV1PanelAssigned, TaskID: f.taskHex, Height: 100, Attributes: map[string]string{"primary_verifiers": "[]"}},
		{RawType: EventV1MaterialLocked, TaskID: f.taskHex, Height: 100},
	} {
		if err := f.engine.ObserveEvent(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if f.engine.Known(ctx, f.taskHex) {
		t.Fatal("a task without seats is tracked")
	}
	// Drawn at 400, long after the lock at 100. The chain node asked first still
	// answers from before the draw: the record waits and is not closed.
	f.track()
	f.step()
	if r := f.record(); r.Stage != StageAwaitingMaterial || len(f.tx.commits) != 0 {
		t.Fatalf("before the draw shows: %+v", r)
	}
	seated.DrawRule, seated.QueuedHeight, seated.DrawCount = 1, 100, 1
	seated.PrimaryCommitDeadlineHeight, seated.VerifyDeadlineHeight = 500, 600
	f.chain.set(func(c *fakeChain) { c.view.Panel, c.height = seated, 401 })
	f.step()
	if len(f.tx.commits) != 1 || f.tx.commits[0].ExpiryHeight != 600 {
		t.Fatalf("commits %+v, want one until the verify deadline", f.tx.commits)
	}
	f.openReveals()
	f.chain.set(func(c *fakeChain) { c.height = 450 })
	f.step()
	if len(f.tx.results) != 1 || len(f.tx.refs) != 0 || len(f.tx.reports) != 0 {
		t.Fatalf("results %d, reference verdicts %d, reports %d", len(f.tx.results), len(f.tx.refs), len(f.tx.reports))
	}
	f.chain.set(func(c *fakeChain) { c.view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS })
	f.step()
	if f.record().Stage != StageClosed {
		t.Fatal("concluded audit not closed")
	}
}

// The fourth seat: a substitute woken after the three, with a deadline of its own.
func TestFourthSeatOfAnIndependentPanel(t *testing.T) {
	f := newFixture(t)
	f.chain.view.Panel.PrimaryVerifiers = []string{addr(t, 1), addr(t, 2), addr(t, 3)}
	f.chain.view.Panel.SeatOccupants = []string{addr(t, 1), addr(t, 2), addr(t, 3), f.me}
	f.chain.view.Panel.BackupIndependentVerifiers = []string{f.me}
	f.chain.view.Panel.BackupCommitDeadlineHeight = 280
	f.chain.height = 210 // past the deadline of the first three
	if err := f.engine.ObserveEvent(context.Background(), chainclient.KeeperEvent{RawType: EventV1PanelBackupActivated, TaskID: f.taskHex,
		Verifier: f.me, Height: 205, Attributes: map[string]string{"commit_deadline_height": "280"}}); err != nil {
		t.Fatal(err)
	}
	f.step()
	if len(f.tx.commits) != 1 {
		t.Fatalf("%d commits, want the fourth seat's", len(f.tx.commits))
	}
	f.openReveals()
	f.chain.set(func(c *fakeChain) { c.height = 260 })
	f.step()
	if len(f.tx.results) != 1 {
		t.Fatal("the fourth seat did not reveal")
	}
}

// Evidence this node finds invalid is its seat's answer: reported once, nothing
// left for a reference group, and the record stays until the task is concluded.
func TestInvalidEvidenceIsTheSeatsAnswer(t *testing.T) {
	f := newFixture(t)
	f.compute.err = ErrWorkerEvidenceInvalid
	f.track()
	for range 3 {
		f.step()
		f.chain.set(func(c *fakeChain) { c.height++ })
	}
	if len(f.tx.reports) != 1 || f.tx.reports[0] != ReasonWorkerEvidenceInvalid || len(f.tx.refs) != 0 || len(f.tx.commits) != 0 {
		t.Fatalf("reports %v, reference verdicts %d, commits %d", f.tx.reports, len(f.tx.refs), len(f.tx.commits))
	}
	f.chain.set(func(c *fakeChain) { c.view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT })
	f.step()
	if f.record().Stage != StageClosed {
		t.Fatal("concluded audit not closed")
	}
}
