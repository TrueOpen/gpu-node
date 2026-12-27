package chainclient

import (
	"bytes"
	"context"
	"fmt"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// TaskDrawParamsSnapshot is what a draw challenge needs of the parameters: the
// draw's inputs and the challenge window.
type TaskDrawParamsSnapshot struct {
	Draw                  dispatchwire.DrawParams
	ChallengeWindowBlocks uint64
}

// TaskDrawParams reads QueryTaskFrozenParams, and the full walk height from the
// current parameters, where the chain takes it from. No other current parameter
// is used in place of a frozen one.
func (c *KeeperABCIClient) TaskDrawParams(ctx context.Context, taskID []byte) (TaskDrawParamsSnapshot, error) {
	if len(taskID) != 32 {
		return TaskDrawParamsSnapshot{}, fmt.Errorf("task_id is %d bytes, want 32", len(taskID))
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return TaskDrawParamsSnapshot{}, err
	}
	var r taskv1.QueryTaskFrozenParamsResponse
	if err := c.query(ctx, taskQuery+"TaskFrozenParams", height, &taskv1.QueryTaskFrozenParamsRequest{TaskId: taskID}, &r); err != nil {
		return TaskDrawParamsSnapshot{}, err
	}
	d, w := r.GetParams().GetDispatch(), r.GetParams().GetWeights()
	if d.GetDispatchChallengeWindowBlocks() == 0 || w.GetMaxWeightedDrawAttemptsPerSelection() == 0 {
		return TaskDrawParamsSnapshot{}, fmt.Errorf("Keeper frozen params of task %x carry no dispatch draw", taskID)
	}
	current, err := c.DispatchParamsAt(ctx, height)
	if err != nil {
		return TaskDrawParamsSnapshot{}, err
	}
	return TaskDrawParamsSnapshot{ChallengeWindowBlocks: d.GetDispatchChallengeWindowBlocks(), Draw: dispatchwire.DrawParams{
		MaxDrawAttempts: w.GetMaxWeightedDrawAttemptsPerSelection(), StickyWindowBlocks: d.GetStickyWindowBlocks(), StickyMaxOrders: d.GetStickyMaxOrders(),
		FullWalkHeight: current.FullWalkHeight}}, nil
}

// DispatchPool reads the frozen pool of (modelID, profileVersion) in candidate
// pool snapshot snapshotID, which must be of epoch: every member with a frozen
// weight above zero, in slot order. The pool is complete or an error: the
// members listed must be as many as the snapshot's active_count, and both views
// of a member must agree.
func (c *KeeperABCIClient) DispatchPool(ctx context.Context, snapshotID []byte, epoch uint64, modelID []byte, profileVersion uint32) (dispatchwire.DrawPool, error) {
	fail := func(format string, args ...any) (dispatchwire.DrawPool, error) {
		return dispatchwire.DrawPool{}, fmt.Errorf("dispatch pool of snapshot %x: %w", snapshotID, fmt.Errorf(format, args...))
	}
	if len(snapshotID) != 32 || len(modelID) != 32 || profileVersion == 0 {
		return fail("snapshot id, model id and profile version are required")
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return dispatchwire.DrawPool{}, err
	}
	var head hubv1.QueryCandidatePoolSnapshotResponse
	if err := c.query(ctx, hubQuery+"CandidatePoolSnapshot", height, &hubv1.QueryCandidatePoolSnapshotRequest{SnapshotId: snapshotID}, &head); err != nil {
		return dispatchwire.DrawPool{}, err
	}
	s := head.GetSnapshot()
	if !bytes.Equal(s.GetSnapshotId(), snapshotID) || s.GetEpoch() != epoch || s.GetPublishedHeight() == 0 ||
		s.GetStatus() == hubv1.CandidatePoolSnapshotStatus_CANDIDATE_POOL_SNAPSHOT_STATUS_PRUNED {
		return fail("not the published snapshot of epoch %d", epoch)
	}
	var listed []*hubv1.CandidatePoolMemberViewV1
	seen := map[string]bool{}
	for token := []byte(nil); ; {
		var r hubv1.QueryCandidatePoolMembersResponse
		req := &hubv1.QueryCandidatePoolMembersRequest{SnapshotId: snapshotID, Page: &sharedv1.QueryPageRequestV1{PageToken: token, Limit: 256}}
		if err := c.query(ctx, hubQuery+"CandidatePoolMembers", height, req, &r); err != nil {
			return dispatchwire.DrawPool{}, err
		}
		listed = append(listed, r.GetMembers()...)
		next := r.GetPage().GetNextPageToken()
		if len(next) == 0 {
			break
		}
		if seen[string(next)] {
			return fail("the Keeper repeated a page token")
		}
		seen[string(next)] = true
		token = bytes.Clone(next)
	}
	if uint64(len(listed)) != uint64(s.GetActiveCount()) {
		return fail("%d members listed, active_count is %d", len(listed), s.GetActiveCount())
	}
	pool := dispatchwire.DrawPool{Stakeless: s.GetStakelessAdmission(), Unbonded: map[uint32]bool{}}
	for i, m := range listed {
		if i > 0 && listed[i-1].GetCandidateSlot() >= m.GetCandidateSlot() {
			return fail("members are not in ascending slot order")
		}
		var r hubv1.QueryCandidatePoolSnapshotMemberResponse
		req := &hubv1.QueryCandidatePoolSnapshotMemberRequest{SnapshotId: snapshotID, OperatorAddress: m.GetOperatorAddress(), ModelId: modelID, ProfileVersion: &profileVersion}
		if err := c.query(ctx, hubQuery+"CandidatePoolSnapshotMember", height, req, &r); err != nil {
			return dispatchwire.DrawPool{}, err
		}
		v := r.GetMember()
		if !v.GetInPool() || v.GetSlot() != m.GetCandidateSlot() || v.GetSlotVersion() != m.GetSlotVersion() || v.GetSlotVersion() == 0 || v.GetWeightInputs() == nil || v.CandidateWeight == nil {
			return fail("the views of member %s disagree or are incomplete", m.GetOperatorAddress())
		}
		if v.GetCandidateWeight() == 0 {
			continue
		}
		pool.Members = append(pool.Members, dispatch.RosterMember{Slot: v.GetSlot(), SlotVersion: v.GetSlotVersion(), OperatorAddress: m.GetOperatorAddress(), CandidateWeight: v.GetCandidateWeight()})
		if pool.Stakeless && !v.GetWeightInputs().GetStaked() {
			pool.Unbonded[v.GetSlot()] = true
		}
	}
	return pool, nil
}
