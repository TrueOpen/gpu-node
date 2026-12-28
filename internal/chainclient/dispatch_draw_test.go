package chainclient

import (
	"bytes"
	"context"
	"testing"

	"github.com/cosmos/gogoproto/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type poolFake struct {
	head    *hubv1.CandidatePoolSnapshotViewV1
	members []*hubv1.CandidatePoolMemberViewV1
	views   map[string]*hubv1.CandidatePoolSnapshotMemberViewV1
}

func newPoolFake(snap []byte) *poolFake {
	published := uint64(90)
	f := &poolFake{head: &hubv1.CandidatePoolSnapshotViewV1{SnapshotId: snap, Epoch: 3, ActiveCount: 3, PublishedHeight: &published, StakelessAdmission: true}, views: map[string]*hubv1.CandidatePoolSnapshotMemberViewV1{}}
	for i, weight := range []uint64{5, 0, 7} {
		op := string(rune('a' + i))
		f.members = append(f.members, &hubv1.CandidatePoolMemberViewV1{CandidateSlot: uint32(2 * i), SlotVersion: 1, OperatorAddress: op})
		f.views[op] = &hubv1.CandidatePoolSnapshotMemberViewV1{InPool: true, Slot: uint32(2 * i), SlotVersion: 1, CandidateWeight: &weight,
			WeightInputs: &hubv1.CandidateWeightInputsV1{Staked: i == 0}}
	}
	return f
}

func (f *poolFake) client(t *testing.T, model []byte) *KeeperABCIClient {
	server := newABCITestServer(t, func(path, height string, data []byte) (proto.Message, uint32, string) {
		if height != "900" {
			t.Errorf("%s at %s", path, height)
		}
		switch path {
		case hubQuery + "CandidatePoolSnapshot":
			return &hubv1.QueryCandidatePoolSnapshotResponse{Snapshot: f.head}, 0, ""
		case hubQuery + "CandidatePoolMembers":
			var req hubv1.QueryCandidatePoolMembersRequest
			_ = unmarshalTestProto(data, &req)
			if len(req.GetPage().GetPageToken()) == 0 {
				return &hubv1.QueryCandidatePoolMembersResponse{Members: f.members[:1], Page: &sharedv1.QueryPageResponseV1{NextPageToken: []byte("p2")}}, 0, ""
			}
			return &hubv1.QueryCandidatePoolMembersResponse{Members: f.members[1:], Page: &sharedv1.QueryPageResponseV1{}}, 0, ""
		case hubQuery + "CandidatePoolSnapshotMember":
			var req hubv1.QueryCandidatePoolSnapshotMemberRequest
			_ = unmarshalTestProto(data, &req)
			if !bytes.Equal(req.GetModelId(), model) || req.GetProfileVersion() != 2 {
				t.Errorf("member read without its profile: %v", &req)
			}
			return &hubv1.QueryCandidatePoolSnapshotMemberResponse{Member: f.views[req.GetOperatorAddress()]}, 0, ""
		}
		t.Errorf("unexpected query %s", path)
		return nil, 1, "unexpected"
	})
	t.Cleanup(server.Close)
	return NewKeeperABCIClient(server.URL)
}

func TestDispatchPoolIsTheFrozenPoolOrAnError(t *testing.T) {
	snap, model := bytes.Repeat([]byte{0x66}, 32), bytes.Repeat([]byte{0xab}, 32)
	pool, err := newPoolFake(snap).client(t, model).DispatchPool(context.Background(), snap, 3, model, 2)
	if err != nil || !pool.Stakeless || len(pool.Members) != 2 || pool.Members[0].CandidateWeight != 5 || pool.Members[1].Slot != 4 || pool.Unbonded[0] || !pool.Unbonded[4] {
		t.Fatalf("pool = %+v, %v", pool, err)
	}
	for name, broken := range map[string]func(*poolFake){
		"another epoch": func(f *poolFake) { f.head.Epoch = 4 },
		"not published": func(f *poolFake) { f.head.PublishedHeight = nil },
		"pruned": func(f *poolFake) {
			f.head.Status = hubv1.CandidatePoolSnapshotStatus_CANDIDATE_POOL_SNAPSHOT_STATUS_PRUNED
		},
		"a member is absent": func(f *poolFake) { f.head.ActiveCount = 4 },
		"no weight":          func(f *poolFake) { f.views["b"].CandidateWeight = nil },
		"no weight inputs":   func(f *poolFake) { f.views["b"].WeightInputs = nil },
		"another slot":       func(f *poolFake) { f.views["c"].Slot = 5 },
		"left the pool":      func(f *poolFake) { f.views["c"].InPool = false },
		"slots out of order": func(f *poolFake) { f.members[2].CandidateSlot, f.views["c"].Slot = 1, 1 },
	} {
		f := newPoolFake(snap)
		broken(f)
		if _, err := f.client(t, model).DispatchPool(context.Background(), snap, 3, model, 2); err == nil {
			t.Errorf("%s: the pool was taken as complete", name)
		}
	}
}

// Everything is taken from the frozen parameters but the full walk height, which
// is the current one: a task frozen before it was set follows it as well.
func TestTaskDrawParamsAreTheFrozenOnes(t *testing.T) {
	tid := bytes.Repeat([]byte{3}, 32)
	params := &taskv1.TaskParamsV1{Dispatch: &taskv1.DispatchParamsV1{DispatchChallengeWindowBlocks: 30, StickyWindowBlocks: 50, StickyMaxOrders: 4},
		Weights: &taskv1.CandidateWeightParamsV1{MaxWeightedDrawAttemptsPerSelection: 64}}
	current := &taskv1.TaskParamsV1{SchemaVersion: 1, Dispatch: &taskv1.DispatchParamsV1{RecordDeadlineBlocks: 20, DispatchChallengeWindowBlocks: 31, StickyWindowBlocks: 51, StickyMaxOrders: 5, FullWalkHeight: 700}}
	read := func() (TaskDrawParamsSnapshot, error) {
		server := newABCITestServer(t, func(path, height string, _ []byte) (proto.Message, uint32, string) {
			if height != "900" {
				t.Errorf("%s at %s", path, height)
			}
			if path == taskQuery+"Params" {
				if current == nil {
					return nil, 1, "unavailable"
				}
				return &taskv1.QueryTaskParamsResponse{Params: current}, 0, ""
			}
			return &taskv1.QueryTaskFrozenParamsResponse{Params: params, ParamsVersion: 2}, 0, ""
		})
		defer server.Close()
		return NewKeeperABCIClient(server.URL).TaskDrawParams(context.Background(), tid)
	}
	got, err := read()
	if err != nil || got.ChallengeWindowBlocks != 30 || got.Draw.MaxDrawAttempts != 64 || got.Draw.StickyWindowBlocks != 50 || got.Draw.StickyMaxOrders != 4 || got.Draw.FullWalkHeight != 700 {
		t.Fatalf("params = %+v, %v", got, err)
	}
	saved := current
	current = nil
	if _, err := read(); err == nil {
		t.Fatal("the draw is not judged without the current parameters")
	}
	current = saved
	params.Weights = nil
	if _, err := read(); err == nil {
		t.Fatal("params without the draw's bound are refused")
	}
}
