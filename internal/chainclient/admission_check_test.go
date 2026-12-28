package chainclient

import (
	"bytes"
	"context"
	"testing"

	"github.com/cosmos/gogoproto/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

func TestAdmissionCheck(t *testing.T) {
	const operator = "trueopen1op"
	model := bytes.Repeat([]byte{0xab}, 32)
	const (
		passed = hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PASSED
		failed = hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_FAILED
	)
	state := func(s hubv1.AdmissionCheckStatus, updated, retry uint64) *hubv1.AdmissionCheckState {
		return &hubv1.AdmissionCheckState{OperatorAddress: operator, ModelId: model, Status: s, UpdatedHeight: updated, RetryHeight: retry}
	}
	// The committed height is 900 and an epoch has 100 blocks.
	for name, tc := range map[string]struct {
		unserved       bool
		code           uint32
		params, rule   uint32
		check          *hubv1.AdmissionCheckState
		fails          bool
		inForce, retry bool
	}{
		"off":                              {},
		"a chain without it":               {unserved: true},
		"a chain that refuses the query":   {unserved: true, code: 12},
		"asked for but not served":         {unserved: true, params: 1, fails: true},
		"the query fails":                  {code: 1, fails: true},
		"the two rules differ":             {params: 1, fails: true},
		"not asked for":                    {params: 1, rule: 1},
		"passed in this epoch":             {params: 1, rule: 1, check: state(passed, 900, 0)},
		"passed in an earlier epoch":       {params: 1, rule: 1, check: state(passed, 899, 0), inForce: true},
		"failed, before the retry height":  {params: 1, rule: 1, check: state(failed, 800, 901)},
		"failed, from the retry height on": {params: 1, rule: 1, check: state(failed, 800, 900), retry: true},
		"the check of another operator":    {params: 1, rule: 1, check: &hubv1.AdmissionCheckState{OperatorAddress: "x", ModelId: model}, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			server := newABCITestServer(t, func(path, _ string, _ []byte) (proto.Message, uint32, string) {
				if path == hubQuery+"Params" {
					return &hubv1.QueryHubParamsResponse{Params: &hubv1.HubParamsV2{Epoch: &hubv1.EpochParamsV1{EpochLengthBlocks: 100},
						NoBond: &hubv1.NoBondParamsV1{AdmissionCheckRule: tc.params}}}, 0, ""
				}
				if tc.unserved && tc.code != 0 {
					return nil, tc.code, "rpc error: code = Unimplemented desc = the admission check is not enabled in this version"
				}
				if tc.unserved {
					return nil, 6, "unknown query path"
				}
				if tc.code != 0 {
					return nil, tc.code, "internal"
				}
				return &hubv1.QueryAdmissionCheckResponse{Rule: tc.rule, Check: tc.check}, 0, ""
			})
			defer server.Close()
			view, err := NewKeeperABCIClient(server.URL).AdmissionCheck(context.Background(), operator, model)
			if (err != nil) != tc.fails {
				t.Fatalf("error %v, want one: %v", err, tc.fails)
			}
			if err == nil && (view.Rule != tc.rule || view.InForce != tc.inForce || view.Retry != tc.retry || (view.State == nil) != (tc.check == nil)) {
				t.Fatalf("%+v", view)
			}
		})
	}
}

func TestAwaitedAdmission(t *testing.T) {
	const operator = "trueopen1op"
	model, snap := bytes.Repeat([]byte{0xab}, 32), bytes.Repeat([]byte{7}, 32)
	member := func(capable bool) *hubv1.CandidatePoolSnapshotMemberViewV1 {
		return &hubv1.CandidatePoolSnapshotMemberViewV1{InPool: true, WeightInputs: &hubv1.CandidateWeightInputsV1{Profiles: []*hubv1.CandidateProfileWeightInputV1{
			{ModelId: model, ProfileVersion: 1, InferenceCapable: !capable}, {ModelId: model, ProfileVersion: 2, InferenceCapable: capable}}}}
	}
	for name, tc := range map[string]struct {
		rule           uint32
		member         *hubv1.CandidatePoolSnapshotMemberViewV1
		code           uint32
		awaited, fails bool
	}{
		"no rule":         {member: member(false)},
		"kept out":        {rule: 1, member: member(false), awaited: true},
		"admitted":        {rule: 1, member: member(true)},
		"not in the pool": {rule: 1, member: &hubv1.CandidatePoolSnapshotMemberViewV1{}},
		"query fails":     {rule: 1, code: 1, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			server := newABCITestServer(t, func(path, _ string, _ []byte) (proto.Message, uint32, string) {
				if path == hubQuery+"Params" {
					return &hubv1.QueryHubParamsResponse{Params: &hubv1.HubParamsV2{NoBond: &hubv1.NoBondParamsV1{AdmissionCheckRule: tc.rule}}}, 0, ""
				}
				if tc.rule == 0 {
					t.Error("the pool is read although there is no rule")
				}
				if tc.code != 0 {
					return nil, tc.code, "internal"
				}
				return &hubv1.QueryCandidatePoolSnapshotMemberResponse{Member: tc.member}, 0, ""
			})
			defer server.Close()
			awaited, err := NewKeeperABCIClient(server.URL).AwaitedAdmission(context.Background(), snap, operator, model, 2)
			if awaited != tc.awaited || (err != nil) != tc.fails {
				t.Fatalf("%v, %v", awaited, err)
			}
		})
	}
}
