package dispatchwire

import (
	"bufio"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type vecMember struct {
	Slot        uint32 `json:"slot"`
	SlotVersion uint64 `json:"slot_version"`
	Operator    string `json:"operator"`
	Weight      uint64 `json:"weight"`
}

// drawVector is one record judged by the chain's own code: Wrong holds its
// verdict on each round. Kind says how the record was made.
type drawVector struct {
	VRF                    []byte      `json:"vrf"`
	Pool                   []vecMember `json:"pool"`
	Stakeless              bool        `json:"stakeless"`
	Unbonded               []uint32    `json:"unbonded"`
	Sequence, Earliest     uint64
	FullWalk               uint64 // dispatch.full_walk_height
	LastWinner             string
	SnapAnchor, SnapHeight uint64
	SnapRun                uint32
	Applied                bool
	Anchor                 uint64
	Run                    uint32
	Winner                 string
	Rounds                 []struct {
		Pass     uint32
		Attempts []struct {
			Rank   uint32
			Member vecMember
		}
		Roster []vecMember
	}
	Wrong []bool
	Kind  string
}

func vecRoster(ms []vecMember) []dispatch.RosterMember {
	out := make([]dispatch.RosterMember, len(ms))
	for i, m := range ms {
		out[i] = dispatch.RosterMember{Slot: m.Slot, SlotVersion: m.SlotVersion, OperatorAddress: m.Operator, CandidateWeight: m.Weight}
	}
	return out
}

func (v drawVector) check(t *testing.T) (*DrawCheck, map[uint32][]dispatch.RosterMember) {
	t.Helper()
	r := &taskv1.DispatchRecordState{VrfOutput: v.VRF, EarliestSubmitHeight: v.Earliest, StickyApplied: v.Applied, StickyAnchorSequence: v.Anchor, StickyRunCount: v.Run,
		StickySnapshot: &taskv1.DispatchStickySnapshotV1{LastRecordWinner: &v.LastWinner, AnchorSequence: v.SnapAnchor, AnchorHeight: v.SnapHeight, RunCount: v.SnapRun},
		Winner:         &taskv1.CandidateMemberRefV1{OperatorAddress: v.Winner}}
	rosters := map[uint32][]dispatch.RosterMember{}
	for i, rd := range v.Rounds {
		x := &taskv1.DispatchRoundV1{DispatchRound: uint32(i), Pass: rd.Pass}
		for _, a := range rd.Attempts {
			x.Attempts = append(x.Attempts, &taskv1.DispatchAttemptV1{Rank: a.Rank, Member: &taskv1.CandidateMemberRefV1{Slot: a.Member.Slot, SlotVersion: a.Member.SlotVersion, OperatorAddress: a.Member.Operator}})
		}
		r.Rounds, rosters[uint32(i)] = append(r.Rounds, x), vecRoster(rd.Roster)
	}
	pool := DrawPool{Members: vecRoster(v.Pool), Stakeless: v.Stakeless, Unbonded: map[uint32]bool{}}
	for _, s := range v.Unbonded {
		pool.Unbonded[s] = true
	}
	c, err := NewDrawCheck("trueopen-test-1", r, v.Sequence, pool, DrawParams{MaxDrawAttempts: 64, StickyWindowBlocks: 50, StickyMaxOrders: 4, FullWalkHeight: v.FullWalk})
	if err != nil {
		t.Fatal(err)
	}
	return c, rosters
}

// The vectors come from the chain's challenge handler. The node must name the
// first round the chain would uphold a challenge on, and nothing else.
// DRAW_VECTORS names a larger file to compare.
func TestDrawCheckAgreesWithTheChain(t *testing.T) {
	path := "testdata/draw_vectors.jsonl"
	if p := os.Getenv("DRAW_VECTORS"); p != "" {
		path = p
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in := bufio.NewScanner(f)
	in.Buffer(nil, 1<<20)
	var cases, wrongs, broken, gaps int
	walks := map[string]int{}
	for in.Scan() {
		var v drawVector
		if err := json.Unmarshal(in.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		cases++
		c, rosters := v.check(t)
		first := slices.Index(v.Wrong, true)
		round, why, wrong := c.Wrong(rosters)
		if wrong {
			wrongs++
		}
		if len(v.Rounds) > 1 && !v.Stakeless {
			walks[fmt.Sprintf("full walk %t, wrong %t", v.FullWalk != 0 && v.Earliest >= v.FullWalk, wrong)]++
		}
		if wrong != (first >= 0) || (wrong && int(round) != first) {
			t.Fatalf("case %d (%s): node says wrong=%v round %d (%s), chain says %v", cases, v.Kind, wrong, round, why, v.Wrong)
		}
		suspects := c.Suspects()
		for _, s := range suspects {
			if s.Broken {
				broken++
				if !v.Wrong[s.Round] {
					t.Fatalf("case %d (%s): round %d is broken by the chain's state, the chain says %v", cases, v.Kind, s.Round, v.Wrong)
				}
			} else {
				gaps++
			}
		}
		// Only a roster that is not the pool's escapes the chain's own state:
		// the asked members still stand where the draw put them.
		if len(suspects) == 0 && wrong && v.Kind != "roster-add" && v.Kind != "roster-drop" && v.Kind != "roster-weight" {
			t.Fatalf("case %d (%s): follows the draw by the chain's state, but round %d is wrong: %s", cases, v.Kind, round, why)
		}
		// With one roster missing, a finding still is one of the chain's, and
		// it is found whenever its own roster and that of round 0 are there.
		for missing := range v.Wrong {
			part := maps.Clone(rosters)
			delete(part, uint32(missing))
			round, why, wrong := c.Wrong(part)
			if wrong && !v.Wrong[round] {
				t.Fatalf("case %d (%s) without roster %d: node says round %d (%s), chain says %v", cases, v.Kind, missing, round, why, v.Wrong)
			}
			due := false
			for n, w := range v.Wrong {
				due = due || w && n != missing && missing != 0
			}
			if wrong != due && !(wrong && missing != 0) {
				t.Fatalf("case %d (%s) without roster %d: wrong=%v, chain says %v", cases, v.Kind, missing, wrong, v.Wrong)
			}
		}
	}
	if err := in.Err(); err != nil || cases == 0 || wrongs == 0 || wrongs == cases {
		t.Fatalf("%d cases, %d wrong: %v", cases, wrongs, err)
	}
	if len(walks) != 4 {
		t.Fatalf("orders of several rounds: %v", walks)
	}
	t.Logf("%d cases, %d wrong; suspect rounds: %d broken, %d with a gap", cases, wrongs, broken, gaps)
}
