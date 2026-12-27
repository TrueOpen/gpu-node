package daemon

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type drawChain struct {
	*omChain
	pool      dispatchwire.DrawPool
	poolErr   error
	poolReads int
	paramsErr error
}

func (c *drawChain) TaskDrawParams(context.Context, []byte) (chainclient.TaskDrawParamsSnapshot, error) {
	return chainclient.TaskDrawParamsSnapshot{ChallengeWindowBlocks: 30, Draw: dispatchwire.DrawParams{MaxDrawAttempts: 64, StickyWindowBlocks: 50, StickyMaxOrders: 4}}, c.paramsErr
}

func (c *drawChain) DispatchPool(context.Context, []byte, uint64, []byte, uint32) (dispatchwire.DrawPool, error) {
	c.poolReads++
	return c.pool, c.poolErr
}

type drawFixture struct {
	*omFixture
	draw  *drawChain
	w     *DrawWatcher
	order []dispatch.RosterMember // the plain draw
}

// newDraw: omTask, sequence 7, recorded at 200 (window 30), from a pool of four
// operators. The record asks the members at ranks, all in one round, with a
// roster of the whole pool less absent.
func newDraw(t *testing.T, ranks []uint32, absent ...uint32) *drawFixture {
	t.Helper()
	om := newOmission(t, omLeaf(2, 250, "m"))
	d := &drawChain{omChain: om.chain}
	for i, op := range []string{omLow, omHigh, hrCortex, hrBuilderB} {
		d.pool.Members = append(d.pool.Members, dispatch.RosterMember{Slot: uint32(i + 1), SlotVersion: 1, OperatorAddress: op, CandidateWeight: uint64(100 * (i + 1))})
	}
	vrf := bytes.Repeat([]byte{0x5a}, 32)
	var weighted []dispatch.WeightedMember
	for _, m := range d.pool.Members {
		weighted = append(weighted, dispatch.WeightedMember{Slot: m.Slot, Weight: m.CandidateWeight})
	}
	slots, err := dispatch.DrawOrder(dpChainID, [32]byte(vrf), weighted, 64)
	if err != nil {
		t.Fatal(err)
	}
	x := &drawFixture{omFixture: om, draw: d}
	for _, s := range slots {
		x.order = append(x.order, d.pool.Members[s-1])
	}
	om.roster = &taskv1.DispatchRosterV1{TaskId: omTask[:], ReferenceHeight: 100, CandidatePoolSnapshotId: omSnapshot}
	for _, m := range d.pool.Members {
		gone := false
		for _, r := range absent {
			gone = gone || x.order[r].Slot == m.Slot
		}
		if !gone {
			om.roster.Members = append(om.roster.Members, &taskv1.DispatchRosterMemberV1{Slot: m.Slot, SlotVersion: m.SlotVersion, OperatorAddress: m.OperatorAddress, CandidateWeight: m.CandidateWeight})
		}
	}
	rh, err := dispatchwire.RosterHash(dpChainID, om.roster)
	if err != nil {
		t.Fatal(err)
	}
	round := &taskv1.DispatchRoundV1{RosterHash: rh[:], HandraiseRootDigest: om.chain.record.Rounds[0].HandraiseRootDigest}
	for _, r := range ranks {
		m := x.order[r]
		round.Attempts = append(round.Attempts, &taskv1.DispatchAttemptV1{Rank: r, Member: &taskv1.CandidateMemberRefV1{Slot: m.Slot, SlotVersion: m.SlotVersion, OperatorAddress: m.OperatorAddress}})
	}
	last := round.Attempts[len(round.Attempts)-1].Member
	om.chain.record.Winner = last.OperatorAddress
	om.chain.record.Rounds[0].RosterHash = rh[:]
	om.chain.record.Record = &taskv1.DispatchRecordState{TaskId: omTask[:], CandidatePoolSnapshotId: omSnapshot, VrfOutput: vrf, VrfEpoch: 3, EarliestSubmitHeight: 190,
		Rounds: []*taskv1.DispatchRoundV1{round}, StickySnapshot: &taskv1.DispatchStickySnapshotV1{}, StickyAnchorSequence: 7, StickyRunCount: 1, Winner: last}
	om.rosters.resp[hrBuilderA] = &nexusv1.GetDispatchRosterResponse{DispatchRecordHash: omRecordHash[:],
		Rounds: []*nexusv1.DispatchRosterRoundV1{{Roster: om.roster, HandraiseRoot: om.bound}}}
	x.w = x.watcher()
	return x
}

func (x *drawFixture) watcher() *DrawWatcher {
	x.t.Helper()
	w, err := NewDrawWatcher(DrawConfig{ChainID: dpChainID, Operator: hrCortex, Builders: []string{hrBuilderA}, Chain: x.draw, Rosters: x.rosters,
		Sign: hrSigner(hrCortexKey), Store: x.st, Submitter: func() (txclient.Client, string) { return x.tx, omService }, RosterGraceBlocks: 4, ChallengeMarginBlocks: 3})
	if err != nil {
		x.t.Fatal(err)
	}
	return w
}

func (x *drawFixture) see() {
	x.t.Helper()
	if err := x.w.ObserveDispatchRecorded(context.Background(), x.fact()); err != nil {
		x.t.Fatal(err)
	}
}

// sweeps checks every height from..to and returns the first error.
func (x *drawFixture) sweeps(from, to uint64) (first error) {
	for h := from; h <= to; h++ {
		x.setHeight(h)
		if err := x.w.Sweep(context.Background()); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (x *drawFixture) open() bool {
	x.t.Helper()
	_, err := layout.GetDrawCase(context.Background(), x.st, omTask)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		x.t.Fatal(err)
	}
	return err == nil
}

func (x *drawFixture) wantQuiet(why string) {
	x.t.Helper()
	if n := len(x.tx.requests()); n != 0 {
		x.t.Fatalf("%s: %d transactions sent", why, n)
	}
}

func TestDrawFollowedIsNeverChallenged(t *testing.T) {
	for name, x := range map[string]*drawFixture{
		"first in the draw":          newDraw(t, []uint32{0}),
		"refused, then the next":     newDraw(t, []uint32{0, 1}),
		"an absent member is passed": newDraw(t, []uint32{1}, 0),
	} {
		t.Run(name, func(t *testing.T) {
			x.see()
			if err := x.sweeps(201, 210); err != nil {
				t.Fatal(err)
			}
			x.wantQuiet(name)
			if x.open() {
				t.Fatal("a judged order keeps no row")
			}
		})
	}
	x := newDraw(t, []uint32{0})
	x.see()
	_ = x.sweeps(201, 210)
	if len(x.rosters.askedBuilders()) != 0 {
		t.Fatal("no roster is needed when no rank was passed over")
	}
}

// The gateway must say why the last winner was not first only when it claims
// stickiness; without the claim the plain draw decides.
func TestUnclaimedStickinessIsNoFault(t *testing.T) {
	x := newDraw(t, []uint32{0})
	winner := x.order[2].OperatorAddress
	x.chain.record.Record.StickySnapshot = &taskv1.DispatchStickySnapshotV1{LastRecordWinner: &winner, AnchorSequence: 6, AnchorHeight: 185, RunCount: 1}
	x.see()
	if err := x.sweeps(201, 210); err != nil {
		t.Fatal(err)
	}
	x.wantQuiet("unclaimed stickiness")
	// Claimed without being due: the last winner is another Worker.
	y := newDraw(t, []uint32{0})
	y.chain.record.Record.StickySnapshot, y.chain.record.Record.StickyApplied = x.chain.record.Record.StickySnapshot, true
	y.landDraw()
	y.see()
	_ = y.sweeps(201, 210)
	if len(y.tx.requests()) != 1 {
		t.Fatal("a claim the session does not allow is challenged")
	}
}

func (x *drawFixture) landDraw() {
	x.tx.setLand(func(r txclient.Request) {
		x.putChallenge([32]byte(r.MaterialDigest), chainclient.DispatchChallengeSnapshot{Kind: sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_DRAW, Status: omUpheld, ResolvedHeight: 205})
	})
}

func TestWrongDrawIsChallengedOnce(t *testing.T) {
	passed := newDraw(t, []uint32{2}) // ranks 0 and 1 were waiting
	moved := newDraw(t, []uint32{0})  // the Worker of rank 3 written at rank 0
	m := moved.order[3]
	*moved.chain.record.Record.Rounds[0].Attempts[0].Member = taskv1.CandidateMemberRefV1{Slot: m.Slot, SlotVersion: m.SlotVersion, OperatorAddress: m.OperatorAddress}
	for name, x := range map[string]*drawFixture{"passed over": passed, "another Worker": moved} {
		t.Run(name, func(t *testing.T) {
			x.landDraw()
			x.see()
			if err := x.sweeps(201, 215); err != nil {
				t.Fatal(err)
			}
			reqs := x.tx.requests()
			if len(reqs) != 1 || reqs[0].Kind != txclient.MsgChallengeDispatchDraw || reqs[0].DeadlineHeight != 230 {
				t.Fatalf("requests = %+v", reqs)
			}
			var msg taskv1.MsgChallengeDispatchDraw
			if err := protojson.Unmarshal(reqs[0].Payload, &msg); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(msg.TaskId, omTask[:]) || msg.DispatchRound != 0 || msg.ChallengerAddress != omService || len(msg.GetRoster().GetMembers()) != 4 || msg.FirstRoundRoster != nil {
				t.Fatalf("message = %+v", &msg)
			}
			if x.open() {
				t.Fatal("an upheld challenge closes the row")
			}
			// A redelivered event repeats the check; the chain already holds the challenge.
			x.see()
			if err := x.sweeps(215, 222); err != nil {
				t.Fatal(err)
			}
			if len(x.tx.requests()) != 1 {
				t.Fatal("the same challenge was sent twice")
			}
		})
	}
}

func TestNoDrawChallengeOnDoubt(t *testing.T) {
	down := errors.New("rpc down")
	for name, broken := range map[string]func(*drawFixture){
		"pool unreadable":   func(x *drawFixture) { x.draw.poolErr = down },
		"params unreadable": func(x *drawFixture) { x.draw.paramsErr = down },
		"record unreadable": func(x *drawFixture) { x.chain.recordErr = down },
		"no roster":         func(x *drawFixture) { x.setRoster(hrBuilderA, nil) },
		"no sticky state":   func(x *drawFixture) { x.chain.record.Record.StickySnapshot = nil },
	} {
		t.Run(name, func(t *testing.T) {
			x := newDraw(t, []uint32{2})
			broken(x)
			x.see()
			_ = x.sweeps(201, 226)
			x.wantQuiet(name)
		})
	}
	t.Run("another record", func(t *testing.T) {
		x := newDraw(t, []uint32{2})
		x.chain.record.RecordHash = bytes.Repeat([]byte{9}, 32)
		x.see()
		_ = x.sweeps(201, 226)
		x.wantQuiet("another record")
	})
	t.Run("late", func(t *testing.T) {
		x := newDraw(t, []uint32{2})
		x.see()
		if err := x.sweeps(227, 229); err != nil {
			t.Fatal(err)
		}
		x.wantQuiet("window closing")
		if x.open() {
			t.Fatal("the row ends with the window")
		}
	})
	t.Run("another Builder", func(t *testing.T) {
		x := newDraw(t, []uint32{2})
		f := x.fact()
		f.Builder = hrBuilderB
		if err := x.w.ObserveDispatchRecorded(context.Background(), f); err != nil || x.open() {
			t.Fatalf("only configured Builders are checked: %v", err)
		}
	})
}

// A refusal of the evidence means the chain judges draws by other rules.
func TestARefusedDrawChallengeStopsTheWatcher(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.tx.setReject("DISPATCH_REJECT_CODE_V1_CHALLENGE_PROOF_INVALID: committed draw follows the frozen pool order")
	x.see()
	if err := x.sweeps(201, 210); err != nil {
		t.Fatal(err)
	}
	x.see()
	_ = x.sweeps(210, 220)
	if len(x.tx.requests()) != 1 || x.open() {
		t.Fatalf("%d challenges after a refusal", len(x.tx.requests()))
	}
	// Any other refusal is retried.
	y := newDraw(t, []uint32{2})
	y.tx.setReject("insufficient fee")
	y.see()
	_ = y.sweeps(201, 215)
	if n := len(y.tx.requests()); n < 2 || !y.open() {
		t.Fatalf("%d attempts", n)
	}
}

func TestAnotherUpheldDrawChallengeEndsTheCheck(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.see()
	id := [32]byte{1}
	x.putChallenge(id, chainclient.DispatchChallengeSnapshot{Challenger: omHigh, Status: omUpheld})
	if err := x.w.ObserveDispatchEvent(context.Background(), DispatchEventFact{Type: chainclient.KeeperEventDispatchChallengeResolved, TaskID: omTask,
		ChallengeID: id, Kind: sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_DRAW}); err != nil {
		t.Fatal(err)
	}
	if x.open() {
		t.Fatal("one upheld challenge is enough")
	}
	y := newDraw(t, []uint32{2})
	y.tx.setReject("DISPATCH_REJECT_CODE_V1_CHALLENGE_DUPLICATE: objective dispatch scope already upheld")
	y.see()
	_ = y.sweeps(201, 215)
	if len(y.tx.requests()) != 1 || y.open() || y.w.stopped.Load() {
		t.Fatal("a duplicate ends this check and nothing else")
	}
}

// Without a roster only a record that is wrong by the chain's own state is
// reported, once, and the challenge follows when the roster turns up.
func TestWithheldRosterIsReportedOnlyWhenTheRecordIsBroken(t *testing.T) {
	x := newDraw(t, []uint32{0})
	x.chain.record.Record.StickyRunCount = 2
	resp := x.rosters.resp[hrBuilderA]
	x.setRoster(hrBuilderA, nil)
	x.see()
	if err := x.sweeps(201, 220); err != nil {
		t.Fatal(err)
	}
	reqs := x.tx.requests()
	if len(reqs) != 1 || reqs[0].Kind != txclient.MsgReportDispatchRosterUnavailable {
		t.Fatalf("requests = %+v", reqs)
	}
	x.setRoster(hrBuilderA, resp)
	x.landDraw()
	if err := x.sweeps(221, 226); err != nil {
		t.Fatal(err)
	}
	if reqs = x.tx.requests(); len(reqs) != 2 || reqs[1].Kind != txclient.MsgChallengeDispatchDraw {
		t.Fatalf("requests = %+v", reqs)
	}
}

// A restart keeps the queued checks, and one snapshot's pool is read once.
func TestDrawChecksSurviveARestart(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.landDraw()
	x.see()
	x.w = x.watcher()
	if err := x.sweeps(201, 215); err != nil {
		t.Fatal(err)
	}
	if len(x.tx.requests()) != 1 {
		t.Fatal("the check was lost")
	}
	x.see()
	_ = x.sweeps(215, 220)
	if x.draw.poolReads != 1 {
		t.Fatalf("the pool was read %d times", x.draw.poolReads)
	}
}
