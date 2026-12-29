package daemon

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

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
	window    uint64
	answers   map[[32]byte]*taskv1.DispatchRosterV1 // rosters put on the chain, by challenge
}

func (c *drawChain) DispatchRosterAnswer(_ context.Context, id []byte, height uint64) (*taskv1.DispatchRosterV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.answers[[32]byte(id)]; ok && height == c.challenges[[32]byte(id)].ResolvedHeight {
		return r, nil
	}
	return nil, chainclient.ErrNotFound
}

func (c *drawChain) TaskDrawParams(context.Context, []byte) (chainclient.TaskDrawParamsSnapshot, error) {
	return chainclient.TaskDrawParamsSnapshot{ChallengeWindowBlocks: cmp.Or(c.window, 30), Draw: dispatchwire.DrawParams{MaxDrawAttempts: 64, StickyWindowBlocks: 50, StickyMaxOrders: 4}}, c.paramsErr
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
	clock time.Time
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
	x := &drawFixture{omFixture: om, draw: d, clock: time.Unix(1_800_000_000, 0)}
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
		Sign: hrSigner(hrCortexKey), Store: x.st, Submitter: func() (txclient.Client, string) { return x.tx, omService }, RosterGraceBlocks: 4, ChallengeMarginBlocks: 3, MaxPerDay: 50, Now: func() time.Time { return x.clock }})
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
	_ = y.sweeps(201, 224)
	if len(y.tx.requests()) != 1 {
		t.Fatal("a claim the session does not allow is challenged")
	}
}

// The limits of stickiness were lowered between the draw and the record. A last
// winner that was asked first and did not take the order is no fault, the order in
// which the others were asked still counts.
func TestClaimedStickinessOutlivesLoweredLimits(t *testing.T) {
	for name, next := range map[string]uint32{"follows the claimed order": 0, "passes a member over": 1} {
		t.Run(name, func(t *testing.T) {
			x := newDraw(t, []uint32{2, next})
			r := x.chain.record.Record
			winner := x.order[2].OperatorAddress
			r.StickyApplied, r.StickySnapshot = true, &taskv1.DispatchStickySnapshotV1{LastRecordWinner: &winner, AnchorSequence: 6, AnchorHeight: 100, RunCount: 9}
			r.Rounds[0].Attempts[0].Rank, r.Rounds[0].Attempts[1].Rank = 0, 1+next
			x.landDraw()
			x.see()
			_ = x.sweeps(201, 224)
			if got := len(x.tx.requests()); got != int(next) {
				t.Fatalf("%d challenges sent, want %d", got, next)
			}
		})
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
			if err := x.sweeps(201, 222); err != nil {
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
			if err := x.sweeps(222, 226); err != nil {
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
		"no roster": func(x *drawFixture) { // and this node was not passed over
			x.setRoster(hrBuilderA, nil)
			x.w.cfg.Operator = x.order[3].OperatorAddress
		},
		"no sticky state": func(x *drawFixture) { x.chain.record.Record.StickySnapshot = nil },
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

// A node that did not take the challenge may be behind: its opinion of the evidence stops nothing.
func TestDrawChallengeTurnedAwayByANodeBehindIsSentAgain(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.draw.window = 2000
	x.tx.code, x.tx.first = txclient.CodeInsufficientFee, 1
	x.tx.setReject("insufficient fee: DISPATCH_REJECT_CODE_V1_CHALLENGE_PROOF_INVALID: committed draw follows the frozen pool order")
	x.see()
	_ = x.sweeps(201, 400)
	if len(x.tx.requests()) != 2 {
		t.Fatalf("%d challenges", len(x.tx.requests()))
	}
}

// A refusal of the evidence means the chain judges draws by other rules. The
// stop outlives a restart and ends after a day.
func TestARefusedDrawChallengeStopsTheWatcher(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.tx.setReject("DISPATCH_REJECT_CODE_V1_CHALLENGE_PROOF_INVALID: committed draw follows the frozen pool order")
	x.see()
	if err := x.sweeps(201, 222); err != nil {
		t.Fatal(err)
	}
	if len(x.tx.requests()) != 1 || x.open() {
		t.Fatalf("%d challenges after a refusal", len(x.tx.requests()))
	}
	x.w = x.watcher()
	x.see()
	_ = x.sweeps(220, 224)
	if len(x.tx.requests()) != 1 {
		t.Fatal("a restart lifted the stop")
	}
	x.clock = x.clock.Add(25 * time.Hour)
	_ = layout.UpdateDrawCase(context.Background(), x.st, omTask, func(c *layout.DrawCase) { c.NextCheckHeight = 0 })
	_ = x.sweeps(225, 226)
	if len(x.tx.requests()) != 2 {
		t.Fatal("the stop ends after a day")
	}
}

// Any other refusal is retried a few times only: each may cost its fee.
func TestRefusedDrawChallengesAreBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		paid   bool
		want   int
	}{
		"gas cap":          {"failed to execute message: dispatch challenge gas cap exceeded", true, 1},
		"byte cap":         {"failed to execute message: dispatch challenge exceeds byte cap", true, 1},
		"refused in block": {"out of gas in location: WriteFlat", true, drawMaxPaidRefusal},
		"never in a block": {"insufficient fee", false, drawMaxSent},
	} {
		t.Run(name, func(t *testing.T) {
			x := newDraw(t, []uint32{2})
			x.draw.window = 2000
			x.tx.setReject(tc.reason)
			x.tx.paid = tc.paid
			x.see()
			_ = x.sweeps(201, 1200)
			if n := len(x.tx.requests()); n != tc.want || x.open() {
				t.Fatalf("%d attempts, want %d; still open: %v", n, tc.want, x.open())
			}
		})
	}
}

func TestDrawChallengesHaveADailyLimit(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.draw.window = 2000
	day := x.clock.Unix() / 86400
	if _, err := layout.UpdateDrawLedger(context.Background(), x.st, func(l *layout.DrawLedger) { l.Day, l.Sent = day, 50 }); err != nil {
		t.Fatal(err)
	}
	x.landDraw()
	x.see()
	_ = x.sweeps(201, 500)
	x.wantQuiet("past the daily limit")
	x.clock = x.clock.Add(24 * time.Hour)
	_ = x.sweeps(501, 700)
	if len(x.tx.requests()) != 1 {
		t.Fatal("the next day has its own limit")
	}
}

// Nodes act in one order they all compute: those passed over first, then the
// rest, each well after the one before it.
func TestDrawChallengersTakeTurns(t *testing.T) {
	x := newDraw(t, []uint32{2})
	pool := x.draw.pool
	for i := range 40 {
		pool.Members = append(pool.Members, dispatch.RosterMember{Slot: uint32(100 + i), SlotVersion: 1, OperatorAddress: fmt.Sprintf("op%d", i), CandidateWeight: 1})
	}
	suspects := []dispatchwire.DrawSuspect{{PassedOver: []string{x.order[0].OperatorAddress, x.order[1].OperatorAddress}}}
	at := map[uint64]string{}
	for _, m := range pool.Members {
		w := *x.w
		w.cfg.Operator = m.OperatorAddress
		n := w.turn(layout.DrawCase{TaskID: omTask}, pool, suspects, 7200)
		if at[n] != "" {
			t.Fatalf("%s and %s act at the same height", at[n], m.OperatorAddress)
		}
		at[n] = m.OperatorAddress
	}
	for _, n := range []uint64{0, 10} {
		if !slices.Contains(suspects[0].PassedOver, at[n]) {
			t.Fatalf("%s acts after %d blocks, before a member that was passed over", at[n], n)
		}
	}
	if at[20] == "" || at[50] == "" || at[50+2*38] == "" {
		t.Fatalf("turns = %v", at)
	}
	w := *x.w
	w.cfg.Operator = "outside"
	if n := w.turn(layout.DrawCase{TaskID: omTask}, pool, suspects, 7200); at[n] != "" || n < 100 {
		t.Fatalf("a node outside the pool acts after %d blocks", n)
	}
	if n := w.turn(layout.DrawCase{TaskID: omTask}, pool, suspects, 40); n > 10 {
		t.Fatalf("%d blocks of a window of 40", n)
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
	_ = y.sweeps(201, 222)
	if len(y.tx.requests()) != 1 || y.open() {
		t.Fatal("a duplicate ends this check and nothing else")
	}
}

// twoRounds adds a second round to the fixture: ranks are asked in it, with a
// roster of the whole pool.
func (x *drawFixture) twoRounds(ranks ...uint32) (second *nexusv1.DispatchRosterRoundV1) {
	x.t.Helper()
	first := x.rosters.resp[hrBuilderA].Rounds[0]
	roster := proto.Clone(first.Roster).(*taskv1.DispatchRosterV1)
	roster.ReferenceHeight++ // another roster than that of round 0
	h, err := dispatchwire.RosterHash(dpChainID, roster)
	if err != nil {
		x.t.Fatal(err)
	}
	rec := &x.chain.record
	rec.Rounds = append(rec.Rounds, chainclient.DispatchRoundSnapshot{Round: 1, RosterHash: h[:], HandraiseRootDigest: rec.Rounds[0].HandraiseRootDigest})
	round := &taskv1.DispatchRoundV1{DispatchRound: 1, RosterHash: h[:], HandraiseRootDigest: rec.Rounds[0].HandraiseRootDigest}
	for _, r := range ranks {
		m := x.order[r]
		round.Attempts = append(round.Attempts, &taskv1.DispatchAttemptV1{Rank: r, Member: &taskv1.CandidateMemberRefV1{Slot: m.Slot, SlotVersion: m.SlotVersion, OperatorAddress: m.OperatorAddress}})
	}
	rec.Record.Rounds = append(rec.Record.Rounds, round)
	rec.Record.Winner = round.Attempts[len(ranks)-1].Member
	return &nexusv1.DispatchRosterRoundV1{DispatchRound: 1, Roster: roster, HandraiseRoot: first.HandraiseRoot}
}

func (x *drawFixture) sent() (kinds []txclient.Kind, reports []uint32) {
	x.t.Helper()
	for _, r := range x.tx.requests() {
		kinds = append(kinds, r.Kind)
		if r.Kind == txclient.MsgReportDispatchRosterUnavailable {
			var m taskv1.MsgReportDispatchRosterUnavailable
			if err := protojson.Unmarshal(r.Payload, &m); err != nil {
				x.t.Fatal(err)
			}
			reports = append(reports, m.DispatchRound)
		}
	}
	return kinds, reports
}

// The Builder serves nothing off the chain and answers reports on it, as it is
// obliged to. The check goes on with the rosters it put there.
func TestARosterPutOnTheChainDecidesTheCheck(t *testing.T) {
	x := newDraw(t, []uint32{0})
	x.draw.window = 200
	second := x.twoRounds(3) // ranks 1 and 2 were waiting
	if x.order[1].OperatorAddress != hrCortex && x.order[2].OperatorAddress != hrCortex {
		x.w.cfg.Operator = x.order[1].OperatorAddress // the node that was passed over
	}
	rosters := map[uint32]*taskv1.DispatchRosterV1{0: x.roster, 1: second.Roster}
	x.setRoster(hrBuilderA, nil)
	x.draw.answers = map[[32]byte]*taskv1.DispatchRosterV1{}
	x.tx.setLand(func(r txclient.Request) {
		id := [32]byte(r.MaterialDigest)
		if r.Kind == txclient.MsgChallengeDispatchDraw {
			x.putChallenge(id, chainclient.DispatchChallengeSnapshot{Status: omUpheld})
			return
		}
		var m taskv1.MsgReportDispatchRosterUnavailable
		if err := protojson.Unmarshal(r.Payload, &m); err != nil {
			t.Error(err)
		}
		x.putChallenge(id, chainclient.DispatchChallengeSnapshot{Round: m.DispatchRound, ResolvedHeight: 230,
			Status: taskv1.DispatchChallengeStatusV1_DISPATCH_CHALLENGE_STATUS_V1_DISMISSED})
		x.draw.mu.Lock()
		x.draw.answers[id] = rosters[m.DispatchRound]
		x.draw.mu.Unlock()
	})
	x.see()
	_ = x.sweeps(201, 380)
	kinds, reports := x.sent()
	if !slices.Equal(reports, []uint32{0, 1}) || len(kinds) != 3 || kinds[2] != txclient.MsgChallengeDispatchDraw || x.open() {
		t.Fatalf("sent %v, reports of rounds %v, open %v", kinds, reports, x.open())
	}
	var msg taskv1.MsgChallengeDispatchDraw
	if err := protojson.Unmarshal(x.tx.requests()[2].Payload, &msg); err != nil || msg.DispatchRound != 1 || !proto.Equal(msg.Roster, second.Roster) || !proto.Equal(msg.FirstRoundRoster, x.roster) {
		t.Fatalf("challenge = %v, %v", &msg, err)
	}
}

// Only the round that is missing is reported, and a report another node made
// serves this one.
func TestOneReportForEachMissingRound(t *testing.T) {
	x := newDraw(t, []uint32{0})
	x.draw.window = 200
	x.twoRounds(3)
	bad := x.order[2] // the record names another member at rank 3: wrong by the chain's state
	*x.chain.record.Record.Rounds[1].Attempts[0].Member = taskv1.CandidateMemberRefV1{Slot: bad.Slot, SlotVersion: bad.SlotVersion, OperatorAddress: bad.OperatorAddress}
	other := newDraw(t, []uint32{0}) // same record seen by a node that learns of a report first
	other.chain.record.Record = proto.Clone(x.chain.record.Record).(*taskv1.DispatchRecordState)
	other.chain.record.Rounds, other.draw.window = x.chain.record.Rounds, 200

	x.see()
	_ = x.sweeps(201, 300)
	if _, reports := x.sent(); !slices.Equal(reports, []uint32{1}) {
		t.Fatalf("reports of rounds %v, want 1", reports)
	}

	other.see()
	id := layout.StoredHash{9}
	other.putChallenge(id, chainclient.DispatchChallengeSnapshot{Challenger: omHigh, Round: 1, Status: taskv1.DispatchChallengeStatusV1_DISPATCH_CHALLENGE_STATUS_V1_AWAITING_PROOF})
	if err := other.w.ObserveDispatchEvent(context.Background(), DispatchEventFact{Type: chainclient.KeeperEventDispatchChallengeOpened, TaskID: omTask,
		ChallengeID: id, Kind: sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_ROSTER_UNAVAILABLE}); err != nil {
		t.Fatal(err)
	}
	_ = other.sweeps(201, 300)
	other.wantQuiet("another node reported the round")
}

// A gap alone is reported only by a node it passed over.
func TestAGapIsReportedByThePassedOver(t *testing.T) {
	for _, passed := range []bool{true, false} {
		x := newDraw(t, []uint32{2})
		x.draw.window = 200
		x.setRoster(hrBuilderA, nil)
		x.w.cfg.Operator = x.order[3].OperatorAddress
		if passed {
			x.w.cfg.Operator = x.order[1].OperatorAddress
		}
		x.see()
		_ = x.sweeps(201, 300)
		if _, reports := x.sent(); (len(reports) == 1) != passed || len(reports) > 1 {
			t.Fatalf("passed over %v: reports of rounds %v", passed, reports)
		}
	}
}

// A Builder that lets a roster request hang is not asked again in that sweep.
func TestASlowBuilderIsAskedOnceInASweep(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.setRoster(hrBuilderA, nil)
	x.rosters.onAsk = func() { x.clock = x.clock.Add(drawRosterTimeout) }
	x.see()
	x.setHeight(208)
	c, err := layout.GetDrawCase(context.Background(), x.st, omTask)
	if err != nil {
		t.Fatal(err)
	}
	x.w.slow = map[string]bool{}
	for range 3 {
		if err := x.w.examine(context.Background(), c, 208); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(x.rosters.askedBuilders()); n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// A restart keeps the queued checks, and one snapshot's pool is read once.
func TestDrawChecksSurviveARestart(t *testing.T) {
	x := newDraw(t, []uint32{2})
	x.landDraw()
	x.see()
	x.w = x.watcher()
	if err := x.sweeps(201, 222); err != nil {
		t.Fatal(err)
	}
	if len(x.tx.requests()) != 1 {
		t.Fatal("the check was lost")
	}
	x.see()
	_ = x.sweeps(222, 226)
	if x.draw.poolReads != 1 {
		t.Fatalf("the pool was read %d times", x.draw.poolReads)
	}
}
