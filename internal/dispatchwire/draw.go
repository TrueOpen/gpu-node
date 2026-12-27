package dispatchwire

import (
	"errors"
	"fmt"

	"github.com/TrueOpen/wire/dispatch"

	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// drawPassUnbonded is the pass of a stakeless record that asks members without
// a bond; the other passes ask bonded members.
const drawPassUnbonded = 3

// DrawParams are the parameters a Task was frozen with that decide its draw.
type DrawParams struct {
	MaxDrawAttempts    uint32 // weights.max_weighted_draw_attempts_per_selection
	StickyWindowBlocks uint64
	StickyMaxOrders    uint32
	// FullWalkHeight is dispatch.full_walk_height of the current parameters, not
	// of the frozen ones; zero when unset. Orders with an earliest_submit_height
	// at or above it start every round at rank 0.
	FullWalkHeight uint64
}

// DrawPool is the frozen candidate pool of one profile, in slot order. Members
// have a weight above zero. Under stakeless admission Unbonded holds the slots
// without a bond.
type DrawPool struct {
	Members   []dispatch.RosterMember
	Stakeless bool
	Unbonded  map[uint32]bool
}

func (p DrawPool) class(slot uint32) uint8 {
	if p.Unbonded[slot] {
		return 1
	}
	return 0
}

func (p DrawPool) member(slot uint32) (dispatch.RosterMember, bool) {
	return findMember(p.Members, func(m dispatch.RosterMember) bool { return m.Slot == slot })
}

func findMember(ms []dispatch.RosterMember, is func(dispatch.RosterMember) bool) (dispatch.RosterMember, bool) {
	for _, m := range ms {
		if is(m) {
			return m, true
		}
	}
	return dispatch.RosterMember{}, false
}

func operatorIn(ms []dispatch.RosterMember, operator string) (dispatch.RosterMember, bool) {
	return findMember(ms, func(m dispatch.RosterMember) bool { return m.OperatorAddress == operator })
}

// RosterMembers are r's members in the form the draw rules use.
func RosterMembers(r *taskv1.DispatchRosterV1) []dispatch.RosterMember {
	out := make([]dispatch.RosterMember, len(r.GetMembers()))
	for i, m := range r.GetMembers() {
		out[i] = dispatch.RosterMember{Slot: m.GetSlot(), SlotVersion: m.GetSlotVersion(), OperatorAddress: m.GetOperatorAddress(), CandidateWeight: m.GetCandidateWeight()}
	}
	return out
}

// DrawCheck judges the draw of one recorded order by the rules the chain
// applies to MsgChallengeDispatchDraw.
//
// A record that does not claim stickiness is judged by the plain draw, as if
// the session had no last winner. A chain may also fault such a record for not
// claiming a promotion that was due; this node cannot see which rule the Task
// is on, so an unclaimed promotion is never a finding here.
type DrawCheck struct {
	chainID  string
	record   *taskv1.DispatchRecordState
	sequence uint64
	pool     DrawPool
	params   DrawParams
	order    []uint32 // the draw over the pool, before a promotion
}

var errDrawIncomplete = errors.New("draw check: incomplete record")

// NewDrawCheck draws the order of record's Task again.
func NewDrawCheck(chainID string, record *taskv1.DispatchRecordState, sequence uint64, pool DrawPool, params DrawParams) (*DrawCheck, error) {
	randomness, ok := fixed32(record.GetVrfOutput())
	if !ok || record.GetWinner() == nil || record.GetStickySnapshot() == nil || len(record.GetRounds()) == 0 || len(pool.Members) == 0 {
		return nil, errDrawIncomplete
	}
	for i, r := range record.GetRounds() {
		if r.GetDispatchRound() != uint32(i) || len(r.GetAttempts()) == 0 {
			return nil, fmt.Errorf("%w: round %d", errDrawIncomplete, i)
		}
		for _, a := range r.GetAttempts() {
			if a.GetMember() == nil {
				return nil, fmt.Errorf("%w: round %d has an attempt without a member", errDrawIncomplete, i)
			}
		}
	}
	weighted := make([]dispatch.WeightedMember, len(pool.Members))
	for i, m := range pool.Members {
		weighted[i] = dispatch.WeightedMember{Slot: m.Slot, Weight: m.CandidateWeight}
	}
	order, err := dispatch.DrawOrder(chainID, randomness, weighted, params.MaxDrawAttempts)
	if err != nil {
		return nil, err
	}
	if pool.Stakeless {
		if order, err = dispatch.PartitionOrder(order, func(slot uint32) (uint8, error) { return pool.class(slot), nil }); err != nil {
			return nil, err
		}
	}
	return &DrawCheck{chainID: chainID, record: record, sequence: sequence, pool: pool, params: params, order: order}, nil
}

// expected is the order the record must follow and whether its claim to
// stickiness is allowed, with first as the first round's roster.
func (c *DrawCheck) expected(first []dispatch.RosterMember) (order []uint32, sticky bool) {
	s := c.record.GetStickySnapshot()
	if !c.record.GetStickyApplied() || s.GetLastRecordWinner() == "" {
		return c.order, false
	}
	from := first
	if c.pool.Stakeless {
		from = c.pool.Members
	}
	winner, found := operatorIn(from, s.GetLastRecordWinner())
	if found {
		_, found = c.pool.member(winner.Slot)
	}
	elapsed := uint64(0)
	if e := c.record.GetEarliestSubmitHeight(); e > s.GetAnchorHeight() {
		elapsed = e - s.GetAnchorHeight()
	}
	if !found || elapsed > c.params.StickyWindowBlocks || s.GetRunCount() >= c.params.StickyMaxOrders || c.sequence <= s.GetAnchorSequence() {
		return c.order, false
	}
	// The last winner moves to the first place of its class.
	order = make([]uint32, 0, len(c.order))
	placed := false
	for _, slot := range c.order {
		if !placed && c.pool.class(slot) == c.pool.class(winner.Slot) {
			order, placed = append(order, winner.Slot), true
		}
		if slot != winner.Slot {
			order = append(order, slot)
		}
	}
	return order, true
}

// commitmentsWrong checks the record's sticky commitments against the claim
// the chain allows.
func (c *DrawCheck) commitmentsWrong(sticky bool) bool {
	r, s := c.record, c.record.GetStickySnapshot()
	if r.GetStickyApplied() != sticky {
		return true
	}
	if sticky && !c.pool.Stakeless {
		if a := r.GetRounds()[0].GetAttempts()[0]; a.GetRank() != 0 || a.GetMember().GetOperatorAddress() != s.GetLastRecordWinner() {
			return true
		}
	}
	if sticky && r.GetWinner().GetOperatorAddress() == s.GetLastRecordWinner() {
		return r.GetStickyAnchorSequence() != s.GetAnchorSequence() || r.GetStickyRunCount() != s.GetRunCount()+1
	}
	return r.GetStickyAnchorSequence() != c.sequence || r.GetStickyRunCount() != 1
}

func (c *DrawCheck) attemptAtRank(order []uint32, a *taskv1.DispatchAttemptV1) bool {
	m := a.GetMember()
	if uint64(a.GetRank()) >= uint64(len(order)) || order[a.GetRank()] != m.GetSlot() {
		return false
	}
	p, ok := c.pool.member(m.GetSlot())
	return ok && p.SlotVersion == m.GetSlotVersion() && p.OperatorAddress == m.GetOperatorAddress()
}

// lowerRank is the first rank round n accounts for. From the full walk height on
// the last round accounts for every rank, and a round before it for those after
// the round before, as the chain does.
func (c *DrawCheck) lowerRank(n int) uint64 {
	rounds := c.record.GetRounds()
	if n == 0 || rounds[n-1].GetPass() != rounds[n].GetPass() {
		return 0
	}
	fullWalk := c.params.FullWalkHeight != 0 && c.record.GetEarliestSubmitHeight() >= c.params.FullWalkHeight
	if fullWalk && n == len(rounds)-1 && rounds[n].GetPass() == 0 {
		return 0
	}
	prev := rounds[n-1].GetAttempts()
	return uint64(prev[len(prev)-1].GetRank()) + 1
}

// DrawSuspect is a round the chain's own state does not clear. Judging it takes
// the rosters of round 0 and of the round itself, as the chain's challenge does.
type DrawSuspect struct {
	Round uint32
	// Broken: the round is wrong whatever the rosters hold. Otherwise ranks
	// were passed over, and only the rosters tell why.
	Broken bool
	// PassedOver are the operators of those ranks.
	PassedOver []string
}

// Suspects judges the record without its rosters. None: no challenge can be
// upheld on what the chain shows.
func (c *DrawCheck) Suspects() []DrawSuspect {
	// A last winner absent from the first roster only makes a claim worse, so
	// taking the whole pool as that roster never invents a fault.
	order, sticky := c.expected(c.pool.Members)
	if c.commitmentsWrong(sticky) {
		return []DrawSuspect{{Broken: true}}
	}
	var out []DrawSuspect
	asked := map[uint32]bool{}
	for n, r := range c.record.GetRounds() {
		s := DrawSuspect{Round: uint32(n)}
		ranks := map[uint64]bool{}
		for _, a := range r.GetAttempts() {
			s.Broken = s.Broken || !c.attemptAtRank(order, a)
			ranks[uint64(a.GetRank())] = true
		}
		last := uint64(r.GetAttempts()[len(r.GetAttempts())-1].GetRank())
		for rank := c.lowerRank(n); rank <= last && rank < uint64(len(order)); rank++ {
			if !ranks[rank] && !asked[order[rank]] {
				if m, ok := c.pool.member(order[rank]); ok {
					s.PassedOver = append(s.PassedOver, m.OperatorAddress)
				}
			}
		}
		if s.Broken || len(s.PassedOver) != 0 {
			out = append(out, s)
		}
		for _, a := range r.GetAttempts() {
			asked[a.GetMember().GetSlot()] = true
		}
	}
	return out
}

// Wrong returns the first round whose draw a challenge would be upheld on.
// rosters holds committed rosters by round, already bound to the record's
// roster hashes. A round without its roster is not judged, and none is without
// that of round 0.
func (c *DrawCheck) Wrong(rosters map[uint32][]dispatch.RosterMember) (round uint32, reason string, wrong bool) {
	first, ok := rosters[0]
	if !ok {
		return 0, "", false
	}
	order, sticky := c.expected(first)
	if c.commitmentsWrong(sticky) {
		return 0, "the sticky commitments do not follow the session", true
	}
	asked := map[uint32]bool{}
	for n, r := range c.record.GetRounds() {
		if roster, ok := rosters[uint32(n)]; ok {
			if reason := c.roundWrong(n, roster, order, asked); reason != "" {
				return uint32(n), reason, true
			}
		}
		for _, a := range r.GetAttempts() {
			asked[a.GetMember().GetSlot()] = true
		}
	}
	return 0, "", false
}

func (c *DrawCheck) roundWrong(n int, roster []dispatch.RosterMember, order []uint32, asked map[uint32]bool) string {
	round := c.record.GetRounds()[n]
	class := uint8(0)
	if round.GetPass() == drawPassUnbonded {
		class = 1
	}
	inRoster := map[uint32]bool{}
	for _, m := range roster {
		if p, ok := c.pool.member(m.Slot); !ok || p != m || (c.pool.Stakeless && c.pool.class(m.Slot) != class) {
			return fmt.Sprintf("roster slot %d is not the frozen pool's", m.Slot)
		}
		inRoster[m.Slot] = true
	}
	ranks := map[uint64]bool{}
	for _, a := range round.GetAttempts() {
		if !c.attemptAtRank(order, a) || !inRoster[a.GetMember().GetSlot()] {
			return fmt.Sprintf("slot %d was asked at rank %d, where the draw does not put it", a.GetMember().GetSlot(), a.GetRank())
		}
		ranks[uint64(a.GetRank())] = true
	}
	last := uint64(round.GetAttempts()[len(round.GetAttempts())-1].GetRank())
	for rank := c.lowerRank(n); rank <= last; rank++ {
		if slot := order[rank]; inRoster[slot] && !ranks[rank] && !asked[slot] {
			return fmt.Sprintf("slot %d at rank %d was in the roster and was passed over", slot, rank)
		}
	}
	return ""
}

// DrawChallengeID is challenge_id of MsgChallengeDispatchDraw: kind DRAW and
// dispatch_round, no victim, no Builder, zero record.
func DrawChallengeID(chainID string, taskID [32]byte, round uint32, challenger string) ([32]byte, error) {
	return dispatch.ChallengeID(chainID, dispatch.ChallengeScope{TaskID: taskID,
		Kind: uint32(sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_DRAW), DispatchRound: round, ChallengerAddress: challenger})
}
