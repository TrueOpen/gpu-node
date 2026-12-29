package daemon

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// DrawChainView is the chain authority draw checks read.
type DrawChainView interface {
	CommittedHeight(context.Context) (uint64, error)
	DispatchRecord(ctx context.Context, sessionID []byte, orderSequence uint64) (chainclient.DispatchRecordSnapshot, error)
	TaskProfile(ctx context.Context, taskID []byte) (chainclient.TaskProfileSnapshot, error)
	TaskDrawParams(ctx context.Context, taskID []byte) (chainclient.TaskDrawParamsSnapshot, error)
	DispatchPool(ctx context.Context, snapshotID []byte, epoch uint64, modelID []byte, profileVersion uint32) (dispatchwire.DrawPool, error)
	DispatchChallenge(ctx context.Context, challengeID []byte) (chainclient.DispatchChallengeSnapshot, error)
	DispatchRosterAnswer(ctx context.Context, challengeID []byte, height uint64) (*taskv1.DispatchRosterV1, error)
}

var _ DrawChainView = (*chainclient.KeeperABCIClient)(nil)

const (
	AlertDrawChallengeUpheld  = "dispatch_draw_challenge_upheld"
	AlertDrawChallengeRefused = "dispatch_draw_challenge_refused"
	AlertDrawChallengeGivenUp = "dispatch_draw_challenge_given_up"
	AlertDrawChallengeLimit   = "dispatch_draw_challenge_daily_limit"
)

const (
	drawSpreadBlocks   = 6  // nodes look at one record at different heights within this many blocks
	drawPoolsKept      = 16 // frozen pools held in memory
	drawChecksPerSweep = 16
	drawRecheckBlocks  = 5
	drawRecheckMax     = 100 // blocks between two looks for a roster that stays missing
	drawRequestTTL     = 20

	// Nodes send in turn (turn): the first drawFirstTurns are far enough apart
	// for one to see what the one before it did, the rest follow closely, so
	// that nodes that do not run the check cost little time.
	drawFirstTurns     = 5
	drawFirstTurnGap   = 10
	drawLaterTurnGap   = 2
	drawRosterTimeout  = 5 * time.Second
	drawSlowBuilder    = 2 * time.Second
	drawMaxSent        = 6 // transactions for one record
	drawMaxPaidRefusal = 2 // of them refused in a block, which costs the fee or the allowance
	drawStopFor        = 24 * time.Hour
)

type DrawConfig struct {
	ChainID  string
	Operator string
	Builders []string // configured Builders: only their records are checked
	Chain    DrawChainView
	Rosters  DispatchRosterSource
	Sign     dispatchwire.DigestSigner
	Store    *store.Store
	// Submitter is the Tx client and the current service address; an empty
	// address means the workload is inactive and nothing is judged.
	Submitter func() (txclient.Client, string)
	// RosterGraceBlocks: blocks without any valid roster before a record that
	// is wrong by the chain's own state is reported as roster unavailable.
	// ChallengeMarginBlocks: no Tx once height + margin reaches the window
	// close. Both required.
	RosterGraceBlocks, ChallengeMarginBlocks uint64
	// MaxPerDay bounds the transactions sent in one UTC day. Required.
	MaxPerDay  uint64
	SweepEvery time.Duration // default 2s
	Now        func() time.Time
	Logger     *slog.Logger
}

// DrawWatcher checks the draw of every order the configured Builders record,
// by the rules the chain applies to MsgChallengeDispatchDraw, and submits that
// challenge when the chain would uphold it.
//
// It never submits on doubt. The pool, the draw parameters and the record come
// from the chain, frozen for the Task; the rosters are bound to the record's
// hashes. A read that fails or is incomplete postpones the check, and the
// check is dropped once the window is about to close.
//
// A Builder that keeps a roster back does not end the check. The missing round
// is reported, which obliges the Builder to put its roster on the chain, and
// every watching node then reads it there.
//
// What it spends is bounded: a few transactions for a record, MaxPerDay for a
// day. If the chain refuses the evidence of a challenge, the two sides judge
// draws differently, and the watcher submits nothing more for a day.
type DrawWatcher struct {
	cfg      DrawConfig
	builders map[string]bool
	rosters  *rosterFetcher
	// Sweep only:
	pools map[string]dispatchwire.DrawPool
	slow  map[string]bool // Builders that kept this sweep waiting for a roster
}

func NewDrawWatcher(cfg DrawConfig) (*DrawWatcher, error) {
	if cfg.ChainID == "" || len(cfg.Builders) == 0 || cfg.Chain == nil || cfg.Rosters == nil || cfg.Sign == nil || cfg.Store == nil || cfg.Submitter == nil {
		return nil, errors.New("draw watcher: incomplete config")
	}
	for _, a := range append([]string{cfg.Operator}, cfg.Builders...) {
		if _, err := dispatch.AddressBytes(a); err != nil {
			return nil, fmt.Errorf("draw watcher: address %q: %w", a, err)
		}
	}
	if cfg.RosterGraceBlocks == 0 || cfg.ChallengeMarginBlocks == 0 {
		return nil, errors.New("draw watcher: RosterGraceBlocks and ChallengeMarginBlocks are required (no built-in default)")
	}
	if cfg.MaxPerDay == 0 {
		return nil, errors.New("draw watcher: MaxPerDay is required")
	}
	if cfg.SweepEvery <= 0 {
		cfg.SweepEvery = 2 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.Logger = cfg.Logger.With("component", "draw")
	w := &DrawWatcher{cfg: cfg, builders: map[string]bool{}, pools: map[string]dispatchwire.DrawPool{},
		rosters: &rosterFetcher{chainID: cfg.ChainID, operator: cfg.Operator, builders: cfg.Builders, source: cfg.Rosters, sign: cfg.Sign, now: cfg.Now, ttlBlocks: drawRequestTTL, timeout: drawRosterTimeout}}
	for _, b := range cfg.Builders {
		w.builders[b] = true
	}
	return w, nil
}

var (
	_ DispatchRecordObserver = (*DrawWatcher)(nil)
	_ DispatchEventObserver  = (*DrawWatcher)(nil)
)

// ObserveDispatchRecorded queues the record. Nodes check one record at
// different heights, so that they do not all ask its Builder at once.
func (w *DrawWatcher) ObserveDispatchRecorded(ctx context.Context, f DispatchRecordedFact) error {
	if !w.builders[f.Builder] {
		return nil
	}
	spread := codec.HashBytes(append([]byte(w.cfg.Operator), f.TaskID[:]...))
	err := layout.PutDrawCase(ctx, w.cfg.Store, layout.DrawCase{TaskID: f.TaskID, SessionID: f.SessionID, OrderSequence: f.OrderSequence, Builder: f.Builder,
		RecordHash: f.RecordHash, RecordedHeight: f.Height, NextCheckHeight: hrAddSat(f.Height, 1+binary.BigEndian.Uint64(spread[:8])%drawSpreadBlocks)})
	if err != nil {
		return builderclient.Retryable(err)
	}
	return nil
}

// ObserveDispatchEvent drops a task whose draw another challenger already had
// judged: one round's draw is punished once. It also notes that a roster was
// reported, so that one report serves every node.
func (w *DrawWatcher) ObserveDispatchEvent(ctx context.Context, f DispatchEventFact) error {
	draw := f.Type == chainclient.KeeperEventDispatchChallengeResolved && f.Kind == sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_DRAW
	report := f.Type == chainclient.KeeperEventDispatchChallengeOpened && f.Kind == sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_ROSTER_UNAVAILABLE
	if !draw && !report || f.ChallengeID.IsZero() {
		return nil
	}
	c, err := layout.GetDrawCase(ctx, w.cfg.Store, f.TaskID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return builderclient.Retryable(err)
	}
	if draw && !c.ChallengeID.IsZero() {
		return nil // this node's own challenge is read by Sweep
	}
	s, err := w.cfg.Chain.DispatchChallenge(ctx, f.ChallengeID[:])
	if err != nil {
		return builderclient.Retryable(err)
	}
	if !bytes.Equal(s.TaskID, c.TaskID[:]) {
		return nil
	}
	if report {
		return layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.AddReport(layout.DrawReport{Round: s.Round, ID: f.ChallengeID}) })
	}
	if s.Status != taskv1.DispatchChallengeStatusV1_DISPATCH_CHALLENGE_STATUS_V1_UPHELD {
		return nil
	}
	return w.done(ctx, c, "another challenge of this draw was upheld")
}

// Sweep checks the due records, oldest check first.
func (w *DrawWatcher) Sweep(ctx context.Context) error {
	if _, addr := w.cfg.Submitter(); addr == "" {
		return nil
	}
	height, err := w.cfg.Chain.CommittedHeight(ctx)
	if err != nil {
		return err
	}
	cases, err := layout.DrawCases(ctx, w.cfg.Store)
	if err != nil {
		return err
	}
	cases = slices.DeleteFunc(cases, func(c layout.DrawCase) bool { return c.NextCheckHeight > height })
	slices.SortFunc(cases, func(a, b layout.DrawCase) int {
		return cmp.Or(cmp.Compare(a.NextCheckHeight, b.NextCheckHeight), cmp.Compare(a.RecordedHeight, b.RecordedHeight))
	})
	w.slow = map[string]bool{}
	var errs []error
	for _, c := range cases[:min(len(cases), drawChecksPerSweep)] {
		if err := w.examine(ctx, c, height); err != nil {
			errs = append(errs, fmt.Errorf("task %s: %w", c.TaskID, err))
			if err := w.later(ctx, c, height+drawRecheckBlocks); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (w *DrawWatcher) later(ctx context.Context, c layout.DrawCase, height uint64) error {
	return layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.NextCheckHeight = height })
}

func (w *DrawWatcher) done(ctx context.Context, c layout.DrawCase, why string) error {
	w.cfg.Logger.Debug("draw check closed", "task", c.TaskID.String(), "builder", c.Builder, "why", why)
	return layout.DeleteDrawCase(ctx, w.cfg.Store, c.TaskID)
}

func (w *DrawWatcher) examine(ctx context.Context, c layout.DrawCase, height uint64) error {
	params, err := w.cfg.Chain.TaskDrawParams(ctx, c.TaskID[:])
	if errors.Is(err, chainclient.ErrNotFound) {
		return w.missing(ctx, c, height, "task")
	}
	if err != nil {
		return err
	}
	closeAt := hrAddSat(c.RecordedHeight, params.ChallengeWindowBlocks)
	lastSend := closeAt - min(closeAt, w.cfg.ChallengeMarginBlocks+drawSpreadBlocks) // no turn is waited for past it
	if !c.ChallengeID.IsZero() {
		return w.follow(ctx, c, height, closeAt)
	}
	if hrAddSat(height, w.cfg.ChallengeMarginBlocks) >= closeAt {
		return w.done(ctx, c, fmt.Sprintf("the challenge window closes at %d", closeAt))
	}
	rec, err := w.cfg.Chain.DispatchRecord(ctx, c.SessionID[:], c.OrderSequence)
	if errors.Is(err, chainclient.ErrNotFound) {
		return w.missing(ctx, c, height, "record")
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(rec.RecordHash, c.RecordHash[:]) || !bytes.Equal(rec.TaskID, c.TaskID[:]) || rec.Builder != c.Builder || rec.RecordedHeight != c.RecordedHeight {
		return w.done(ctx, c, "the record event disagrees with the record")
	}
	if rec.Record.GetAdmissionCheck() {
		return w.done(ctx, c, "an admission check order follows no draw")
	}
	profile, err := w.cfg.Chain.TaskProfile(ctx, c.TaskID[:])
	if err != nil {
		return err
	}
	pool, err := w.pool(ctx, rec.Record, profile)
	if err != nil {
		return err
	}
	draw := params.Draw
	if rec.Record.GetStickyApplied() {
		// A Builder draws with the limits of stickiness it knows, the chain holds
		// the task to those of the block that records it. A change in between is
		// not the Builder's doing: the claim is taken, the order it gives is not.
		draw.StickyWindowBlocks, draw.StickyMaxOrders = math.MaxUint64, math.MaxUint32
	}
	check, err := dispatchwire.NewDrawCheck(w.cfg.ChainID, rec.Record, c.OrderSequence, pool, draw)
	if err != nil {
		return err
	}
	suspects := check.Suspects()
	if len(suspects) == 0 {
		return w.done(ctx, c, "the record follows the draw")
	}
	if w.slow[c.Builder] {
		return w.later(ctx, c, height+drawRecheckBlocks)
	}
	asked := w.cfg.Now()
	found, miss, err := w.rosters.fetch(ctx, c.Builder, c.SessionID, rec, height)
	if err != nil {
		return err
	}
	w.slow[c.Builder] = miss != nil && w.cfg.Now().Sub(asked) >= drawSlowBuilder
	rosters := map[uint32]*taskv1.DispatchRosterV1{}
	for n, r := range found {
		rosters[n] = r.GetRoster()
	}
	known := c.RecordedHeight // since when every node can know what this one knows
	if miss != nil {
		answered, err := w.answers(ctx, &c, rec, rosters)
		if err != nil {
			return err
		}
		known = max(known, answered)
	}
	members := make(map[uint32][]dispatch.RosterMember, len(rosters))
	for n, r := range rosters {
		members[n] = dispatchwire.RosterMembers(r)
	}
	if round, why, wrong := check.Wrong(members); wrong {
		w.cfg.Logger.Warn("a recorded order does not follow the draw", "task", c.TaskID.String(), "builder", c.Builder, "round", round, "why", why)
		if due := min(known+drawSpreadBlocks+w.turn(c, pool, suspects, params.ChallengeWindowBlocks), lastSend); height < due {
			return w.later(ctx, c, due)
		}
		_, address := w.cfg.Submitter()
		msg := &taskv1.MsgChallengeDispatchDraw{TaskId: bytes.Clone(c.TaskID[:]), DispatchRound: round, ChallengerAddress: address, Roster: rosters[round]}
		if round != 0 {
			msg.FirstRoundRoster = rosters[0]
		}
		id, err := dispatchwire.DrawChallengeID(w.cfg.ChainID, c.TaskID, round, address)
		if err != nil {
			return err
		}
		return w.challenge(ctx, c, msg, id, height, closeAt)
	}
	missing, broken := missingRosters(suspects, rosters, w.cfg.Operator)
	if len(missing) == 0 {
		if broken {
			return errors.New("the draw check contradicts itself") // never challenged
		}
		return w.done(ctx, c, "the record follows the draw")
	}
	w.cfg.Logger.Info("no roster for a draw check", "task", c.TaskID.String(), "builder", c.Builder, "err", miss)
	return w.rosterMissing(ctx, c, missing, height, closeAt, w.turn(c, pool, suspects, params.ChallengeWindowBlocks))
}

// drawMissing is a round whose roster the check needs and does not have.
// Report: this node may report it.
type drawMissing struct {
	round  uint32
	report bool
}

// missingRosters lists what is missing to judge the suspects: the roster of
// round 0 and of the round itself. broken tells that a suspect with both is
// wrong by the chain's state.
//
// A node reports only a record the chain's own state shows to be wrong, or one
// that passed this node over.
func missingRosters(suspects []dispatchwire.DrawSuspect, rosters map[uint32]*taskv1.DispatchRosterV1, operator string) (missing []drawMissing, broken bool) {
	for _, s := range suspects {
		complete := true
		for _, n := range slices.Compact([]uint32{0, s.Round}) {
			if _, ok := rosters[n]; ok {
				continue
			}
			complete = false
			report := s.Broken || slices.Contains(s.PassedOver, operator)
			if i := slices.IndexFunc(missing, func(m drawMissing) bool { return m.round == n }); i >= 0 {
				missing[i].report = missing[i].report || report
			} else {
				missing = append(missing, drawMissing{n, report})
			}
		}
		broken = broken || complete && s.Broken
	}
	return missing, broken
}

// turn is how many blocks this node waits for others to act on the record
// first. Every node computes the same order from the frozen pool: the
// operators that were passed over, then the others, each by a hash of the task
// and the operator. A node outside the pool comes after them.
func (w *DrawWatcher) turn(c layout.DrawCase, pool dispatchwire.DrawPool, suspects []dispatchwire.DrawSuspect, window uint64) uint64 {
	passed := map[string]bool{}
	for _, s := range suspects {
		for _, op := range s.PassedOver {
			passed[op] = true
		}
	}
	key := func(op string) codec.Hash { return codec.HashBytes(append(bytes.Clone(c.TaskID[:]), op...)) }
	mine, place, member := key(w.cfg.Operator), uint64(0), false
	for _, m := range pool.Members {
		if m.OperatorAddress == w.cfg.Operator {
			member = true
			continue
		}
		if a, b := passed[m.OperatorAddress], passed[w.cfg.Operator]; a != b {
			if a {
				place++
			}
		} else if other := key(m.OperatorAddress); bytes.Compare(other[:], mine[:]) < 0 {
			place++
		}
	}
	if !member {
		place = uint64(len(pool.Members)) + uint64(mine[0])%8
	}
	return min(min(place, drawFirstTurns)*drawFirstTurnGap+(max(place, drawFirstTurns)-drawFirstTurns)*drawLaterTurnGap, window/4)
}

// answers adds the rosters Builders put on the chain in answer to the reports
// of this record, and returns the height of the last answer used.
func (w *DrawWatcher) answers(ctx context.Context, c *layout.DrawCase, rec chainclient.DispatchRecordSnapshot, rosters map[uint32]*taskv1.DispatchRosterV1) (last uint64, err error) {
	for i, r := range c.Reports {
		if _, ok := rosters[r.Round]; ok {
			continue
		}
		if r.AnsweredHeight == 0 {
			s, err := w.cfg.Chain.DispatchChallenge(ctx, r.ID[:])
			if errors.Is(err, chainclient.ErrNotFound) {
				continue
			}
			if err != nil {
				return 0, err
			}
			if s.Status != taskv1.DispatchChallengeStatusV1_DISPATCH_CHALLENGE_STATUS_V1_DISMISSED || s.ResolvedHeight == 0 {
				continue
			}
			r.AnsweredHeight = s.ResolvedHeight
			c.Reports[i] = r
			if err := layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) {
				for j := range x.Reports {
					if x.Reports[j].ID == r.ID {
						x.Reports[j].AnsweredHeight = r.AnsweredHeight
					}
				}
			}); err != nil {
				return 0, err
			}
		}
		roster, err := w.cfg.Chain.DispatchRosterAnswer(ctx, r.ID[:], r.AnsweredHeight)
		if err != nil {
			return 0, fmt.Errorf("the roster of round %d on the chain: %w", r.Round, err)
		}
		i := slices.IndexFunc(rec.Rounds, func(x chainclient.DispatchRoundSnapshot) bool { return x.Round == r.Round })
		h, err := dispatchwire.RosterHash(w.cfg.ChainID, roster)
		if err != nil || i < 0 || !bytes.Equal(h[:], rec.Rounds[i].RosterHash) {
			return 0, fmt.Errorf("the roster of round %d on the chain does not hash to the record's", r.Round)
		}
		rosters[r.Round], last = roster, max(last, r.AnsweredHeight)
	}
	return last, nil
}

// missing: a query lags the event, or the task was compacted away.
func (w *DrawWatcher) missing(ctx context.Context, c layout.DrawCase, height uint64, what string) error {
	if height > hrAddSat(c.RecordedHeight, 10*drawRecheckBlocks) {
		return w.done(ctx, c, "the chain holds no "+what)
	}
	return w.later(ctx, c, height+omissionLagBlocks)
}

// pool returns the frozen pool of the record's snapshot, read once: a
// published snapshot does not change.
func (w *DrawWatcher) pool(ctx context.Context, r *taskv1.DispatchRecordState, p chainclient.TaskProfileSnapshot) (dispatchwire.DrawPool, error) {
	key := fmt.Sprintf("%x/%d/%x/%d", r.GetCandidatePoolSnapshotId(), r.GetVrfEpoch(), p.ModelID, p.ProfileVersion)
	if pool, ok := w.pools[key]; ok {
		return pool, nil
	}
	pool, err := w.cfg.Chain.DispatchPool(ctx, r.GetCandidatePoolSnapshotId(), r.GetVrfEpoch(), p.ModelID, p.ProfileVersion)
	if err != nil {
		return pool, err
	}
	if len(w.pools) >= drawPoolsKept {
		clear(w.pools)
	}
	w.pools[key] = pool
	return pool, nil
}

// allowed reports whether the watcher may send another transaction, and when to
// ask again if not.
func (w *DrawWatcher) allowed(ctx context.Context) (bool, error) {
	now := w.cfg.Now()
	day := now.Unix() / 86400
	limit := false
	l, err := layout.UpdateDrawLedger(ctx, w.cfg.Store, func(l *layout.DrawLedger) {
		if l.Day != day {
			l.Day, l.Sent = day, 0
		}
		if l.Sent == w.cfg.MaxPerDay {
			limit, l.Sent = true, l.Sent+1 // past the limit: told once
		}
	})
	if err != nil {
		return false, err
	}
	if limit {
		w.cfg.Logger.Error("draw challenges reached their daily limit; no more are sent today", "alert", AlertDrawChallengeLimit, "limit", w.cfg.MaxPerDay)
	}
	return l.Sent < w.cfg.MaxPerDay && now.Unix() >= l.StoppedUntil, nil
}

// submit sends one transaction for c. It is counted before it is sent, so that
// a lost result or a restart never makes it free.
func (w *DrawWatcher) submit(ctx context.Context, c *layout.DrawCase, kind txclient.Kind, msg proto.Message, closeAt uint64, id [32]byte) (txclient.Observation, error) {
	payload, err := txclient.MarshalDispatchMessage(kind, msg)
	if err != nil {
		return txclient.Observation{}, err
	}
	tx, _ := w.cfg.Submitter()
	if tx == nil {
		return txclient.Observation{}, errors.New("workload inactive, no Tx client")
	}
	if _, err := layout.UpdateDrawLedger(ctx, w.cfg.Store, func(l *layout.DrawLedger) { l.Sent++ }); err != nil {
		return txclient.Observation{}, err
	}
	c.Sent++
	if err := layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.Sent++ }); err != nil {
		return txclient.Observation{}, err
	}
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(c.TaskID[:]), SessionID: hex.EncodeToString(c.SessionID[:]),
		Kind: kind, Payload: payload, DeadlineHeight: closeAt, CallerRetries: true, MaterialDigest: codec.Hash(id)})
	if err == nil && obs.Rejected && obs.IncludedHeight != 0 {
		c.PaidRefusals++
		err = layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.PaidRefusals++ })
	}
	return obs, err
}

// refused decides what follows a refusal that says nothing about the evidence.
// Some never end: a challenge over the chain's gas or byte cap fails the same
// way every time. The record is given up after a few.
func (w *DrawWatcher) refused(ctx context.Context, c layout.DrawCase, height uint64, reason string) error {
	capped := strings.Contains(reason, "gas cap exceeded") || strings.Contains(reason, "exceeds byte cap")
	if capped || c.PaidRefusals >= drawMaxPaidRefusal {
		w.cfg.Logger.Error("draw check given up: the chain does not take its transaction", "alert", AlertDrawChallengeGivenUp, "task", c.TaskID.String(), "reason", reason)
		return w.done(ctx, c, "refused by the chain")
	}
	w.cfg.Logger.Warn("draw check transaction not accepted; retrying", "task", c.TaskID.String(), "reason", reason)
	return w.later(ctx, c, height+drawRecheckBlocks<<min(c.Sent, 5))
}

func (w *DrawWatcher) challenge(ctx context.Context, c layout.DrawCase, msg *taskv1.MsgChallengeDispatchDraw, id [32]byte, height, closeAt uint64) error {
	// The check took a while: another node's challenge may have closed the row.
	if _, err := layout.GetDrawCase(ctx, w.cfg.Store, c.TaskID); errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	// An earlier submission may have landed without this node storing it.
	s, err := w.cfg.Chain.DispatchChallenge(ctx, id[:])
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) {
		return err
	}
	if err != nil || s.Challenger != msg.GetChallengerAddress() {
		if c.Sent >= drawMaxSent {
			w.cfg.Logger.Error("draw check given up: its transactions do not land", "alert", AlertDrawChallengeGivenUp, "task", c.TaskID.String())
			return w.done(ctx, c, "too many transactions")
		}
		if ok, err := w.allowed(ctx); err != nil {
			return err
		} else if !ok {
			return w.later(ctx, c, height+drawRecheckMax)
		}
		obs, err := w.submit(ctx, &c, txclient.MsgChallengeDispatchDraw, msg, closeAt, id)
		if err != nil {
			return err
		}
		switch {
		case !obs.Rejected:
		case obs.Code == txclient.CodeInsufficientFee: // a node behind the chain may not know better
			return w.refused(ctx, c, height, obs.RejectReason)
		case strings.Contains(obs.RejectReason, "CHALLENGE_DUPLICATE"):
			return w.done(ctx, c, "another challenge of this draw was upheld")
		case strings.Contains(obs.RejectReason, "CHALLENGE_PROOF_INVALID"):
			until := w.cfg.Now().Add(drawStopFor)
			w.cfg.Logger.Error("the chain refused a draw challenge; no more are sent for a day", "alert", AlertDrawChallengeRefused,
				"task", c.TaskID.String(), "reason", obs.RejectReason, "until", until.UTC().Format(time.RFC3339))
			if _, err := layout.UpdateDrawLedger(ctx, w.cfg.Store, func(l *layout.DrawLedger) { l.StoppedUntil = until.Unix() }); err != nil {
				return err
			}
			return w.done(ctx, c, "the chain refused the evidence")
		default:
			return w.refused(ctx, c, height, obs.RejectReason)
		}
	}
	return layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.ChallengeID, x.NextCheckHeight = id, height+1 })
}

// follow reads this node's submitted challenge until the chain shows it.
func (w *DrawWatcher) follow(ctx context.Context, c layout.DrawCase, height, closeAt uint64) error {
	s, err := w.cfg.Chain.DispatchChallenge(ctx, c.ChallengeID[:])
	switch {
	case err == nil && s.Status == taskv1.DispatchChallengeStatusV1_DISPATCH_CHALLENGE_STATUS_V1_UPHELD:
		w.cfg.Logger.Warn("draw challenge upheld", "alert", AlertDrawChallengeUpheld, "task", c.TaskID.String(), "builder", c.Builder, "round", s.Round, "height", s.ResolvedHeight)
		return w.done(ctx, c, "challenge upheld")
	case err != nil && !errors.Is(err, chainclient.ErrNotFound):
		return err
	case height > closeAt:
		return w.done(ctx, c, "the chain shows no upheld challenge after the window closed")
	}
	return w.later(ctx, c, height+drawRecheckBlocks)
}

// rosterMissing keeps asking, less often the longer it lasts. After the grace
// and this node's turn it reports each round it may report and nobody has.
func (w *DrawWatcher) rosterMissing(ctx context.Context, c layout.DrawCase, missing []drawMissing, height, closeAt, turn uint64) error {
	since := cmp.Or(c.RosterMissSince, height)
	if c.RosterMissSince == 0 {
		if err := layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.RosterMissSince = since }); err != nil {
			return err
		}
	}
	due := hrAddSat(since, w.cfg.RosterGraceBlocks) + turn
	next := height + min(max((height-since)/4, drawRecheckBlocks), drawRecheckMax)
	for _, m := range missing {
		if _, ok := c.Report(m.round); ok || !m.report || c.Sent >= drawMaxSent || c.PaidRefusals >= drawMaxPaidRefusal {
			continue
		}
		if height < due {
			next = min(next, due)
			continue
		}
		if ok, err := w.allowed(ctx); err != nil {
			return err
		} else if !ok {
			continue
		}
		_, address := w.cfg.Submitter()
		id, err := dispatchwire.RosterUnavailableChallengeID(w.cfg.ChainID, c.TaskID, m.round, address)
		if err != nil {
			return err
		}
		obs, err := w.submit(ctx, &c, txclient.MsgReportDispatchRosterUnavailable, &taskv1.MsgReportDispatchRosterUnavailable{
			TaskId: bytes.Clone(c.TaskID[:]), DispatchRound: m.round, ReporterAddress: address}, closeAt, id)
		if err != nil {
			return err
		}
		if obs.Rejected {
			w.cfg.Logger.Warn("roster-unavailable report not accepted", "task", c.TaskID.String(), "round", m.round, "reason", obs.RejectReason)
			continue
		}
		if err := layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) { x.AddReport(layout.DrawReport{Round: m.round, ID: id}) }); err != nil {
			return err
		}
	}
	return w.later(ctx, c, next)
}

// Run sweeps until ctx ends.
func (w *DrawWatcher) Run(ctx context.Context) error {
	tick := time.NewTicker(w.cfg.SweepEvery)
	defer tick.Stop()
	for {
		if err := w.Sweep(ctx); err != nil && ctx.Err() == nil {
			w.cfg.Logger.Warn("draw sweep failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
