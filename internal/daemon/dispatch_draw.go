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
	"slices"
	"strings"
	"sync/atomic"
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
}

var _ DrawChainView = (*chainclient.KeeperABCIClient)(nil)

const (
	AlertDrawChallengeUpheld  = "dispatch_draw_challenge_upheld"
	AlertDrawChallengeRefused = "dispatch_draw_challenge_refused"
)

const (
	drawSpreadBlocks   = 6  // nodes look at one record at different heights within this many blocks
	drawPoolsKept      = 16 // frozen pools held in memory
	drawChecksPerSweep = 16
	drawRecheckBlocks  = 5
	drawRequestTTL     = 20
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
	SweepEvery                               time.Duration // default 2s
	Now                                      func() time.Time
	Logger                                   *slog.Logger
}

// DrawWatcher checks the draw of every order the configured Builders record,
// by the rules the chain applies to MsgChallengeDispatchDraw, and submits that
// challenge when the chain would uphold it.
//
// It never submits on doubt. The pool, the draw parameters and the record come
// from the chain, frozen for the Task; the rosters are bound to the record's
// hashes. A read that fails or is incomplete postpones the check, and the
// check is dropped once the window is about to close. If the chain refuses the
// evidence of a challenge, the two sides judge draws differently, and the
// watcher submits nothing more until the process restarts.
type DrawWatcher struct {
	cfg      DrawConfig
	builders map[string]bool
	rosters  *rosterFetcher
	pools    map[string]dispatchwire.DrawPool // Sweep only
	stopped  atomic.Bool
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
		rosters: &rosterFetcher{chainID: cfg.ChainID, operator: cfg.Operator, builders: cfg.Builders, source: cfg.Rosters, sign: cfg.Sign, now: cfg.Now, ttlBlocks: drawRequestTTL}}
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
// different heights, so the first challenge is usually seen by the others
// before they would send their own.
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
// judged: one round's draw is punished once.
func (w *DrawWatcher) ObserveDispatchEvent(ctx context.Context, f DispatchEventFact) error {
	if f.Type != chainclient.KeeperEventDispatchChallengeResolved || f.Kind != sharedv1.DispatchChallengeKindV1_DISPATCH_CHALLENGE_KIND_V1_DRAW || f.ChallengeID.IsZero() {
		return nil
	}
	c, err := layout.GetDrawCase(ctx, w.cfg.Store, f.TaskID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return builderclient.Retryable(err)
	}
	if !c.ChallengeID.IsZero() {
		return nil // this node's own challenge is read by Sweep
	}
	s, err := w.cfg.Chain.DispatchChallenge(ctx, f.ChallengeID[:])
	if err != nil {
		return builderclient.Retryable(err)
	}
	if s.Status != taskv1.DispatchChallengeStatusV1_DISPATCH_CHALLENGE_STATUS_V1_UPHELD || !bytes.Equal(s.TaskID, c.TaskID[:]) {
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
	profile, err := w.cfg.Chain.TaskProfile(ctx, c.TaskID[:])
	if err != nil {
		return err
	}
	pool, err := w.pool(ctx, rec.Record, profile)
	if err != nil {
		return err
	}
	check, err := dispatchwire.NewDrawCheck(w.cfg.ChainID, rec.Record, c.OrderSequence, pool, params.Draw)
	if err != nil {
		return err
	}
	evidence := check.FromChain()
	if evidence == dispatchwire.DrawFollows {
		return w.done(ctx, c, "the record follows the draw")
	}
	rounds, miss, err := w.rosters.fetch(ctx, c.Builder, c.SessionID, rec, height)
	if err != nil {
		return err
	}
	if miss != nil {
		w.cfg.Logger.Info("no roster for a draw check", "task", c.TaskID.String(), "builder", c.Builder, "err", miss)
		return w.rosterMissing(ctx, c, evidence, height, closeAt)
	}
	rosters := make([][]dispatch.RosterMember, len(rec.Rounds))
	for i, r := range rec.Rounds {
		rosters[i] = dispatchwire.RosterMembers(rounds[r.Round].GetRoster())
	}
	round, why, wrong, err := check.Wrong(rosters)
	if err != nil {
		return err
	}
	if !wrong {
		if evidence == dispatchwire.DrawBroken {
			return errors.New("the draw check contradicts itself") // never challenged
		}
		return w.done(ctx, c, "the record follows the draw")
	}
	w.cfg.Logger.Warn("a recorded order does not follow the draw", "task", c.TaskID.String(), "builder", c.Builder, "round", round, "why", why)
	_, address := w.cfg.Submitter()
	msg := &taskv1.MsgChallengeDispatchDraw{TaskId: bytes.Clone(c.TaskID[:]), DispatchRound: round, ChallengerAddress: address, Roster: rounds[round].GetRoster()}
	if round != 0 {
		msg.FirstRoundRoster = rounds[0].GetRoster()
	}
	id, err := dispatchwire.DrawChallengeID(w.cfg.ChainID, c.TaskID, round, address)
	if err != nil {
		return err
	}
	return w.challenge(ctx, c, msg, id, height, closeAt)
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

func (w *DrawWatcher) submit(ctx context.Context, c layout.DrawCase, kind txclient.Kind, msg proto.Message, closeAt uint64, id [32]byte) (txclient.Observation, error) {
	payload, err := txclient.MarshalDispatchMessage(kind, msg)
	if err != nil {
		return txclient.Observation{}, err
	}
	tx, _ := w.cfg.Submitter()
	if tx == nil {
		return txclient.Observation{}, errors.New("workload inactive, no Tx client")
	}
	return tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(c.TaskID[:]), SessionID: hex.EncodeToString(c.SessionID[:]),
		Kind: kind, Payload: payload, DeadlineHeight: closeAt, MaterialDigest: codec.Hash(id)})
}

func (w *DrawWatcher) challenge(ctx context.Context, c layout.DrawCase, msg *taskv1.MsgChallengeDispatchDraw, id [32]byte, height, closeAt uint64) error {
	if w.stopped.Load() {
		return w.done(ctx, c, "draw challenges are stopped until restart")
	}
	// An earlier submission may have landed without this node storing it.
	s, err := w.cfg.Chain.DispatchChallenge(ctx, id[:])
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) {
		return err
	}
	if err != nil || s.Challenger != msg.GetChallengerAddress() {
		obs, err := w.submit(ctx, c, txclient.MsgChallengeDispatchDraw, msg, closeAt, id)
		if err != nil {
			return err
		}
		switch {
		case !obs.Rejected:
		case strings.Contains(obs.RejectReason, "CHALLENGE_DUPLICATE"):
			return w.done(ctx, c, "another challenge of this draw was upheld")
		case strings.Contains(obs.RejectReason, "CHALLENGE_PROOF_INVALID"):
			w.stopped.Store(true)
			w.cfg.Logger.Error("the chain refused a draw challenge; no more are sent until restart", "alert", AlertDrawChallengeRefused,
				"task", c.TaskID.String(), "reason", obs.RejectReason)
			return w.done(ctx, c, "the chain refused the evidence")
		default:
			w.cfg.Logger.Warn("draw challenge not accepted; retrying", "task", c.TaskID.String(), "reason", obs.RejectReason)
			return w.later(ctx, c, height+drawRecheckBlocks)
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

// rosterMissing keeps asking. A record already wrong by the chain's own state
// is reported once after the grace, which obliges the Builder to publish the
// roster; a mere gap in the ranks is not.
func (w *DrawWatcher) rosterMissing(ctx context.Context, c layout.DrawCase, evidence dispatchwire.DrawEvidence, height, closeAt uint64) error {
	since, reported := cmp.Or(c.RosterMissSince, height), c.Reported
	if evidence == dispatchwire.DrawBroken && !reported && !w.stopped.Load() && height >= hrAddSat(since, w.cfg.RosterGraceBlocks) {
		_, address := w.cfg.Submitter()
		id, err := dispatchwire.RosterUnavailableChallengeID(w.cfg.ChainID, c.TaskID, 0, address)
		if err != nil {
			return err
		}
		obs, err := w.submit(ctx, c, txclient.MsgReportDispatchRosterUnavailable, &taskv1.MsgReportDispatchRosterUnavailable{
			TaskId: bytes.Clone(c.TaskID[:]), ReporterAddress: address}, closeAt, id)
		if err != nil {
			return err
		}
		if reported = !obs.Rejected; obs.Rejected {
			w.cfg.Logger.Warn("roster-unavailable report not accepted", "task", c.TaskID.String(), "reason", obs.RejectReason)
		}
	}
	return layout.UpdateDrawCase(ctx, w.cfg.Store, c.TaskID, func(x *layout.DrawCase) {
		x.RosterMissSince, x.Reported, x.NextCheckHeight = since, reported, height+drawRecheckBlocks
	})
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
