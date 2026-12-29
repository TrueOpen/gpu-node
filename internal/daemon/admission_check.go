package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// AdmissionChain is what the admission check reads of the chain.
type AdmissionChain interface {
	CommittedHeight(context.Context) (uint64, error)
	AdmissionCheck(ctx context.Context, operator string, modelID []byte) (chainclient.AdmissionCheckView, error)
	AdmissionCheckRefusal(ctx context.Context, operator string, modelID []byte) (string, error)
	AwaitedAdmission(ctx context.Context, snapshotID []byte, operator string, modelID []byte, profileVersion uint32) (bool, error)
}

var _ AdmissionChain = (*chainclient.KeeperABCIClient)(nil)

const (
	// admissionPoll is the pace of Run while a check is wanted or running, and
	// admissionIdlePoll the one once every model is passed or needs no check.
	admissionPoll     = 10 * time.Second
	admissionIdlePoll = 10 * time.Minute
	// admissionRetry is the wait after a request that failed; it doubles up to
	// admissionIdlePoll.
	admissionRetry = 30 * time.Second
	// admissionAnswers bounds the frozen answers kept.
	admissionAnswers = 256
)

// AdmissionConfig configures AdmissionChecks.
type AdmissionConfig struct {
	Operator string
	Profiles []config.ModelProfileRef
	Chain    AdmissionChain
	// Submitter is the Tx client and the current service address, which signs the
	// request. Nil: the node asks for no check (`cortexctl join check` still does).
	Submitter func() (txclient.Client, string)
	Now       func() time.Time
	Logger    *slog.Logger
}

// AdmissionChecks asks for the admission check of every model this node serves, and
// tells the dispatch plane how a node that waits for one differs from any other: it
// takes one check order while the chain waits for it, no roster lists it, and a check
// order that is not recorded owes it nothing. A nil *AdmissionChecks is a chain without
// the rule.
type AdmissionChecks struct {
	cfg AdmissionConfig

	mu sync.Mutex
	// open has the models that need no check any more.
	open map[string]bool
	// awaited keeps AwaitedAdmission's answers, which are frozen.
	awaited map[string]bool
	// Run's goroutine only.
	tries   map[string]admissionTry
	refused map[string]string // the last reason logged for not asking
}

type admissionTry struct {
	next time.Time
	wait time.Duration
}

func NewAdmissionChecks(cfg AdmissionConfig) (*AdmissionChecks, error) {
	if cfg.Operator == "" || cfg.Chain == nil {
		return nil, fmt.Errorf("admission checks: operator and chain are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &AdmissionChecks{cfg: cfg, open: map[string]bool{}, awaited: map[string]bool{}, tries: map[string]admissionTry{}, refused: map[string]string{}}, nil
}

// Run asks for the checks until ctx ends. A failure is logged and tried again: it never
// ends the workload.
func (a *AdmissionChecks) Run(ctx context.Context) error {
	for {
		wait := admissionPoll
		if a.sweep(ctx) {
			wait = admissionIdlePoll
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// sweep looks at every model once, asks for the checks that are due, and reports whether
// none is left to wait for.
func (a *AdmissionChecks) sweep(ctx context.Context) bool {
	settled, seen := true, map[string]bool{}
	for _, p := range a.cfg.Profiles {
		if seen[p.ModelID] {
			continue
		}
		seen[p.ModelID] = true
		model, err := hex.DecodeString(p.ModelID)
		if err != nil || len(model) != 32 {
			a.cfg.Logger.Error("admission check: model id is not 32 bytes of hex", "model", p.ModelID)
			continue
		}
		view, err := a.read(ctx, p.ModelID, model)
		if err != nil {
			settled = false
			a.cfg.Logger.Warn("admission check: the state on the chain is not known", "model", p.ModelID, "err", err)
			continue
		}
		if admissionOpen(view) {
			delete(a.tries, p.ModelID)
			continue
		}
		settled = false
		if view.State != nil && !view.Retry {
			delete(a.tries, p.ModelID) // waiting, running, or failed and not due
			continue
		}
		// A request that the chain would refuse is a failed transaction in a block: a reference
		// node takes no order, and one that is being set up does not serve the model yet.
		reason, err := a.cfg.Chain.AdmissionCheckRefusal(ctx, a.cfg.Operator, model)
		if err != nil {
			a.cfg.Logger.Warn("admission check: the state on the chain is not known", "model", p.ModelID, "err", err)
			continue
		}
		if a.refused[p.ModelID] != reason {
			a.refused[p.ModelID] = reason
			if reason != "" {
				a.cfg.Logger.Info("admission check not asked for; the node goes on looking", "model", p.ModelID, "reason", reason)
			}
		}
		if reason == "" {
			a.ask(ctx, p.ModelID, model)
		}
	}
	return settled
}

func (a *AdmissionChecks) ask(ctx context.Context, modelHex string, model []byte) {
	try := a.tries[modelHex]
	if a.cfg.Submitter == nil || a.cfg.Now().Before(try.next) {
		return
	}
	tx, addr := a.cfg.Submitter()
	if tx == nil || addr == "" {
		return // the workload is not active yet
	}
	try.wait = min(max(2*try.wait, admissionRetry), admissionIdlePoll)
	try.next = a.cfg.Now().Add(try.wait)
	a.tries[modelHex] = try
	if err := a.submit(ctx, tx, addr, modelHex, model); err != nil {
		if ctx.Err() == nil {
			a.cfg.Logger.Warn("admission check: the request was not taken; this node gets no order of the model until it passes one",
				"model", modelHex, "again_in", try.wait.String(), "err", err)
		}
		return
	}
	a.cfg.Logger.Info("admission check requested; a check order follows, and orders from the epoch after it is passed", "model", modelHex)
}

func (a *AdmissionChecks) submit(ctx context.Context, tx txclient.Client, addr, modelHex string, model []byte) error {
	height, err := a.cfg.Chain.CommittedHeight(ctx)
	if err != nil {
		return err
	}
	payload, err := txclient.MarshalDispatchMessage(txclient.MsgRequestAdmissionCheck,
		&hubv1.MsgRequestAdmissionCheck{SubmitterAddress: addr, OperatorAddress: a.cfg.Operator, ModelId: model})
	if err != nil {
		return err
	}
	// The height makes every request a transaction of its own in the local records.
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: fmt.Sprintf("admission-%s-%d", modelHex[:16], height), Kind: txclient.MsgRequestAdmissionCheck,
		Payload: payload, MaterialDigest: codec.HashWithDomain("TRUEOPEN_V1_ADMISSION_REQUEST_V1", payload), CallerRetries: true})
	if err != nil {
		return err
	}
	if obs.Rejected {
		return errors.New(obs.RejectReason)
	}
	return nil
}

func (a *AdmissionChecks) read(ctx context.Context, modelHex string, model []byte) (chainclient.AdmissionCheckView, error) {
	view, err := a.cfg.Chain.AdmissionCheck(ctx, a.cfg.Operator, model)
	if err == nil {
		a.mu.Lock()
		a.open[modelHex] = admissionOpen(view)
		a.mu.Unlock()
	}
	return view, err
}

// admissionOpen: no check stands between the node and the orders of the model. A pass
// that only counts from the next epoch is one too: until then no order comes.
func admissionOpen(view chainclient.AdmissionCheckView) bool {
	return view.Rule == 0 || view.State.GetStatus() == hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PASSED
}

// Refusal is why an order of the model is not taken, or nil: a node that is not admitted
// takes an order only while the chain waits for its check order, since no other order
// could be recorded for it. The chain is read only until the model is open; a read that
// fails refuses nothing.
func (a *AdmissionChecks) Refusal(ctx context.Context, modelHex string) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	open := a.open[modelHex]
	a.mu.Unlock()
	if open {
		return nil
	}
	model, err := hex.DecodeString(modelHex)
	if err != nil {
		return nil
	}
	view, err := a.read(ctx, modelHex, model)
	if err != nil || admissionOpen(view) || view.State.GetStatus() == hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PENDING {
		return nil
	}
	return fmt.Errorf("the admission check of the model is %s: no order can be recorded for this node", view.State.GetStatus())
}

// Awaited reports whether the admission check kept this node out of the draw of the
// snapshot. A snapshot that is gone counts as an ordinary one, as on the chain.
func (a *AdmissionChecks) Awaited(ctx context.Context, snapshotID, model []byte, version uint32) (bool, error) {
	if a == nil {
		return false, nil
	}
	key := fmt.Sprintf("%x/%x/%d", snapshotID, model, version)
	a.mu.Lock()
	awaited, known := a.awaited[key]
	a.mu.Unlock()
	if known {
		return awaited, nil
	}
	awaited, err := a.cfg.Chain.AwaitedAdmission(ctx, snapshotID, a.cfg.Operator, model, version)
	// The members of an old snapshot are gone before the snapshot is.
	if errors.Is(err, chainclient.ErrNotFound) || errors.Is(err, chainclient.ErrFailedPrecondition) {
		return false, nil
	}
	if err != nil {
		return false, builderclient.Retryable(fmt.Errorf("admission check in the candidate pool: %w", err))
	}
	a.mu.Lock()
	if len(a.awaited) >= admissionAnswers {
		clear(a.awaited)
	}
	a.awaited[key] = awaited
	a.mu.Unlock()
	return awaited, nil
}

// awaitedTicket is Awaited for the pool of a ticket this node stored.
func (a *AdmissionChecks) awaitedTicket(ctx context.Context, rec layout.DispatchRecord) (bool, error) {
	if a == nil {
		return false, nil
	}
	t, err := storedTicket(rec)
	if err != nil {
		return false, err
	}
	model, err := hex.DecodeString(rec.ModelID)
	if err != nil {
		return false, err
	}
	return a.Awaited(ctx, t.GetCandidatePoolSnapshotId(), model, rec.ProfileVersion)
}
