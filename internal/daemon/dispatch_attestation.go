package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Input attestation (wire PHASE1_CONTRACT "Input attestation"): on an order
// under a row of DispatchParamsV1.input_attestation_schedule, the accept can
// say that the complete order input has arrived here. It is said only for a
// ticket that carries issue_height, on a stream whose Builder declared it, and
// only after the input was checked against the order. The input is stored behind
// the accept, off the work lock, or before it with StoreInputBeforeAccept.
// Everything else is answered as before.

const (
	// defaultIssueHeightTolerance is the default IssueHeightTolerance.
	defaultIssueHeightTolerance = 50
	// attestationRefreshEvery is how often the schedule is read again. A row is
	// published at least an epoch and the record deadline ahead, so a list this
	// old has every row that is in force.
	attestationRefreshEvery = 30 * time.Second

	// defaultAttestationAnswerMargin is the default AttestationAnswerMargin.
	defaultAttestationAnswerMargin = 400 * time.Millisecond
	// inputPendingMargin is how long before answer_by_ms a missing input is
	// reported.
	inputPendingMargin = 100 * time.Millisecond

	classTicketAttestation = "ticket_input_attestation"
	classTicketIssueHeight = "ticket_issue_height"
	classInputNotReceived  = "input_not_received"
	classInputNotStored    = "input_not_stored"

	reasonInputNotReceived = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_INPUT_NOT_RECEIVED
)

// inputAttester is the part of a Builder's stream that input attestation needs;
// *dispatchstream.Session has it.
type inputAttester interface {
	AttestsInput() bool
	SendInputPending(*nexusv1.DispatchInputPendingV1) error
}

// offerAttestation is how one offer's accept deals with input_held.
type offerAttestation struct {
	// on: the accept carries input_held once the input has arrived.
	on bool
	// required: without the input there is no accept.
	required bool
	// answerBy is the ticket's answer_by_ms.
	answerBy time.Time
	// inline is the input that came with the offer, already checked against the
	// order; nil when the input is read from the Builder.
	inline []byte
}

// attestationSchedule is the list last read.
type attestationSchedule struct {
	rows []dispatch.InputAttestationRow
	at   time.Time
}

// refreshAttestationSchedule reads the list again when it is due. It takes no
// work lock.
func (d *Dispatcher) refreshAttestationSchedule(ctx context.Context, height uint64) error {
	now := d.cfg.Now()
	if s := d.attestation.Load(); s != nil && now.Sub(s.at) < attestationRefreshEvery {
		return nil
	}
	p, err := d.cfg.Chain.DispatchParamsAt(ctx, height)
	if err != nil {
		return err
	}
	d.attestation.Store(&attestationSchedule{rows: p.InputAttestation, at: now})
	return nil
}

// attestationFor decides input attestation for one offer. v is the refusal of a
// ticket that does not fit its order's row.
func (d *Dispatcher) attestationFor(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, o *taskv1.TaskOrderV3, height uint64) (a offerAttestation, v *verdict, err error) {
	carries := t.GetIssueHeight() != 0
	s := d.attestation.Load()
	if s == nil {
		if !carries {
			return a, nil, nil // before the first Sweep: the ticket asks for nothing
		}
		if err := d.refreshAttestationSchedule(ctx, height); err != nil {
			return a, nil, builderclient.Retryable(err)
		}
		s = d.attestation.Load()
	}
	row := dispatch.InputAttestationRowAt(s.rows, dispatch.InputAttestationRuleHeight(o.GetEarliestSubmitHeight(), t.GetBoundChangeHeight()))
	builderSide := func(class, format string, args ...any) *verdict {
		v := refuse(reasonInvalid, class, format, args...)
		v.builderSide = true
		return v
	}
	stream, _ := d.cfg.Builders[builder].(inputAttester)
	declared := stream != nil && stream.AttestsInput()
	switch {
	case row.Mode == dispatch.InputAttestationOff:
		if carries {
			return a, builderSide(classTicketAttestation, "the ticket carries issue_height, the order has no input attestation"), nil
		}
		return a, nil, nil
	case !carries && row.Mode < dispatch.InputAttestationRequired:
		return a, nil, nil
	case !carries:
		return a, builderSide(classTicketAttestation, "the order needs a ticket with issue_height"), nil
	}
	if issued := t.GetIssueHeight(); max(issued, height)-min(issued, height) > d.cfg.IssueHeightTolerance {
		return a, builderSide(classTicketIssueHeight, "issue_height %d is more than %d blocks from height %d", issued, d.cfg.IssueHeightTolerance, height), nil
	}
	if !declared {
		if row.Mode == dispatch.InputAttestationRequired {
			return a, builderSide(classTicketAttestation, "the order needs input attestation, the stream did not declare it"), nil
		}
		return a, nil, nil
	}
	return offerAttestation{
		on: true, required: row.Mode == dispatch.InputAttestationRequired || row.MaxUnwitnessedSkips != 0,
		answerBy: time.UnixMilli(int64(min(t.GetAnswerByMs(), math.MaxInt64))),
	}, nil, nil
}

// holdInput stores the verified input before an accept that says so, and reports
// whether the accept may. The files are synced by the evidence store; its index
// entry is written ahead of the accept's record in the same WAL, and nothing is
// sent before that WAL is synced (flushDurable, sendPending).
func (d *Dispatcher) holdInput(ctx context.Context, rec layout.DispatchRecord, input []byte) bool {
	defer offerTimingFrom(ctx).since("hold_input", time.Now())
	start := time.Now()
	if err := d.publishInput(ctx, rec, input); err != nil {
		d.cfg.Logger.Warn("order input not stored before the accept", "builder", rec.Builder, "ticket", rec.TicketHash.String(), "err", err)
		return false
	}
	d.cfg.Logger.Debug("order input stored before the accept", "ticket", rec.TicketHash.String(), "input_bytes", len(input),
		"elapsed_us", time.Since(start).Microseconds())
	return true
}

// sendInputPending tells the Builder that the input is not here yet. The ticket
// stays unanswered.
func (d *Dispatcher) sendInputPending(rec layout.StoredHash, builder string, taskID []byte) {
	stream, ok := d.cfg.Builders[builder].(inputAttester)
	if !ok {
		return
	}
	if err := stream.SendInputPending(&nexusv1.DispatchInputPendingV1{TaskId: bytes.Clone(taskID), DispatchTicketHash: bytes.Clone(rec[:])}); err != nil {
		d.cfg.Logger.Info("input pending not sent", "builder", builder, "ticket", rec.String(), "err", err)
	}
}

// startHeldInput starts the inference of an accept that said input_held, from the
// stored input. started is false when the input is not in the store or the accept
// is not on the stream in time; the input is then asked for like any other, which
// the Builder serves only if it took the accept.
func (d *Dispatcher) startHeldInput(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord, deadline time.Time) (started bool) {
	if !d.inputStored(ctx, rec) || !d.acceptOnTheWire(ctx, enq, rec, deadline) {
		return false
	}
	if err := d.startCommittedInput(ctx, rec); err != nil {
		d.cfg.Logger.Warn("inference not started from the stored input; requesting it", "ticket", rec.TicketHash.String(), "err", err)
		return false
	}
	return true
}

// inputStored reports whether the evidence store has rec's input, by its bytes.
func (d *Dispatcher) inputStored(ctx context.Context, rec layout.DispatchRecord) bool {
	in, err := d.cfg.Inputs.ReadTaskKind(ctx, codec.Hash(rec.TaskHash), string(layout.ArtifactTaskInput))
	return err == nil && uint64(len(in)) == rec.InputSizeBytes && sha256.Sum256(in) == [32]byte(rec.InputHash)
}

// inputAtHand reports whether rec's input is staged in memory or stored.
func (d *Dispatcher) inputAtHand(ctx context.Context, rec layout.DispatchRecord) bool {
	d.offerMu.Lock()
	c := d.offerChecks[rec.TicketHash]
	staged := len(d.inlineInputs[rec.TicketHash]) > 0 || (c != nil && c.input != nil)
	d.offerMu.Unlock()
	return staged || d.inputStored(ctx, rec)
}

// storeInputAsync stores the input of an accept that is not on the stream yet,
// without starting anything. While it runs the sweep leaves the ticket alone
// (inputCommitInFlight).
func (d *Dispatcher) storeInputAsync(rec layout.DispatchRecord, input []byte) {
	d.offerMu.Lock()
	d.inputCommits[rec.TicketHash] = struct{}{}
	d.offerMu.Unlock()
	d.inputCommitWG.Add(1)
	go func() {
		defer d.inputCommitWG.Done()
		defer func() {
			d.offerMu.Lock()
			delete(d.inputCommits, rec.TicketHash)
			d.offerMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), inlineInputCommitTimeout)
		defer cancel()
		defer d.syncInputCommit(rec.TicketHash)
		if err := d.publishInput(ctx, rec, input); err != nil {
			d.cfg.Logger.Warn("order input not stored behind the accept", "ticket", rec.TicketHash.String(), "err", err)
		}
	}()
}
