package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// attestHarness is a dispatch harness under one input attestation row. The
// timers of the offer-stage read are held, so a test fires them.
type attestHarness struct {
	*dispatchHarness
	inputs *failingInputs
	first  bool // StoreInputBeforeAccept

	mu     sync.Mutex
	timers []heldTimer
}

type heldTimer struct {
	after time.Duration
	run   func()
}

// failingInputs is the evidence store, failing its first fail writes.
type failingInputs struct {
	*evidence.Store
	mu   sync.Mutex
	fail int
	// hold, when set, keeps every write until it is closed; writing then says
	// that one has begun.
	hold, writing chan struct{}
}

func (f *failingInputs) Write(ctx context.Context, r evidence.WriteRequest) (evidence.Ref, error) {
	f.mu.Lock()
	failed := f.fail > 0
	if failed {
		f.fail--
	}
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		f.writing <- struct{}{}
		<-hold
	}
	if failed {
		return evidence.Ref{}, errors.New("no space left on device")
	}
	return f.Store.Write(ctx, r)
}

const attestAnswerByMs = 10_001_000 // one second after the harness clock, one before the accept deadline

// newAttestHarness offers a ticket that carries the fields, on a stream that
// declared input attestation.
func newAttestHarness(t *testing.T, rows ...dispatch.InputAttestationRow) *attestHarness {
	t.Helper()
	h := &attestHarness{inputs: &failingInputs{}}
	h.dispatchHarness = newDispatchHarness(t, 2, func(c *DispatcherConfig) {
		inlineOn(c)
		h.inputs.Store = c.Inputs.(*evidence.Store)
		c.Inputs = h.inputs
		c.StoreInputBeforeAccept = h.first
	})
	h.holdTimers()
	h.a.attests = true
	h.chain.params.InputAttestation = rows
	h.fx.ticket.IssueHeight, h.fx.ticket.AnswerByMs = 149, attestAnswerByMs
	h.fx.signTicket(hrBuilderKey)
	return h
}

// storeFirst turns StoreInputBeforeAccept on.
func (h *attestHarness) storeFirst() { h.first, h.d.cfg.StoreInputBeforeAccept = true, true }

func (h *attestHarness) holdTimers() {
	h.d.afterFunc = func(after time.Duration, f func()) func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.timers = append(h.timers, heldTimer{after, f})
		return func() bool { return true }
	}
}

func modeRow(mode uint32) dispatch.InputAttestationRow {
	return dispatch.InputAttestationRow{EffectiveHeight: 1, Mode: mode}
}

// fire runs the timer held for after.
func (h *attestHarness) fire(t *testing.T, after time.Duration) {
	t.Helper()
	h.mu.Lock()
	i := slices.IndexFunc(h.timers, func(x heldTimer) bool { return x.after == after })
	if i < 0 {
		h.mu.Unlock()
		t.Fatalf("no timer after %s in %v", after, h.timers)
	}
	f := h.timers[i].run
	h.mu.Unlock()
	f()
}

// sent lists the messages enqueued to the Builder, short names.
func (h *attestHarness) sent() string {
	var names []string
	for _, m := range h.a.messages() {
		n := dispatchwire.Name(m)
		names = append(names, n[strings.LastIndex(n, ".")+1:])
	}
	return strings.Join(names, ",")
}

func (h *attestHarness) deliver(t *testing.T, input []byte) {
	t.Helper()
	if err := h.d.HandleInputResponse(context.Background(), hrBuilderA, h.fx.inputResponse(0, 1, input)); err != nil {
		t.Fatal(err)
	}
}

// answered waits until no offer-stage read is open.
func (h *attestHarness) answered(t *testing.T) layout.DispatchRecord {
	t.Helper()
	for range 1000 {
		h.d.offerMu.Lock()
		_, open := h.d.offerChecks[layout.StoredHash(h.fx.ticketHash())]
		h.d.offerMu.Unlock()
		if !open {
			h.d.waitInputCommits()
			return h.record(t)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the offer was not answered")
	return layout.DispatchRecord{}
}

// theAccept returns the one accept sent; there must be exactly one, signed.
func (h *attestHarness) theAccept(t *testing.T) *taskv1.DispatchAcceptV1 {
	t.Helper()
	var got *taskv1.DispatchAcceptV1
	for _, m := range h.a.messages() {
		if a, ok := m.(*taskv1.DispatchAcceptV1); ok {
			if got != nil {
				t.Fatalf("two accepts for one ticket: %s", h.sent())
			}
			got = a
		}
	}
	if got == nil {
		t.Fatalf("no accept: %s", h.sent())
	}
	cortexSigned(t, got, got.GetServiceSignature())
	return got
}

func (h *attestHarness) stored() bool {
	got, err := h.ev.ReadTaskKind(context.Background(), codec.Hash(h.fx.taskHash()), string(layout.ArtifactTaskInput))
	return err == nil && bytes.Equal(got, h.fx.input)
}

// offerInline hands over an offer with its input and waits for the answer.
func (h *attestHarness) offerInline(t *testing.T) {
	t.Helper()
	if err := h.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(h.dispatchHarness)); err != nil {
		t.Fatal(err)
	}
	h.answered(t)
}

func (h *attestHarness) offer(t *testing.T) {
	t.Helper()
	if err := h.handle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (h *attestHarness) plainTicket() {
	h.fx.ticket.IssueHeight, h.fx.ticket.AnswerByMs = 0, 0
	h.fx.signTicket(hrBuilderKey)
}

func (h *attestHarness) requireRefused(t *testing.T, reason taskv1.DispatchRejectReasonV1, class string) {
	t.Helper()
	rec := h.record(t)
	if rec.State != layout.DispatchRejected || rec.RejectReason != int32(reason) || rec.RejectClass != class {
		t.Fatalf("record = %s reason %d class %q (%s), want reason %d class %q", rec.State, rec.RejectReason, rec.RejectClass, rec.StateReason, reason, class)
	}
	msgs := h.a.messages()
	rej, ok := msgs[len(msgs)-1].(*taskv1.DispatchRejectV1)
	if !ok || rej.GetRejectReason() != reason || strings.Contains(h.sent(), "Accept") {
		t.Fatalf("sent %s, want one reject with reason %d", h.sent(), reason)
	}
	if h.leaseHeld(t) || len(h.infer.starts()) != 0 {
		t.Fatal("a refused offer kept its lease or started")
	}
}

// With no row in force nothing changes, whatever the stream declared: the
// accept goes first, says nothing about the input, and the input is requested
// behind it.
func TestInputAttestationOffKeepsThePath(t *testing.T) {
	for name, rows := range map[string][]dispatch.InputAttestationRow{
		"no rows": nil, "mode 0": {modeRow(0)}, "a later row": {{EffectiveHeight: 1 << 40, Mode: 2}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, rows...)
			h.plainTicket()
			h.offer(t)
			if got := h.sent(); got != "DispatchAcceptV1,DispatchInputRequestV1" {
				t.Fatalf("sent = %s", got)
			}
			if h.theAccept(t).GetInputHeld() || h.record(t).InputHeld || len(h.timers) != 0 {
				t.Fatal("an accept without input attestation says input_held")
			}
		})
	}
	h := newAttestHarness(t)
	h.offer(t)
	h.requireRefused(t, reasonInvalid, classTicketAttestation)
}

// The bytes are the order's before the accept that says so is signed, and with
// StoreInputBeforeAccept they are stored too; the inference starts from the
// stored input with no further read.
func TestInputHeldIsSignedAfterTheInputArrived(t *testing.T) {
	for name, inline := range map[string]bool{"inline": true, "read": false} {
		for i := range uint32(4) {
			mode, first := i%2+1, i > 1
			t.Run(fmt.Sprintf("%s/mode %d/store first %v", name, mode, first), func(t *testing.T) {
				h := newAttestHarness(t, modeRow(mode))
				if first {
					h.storeFirst()
				}
				var storedAtSign []bool
				h.signCancel = func() {}
				h.signDuring = func(context.CancelFunc) { storedAtSign = append(storedAtSign, h.stored()) }
				want := "DispatchAcceptV1"
				if inline {
					h.offerInline(t)
				} else {
					h.offer(t)
					if got := h.sent(); got != "DispatchInputRequestV1" {
						t.Fatalf("before the input: sent = %s", got)
					}
					h.deliver(t, h.fx.input)
					want = "DispatchInputRequestV1,DispatchAcceptV1"
				}
				rec := h.answered(t)
				if !h.theAccept(t).GetInputHeld() || !rec.InputHeld || !rec.InputCommitted || rec.State != layout.DispatchAccepted {
					t.Fatalf("record = %s held %v committed %v", rec.State, rec.InputHeld, rec.InputCommitted)
				}
				if len(storedAtSign) == 0 || storedAtSign[len(storedAtSign)-1] != first || !h.stored() {
					t.Fatalf("stored when the accept was signed: %v, want %v; stored now: %v", storedAtSign, first, h.stored())
				}
				if got := h.sent(); got != want || len(h.infer.starts()) != 1 {
					t.Fatalf("sent = %s, starts = %d", got, len(h.infer.starts()))
				}
			})
		}
	}
}

// Under mode 1 a Builder that did not declare the header, or a ticket without
// the fields, gets the accept it always got.
func TestInputAttestationOptionalFallsBack(t *testing.T) {
	for name, setup := range map[string]func(*attestHarness){
		"not declared":   func(h *attestHarness) { h.a.attests = false },
		"without fields": func(h *attestHarness) { h.plainTicket() },
	} {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, modeRow(1))
			setup(h)
			h.offer(t)
			if got := h.sent(); got != "DispatchAcceptV1,DispatchInputRequestV1" || h.theAccept(t).GetInputHeld() {
				t.Fatalf("sent = %s", got)
			}
		})
	}
	// Not here by answer_by_ms, or not the order's bytes: the accept leaves the
	// field out, and the input is requested behind it.
	for name, answer := range map[string]func(*testing.T, *attestHarness){
		"late":        func(t *testing.T, h *attestHarness) { h.fire(t, time.Second-defaultAttestationAnswerMargin) },
		"other bytes": func(t *testing.T, h *attestHarness) { h.deliver(t, bytes.Repeat([]byte{'x'}, len(h.fx.input))) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, modeRow(1))
			h.offer(t)
			answer(t, h)
			rec := h.answered(t)
			if rec.State != layout.DispatchAccepted || rec.InputHeld || h.theAccept(t).GetInputHeld() || len(h.a.pending) != 0 {
				t.Fatalf("record = %s held %v", rec.State, rec.InputHeld)
			}
			if got := h.sent(); got != "DispatchInputRequestV1,DispatchAcceptV1,DispatchInputRequestV1" {
				t.Fatalf("sent = %s", got)
			}
		})
	}
}

// Inline bytes that are not the order's input are input that has not arrived:
// the node reads it instead of refusing the ticket.
func TestInputAttestationReadsWhenInlineBytesDiffer(t *testing.T) {
	h := newAttestHarness(t, modeRow(1))
	offer := inlineOffer(h.dispatchHarness)
	offer.InlineInput[0] ^= 1
	if err := h.d.HandleOffer(context.Background(), hrBuilderA, offer); err != nil {
		t.Fatal(err)
	}
	if got := h.sent(); got != "DispatchInputRequestV1" {
		t.Fatalf("sent = %s", got)
	}
	h.deliver(t, h.fx.input)
	if !h.answered(t).InputHeld || !h.theAccept(t).GetInputHeld() {
		t.Fatal("the input read after the inline bytes is not attested")
	}
}

// Under mode 2 the ticket must carry the fields and the stream must have
// declared the header.
func TestInputAttestationRequiredNeedsTicketAndStream(t *testing.T) {
	h := newAttestHarness(t, modeRow(2))
	h.plainTicket()
	if err := h.d.Sweep(context.Background()); err != nil { // Run sweeps first
		t.Fatal(err)
	}
	h.offer(t)
	h.requireRefused(t, reasonInvalid, classTicketAttestation)

	h = newAttestHarness(t, modeRow(2))
	h.a.attests = false
	h.offer(t)
	h.requireRefused(t, reasonInvalid, classTicketAttestation)
}

// Where the input is needed, a missing one is reported once before answer_by_ms and
// the wait goes on: the input that then arrives is accepted, and one that never
// does is rejected INPUT_NOT_RECEIVED.
func TestInputAttestationRequiredWaitsForTheInput(t *testing.T) {
	rows := map[string]dispatch.InputAttestationRow{
		"mode 2": modeRow(2), "skips": {EffectiveHeight: 1, Mode: 1, MaxUnwitnessedSkips: 2},
	}
	for name, row := range rows {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, row)
			h.offer(t)
			h.fire(t, time.Second-inputPendingMargin)
			th := h.fx.ticketHash()
			if len(h.a.pending) != 1 || !bytes.Equal(h.a.pending[0].GetDispatchTicketHash(), th[:]) || h.sent() != "DispatchInputRequestV1" {
				t.Fatalf("pending = %v, sent = %s", h.a.pending, h.sent())
			}
			h.deliver(t, bytes.Repeat([]byte{'x'}, len(h.fx.input)))
			for range 1000 { // the read is open again
				h.d.offerMu.Lock()
				c := h.d.offerChecks[layout.StoredHash(th)]
				open := c != nil && !c.checking && len(c.chunks) == 0
				h.d.offerMu.Unlock()
				if open {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			for range 1000 { // and the input is asked for once more
				if len(h.a.messages()) > 1 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if got := h.sent(); got != "DispatchInputRequestV1,DispatchInputRequestV1" {
				t.Fatalf("after other bytes: sent = %s", got)
			}
			h.deliver(t, h.fx.input)
			if !h.answered(t).InputHeld || !h.theAccept(t).GetInputHeld() {
				t.Fatal("the late input is not attested")
			}

			h = newAttestHarness(t, row)
			h.offer(t)
			h.fire(t, time.Second-inputPendingMargin)
			h.mu.Lock()
			last := h.timers[0]
			h.mu.Unlock()
			if last.after <= time.Second || last.after >= 2*time.Second {
				t.Fatalf("the last answer is due after %s", last.after)
			}
			last.run()
			h.answered(t)
			h.requireRefused(t, reasonInputNotReceived, classInputNotReceived)
			if len(h.a.pending) != 1 {
				t.Fatalf("%d pending messages", len(h.a.pending))
			}
		})
	}
}

// issue_height is compared with this node's height, both ways.
func TestInputAttestationIssueHeightTolerance(t *testing.T) {
	for _, tc := range []struct {
		issued uint64
		ok     bool
	}{{100, true}, {99, false}, {200, true}, {201, false}} {
		h := newAttestHarness(t, modeRow(1))
		h.fx.ticket.IssueHeight = tc.issued
		h.fx.signTicket(hrBuilderKey)
		h.offerInline(t)
		if tc.ok {
			if !h.theAccept(t).GetInputHeld() {
				t.Fatalf("issue_height %d at 150 not attested", tc.issued)
			}
			continue
		}
		h.requireRefused(t, reasonInvalid, classTicketIssueHeight)
	}
}

// With StoreInputBeforeAccept an input that could not be stored is never
// attested.
func TestInputNotStoredIsNotAttested(t *testing.T) {
	h := newAttestHarness(t, modeRow(1))
	h.storeFirst()
	h.inputs.fail = 1
	h.offerInline(t)
	if rec := h.record(t); rec.State != layout.DispatchAccepted || rec.InputHeld || h.theAccept(t).GetInputHeld() {
		t.Fatalf("record = %s held %v", rec.State, rec.InputHeld)
	}

	h = newAttestHarness(t, modeRow(2))
	h.storeFirst()
	h.inputs.fail = 1
	h.offerInline(t)
	h.requireRefused(t, reasonNoCapacity, classInputNotStored)

	h = newAttestHarness(t, modeRow(2))
	h.storeFirst()
	h.inputs.fail = 1
	h.offer(t)
	h.deliver(t, h.fx.input)
	h.answered(t)
	h.requireRefused(t, reasonNoCapacity, classInputNotStored)
}

// After a restart the stored accept is what a redelivered offer gets, byte for
// byte, and a recorded order starts from the stored input without a read.
func TestInputHeldSurvivesARestart(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprintf("store first %v", first), func(t *testing.T) { inputHeldSurvivesARestart(t, first) })
	}
}

func inputHeldSurvivesARestart(t *testing.T, first bool) {
	ctx := context.Background()
	h := newAttestHarness(t, modeRow(1))
	if first {
		h.storeFirst()
	}
	h.a.setFail(errors.New("outbox full"))
	_ = h.d.HandleOffer(ctx, hrBuilderA, inlineOffer(h.dispatchHarness)) // fails, or is answered later
	h.answered(t)
	before := h.record(t)
	if h.sent() != "" {
		t.Fatalf("sent = %s", h.sent())
	}
	if !before.InputHeld || before.InputCommitted || !h.stored() {
		t.Fatalf("record held %v committed %v stored %v", before.InputHeld, before.InputCommitted, h.stored())
	}
	h.a.setFail(nil)
	h.a.noFlush = true // the accept is not known to be on the stream: nothing starts
	h.open()
	h.holdTimers()
	h.offer(t)
	if got := h.record(t); !bytes.Equal(got.Accept, before.Accept) || !h.theAccept(t).GetInputHeld() || len(h.infer.starts()) != 0 {
		t.Fatalf("the redelivered offer got another accept, or started %d", len(h.infer.starts()))
	}
	sent := h.sent()
	h.recordLands(t)
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got := h.record(t); !got.InputCommitted || len(h.infer.starts()) != 1 || h.sent() != sent {
		t.Fatalf("committed %v, starts %d, sent %s", got.InputCommitted, len(h.infer.starts()), h.sent())
	}
}

// The schedule is read once and kept; an offer without the fields never reads it.
func TestInputAttestationScheduleIsNotReadPerOffer(t *testing.T) {
	h := newAttestHarness(t, modeRow(1))
	for round := uint32(1); round <= 2; round++ {
		h.fx.ticket.DispatchRound = round
		h.fx.signTicket(hrBuilderKey)
		h.offerInline(t)
	}
	if got := h.chain.callCount("DispatchParamsAt"); got != 1 {
		t.Fatalf("the schedule was read %d times for two offers", got)
	}
	ctx := context.Background()
	h.chain.with(func(f *fakeDispatchChain) { f.params.InputAttestation = nil })
	first := h.d.attestation.Load()
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if h.d.attestation.Load() != first {
		t.Fatal("the schedule was read again before it was due")
	}
	h.now = h.now.Add(attestationRefreshEvery)
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.d.attestation.Load().rows) != 0 {
		t.Fatal("the schedule was not read again when due")
	}
}

// A recorded order whose stored input cannot be started asks the Builder for it.
func TestInputHeldFallsBackToARequestOnceRecorded(t *testing.T) {
	ctx := context.Background()
	h := newAttestHarness(t, modeRow(1))
	h.infer.setErrs(errors.New("not now"), nil)
	h.offerInline(t)
	h.recordLands(t)
	requests := func() int { return strings.Count(h.sent(), "DispatchInputRequestV1") }
	before := requests()
	h.now = h.now.Add(time.Minute)
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got := requests(); got != before+1 {
		t.Fatalf("%d input requests after the sweep, want %d", got, before+1)
	}
	h.infer.setErrs(nil, nil)
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.record(t).InputCommitted || requests() != before+1 {
		t.Fatal("the stored input was not used once it could be")
	}
}

// Under mode 1 the answer is due before answer_by_ms by the configured margin,
// which is what is left to sign, store and send it; the missing input is
// reported before answer_by_ms too.
func TestInputAttestationAnswersBeforeAnswerBy(t *testing.T) {
	for _, margin := range []time.Duration{defaultAttestationAnswerMargin, 650 * time.Millisecond} {
		h := newAttestHarness(t, modeRow(1))
		h.d.cfg.AttestationAnswerMargin = margin
		h.offer(t)
		if len(h.timers) != 1 || h.timers[0].after >= time.Second || h.timers[0].after != time.Second-margin {
			t.Fatalf("timers %v, want one %s before answer_by_ms", h.timers, margin)
		}
	}
	h := newAttestHarness(t, modeRow(2))
	h.offer(t)
	if len(h.timers) != 2 || h.timers[1].after >= time.Second {
		t.Fatalf("timers %v, want the second before answer_by_ms", h.timers)
	}
	// Too little time before answer_by_ms: the accept goes at once, unattested.
	h = newAttestHarness(t, modeRow(1))
	h.storeFirst()
	h.d.cfg.AttestationAnswerMargin = 900 * time.Millisecond
	h.offerInline(t)
	if h.theAccept(t).GetInputHeld() || len(h.timers) != 0 || len(h.infer.starts()) != 1 {
		t.Fatal("an inline offer with no time to store its input is not accepted as before")
	}
}

// While one order's input is being written the work lock is free, and the
// answer that is due before the write ends is the accept of an offer whose
// input is not stored.
func TestInputIsStoredOutsideTheWorkLock(t *testing.T) {
	ctx := context.Background()
	for name, mode := range map[string]uint32{"mode 1": 1, "mode 2": 2} {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, modeRow(mode))
			h.storeFirst()
			h.inputs.hold, h.inputs.writing = make(chan struct{}), make(chan struct{}, 4)
			if err := h.d.HandleOffer(ctx, hrBuilderA, inlineOffer(h.dispatchHarness)); err != nil {
				t.Fatal(err)
			}
			<-h.inputs.writing
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if err := h.d.lock(lctx); err != nil {
				t.Fatalf("the work lock is held during the write: %v", err)
			}
			h.d.unlock()
			if h.sent() != "" {
				t.Fatalf("answered before the input is stored: %s", h.sent())
			}
			h.mu.Lock()
			due := h.timers[0].run
			h.mu.Unlock()
			answered := make(chan struct{})
			go func() { defer close(answered); due() }()
			if mode == 2 {
				<-answered
				close(h.inputs.hold)
				h.answered(t)
				h.requireRefused(t, reasonNoCapacity, classInputNotStored)
				if len(h.a.pending) != 0 {
					t.Fatal("an input that came with the offer is reported missing")
				}
				return
			}
			<-h.inputs.writing // the accept is out; its input is committed as before
			if h.theAccept(t).GetInputHeld() {
				t.Fatal("the accept says the input is stored")
			}
			close(h.inputs.hold)
			<-answered
			if rec := h.answered(t); rec.InputHeld || !rec.InputCommitted || len(h.infer.starts()) != 1 || h.sent() != "DispatchAcceptV1" {
				t.Fatalf("held %v committed %v starts %d sent %s", rec.InputHeld, rec.InputCommitted, len(h.infer.starts()), h.sent())
			}
		})
	}
}

// By default the accept goes first: while the input is being written it is out,
// the work lock is free and nothing has started.
func TestInputIsStoredBehindTheAccept(t *testing.T) {
	ctx := context.Background()
	for name, inline := range map[string]bool{"inline": true, "read": false} {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, modeRow(2))
			h.inputs.hold, h.inputs.writing = make(chan struct{}), make(chan struct{}, 4)
			handled := make(chan error, 1)
			if inline {
				go func() { handled <- h.d.HandleOffer(ctx, hrBuilderA, inlineOffer(h.dispatchHarness)) }()
			} else {
				h.offer(t)
				h.deliver(t, h.fx.input)
				handled <- nil
			}
			<-h.inputs.writing
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if err := h.d.lock(lctx); err != nil {
				t.Fatalf("the work lock is held during the write: %v", err)
			}
			h.d.unlock()
			if !h.theAccept(t).GetInputHeld() || h.stored() || len(h.infer.starts()) != 0 {
				t.Fatalf("stored %v, starts %d", h.stored(), len(h.infer.starts()))
			}
			sent := h.sent()
			close(h.inputs.hold)
			if err := <-handled; err != nil {
				t.Fatal(err)
			}
			if inline && !h.record(t).InputCommitted {
				t.Fatal("the stream loop went on before the input was committed")
			}
			if rec := h.answered(t); !rec.InputCommitted || len(h.infer.starts()) != 1 || h.sent() != sent {
				t.Fatalf("committed %v, starts %d, sent %s", rec.InputCommitted, len(h.infer.starts()), h.sent())
			}
		})
	}
}

// An input lost behind its accept (it could not be written, or the node stopped
// first) is asked for again, also once the order is recorded.
func TestInputLostBehindTheAcceptIsRequested(t *testing.T) {
	ctx := context.Background()
	h := newAttestHarness(t, modeRow(1))
	h.inputs.fail = 1
	h.offerInline(t)
	if got := h.sent(); got != "DispatchAcceptV1,DispatchInputRequestV1" || !h.theAccept(t).GetInputHeld() || len(h.infer.starts()) != 0 {
		t.Fatalf("sent = %s, starts %d", got, len(h.infer.starts()))
	}
	h.recordLands(t)
	h.open()
	h.holdTimers()
	for range 2 { // asked for once, not on every sweep
		if err := h.d.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	asked := strings.Count(h.sent(), "DispatchInputRequestV1")
	h.now = h.now.Add(time.Minute)
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(h.sent(), "DispatchInputRequestV1"); asked != 1 || got != 2 {
		t.Fatalf("%d input requests, then %d", asked, got)
	}
	h.deliver(t, h.fx.input)
	if !h.record(t).InputCommitted || len(h.infer.starts()) != 1 || !h.stored() {
		t.Fatal("the requested input did not start the order")
	}
}

// An accept that certainly never left is not sent once its input is lost.
func TestUnsentAcceptWithoutItsInputIsNotSent(t *testing.T) {
	ctx := context.Background()
	h := newAttestHarness(t, modeRow(1))
	h.a.setFail(errors.New("outbox full"))
	h.inputs.fail = 1
	if err := h.d.HandleOffer(ctx, hrBuilderA, inlineOffer(h.dispatchHarness)); err == nil {
		t.Fatal("the accept was enqueued")
	}
	h.answered(t)
	if rec := h.record(t); rec.State != layout.DispatchAccepted || !rec.InputHeld || h.stored() {
		t.Fatalf("record = %s held %v stored %v", rec.State, rec.InputHeld, h.stored())
	}
	h.a.setFail(nil)
	h.open()
	h.holdTimers()
	if err := h.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := h.record(t); rec.State != layout.DispatchAcceptUnsent || h.sent() != "" || h.leaseHeld(t) {
		t.Fatalf("record = %s, sent = %s", rec.State, h.sent())
	}
}

// A sweep lets an input commit in flight take the work lock first, but does not
// wait for it for ever.
func TestSweepLetsInputCommitsGoFirst(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOnAsync)
	release := make(chan struct{})
	x.d.beforeInputCommitLock = func() { <-release }
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < sweepYield {
		t.Fatalf("the sweep ran after %v with a commit in flight", took)
	}
	close(release)
	x.d.waitInputCommits()
	if !x.record(t).InputCommitted {
		t.Fatal("the input was not committed")
	}
}

// A text order with an image in it is refused as the Builder's fault before the
// engine sees it, whether its input came with the offer or was read.
func TestMediaInputIsRefusedAtTheOffer(t *testing.T) {
	media := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:,x"}}]}]}`)
	for name, offer := range map[string]func(*testing.T, *attestHarness){
		"inline": func(t *testing.T, h *attestHarness) { h.offerInline(t) },
		"read": func(t *testing.T, h *attestHarness) {
			h.offer(t)
			h.deliver(t, h.fx.input)
			h.answered(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAttestHarness(t, modeRow(2))
			sum := sha256.Sum256(media)
			h.fx.input = media
			h.fx.order.Order.InputHash, h.fx.order.Order.InputSizeBytes = sum[:], uint64(len(media))
			h.fx.seal()
			offer(t, h)
			h.requireRefused(t, reasonInvalid, classMediaInput)
			if !h.record(t).RejectBuilderSide || h.stored() {
				t.Fatal("refused media input counts against this node or was stored")
			}
		})
	}
}
