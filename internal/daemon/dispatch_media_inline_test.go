package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// mediaOfferHarness offers an image order of wire's diffusion vectors, whole,
// to a node that serves its Profile through the fake step checker.
type mediaOfferHarness struct {
	*attestHarness
	diff *diffusionDaemonHarness
}

// newMediaOfferHarness takes inline media input at the recommended bound. With
// rows the ticket carries the input attestation fields; without, it does not.
// A nil input is the vectors' valid one.
func newMediaOfferHarness(t *testing.T, input []byte, rows ...dispatch.InputAttestationRow) *mediaOfferHarness {
	t.Helper()
	diff := newDiffusionDaemonHarness(t)
	a := &attestHarness{inputs: &failingInputs{}}
	a.dispatchHarness = newDispatchHarness(t, 2, func(c *DispatcherConfig) {
		c.InlineMediaInputMaxBytes = dispatch.RecommendedInlineMediaInputMaxBytes
		c.Diffusion = diff.worker
		a.inputs.Store = c.Inputs.(*evidence.Store)
		c.Inputs = a.inputs
	})
	a.holdTimers()
	h := &mediaOfferHarness{attestHarness: a, diff: diff}

	scope := freshScope(hrModelAB, 1)
	served := diff.f.profile(diff.f.registration)
	scope.Profile.Profile.RuntimeClass = served.RuntimeClass
	scope.Profile.Profile.TaskTypes = served.TaskTypes
	scope.Profile.Profile.VerificationProfile = served.VerificationProfile
	h.chain.scopes[config.MinPriceBidKey(hrModelAB, 1)] = scope

	if input == nil {
		input = diff.f.input
	}
	h.fx.input = input
	sum := sha256.Sum256(input)
	o := h.fx.order.Order
	o.InputHash, o.InputSizeBytes = sum[:], uint64(len(input))
	o.TaskType, o.GenerationParams.MaxOutputTokens = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 420
	h.chain.params.InputAttestation = rows
	if len(rows) > 0 {
		h.a.attests = true
		h.fx.ticket.IssueHeight, h.fx.ticket.AnswerByMs = 149, attestAnswerByMs
	}
	h.fx.seal()
	return h
}

// handleInline hands the Worker the offer with inline as its input.
func (h *mediaOfferHarness) handleInline(t *testing.T, inline []byte) {
	t.Helper()
	offer := h.fx.offer()
	offer.InlineInput = bytes.Clone(inline)
	if err := h.d.HandleOffer(context.Background(), hrBuilderA, offer); err != nil {
		t.Fatal(err)
	}
}

func (h *mediaOfferHarness) assembled() int {
	h.diff.service.mu.Lock()
	defer h.diff.service.mu.Unlock()
	return h.diff.service.assembled
}

func (h *mediaOfferHarness) requireInline(t *testing.T, used, unused uint64) {
	t.Helper()
	want := InlineOfferCounts{MediaUsed: used, MediaUnused: unused}
	if got := (&DispatchPlane{dispatcher: h.d}).InlineOfferCounts(); got != want {
		t.Fatalf("inline counts = %+v, want %+v", got, want)
	}
}

// requireStarted: one accept and nothing else went out, and the inference
// started once, from the stored input.
func (h *mediaOfferHarness) requireStarted(t *testing.T, held bool) {
	t.Helper()
	rec := h.answered(t)
	if rec.State != layout.DispatchAccepted || !rec.InputCommitted || rec.InputHeld != held {
		t.Fatalf("record = %s (%s) committed %v held %v, want accepted, committed, held %v", rec.State, rec.StateReason, rec.InputCommitted, rec.InputHeld, held)
	}
	if got := h.sent(); got != "DispatchAcceptV1" {
		t.Fatalf("sent = %s, want the accept and no input request", got)
	}
	if got := h.theAccept(t).GetInputHeld(); got != held {
		t.Fatalf("the accept says input_held %v, want %v", got, held)
	}
	if n := len(h.infer.starts()); n != 1 || !h.stored() {
		t.Fatalf("starts = %d, stored %v", n, h.stored())
	}
}

// requireRead: the offer went on as one without input, which starts with the
// offer-stage read.
func (h *mediaOfferHarness) requireRead(t *testing.T) {
	t.Helper()
	if got := h.sent(); got != "DispatchInputRequestV1" {
		t.Fatalf("sent = %s, want the offer-stage input request", got)
	}
	if n := len(h.infer.starts()); n != 0 || h.assembled() != 0 {
		t.Fatalf("starts %d, checks %d before the input was read", n, h.assembled())
	}
}

// The input that came with the offer of an image order takes the place of the
// offer-stage read: it is checked by the same rules, once, then the accept goes
// out, and the inference starts behind it from the stored input.
func TestInlineMediaInputReplacesTheOfferStageRead(t *testing.T) {
	h := newMediaOfferHarness(t, nil)
	startsAtFlush := -1
	h.a.onFlush = func() {
		if startsAtFlush < 0 {
			startsAtFlush = len(h.infer.starts())
		}
	}
	h.handleInline(t, h.fx.input)
	h.requireStarted(t, false)
	if startsAtFlush != 0 {
		t.Fatalf("starts when the accept was flushed = %d, want 0", startsAtFlush)
	}
	if n := h.assembled(); n != 1 {
		t.Fatalf("the input was checked %d times, want 1", n)
	}
	h.requireInline(t, 1, 0)

	// A redelivery of the answered offer changes nothing.
	h.handleInline(t, h.fx.input)
	h.d.waitInputCommits()
	if n := len(h.infer.starts()); n != 1 || h.assembled() != 1 {
		t.Fatalf("after a redelivery: starts %d, checks %d", n, h.assembled())
	}
}

// An accept under input attestation that says the input is held is true: the
// input of the offer is in the store when the offer is done with, with no read
// of it, whether the store comes before the accept or behind it, and whether
// or not the step checker could answer.
func TestInlineMediaInputHeldIsInHand(t *testing.T) {
	for _, mode := range []uint32{1, 2} {
		for _, first := range []bool{false, true} {
			for _, down := range []bool{false, true} {
				t.Run(fmt.Sprintf("mode %d/store first %v/checker down %v", mode, first, down), func(t *testing.T) {
					h := newMediaOfferHarness(t, nil, modeRow(mode))
					if first {
						h.storeFirst()
					}
					h.diff.service.assembleDown = down
					h.handleInline(t, h.fx.input)
					h.requireStarted(t, true)
				})
			}
		}
	}
}

// Input whose check is not done in time, or that there is no time to check, is
// accepted as input that was read is, and is still in hand.
func TestInlineMediaInputNotCheckedInTimeIsKept(t *testing.T) {
	for name, rows := range map[string][]dispatch.InputAttestationRow{"no attestation": nil, "mode 1": {modeRow(1)}, "mode 2": {modeRow(2)}} {
		t.Run(name+"/the check is late", func(t *testing.T) {
			h := newMediaOfferHarness(t, nil, rows...)
			h.diff.service.mu.Lock() // the step checker does not answer
			h.handleInline(t, h.fx.input)
			h.attestHarness.mu.Lock()
			n, fire := len(h.timers), h.timers[0].run
			h.attestHarness.mu.Unlock()
			if n != 1 {
				h.diff.service.mu.Unlock()
				t.Fatalf("%d timers, want the one that ends the check", n)
			}
			fire()
			h.diff.service.mu.Unlock()
			h.requireStarted(t, len(rows) > 0)
		})
		t.Run(name+"/no time for the check", func(t *testing.T) {
			h := newMediaOfferHarness(t, nil, rows...)
			h.now = time.UnixMilli(10_001_700)
			if len(rows) > 0 && rows[0].Mode == 1 {
				h.now = time.UnixMilli(10_000_500)
			}
			h.handleInline(t, h.fx.input)
			h.requireStarted(t, len(rows) > 0)
			if n := h.assembled(); n != 0 {
				t.Fatalf("the input was checked %d times with no time for it", n)
			}
		})
	}
}

// wire's second example: 65536 zero bytes, exactly the bound, match the ticket
// and are no request of the model. INVALID_TICKET, and nothing is kept.
func TestInlineMediaInputTheModelCannotTakeIsRefused(t *testing.T) {
	for name, rows := range map[string][]dispatch.InputAttestationRow{"no attestation": nil, "mode 2": {modeRow(2)}} {
		t.Run(name, func(t *testing.T) {
			h := newMediaOfferHarness(t, make([]byte, dispatch.RecommendedInlineMediaInputMaxBytes), rows...)
			h.handleInline(t, h.fx.input)
			h.answered(t)
			h.requireRefused(t, reasonInvalid, classDiffusionInputRefused)
			h.requireInline(t, 1, 0)
			if h.stored() {
				t.Fatal("refused input was stored")
			}
		})
	}
}

// Input that is not the order's is refused, or, under input attestation, has
// not arrived and is read.
func TestInlineMediaInputOfOtherBytes(t *testing.T) {
	h := newMediaOfferHarness(t, nil)
	h.handleInline(t, []byte("hello"))
	h.requireRefused(t, reasonInvalid, classInlineInputMismatch)
	if !h.record(t).RejectBuilderSide || h.assembled() != 0 {
		t.Fatal("the mismatch is not the Builder's, or its bytes were checked")
	}
	h.requireInline(t, 0, 1)

	h = newMediaOfferHarness(t, nil, modeRow(2))
	h.handleInline(t, []byte("hello"))
	h.requireRead(t)
	h.deliver(t, h.fx.input)
	if rec := h.answered(t); rec.State != layout.DispatchAccepted || !rec.InputHeld || len(h.infer.starts()) != 1 {
		t.Fatalf("record = %s held %v, starts %d", rec.State, rec.InputHeld, len(h.infer.starts()))
	}
}

// Input this node did not declare is put aside, never a reason to refuse: the
// offer then does what it does without the field.
func TestInlineMediaInputNotDeclaredIsPutAside(t *testing.T) {
	for name, tc := range map[string]struct {
		input []byte
		set   func(*DispatcherConfig)
	}{
		"off (default)":              {nil, func(c *DispatcherConfig) { c.InlineMediaInputMaxBytes = 0 }},
		"only text input declared":   {nil, func(c *DispatcherConfig) { c.InlineMediaInputMaxBytes = 0; inlineOn(c) }},
		"one byte above the bound":   {make([]byte, dispatch.RecommendedInlineMediaInputMaxBytes+1), nil},
		"above it, text bound wider": {make([]byte, dispatch.RecommendedInlineMediaInputMaxBytes+1), inlineOn},
	} {
		t.Run(name, func(t *testing.T) {
			h := newMediaOfferHarness(t, tc.input)
			if tc.set != nil {
				tc.set(&h.d.cfg)
			}
			h.handleInline(t, h.fx.input)
			h.requireRead(t)
			h.requireInline(t, 0, 1)
			with := h.a.messages()[0].(*nexusv1.DispatchInputRequestV1)

			plain := newMediaOfferHarness(t, tc.input)
			plain.handleInline(t, nil)
			plain.requireRead(t)
			plain.requireInline(t, 0, 0)
			if got := plain.a.messages()[0].(*nexusv1.DispatchInputRequestV1); got.String() != with.String() {
				t.Fatalf("the request differs from that of an offer without input:\n%v\n%v", with, got)
			}
		})
	}
}

// The two bounds are independent, each for its own kinds of order.
func TestInlineInputBoundGoesByTheKindOfOrder(t *testing.T) {
	d := &Dispatcher{cfg: DispatcherConfig{InlineInputMaxBytes: 2, InlineMediaInputMaxBytes: 1}}
	for taskType, want := range map[uint32]uint64{0: 0, 1: 2, 2: 2, 3: 0, 4: 0, 5: 1, 6: 0, 7: 1, 8: 1, 9: 0, 10: 0} {
		if got := d.inlineInputLimit(taskType); got != want {
			t.Errorf("bound for task type %d = %d, want %d", taskType, got, want)
		}
	}
}

// The engine is not called for input that could not be stored.
func TestInlineMediaInputNotStoredStartsNothing(t *testing.T) {
	h := newMediaOfferHarness(t, nil)
	h.inputs.fail = 1000
	h.handleInline(t, h.fx.input)
	if rec := h.answered(t); rec.State != layout.DispatchAccepted || rec.InputCommitted {
		t.Fatalf("record = %s committed %v", rec.State, rec.InputCommitted)
	}
	if n := len(h.infer.starts()); n != 0 {
		t.Fatalf("starts = %d with the input not stored", n)
	}
}

// A revoke that arrives while the input is checked wins: no accept follows,
// nothing starts and the slot is free.
func TestRevokeWhileInlineMediaInputIsChecked(t *testing.T) {
	h := newMediaOfferHarness(t, nil)
	h.diff.service.mu.Lock()
	h.handleInline(t, h.fx.input)
	err := h.d.HandleRevoke(context.Background(), hrBuilderA, dpRevoke(t, h.dispatchHarness, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF))
	h.diff.service.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if rec := h.answered(t); rec.State != layout.DispatchRevoked {
		t.Fatalf("record = %s", rec.State)
	}
	if h.sent() != "" || len(h.infer.starts()) != 0 || h.leaseHeld(t) {
		t.Fatalf("sent %q, starts %d, lease held %v", h.sent(), len(h.infer.starts()), h.leaseHeld(t))
	}
}
