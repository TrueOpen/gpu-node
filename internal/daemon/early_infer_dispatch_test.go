package daemon

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// These tests follow a request made ahead of its Worker through
// Dispatcher.HandleOffer and a real TaskRunner: it goes on only for an order
// whose inference was started, and is ended when the order is not started, is
// withdrawn, is not taken in time, or the runner stops.

// earlyDispatchRig is a TaskRunner with early text inference behind a dispatch
// harness. Its engine answers nothing and returns when its request is ended;
// no Worker runs, so a request is never taken over.
type earlyDispatchRig struct {
	runner  *TaskRunner
	started chan struct{} // closed when the engine is asked
	stopped chan struct{} // closed when that request is ended
}

// attachEarlyRunner turns early text inference on in x's Dispatcher, over a
// new TaskRunner that has the offered model's profile cached, as a node has
// after its first profile read. The wait for a Worker is long, so that a test
// sees what ends a request, not the timer.
func attachEarlyRunner(t *testing.T, x *dispatchHarness) *earlyDispatchRig {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rig := &earlyDispatchRig{started: make(chan struct{}), stopped: make(chan struct{})}
	var startOnce, stopOnce sync.Once
	model := &fakeEarlyModelClient{
		inferFn: func(reqCtx context.Context, _ modelservice.InferRequest) (modelservice.InferResponse, error) {
			startOnce.Do(func() { close(rig.started) })
			<-reqCtx.Done()
			stopOnce.Do(func() { close(rig.stopped) })
			return modelservice.InferResponse{}, reqCtx.Err()
		},
	}
	rig.runner = NewTaskRunner(TaskRunnerConfig{
		Store: st, Model: model, LocalWorkerAddress: hrCortex, ChainID: dpChainID, MaxConcurrency: 2, EarlyTextInference: true,
	})
	exec := rig.runner.cfg.InferExecutor.(*productionInferExecutor)
	exec.early.maxWait = time.Minute
	scope := x.chain.scopes[config.MinPriceBidKey(hrModelAB, 1)]
	exec.profiles = map[lockedProfileCacheKey]chainclient.CurrentModelProfileSnapshot{
		{modelID: hrModelAB, profileVersion: 1}: scope.Profile,
	}
	x.d.cfg.Infer = rig.runner
	x.d.cfg.EarlyTextInference = true
	t.Cleanup(exec.early.dropAll)
	return rig
}

func newEarlyDispatchRig(t *testing.T, tweak func(*DispatcherConfig)) (*dispatchHarness, *earlyDispatchRig) {
	t.Helper()
	x := newDispatchHarness(t, 2, func(c *DispatcherConfig) {
		c.InlineInputMaxBytes = dispatch.RecommendedInlineInputMaxBytes
		if tweak != nil {
			tweak(c)
		}
	})
	return x, attachEarlyRunner(t, x)
}

func (r *earlyDispatchRig) mustStart(t *testing.T) {
	t.Helper()
	select {
	case <-r.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine was not asked ahead of the Worker")
	}
}

func (r *earlyDispatchRig) mustStop(t *testing.T, why string) {
	t.Helper()
	select {
	case <-r.stopped:
	case <-time.After(5 * time.Second):
		t.Fatalf("the request made ahead went on although %s", why)
	}
}

func (r *earlyDispatchRig) stoppedWithin(d time.Duration) bool {
	select {
	case <-r.stopped:
		return true
	case <-time.After(d):
		return false
	}
}

// awaitInputWrite waits until a held write of the order input has begun.
func awaitInputWrite(t *testing.T, inputs *failingInputs) {
	t.Helper()
	select {
	case <-inputs.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the order input was not written")
	}
}

// An accept that is not on the stream starts nothing: the request made for the
// order is ended when HandleOffer returns.
func TestEarlyInferEndsWhenTheOfferStartsNothing(t *testing.T) {
	x, r := newEarlyDispatchRig(t, nil)
	x.a.noFlush = true
	if err := x.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatal(err)
	}
	r.mustStart(t)
	if rec := x.record(t); rec.InputCommitted {
		t.Fatalf("the order was started without its accept on the stream: %+v", rec)
	}
	r.mustStop(t, "nothing was started")
}

// An accept that cannot be signed leaves the offer unanswered: the request
// made for the order is ended when HandleOffer returns.
func TestEarlyInferEndsWhenTheAcceptIsNotSigned(t *testing.T) {
	x, r := newEarlyDispatchRig(t, nil)
	x.setSignErr(errors.New("signer down"))
	if err := x.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(x)); err == nil {
		t.Fatal("HandleOffer succeeded without a signer")
	}
	r.mustStart(t)
	r.mustStop(t, "the accept was not signed")
}

// The request made for an order whose inference is started goes on, whether
// the input is committed within HandleOffer or on its own goroutine.
func TestEarlyInferIsKeptForAStartedOrder(t *testing.T) {
	for name, tweak := range map[string]func(*DispatcherConfig){
		"input committed in the handler":       nil,
		"input committed on its own goroutine": func(c *DispatcherConfig) { c.AsyncInlineInputCommit = true },
	} {
		t.Run(name, func(t *testing.T) {
			x, r := newEarlyDispatchRig(t, tweak)
			if err := x.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(x)); err != nil {
				t.Fatal(err)
			}
			x.d.waitInputCommits()
			r.mustStart(t)
			if !x.record(t).InputCommitted {
				t.Fatal("the order was not started")
			}
			if r.stoppedWithin(300 * time.Millisecond) {
				t.Fatal("the request made ahead of a started order was ended")
			}
			if got := r.runner.earlyInfers().waiting(); got != 1 {
				t.Fatalf("requests waiting for a Worker = %d, want 1", got)
			}
		})
	}
}

// A revoke ends the request of a started order at once.
func TestEarlyInferEndsWhenTheOrderIsRevoked(t *testing.T) {
	ctx := context.Background()
	x, r := newEarlyDispatchRig(t, nil)
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatal(err)
	}
	x.d.waitInputCommits()
	r.mustStart(t)
	if !x.record(t).InputCommitted {
		t.Fatal("the order was not started")
	}
	if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
		t.Fatalf("HandleRevoke: %v", err)
	}
	r.mustStop(t, "its order was revoked")
}

// The request of a started order that no Worker takes is ended once the wait
// is over, not before, and leaves no entry behind.
func TestEarlyInferEndsWhenNoWorkerTakesItInTime(t *testing.T) {
	const wait = 300 * time.Millisecond
	x, r := newEarlyDispatchRig(t, nil)
	r.runner.earlyInfers().maxWait = wait
	begin := time.Now()
	if err := x.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatal(err)
	}
	x.d.waitInputCommits()
	r.mustStart(t)
	if !x.record(t).InputCommitted {
		t.Fatal("the order was not started")
	}
	r.mustStop(t, "no Worker took it within the wait")
	if ran := time.Since(begin); ran < wait {
		t.Fatalf("ended after %v, before the wait of %v was over", ran, wait)
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.runner.earlyInfers().waiting() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("entries left = %d", r.runner.earlyInfers().waiting())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Inline input that does not match the order never reaches the engine.
func TestEarlyInferIsNotMadeForInputThatDoesNotMatch(t *testing.T) {
	x, r := newEarlyDispatchRig(t, nil)
	offer := inlineOffer(x)
	offer.InlineInput[0] ^= 0xff
	if err := x.d.HandleOffer(context.Background(), hrBuilderA, offer); err != nil {
		t.Fatal(err)
	}
	x.d.waitInputCommits()
	select {
	case <-r.started:
		t.Fatal("the engine was asked for an order whose input does not match")
	case <-time.After(300 * time.Millisecond):
	}
}

// An input commit that is still running when HandleOffer returns settles the
// request itself: here the input cannot be stored, nothing is started, and the
// request is ended when the commit ends.
func TestEarlyInferEndsWhenTheInputCommitStartsNothing(t *testing.T) {
	inputs := &failingInputs{fail: 1, hold: make(chan struct{}), writing: make(chan struct{}, 4)}
	x, r := newEarlyDispatchRig(t, func(c *DispatcherConfig) {
		c.AsyncInlineInputCommit = true
		inputs.Store = c.Inputs.(*evidence.Store)
		c.Inputs = inputs
	})
	if err := x.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatal(err)
	}
	awaitInputWrite(t, inputs) // the commit is writing the input; HandleOffer has returned
	r.mustStart(t)
	if r.stoppedWithin(100 * time.Millisecond) {
		t.Fatal("the request made ahead was ended while its input commit was running")
	}
	close(inputs.hold)
	x.d.waitInputCommits()
	if rec := x.record(t); rec.InputCommitted || rec.InputRequestSeq == 0 {
		t.Fatalf("the failed commit started the order or did not ask for the input: %+v", rec)
	}
	r.mustStop(t, "its input commit started nothing")
}

// Input that is stored behind an accept that is not on the stream starts
// nothing: the request is ended when the store ends.
func TestEarlyInferEndsWhenTheInputIsStoredBehindAnUnsentAccept(t *testing.T) {
	h := newAttestHarness(t, modeRow(1))
	r := attachEarlyRunner(t, h.dispatchHarness)
	h.a.noFlush = true
	h.inputs.hold, h.inputs.writing = make(chan struct{}), make(chan struct{}, 4)
	if err := h.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(h.dispatchHarness)); err != nil {
		t.Fatal(err)
	}
	awaitInputWrite(t, h.inputs) // the input is being stored; HandleOffer has returned
	r.mustStart(t)
	if r.stoppedWithin(100 * time.Millisecond) {
		t.Fatal("the request made ahead was ended while its input was being stored")
	}
	close(h.inputs.hold)
	h.d.waitInputCommits()
	if rec := h.record(t); rec.State != layout.DispatchAccepted || !rec.InputHeld || rec.InputCommitted {
		t.Fatalf("record = %s held %v committed %v", rec.State, rec.InputHeld, rec.InputCommitted)
	}
	r.mustStop(t, "its accept is not on the stream")
}

// An offer whose input is stored before the accept is answered off
// HandleOffer, by its input check. When that answer starts nothing, the
// request is ended when the check ends.
func TestEarlyInferEndsWhenTheOfferInputCheckStartsNothing(t *testing.T) {
	h := newAttestHarness(t, modeRow(1))
	h.storeFirst()
	r := attachEarlyRunner(t, h.dispatchHarness)
	h.a.noFlush = true
	h.inputs.hold, h.inputs.writing = make(chan struct{}), make(chan struct{}, 4)
	if err := h.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(h.dispatchHarness)); err != nil {
		t.Fatal(err)
	}
	awaitInputWrite(t, h.inputs) // the check is storing the input; HandleOffer has returned
	r.mustStart(t)
	if r.stoppedWithin(100 * time.Millisecond) {
		t.Fatal("the request made ahead was ended while the offer's input check was running")
	}
	close(h.inputs.hold)
	rec := h.answered(t)
	if rec.State != layout.DispatchAccepted || rec.InputCommitted {
		t.Fatalf("record = %s committed %v", rec.State, rec.InputCommitted)
	}
	r.mustStop(t, "the answer of its input check started nothing")
}

// A runner that stops ends the requests no Worker has taken.
func TestEarlyInferEndsWhenTheRunnerStops(t *testing.T) {
	x, r := newEarlyDispatchRig(t, nil)
	// An order that is checked and whose answer is still being written: the
	// engine has been asked, and nothing has settled the request yet.
	x.d.cfg.EarlyTextInference = false
	x.a.noFlush = true
	if err := x.d.HandleOffer(context.Background(), hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatal(err)
	}
	r.runner.BeginEarlyInfer(x.record(t), x.fx.input)
	r.mustStart(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.runner.Run(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the runner did not stop")
	}
	r.mustStop(t, "the runner stopped")
}
