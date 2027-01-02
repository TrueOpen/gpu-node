package daemon

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

type fakeEarlyModelClient struct {
	inferFn func(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error)
	calls   atomic.Int32
}

func (f *fakeEarlyModelClient) Health(context.Context, modelservice.HealthRequest) (modelservice.HealthResponse, error) {
	return modelservice.HealthResponse{}, nil
}

func (f *fakeEarlyModelClient) ListCapabilities(context.Context, modelservice.ListCapabilitiesRequest) (modelservice.ListCapabilitiesResponse, error) {
	return modelservice.ListCapabilitiesResponse{}, nil
}

func (f *fakeEarlyModelClient) GetModelDetails(context.Context, modelservice.GetModelDetailsRequest) (modelservice.GetModelDetailsResponse, error) {
	return modelservice.GetModelDetailsResponse{}, nil
}

func (f *fakeEarlyModelClient) LoadModel(context.Context, modelservice.LoadModelRequest) (modelservice.LoadModelResponse, error) {
	return modelservice.LoadModelResponse{Loaded: true}, nil
}

func (f *fakeEarlyModelClient) Estimate(context.Context, modelservice.EstimateRequest) (modelservice.EstimateResponse, error) {
	return modelservice.EstimateResponse{}, nil
}

func (f *fakeEarlyModelClient) Infer(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
	f.calls.Add(1)
	if f.inferFn != nil {
		return f.inferFn(ctx, req)
	}
	return modelservice.InferResponse{RequestID: req.RequestID, TaskID: req.TaskID}, nil
}

func (f *fakeEarlyModelClient) Verify(context.Context, modelservice.VerifyRequest) (modelservice.VerifyResponse, error) {
	return modelservice.VerifyResponse{}, nil
}

func (f *fakeEarlyModelClient) FetchArtifact(context.Context, modelservice.FetchArtifactRequest) (modelservice.Artifact, error) {
	return modelservice.Artifact{}, nil
}

type sliceFrameObserver struct {
	mu     sync.Mutex
	frames []modelservice.InferStreamFrame
}

func (o *sliceFrameObserver) ObserveInferFrame(_ context.Context, f modelservice.InferStreamFrame) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	f.TokenIDs = slices.Clone(f.TokenIDs)
	o.frames = append(o.frames, f)
	return nil
}

func (o *sliceFrameObserver) snapshot() []modelservice.InferStreamFrame {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.frames)
}

// Buffered frames emitted ahead of the Worker stay in memory (with TokenIDs
// cloned against engine slice reuse) and are handed over in order before live
// frames when the Worker takes the request over.
func TestEarlyInferBuffersFramesUntilWorkerTakesOverAndForwardsLiveFrames(t *testing.T) {
	bufferedDone := make(chan struct{})
	allowLive := make(chan struct{})
	reusableBuf := []int{101, 102}

	client := &fakeEarlyModelClient{
		inferFn: func(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
			obs, ok := modelservice.InferStreamObserverFrom(ctx)
			if !ok {
				t.Error("missing stream observer on early request")
				return modelservice.InferResponse{}, errors.New("no observer")
			}
			_ = obs.ObserveInferFrame(ctx, modelservice.InferStreamFrame{
				TaskID: req.TaskID, TextDelta: "hello ", TokenIDs: reusableBuf,
			})
			// Mutate backing array to verify ObserveInferFrame cloned TokenIDs.
			reusableBuf[0] = 999
			_ = obs.ObserveInferFrame(ctx, modelservice.InferStreamFrame{
				TaskID: req.TaskID, TextDelta: "world", TokenIDs: []int{103},
			})
			close(bufferedDone)
			<-allowLive
			_ = obs.ObserveInferFrame(ctx, modelservice.InferStreamFrame{
				TaskID: req.TaskID, TextDelta: "!", TokenIDs: []int{104}, Done: true, FinishReason: "stop",
			})
			return modelservice.InferResponse{
				RequestID: req.RequestID, TaskID: req.TaskID, GeneratedTokenCount: 4, OutputRef: "out-1",
			}, nil
		},
	}

	runs := &earlyInfers{maxWait: 5 * time.Second}
	ticket := codec.Hash{0x11}
	req := modelservice.InferRequest{RequestID: "infer-t1", TaskID: "t1", Input: []byte("prompt")}

	runs.start(ticket, client, req)
	<-bufferedDone
	if runs.waiting() != 1 {
		t.Fatalf("waiting = %d, want 1", runs.waiting())
	}
	runs.keep(ticket)
	runs.settle(ticket) // kept request must NOT be dropped by settle
	if runs.waiting() != 1 {
		t.Fatalf("kept request was dropped by settle: waiting = %d", runs.waiting())
	}

	obs := &sliceFrameObserver{}
	workerClient := earlyInferClient{Client: client, runs: runs, ticket: ticket}
	type result struct {
		resp modelservice.InferResponse
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		resp, err := workerClient.Infer(modelservice.WithInferStreamObserver(context.Background(), obs), req)
		resCh <- result{resp: resp, err: err}
	}()

	// Wait until the two buffered frames are delivered, then allow the live frame.
	deadline := time.Now().Add(5 * time.Second)
	for len(obs.snapshot()) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("buffered frames were not delivered on takeover")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(allowLive)
	res := <-resCh
	if res.err != nil {
		t.Fatalf("Infer failed: %v", res.err)
	}
	if client.calls.Load() != 1 {
		t.Fatalf("engine Infer calls = %d, want 1 (reused early request)", client.calls.Load())
	}
	got := obs.snapshot()
	if len(got) != 3 || got[0].TextDelta != "hello " || !slices.Equal(got[0].TokenIDs, []int{101, 102}) ||
		got[1].TextDelta != "world" || got[2].TextDelta != "!" || !got[2].Done {
		t.Fatalf("unexpected frames: %+v", got)
	}
	if res.resp.GeneratedTokenCount != 4 || res.resp.OutputRef != "out-1" {
		t.Fatalf("unexpected response: %+v", res.resp)
	}
}

// An unstarted order settles and cancels its early request; if a Worker later
// runs for the same ticket anyway, it waits for the cancelled request to finish
// so two engine requests for the same task never overlap.
func TestEarlyInferSettleAndTimeoutWaitBeforeStartingFreshRequest(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	releaseExit := make(chan struct{})
	var concurrent atomic.Int32
	var maxConcurrent atomic.Int32

	client := &fakeEarlyModelClient{
		inferFn: func(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
			cur := concurrent.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer concurrent.Add(-1)

			if clientCalls := cur; clientCalls > 1 {
				return modelservice.InferResponse{}, errors.New("concurrent engine calls for one ticket")
			}
			select {
			case <-started:
			default:
				close(started)
				<-ctx.Done()
				close(cancelled)
				<-releaseExit
				return modelservice.InferResponse{}, ctx.Err()
			}
			obs, _ := modelservice.InferStreamObserverFrom(ctx)
			if obs != nil {
				_ = obs.ObserveInferFrame(ctx, modelservice.InferStreamFrame{TaskID: req.TaskID, TextDelta: "fresh", Done: true})
			}
			return modelservice.InferResponse{RequestID: req.RequestID, TaskID: req.TaskID, OutputRef: "fresh-out"}, nil
		},
	}

	runs := &earlyInfers{maxWait: 5 * time.Second}
	ticket := codec.Hash{0x22}
	req := modelservice.InferRequest{RequestID: "infer-t2", TaskID: "t2", Input: []byte("prompt")}

	runs.start(ticket, client, req)
	<-started
	runs.settle(ticket) // not kept -> cancelled immediately
	<-cancelled

	obs := &sliceFrameObserver{}
	workerClient := earlyInferClient{Client: client, runs: runs, ticket: ticket}
	done := make(chan modelservice.InferResponse, 1)
	go func() {
		resp, err := workerClient.Infer(modelservice.WithInferStreamObserver(context.Background(), obs), req)
		if err != nil {
			t.Errorf("fresh Infer failed: %v", err)
		}
		done <- resp
	}()

	select {
	case <-done:
		t.Fatal("fresh Infer returned before cancelled early request exited")
	case <-time.After(30 * time.Millisecond):
	}
	close(releaseExit)
	resp := <-done
	if resp.OutputRef != "fresh-out" || maxConcurrent.Load() != 1 || client.calls.Load() != 2 {
		t.Fatalf("resp=%+v maxConcurrent=%d calls=%d", resp, maxConcurrent.Load(), client.calls.Load())
	}
}

// Cancelling the Worker's context after takeover cancels the underlying engine call.
func TestEarlyInferWorkerCancelPropagatesToEngine(t *testing.T) {
	started := make(chan struct{})
	client := &fakeEarlyModelClient{
		inferFn: func(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
			close(started)
			<-ctx.Done()
			return modelservice.InferResponse{}, ctx.Err()
		},
	}
	runs := &earlyInfers{maxWait: 5 * time.Second}
	ticket := codec.Hash{0x33}
	req := modelservice.InferRequest{RequestID: "infer-t3", TaskID: "t3"}
	runs.start(ticket, client, req)
	<-started
	runs.keep(ticket)

	workerCtx, cancel := context.WithCancel(context.Background())
	obs := &sliceFrameObserver{}
	errCh := make(chan error, 1)
	go func() {
		_, err := (earlyInferClient{Client: client, runs: runs, ticket: ticket}).Infer(
			modelservice.WithInferStreamObserver(workerCtx, obs), req,
		)
		errCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got err %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Worker cancel did not end early engine call")
	}
}

// End-to-end Dispatcher -> TaskRunner wiring: off by default makes zero early
// calls; on with cached profile starts early inference at offer check, caps at
// MaxConcurrency, and dropAll on runner shutdown cancels untaken requests.
func TestDispatcherAndTaskRunnerEarlyTextInferenceWiring(t *testing.T) {
	ctx := context.Background()
	t.Run("off by default", func(t *testing.T) {
		x := newDispatchHarness(t, 2, inlineOn)
		engineCalled := atomic.Int32{}
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		mc := &fakeEarlyModelClient{
			inferFn: func(context.Context, modelservice.InferRequest) (modelservice.InferResponse, error) {
				engineCalled.Add(1)
				return modelservice.InferResponse{}, nil
			},
		}
		runner := NewTaskRunner(TaskRunnerConfig{
			Store: st, Model: mc, LocalWorkerAddress: hrCortex, ChainID: dpChainID, MaxConcurrency: 1,
		})
		if runner.earlyInfers() != nil {
			t.Fatal("earlyInfers must be nil when EarlyTextInference is false")
		}
		x.d.cfg.Infer = runner
		if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
			t.Fatal(err)
		}
		if engineCalled.Load() != 0 {
			t.Fatalf("engine called %d times with EarlyTextInference off", engineCalled.Load())
		}
	})

	t.Run("on starts early inference and respects slot cap and dropAll", func(t *testing.T) {
		x := newDispatchHarness(t, 1, func(c *DispatcherConfig) {
			c.InlineInputMaxBytes = dispatch.RecommendedInlineInputMaxBytes
			c.EarlyTextInference = true
		})
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		started := make(chan struct{})
		stopped := make(chan struct{})
		mc := &fakeEarlyModelClient{
			inferFn: func(reqCtx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
				select {
				case <-started:
				default:
					close(started)
				}
				<-reqCtx.Done()
				select {
				case <-stopped:
				default:
					close(stopped)
				}
				return modelservice.InferResponse{}, reqCtx.Err()
			},
		}
		runner := NewTaskRunner(TaskRunnerConfig{
			Store:              st,
			Model:              mc,
			LocalWorkerAddress: hrCortex,
			ChainID:            dpChainID,
			MaxConcurrency:     1,
			EarlyTextInference: true,
		})
		// Seed the executor's cached model profile as an active node has after its first profile read.
		exec := runner.cfg.InferExecutor.(*productionInferExecutor)
		scope := x.chain.scopes[config.MinPriceBidKey(hrModelAB, 1)]
		exec.profiles = map[lockedProfileCacheKey]chainclient.CurrentModelProfileSnapshot{
			{modelID: hrModelAB, profileVersion: 1}: scope.Profile,
		}

		offer := inlineOffer(x)
		x.d.cfg.Infer = runner
		if err := x.d.HandleOffer(ctx, hrBuilderA, offer); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleOffer -> BeginEarlyInfer did not start engine request")
		}
		// With MaxConcurrency=1 and 1 waiting early request, a second ticket must not start.
		rec2 := x.record(t)
		rec2.TicketHash = layout.StoredHash{0x56}
		runner.BeginEarlyInfer(rec2, offer.GetInlineInput())
		if got := runner.earlyInfers().waiting(); got != 1 {
			t.Fatalf("waiting = %d, want 1 (bounded by MaxConcurrency)", got)
		}
		// dropAll cancels waiting requests on shutdown.
		runner.earlyInfers().dropAll()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("dropAll did not cancel waiting early request")
		}
	})
}
