package daemon

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/worker"
)

// recordingInferModel is the fake model service, noting every Infer request
// and whether it came with a stream observer.
type recordingInferModel struct {
	*modelservice.FakeService
	mu       sync.Mutex
	reqs     []modelservice.InferRequest
	observed []bool
}

func (m *recordingInferModel) Infer(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
	_, ok := modelservice.InferStreamObserverFrom(ctx)
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.observed = append(m.observed, ok)
	m.mu.Unlock()
	return m.FakeService.Infer(ctx, req)
}

func (m *recordingInferModel) requests() []modelservice.InferRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]modelservice.InferRequest(nil), m.reqs...)
}

// runDispatchedInferToReceipt runs one dispatched text order through the
// production executor up to its signed receipt. With early, the engine is
// first asked ahead of the Worker, with the request built from the dispatch
// record and the cached Profile, and has answered before the Worker runs. It
// returns the receipt, the model, and how many requests were still waiting
// for a Worker afterwards.
func runDispatchedInferToReceipt(t *testing.T, early bool) (builderclient.SignedInferReceipt, *recordingInferModel, int) {
	t.Helper()
	ctx := context.Background()
	x, task, taskHash := seedDispatchedInfer(t)
	rec := x.record(t)
	packages, err := builderclient.NewFixtureOutputPackageStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	auth, signing := evidenceAuth(t)
	_, binding := localInputServiceSigner(t)
	stopAtRelay := errors.New("receipt captured before finalization")
	data := &fakeProfileReceiptRelay{FakeClient: builderclient.NewFakeClient(), err: stopAtRelay}
	model := &recordingInferModel{FakeService: modelservice.NewFakeService()}
	executor := newProductionInferExecutor(TaskRunnerConfig{
		Store: x.st, Evidence: x.ev, FakeOutput: true,
		LocalWorkerAddress: hrCortex, ModelServiceID: "fake-model-service", Model: model,
		Builder: builderclient.NewFakeClient(), TaskData: data, TaskDataAuth: auth, OutputPackages: packages,
		ChainID: outputTestChainID, Signer: signing, SignerKeyRef: inputTestKeyRef,
		SignerAddress: binding.ServiceAddress, SignerPubkey: binding.ServicePubkey,
		TaskReader: streamLimitedTaskReader{},
		ReceivingBuilder: worker.ReceivingBuilderFunc(func(context.Context, worker.ReceivingBuilderRef) (worker.BuilderEndpoint, error) {
			return worker.BuilderEndpoint{OperatorAddress: rec.Builder, Endpoint: "https://builder.example",
				ServicePubkey: binding.ServicePubkey, AuthorizationNonce: 1, CurrentHeight: inputTestHeight}, nil
		}),
	}, func(context.Context, codec.Hash, store.InferTask, layout.Evidence) error { return nil }).(*productionInferExecutor)
	if early {
		executor.early = &earlyInfers{maxWait: earlyInferMaxWait}
		scope, ok := x.chain.scopes[config.MinPriceBidKey(rec.ModelID, rec.ProfileVersion)]
		if !ok {
			t.Fatalf("no profile scope for %s@%d", rec.ModelID, rec.ProfileVersion)
		}
		executor.profiles = map[lockedProfileCacheKey]chainclient.CurrentModelProfileSnapshot{
			{modelID: rec.ModelID, profileVersion: rec.ProfileVersion}: scope.Profile,
		}
		input, err := x.ev.ReadTaskKind(ctx, taskHash, string(layout.ArtifactTaskInput))
		if err != nil {
			t.Fatalf("read committed input: %v", err)
		}
		req, err := executor.earlyRequest(rec, input, task.Capability)
		if err != nil {
			t.Fatalf("earlyRequest: %v", err)
		}
		ticket := codec.Hash(rec.TicketHash)
		executor.early.start(ticket, model, req)
		executor.early.keep(ticket)
		t.Cleanup(executor.early.dropAll)
		// The engine answers before the Worker asks, as one faster than the
		// node's writes does.
		executor.early.mu.Lock()
		run := executor.early.runs[ticket]
		executor.early.mu.Unlock()
		if run == nil {
			t.Fatal("no request was made ahead")
		}
		select {
		case <-run.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the request made ahead never returned")
		}
	}
	if _, _, err := executor.RunInfer(ctx, taskHash, task); !errors.Is(err, stopAtRelay) {
		t.Fatalf("RunInfer() error = %v, want receipt relay sentinel", err)
	}
	if len(data.receipts) != 1 {
		t.Fatalf("relayed receipts = %d, want 1", len(data.receipts))
	}
	left := 0
	if early {
		left = executor.early.waiting()
	}
	return data.receipts[0], model, left
}

// The production executor's Worker takes over the request made ahead of it:
// the engine is asked once, with the very request the Worker makes without
// early inference, and the signed receipt and its evidence commitments are the
// same as without it.
func TestEarlyInferWorkerTakesOverTheRequestMadeAhead(t *testing.T) {
	base, baseModel, _ := runDispatchedInferToReceipt(t, false)
	got, model, left := runDispatchedInferToReceipt(t, true)
	baseReqs, reqs := baseModel.requests(), model.requests()
	if len(baseReqs) != 1 {
		t.Fatalf("engine calls without early inference = %d, want 1", len(baseReqs))
	}
	if len(reqs) != 1 {
		t.Fatalf("engine calls with early inference = %d, want 1: the Worker did not take the request made ahead over (same request: %v)",
			len(reqs), len(reqs) > 1 && reflect.DeepEqual(reqs[0], reqs[1]))
	}
	if !reflect.DeepEqual(baseReqs[0], reqs[0]) {
		t.Fatalf("the request made ahead differs from the Worker's own:\n own   = %+v\n ahead = %+v", baseReqs[0], reqs[0])
	}
	if left != 0 {
		t.Fatalf("requests still waiting for a Worker after it ran = %d", left)
	}
	if base.OutputHash != got.OutputHash || base.GeneratedTokenCount != got.GeneratedTokenCount ||
		base.OutputSizeBytes != got.OutputSizeBytes || base.OutputLeafCount != got.OutputLeafCount ||
		base.GenerationParamsDigest != got.GenerationParamsDigest || base.ServiceSignature != got.ServiceSignature {
		t.Fatalf("receipt differs:\n base=%+v\n early=%+v", base, got)
	}
	if !reflect.DeepEqual(base.RequiredEvidenceCommitments, got.RequiredEvidenceCommitments) {
		t.Fatalf("evidence commitments differ:\n base=%+v\n early=%+v", base.RequiredEvidenceCommitments, got.RequiredEvidenceCommitments)
	}
}
