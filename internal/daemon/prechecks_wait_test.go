package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const precheckReadDelay = 120 * time.Millisecond

// slowFlagChain answers the task params read after a delay, as over a WAN.
type slowFlagChain struct {
	*mm7FakeV1Chain
	reads atomic.Int64
}

func (c *slowFlagChain) BillingCheckDeclared(ctx context.Context) (enabled, declared bool, err error) {
	c.reads.Add(1)
	time.Sleep(precheckReadDelay)
	return c.mm7FakeV1Chain.BillingCheckDeclared(ctx)
}

type slowQuota struct {
	fakeQuota
	reads atomic.Int64
}

func (q *slowQuota) WorkerQuota(ctx context.Context, op string) (chainclient.WorkerQuotaSnapshot, error) {
	q.reads.Add(1)
	time.Sleep(precheckReadDelay)
	return q.fakeQuota.WorkerQuota(ctx, op)
}

// newPrecheckHarness is a dispatcher that serves one image profile through the
// loopback worker, on a chain where v1_protocol_enabled and the pause state are
// slow to read. check runs the profile and the order check of an offer on facts
// already read.
func newPrecheckHarness(t *testing.T, honourPause bool) (flags *slowFlagChain, quota *slowQuota, x *dispatchHarness, check func() (*verdict, error)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "models": []string{"flux-dev-fp8"}, "recompute_backend": "deterministic_z64",
			"guidance_milli_by_model": map[string]int64{"flux-dev-fp8": 3500}, "lora_whitelist_sha256s": []string{}, "accepting_ivc_orders": true})
	}))
	t.Cleanup(srv.Close)
	reg := []byte(`{"format":"ivc-registry-1","env_class_id":"` + strings.Repeat("55", 32) + `","models":{"flux-dev-fp8":{"kind":"image","worker_model":"flux-dev-fp8",` +
		`"calls_per_step":1,"guidance_milli_min":3500,"guidance_milli_max":3500,"specs":[{"width":1024,"height":1024,"frames":null,"steps":20,"batch_cap":1,"work_units":500}]}}}`)
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, reg, 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := LoadDiffusionRegistry(path, hex.EncodeToString(sha256Sum(reg)))
	if err != nil {
		t.Fatal(err)
	}
	registration, err := imgvid.ModelID(registry.EnvClassID, registry.Models["flux-dev-fp8"])
	if err != nil {
		t.Fatal(err)
	}
	flags = &slowFlagChain{mm7FakeV1Chain: newMM7FakeV1Chain()}
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{BaseURL: srv.URL, Secret: testMM7LoopbackSecret, AllowTestRecomputeBackend: true, AllowInsecurePlainHTTPForTests: true},
		Registry:    registry, StateDir: t.TempDir(), Operator: hrCortex, Chain: flags,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dw.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	quota = &slowQuota{}
	x = newDispatchHarness(t, 2, func(c *DispatcherConfig) {
		c.Diffusion = dw
		if honourPause {
			c.ChainPause = NewChainPause(quota, c.Operator, 0, nil, nil)
		}
	})
	modelHex := hex.EncodeToString(x.fx.order.GetOrder().GetModelId())
	var scope chainclient.CommittedModelSupportScope
	x.chain.with(func(f *fakeDispatchChain) {
		for _, s := range f.scopes {
			if s.Profile.Profile.ModelID == modelHex {
				scope = s
			}
		}
	})
	if scope.Profile.Profile.ModelID != modelHex {
		t.Fatal("the fixture's order names no profile of the fake chain")
	}
	scope.Profile.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
	scope.Profile.Profile.VerificationProfile.EvidenceSchema = chainclient.CurrentEvidenceSchemaSnapshot{SchemaVersion: 1,
		RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{EvidenceKind: int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3, MaxEncodedSizeBytes: chainclient.NewUint64String(16 << 20), RegistrationHash: registration}}}
	return flags, quota, x, func() (*verdict, error) {
		var bond chainclient.ServiceBondSnapshot
		x.chain.with(func(f *fakeDispatchChain) { bond = f.bond })
		v, err := x.d.checkProfile(context.Background(), modelHex, scope.Profile.Profile.ProfileVersion.Uint32(), scope, true, bond, layout.StoredHash{})
		if v != nil || err != nil {
			return v, err
		}
		return x.d.diffusionOrder(&taskv1.TaskOrderV3{TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
			GenerationParams: &taskv1.GenerationParamsV1{MaxOutputTokens: 500}}, scope.Profile), nil
	}
}

// An image order's prechecks used to wait for v1_protocol_enabled twice and,
// with honour_chain_pause, for the pause state whenever its answer was due.
func TestPrechecksOfAnImageOrderDoNotWaitForTheChain(t *testing.T) {
	for _, tc := range []struct {
		name        string
		honourPause bool
		pauseReads  int64
	}{{"pause check off", false, 0}, {"pause check on", true, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			flags, quota, _, check := newPrecheckHarness(t, tc.honourPause)
			timed := func(name string) time.Duration {
				start := time.Now()
				if v, err := check(); err != nil || v != nil {
					t.Fatalf("%s: verdict %+v, err %v", name, v, err)
				}
				d := time.Since(start)
				t.Logf("%s: %v, %d flag reads, %d pause reads so far", name, d.Round(time.Millisecond), flags.reads.Load(), quota.reads.Load())
				return d
			}
			timed("first")
			time.Sleep(DefaultChainPauseRefresh + 100*time.Millisecond)
			if d := timed("answers due"); d > precheckReadDelay/2 {
				t.Errorf("the prechecks took %v; want no wait for a read of %v", d, precheckReadDelay)
			}
			time.Sleep(2 * precheckReadDelay)
			timed("after the background reads")
			if f, q := flags.reads.Load(), quota.reads.Load(); f != 2 || q != tc.pauseReads {
				t.Errorf("%d flag reads and %d pause reads; want 2 and %d", f, q, tc.pauseReads)
			}
		})
	}
}
