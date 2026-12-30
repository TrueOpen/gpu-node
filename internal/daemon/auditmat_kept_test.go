package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// unsampledView is an order whose draw left it out; recheck says whether an audit
// can still ask for it.
func unsampledView(id [32]byte, recheck bool) *taskv1.V1AuditMaterialViewV1 {
	return &taskv1.V1AuditMaterialViewV1{TaskId: id[:], AuditKnown: true, DrawHeight: 90, Worker: "trueopen1worker", RecheckPossible: recheck}
}

func TestAuditMaterialNeeded(t *testing.T) {
	id := [32]byte{0xb1}
	set := func(edit func(*taskv1.V1AuditMaterialViewV1)) *taskv1.V1AuditMaterialViewV1 {
		v := unsampledView(id, false)
		edit(v)
		return v
	}
	keeper := &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	worked := layout.Evidence{TaskID: hex.EncodeToString(id[:]), Worked: &layout.WorkedTask{}}
	for name, c := range map[string]struct {
		view *taskv1.V1AuditMaterialViewV1
		want bool
	}{
		"forgotten by the chain": {nil, false},
		"paid":                   {unsampledView(id, false), false},
		"not paid":               {unsampledView(id, true), true},
		"audit runs":             {set(func(v *taskv1.V1AuditMaterialViewV1) { v.Sampled = true }), true},
		"audit concluded": {set(func(v *taskv1.V1AuditMaterialViewV1) {
			v.Sampled, v.Conclusion = true, taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
		}), false},
	} {
		delete(keeper.views, id)
		if c.view != nil {
			keeper.views[id] = c.view
		}
		if got, err := AuditMaterialNeeded(context.Background(), keeper, worked); err != nil || got != c.want {
			t.Errorf("%s: needed=%v err=%v", name, got, err)
		}
	}
	// A task this node did not work is not asked about.
	keeper.views[id] = unsampledView(id, true)
	reads := keeper.readCount()
	if got, err := AuditMaterialNeeded(context.Background(), keeper, layout.Evidence{TaskID: worked.TaskID}); err != nil || got || keeper.readCount() != reads {
		t.Errorf("another node's task: %v %v", got, err)
	}
}

type keptStage struct {
	srv     *httptest.Server
	mu      sync.Mutex
	deleted map[string]bool
}

func newKeptStage(t *testing.T) *keptStage {
	s := &keptStage{deleted: map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"); r.Method == http.MethodDelete && id != r.URL.Path {
			s.mu.Lock()
			s.deleted[id] = true
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"order_id":"` + id + `","destroyed":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *keptStage) gone(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleted[id]
}

func (s *keptStage) worker(t *testing.T, chain DiffusionAuditChain) *DiffusionWorker {
	t.Helper()
	d, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{BaseURL: s.srv.URL, Secret: testMM7LoopbackSecret, AllowInsecurePlainHTTPForTests: true},
		StateDir:    filepath.Join(t.TempDir(), "state"), Operator: "trueopen1worker", Chain: chain, RecordTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The stage of an order that was not sampled goes only after its material is kept,
// and at once when no audit can ask for it.
func TestUnsampledStageIsKeptBeforeItGoes(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{"poll", "plane done"} {
		t.Run(path, func(t *testing.T) {
			chain, stage := newMM7FakeV1Chain(), newKeptStage(t)
			d := stage.worker(t, chain)
			var fail error
			var kept [][32]byte
			d.setMaterialKeeper(func(_ context.Context, id [32]byte) error {
				if stage.gone(hex.EncodeToString(id[:])) {
					t.Error("the stage went first")
				}
				if fail == nil {
					kept = append(kept, id)
				}
				return fail
			})
			step := func(task string) {
				if path == "plane done" {
					d.OnV1AuditMaterialDone(ctx, task)
				} else {
					_ = d.Step(ctx)
				}
			}
			add := func(id [32]byte, recheck bool) string {
				task := hex.EncodeToString(id[:])
				chain.setView(task, unsampledView(id, recheck))
				if err := d.tasks.putIfAbsent(diffusionTaskRecord{TaskID: task, Model: "m", RecordedAt: time.Now().UTC(), MM7Loopback: true}); err != nil {
					t.Fatal(err)
				}
				return task
			}
			paid := add([32]byte{0xc1}, false)
			step(paid)
			if !stage.gone(paid) || len(kept) != 0 {
				t.Fatalf("a paid order: gone=%v kept=%d", stage.gone(paid), len(kept))
			}
			fail = errors.New("disk full")
			open := add([32]byte{0xc2}, true)
			step(open)
			if _, err := d.tasks.get(open); err != nil || stage.gone(open) {
				t.Fatalf("the stage went although nothing was kept: record %v", err)
			}
			fail = nil
			step(open)
			if _, err := d.tasks.get(open); !errors.Is(err, os.ErrNotExist) || !stage.gone(open) || len(kept) != 1 {
				t.Fatalf("after it was kept: record %v gone %v kept %d", err, stage.gone(open), len(kept))
			}
		})
	}
}

// What is parked is found by the plane, survives a restart, and goes when the chain
// says that nobody can ask for it.
func TestParkedMaterialGoesWithTheLastPossibleAudit(t *testing.T) {
	ctx := context.Background()
	keeper := &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	secret := &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, DiskDir: filepath.Join(t.TempDir(), "disk"), DiskSecret: secret})
	id := [32]byte{0xd1}
	want := textOrder(t, p, id)
	keeper.views[id] = unsampledView(id, true)
	if err := p.keepUnsampled(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.keepUnsampled(ctx, id); err != nil {
		t.Fatalf("a second time: %v", err)
	}
	now := time.Now()
	p.sweepParked(ctx, now)
	packed, ok, err := p.keys.ParkedBundle(id)
	if err != nil || !ok || !bytes.Equal(packed, want) {
		t.Fatalf("parked bundle: ok=%v err=%v", ok, err)
	}
	if got, _ := p.keys.ParkedTask(id); got.Builder != "trueopen1builder" || got.Height != 100 {
		t.Fatalf("parked %+v", got)
	}
	keeper.mu.Lock()
	keeper.views[id].RecheckPossible = false
	keeper.mu.Unlock()
	// The chain is not asked about it again before an hour is over.
	p.sweepParked(ctx, now.Add(parkedAskEvery-time.Second))
	if len(p.keys.ParkedTasks()) != 1 {
		t.Fatal("asked again too soon")
	}
	p.sweepParked(ctx, now.Add(parkedAskEvery))
	if len(p.keys.ParkedTasks()) != 0 {
		t.Fatal("kept after the order was paid")
	}
}

// parkedPlane is a plane with n parked text orders the chain has no view of yet.
func parkedPlane(t *testing.T, keeper AuditMaterialKeeper, n int) (*AuditMaterialPlane, [][32]byte) {
	t.Helper()
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, DiskDir: filepath.Join(t.TempDir(), "disk"),
		DiskSecret: &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}})
	var ids [][32]byte
	for i := range n {
		id := [32]byte{0xd4, byte(i)}
		textOrder(t, p, id)
		if err := p.keepUnsampled(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return p, ids
}

// A chain node that is behind does not know the order yet: that is no reason to
// delete its material.
func TestParkedMaterialStaysWhileTheChainNodeIsBehind(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	keeper := &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	p, ids := parkedPlane(t, keeper, 1)
	sweep := func(height uint64, want int, what string) {
		t.Helper()
		keeper.mu.Lock()
		keeper.height = height
		keeper.mu.Unlock()
		now = now.Add(parkedSweepEvery)
		p.sweepParked(ctx, now)
		if got := len(p.keys.ParkedTasks()); got != want {
			t.Fatalf("%s: %d parked, want %d", what, got, want)
		}
	}
	for range 3 {
		sweep(99, 1, "behind")
	}
	sweep(100, 1, "unknown for the first time")
	sweep(99, 1, "behind again")
	keeper.views[ids[0]] = unsampledView(ids[0], true)
	sweep(101, 1, "known after all")
	delete(keeper.views, ids[0])
	now = now.Add(parkedAskEvery)
	sweep(102, 1, "unknown once")
	sweep(103, 0, "unknown twice")
}

// failingViews cannot answer for some tasks.
type failingViews struct {
	*planeKeeper
	fail map[[32]byte]bool
}

func (k failingViews) V1AuditMaterial(ctx context.Context, id []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	if k.fail[[32]byte(id)] {
		return nil, errors.New("rpc down")
	}
	return k.planeKeeper.V1AuditMaterial(ctx, id)
}

// Tasks the chain cannot answer for do not keep the others from being asked about.
func TestParkedMaterialSweepGoesOnAfterAnError(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	keeper := failingViews{&planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}, map[[32]byte]bool{}}
	p, ids := parkedPlane(t, keeper, parkedErrorsPerPass+2)
	for i, id := range ids {
		keeper.views[id] = unsampledView(id, false)
		keeper.fail[id] = i < parkedErrorsPerPass
	}
	for i := range 2 {
		p.sweepParked(ctx, now.Add(time.Duration(i)*parkedSweepEvery))
	}
	if got := len(p.keys.ParkedTasks()); got != parkedErrorsPerPass {
		t.Fatalf("%d parked", got)
	}
}

// An order whose sampling event was missed is driven once the sweep sees it.
func TestSweepTakesAnOrderTheChainAudits(t *testing.T) {
	keeper := &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	p, ids := parkedPlane(t, keeper, 1)
	view := unsampledView(ids[0], false)
	view.Sampled = true
	keeper.views[ids[0]] = view
	p.sweepParked(context.Background(), time.Now())
	if !p.watch.has(ids[0]) || len(p.keys.ParkedTasks()) != 1 {
		t.Fatal("the audited order is not driven")
	}
	// The order's state goes to disk in the background, and the test's directory
	// cannot be removed while it is written.
	copied := filepath.Join(p.cfg.DiskDir, hex.EncodeToString(ids[0][:]), "task.json")
	for end := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(copied); err == nil {
			return
		} else if time.Now().After(end) {
			t.Fatalf("the order's state is not on disk: %v", err)
		}
	}
}

// brokenSource cannot give the bundle.
type brokenSource struct{ err error }

func (s brokenSource) Bundle(context.Context, auditmat.TaskRef) (auditmaterial.Bundle, error) {
	return auditmaterial.Bundle{}, s.err
}

// Only a bundle that cannot be written stops new orders. One that is lost is given
// up; anything else is tried again.
func TestMaterialThatCannotBeKept(t *testing.T) {
	ctx := context.Background()
	id := [32]byte{0xd2}
	secret := func() *auditmat.DiskSecret {
		return &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}
	}
	check := func(what string, p *AuditMaterialPlane, retried, stopped bool) {
		t.Helper()
		err := p.keepUnsampled(ctx, id)
		if (err != nil) != retried || p.AdmissionBrake().AdmissionBrakeActive() != stopped {
			t.Fatalf("%s: stopped=%v, %v", what, !stopped, err)
		}
	}
	plane := func(cfg AuditMaterialPlaneConfig) *AuditMaterialPlane {
		p := newTestAuditMaterialPlane(t, cfg)
		textOrder(t, p, id)
		return p
	}
	check("no disk copy", plane(AuditMaterialPlaneConfig{}), false, false)
	check("no secret configured", plane(AuditMaterialPlaneConfig{DiskDir: filepath.Join(t.TempDir(), "disk")}), false, false)
	check("the secret cannot be read", plane(AuditMaterialPlaneConfig{DiskDir: filepath.Join(t.TempDir(), "disk"),
		DiskSecret: &auditmat.DiskSecret{Source: "test"}}), true, true)

	dir := filepath.Join(t.TempDir(), "disk")
	p := plane(AuditMaterialPlaneConfig{DiskDir: dir, DiskSecret: secret()})
	svc := p.svc
	broken := func(err error) {
		var newErr error
		p.svc, newErr = auditmat.New(auditmat.Config{ChainID: p.cfg.ChainID, WorkerOperator: p.cfg.Operator, WorkerServiceAddress: p.cfg.Operator,
			Sign: p.cfg.Runtime.DispatchSigner(), Keys: p.keys, KeyServiceEndpoint: p.cfg.KeyEndpoint, KeyServiceCertSHA256: p.tls.LeafSHA256}, auditMaterialChain{keeper: p.cfg.Keeper}, brokenSource{err},
			auditMaterialBuilders{endpoints: p.cfg.Endpoints}, auditMaterialRescuer{})
		if newErr != nil {
			t.Fatal(newErr)
		}
	}
	broken(errors.New("connection refused"))
	check("the local worker does not answer", p, true, false)
	broken(stageError(&imgvid.ServiceError{Status: http.StatusNotFound}))
	check("the staged files are gone", p, false, false)
	p.svc = svc

	parked := filepath.Join(dir, "parked")
	if err := os.RemoveAll(parked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("the disk fails", p, true, true)
	if err := os.Remove(parked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parked, 0o700); err != nil {
		t.Fatal(err)
	}
	check("the disk works again", p, false, false)

	// Below the free-space floor no new orders are taken, and the material of a taken
	// order is kept all the same.
	low := plane(AuditMaterialPlaneConfig{DiskDir: filepath.Join(t.TempDir(), "disk"), DiskSecret: secret(), MinFreeDisk: 1 << 60})
	check("too little is free", low, false, true)
	if parked := low.keys.ParkedTasks(); len(parked) != 1 || parked[0] != id {
		t.Fatalf("too little is free: parked %x", parked)
	}
}

// Only an answer that says the staged file is not there, or another file, is a loss.
func TestStageErrors(t *testing.T) {
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("a commitment"))
	}))
	defer srv.Close()
	client := &imgvid.MM7LoopbackClient{BaseURL: srv.URL, Secret: testMM7LoopbackSecret, AllowInsecurePlainHTTPForTests: true}
	read := func() error {
		_, err := client.ReadStage(context.Background(), strings.Repeat("ab", 32), [32]byte{1})
		if err == nil {
			t.Fatal("read")
		}
		return stageError(err)
	}
	for code, lost := range map[int]bool{http.StatusNotFound: true, http.StatusOK: true, http.StatusInternalServerError: false, http.StatusServiceUnavailable: false} {
		status = code
		if err := read(); errors.Is(err, auditmat.ErrSourceLost) != lost {
			t.Errorf("status %d: %v", code, err)
		}
	}
	srv.Close()
	if err := read(); errors.Is(err, auditmat.ErrSourceLost) {
		t.Errorf("not reachable: %v", err)
	}
}

// textOrder writes the local records and evidence of a text order the way a finished
// task leaves them, and returns its packed bundle.
func textOrder(t *testing.T, p *AuditMaterialPlane, id [32]byte) []byte {
	t.Helper()
	writeTextOrder(t, p.cfg.Store, p.cfg.Evidence, id)
	bundle, err := auditMaterialSource{evidence: p.cfg.Evidence, store: p.cfg.Store}.Bundle(context.Background(), auditmat.TaskRef{TaskID: id})
	if err != nil {
		t.Fatal(err)
	}
	packed, err := auditmaterial.Pack(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

// An order that was not sampled is settled at its draw, and the node deletes its
// infer and task records. Its bundle and its dispatching Builder are still found
// when it is audited after that, and not once its evidence is cleaned up.
func TestSettledTextOrderStillHasItsBundle(t *testing.T) {
	ctx := context.Background()
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{})
	id := [32]byte{0xe1}
	want := textOrder(t, p, id)
	taskID := hex.EncodeToString(id[:])
	taskHash, _, err := layout.FindInferRecordByTaskID(ctx, p.cfg.Store, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.TaskTerminalBatch(ctx, p.cfg.Store, taskHash, layout.Evidence{TaskID: taskID, TerminalOrSettled: true}); err != nil {
		t.Fatal(err)
	}
	// A second terminal event finds the records gone and leaves what is noted.
	if err := layout.TaskTerminalBatch(ctx, p.cfg.Store, taskHash, layout.Evidence{TaskID: taskID, TerminalOrSettled: true}); err != nil {
		t.Fatal(err)
	}
	src := auditMaterialSource{evidence: p.cfg.Evidence, store: p.cfg.Store}
	bundle, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: id})
	if err != nil {
		t.Fatal(err)
	}
	if packed, err := auditmaterial.Pack(bundle); err != nil || !bytes.Equal(packed, want) {
		t.Fatalf("another bundle after the settlement: %v", err)
	}
	if got := p.dispatchBuilder(ctx, id); got != "trueopen1builder" {
		t.Fatalf("dispatching Builder %q", got)
	}
	if err := (&evidence.LayoutStoreIndex{Store: p.cfg.Store}).CleanupEvidence(ctx, codec.Hash(taskHash)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := layout.FindWorkedTask(ctx, p.cfg.Store, taskID); err == nil {
		t.Fatal("found after the cleanup")
	}
}
