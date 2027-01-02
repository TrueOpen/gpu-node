package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"github.com/TrueOpen/wire/auditmaterial"
)

// savingHarness is a node with audit_material.save_before_delivery on.
func savingHarness(t *testing.T) *videoHarness {
	h := newVideoHarness(t, true, true)
	h.worker.cfg.SaveBeforeDelivery = true
	return h
}

func (h *videoHarness) await(t *testing.T, limit time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return h.worker.Generator(h.registration).(worker.DiffusionMaterialSaver).AwaitMaterialSaved(ctx, h.taskID)
}

// A saved order is waited for once, and the wait says so when it is on disk.
func TestMaterialIsSavedBeforeDelivery(t *testing.T) {
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	h.generate(t)
	if err := h.await(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if !h.plane.hasParked(h.taskIDBytes) || h.plane.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("not on disk, or orders are stopped")
	}
}

// Without a disk copy by configuration there is nothing to wait for.
func TestNodeWithoutDiskCopyWaitsForNothing(t *testing.T) {
	h := newVideoHarness(t, true, false)
	h.worker.cfg.SaveBeforeDelivery = true
	h.generate(t)
	if err := h.await(t, time.Second); err != nil {
		t.Fatal(err)
	}
}

// A disk that takes no writes holds the order back and stops new ones, until the
// order is saved and a test write succeeds.
func TestUnwritableDiskHoldsTheOrderAndStopsNewOnes(t *testing.T) {
	old := materialSaveRetry
	materialSaveRetry = 10 * time.Millisecond
	t.Cleanup(func() { materialSaveRetry = old })
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	// A file where the directory of the parked bundles goes: no write gets through,
	// for root either.
	parked := filepath.Join(h.plane.cfg.DiskDir, "parked")
	if err := os.WriteFile(parked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.generate(t)
	brake := h.plane.AdmissionBrake()
	if err := h.await(t, 100*time.Millisecond); !errors.Is(err, worker.ErrMaterialNotSaved) || errors.Is(err, worker.ErrMaterialLost) {
		t.Fatalf("got %v, want ErrMaterialNotSaved", err)
	}
	h.worker.saves.saving.Wait()
	if !brake.AdmissionBrakeActive() {
		t.Fatal("new orders are still taken")
	}
	if h.plane.probeDisk(); !brake.AdmissionBrakeActive() {
		t.Fatal("a test write lets orders in while one is not saved")
	}
	if err := os.Remove(parked); err != nil {
		t.Fatal(err)
	}
	if err := h.await(t, 5*time.Second); err != nil {
		t.Fatalf("not saved once the disk works: %v", err)
	}
	h.worker.saves.saving.Wait()
	if !h.worker.saves.stopsOrders() {
		t.Fatal("orders are taken before a test write")
	}
	if h.plane.probeDisk(); brake.AdmissionBrakeActive() {
		t.Fatal("orders stay stopped after the test write")
	}
}

// Material that is gone is not waited for again.
func TestLostMaterialIsNeverDelivered(t *testing.T) {
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	h.mu.Lock()
	h.serviceStatus = http.StatusNotFound
	h.mu.Unlock()
	h.generateAnyway(t)
	for range 2 {
		if err := h.await(t, 5*time.Second); !errors.Is(err, worker.ErrMaterialLost) {
			t.Fatalf("got %v, want ErrMaterialLost", err)
		}
	}
}

// An order that was sampled before it was saved has its material in the key
// directory: that counts as saved without writing a second copy to parked/,
// even if parked/ cannot be written.
func TestSampledMaterialIsNotLostWithTheEnginesCopy(t *testing.T) {
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	h.generate(t)
	packed, ok, err := h.plane.keys.ParkedBundle(h.taskIDBytes)
	if err != nil || !ok {
		t.Fatalf("no bundle to begin with: %v, %v", ok, err)
	}
	parked := filepath.Join(h.plane.cfg.DiskDir, "parked")
	if err := os.RemoveAll(parked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.serviceStatus = http.StatusNotFound
	h.mu.Unlock()
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := auditmaterial.Seal(h.plane.cfg.ChainID, h.taskIDBytes, key, packed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.plane.keys.PreparePhase(h.plane.cfg.ChainID, h.taskIDBytes, "upload", key, envelope); err != nil {
		t.Fatal(err)
	}
	if err := h.await(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	h.worker.saves.saving.Wait()
	if record, err := h.worker.tasks.get(h.taskID); err != nil || record.MaterialLost || h.plane.hasParked(h.taskIDBytes) || h.plane.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatalf("lost %v, parked %v, brake %v, %v", record.MaterialLost, h.plane.hasParked(h.taskIDBytes), h.plane.AdmissionBrake().AdmissionBrakeActive(), err)
	}
}

// An order that gets sealed in the key directory while saveMaterial is reading
// a stage the engine just dropped is treated as saved, never marked lost.
func TestOrderSealedMidSaveIsTreatedAsSaved(t *testing.T) {
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	h.generate(t)
	packed, ok, err := h.plane.keys.ParkedBundle(h.taskIDBytes)
	if err != nil || !ok {
		t.Fatalf("no bundle to begin with: %v, %v", ok, err)
	}
	if err := os.RemoveAll(filepath.Join(h.plane.cfg.DiskDir, "parked")); err != nil {
		t.Fatal(err)
	}
	sealing := &sealMidSaveKeeper{
		videoMaterialKeeper: *h.worker.videoKeeper.Load(),
		seal: func() {
			key, kErr := auditmaterial.NewKey()
			if kErr != nil {
				t.Error(kErr)
				return
			}
			env, sErr := auditmaterial.Seal(h.plane.cfg.ChainID, h.taskIDBytes, key, packed)
			if sErr != nil {
				t.Error(sErr)
				return
			}
			if _, pErr := h.plane.keys.PreparePhase(h.plane.cfg.ChainID, h.taskIDBytes, "upload", key, env); pErr != nil {
				t.Error(pErr)
			}
		},
	}
	h.worker.setVideoMaterialKeeper(sealing)
	if err := h.await(t, 5*time.Second); err != nil {
		t.Fatalf("got %v, want nil", err)
	}
	h.worker.saves.saving.Wait()
	if record, err := h.worker.tasks.get(h.taskID); err != nil || record.MaterialLost || h.worker.saves.stopsOrders() {
		t.Fatalf("lost %v, stopsOrders %v, %v", record.MaterialLost, h.worker.saves.stopsOrders(), err)
	}
}

type sealMidSaveKeeper struct {
	videoMaterialKeeper
	once sync.Once
	seal func()
}

func (k *sealMidSaveKeeper) parkVideo(context.Context, [32]byte, uint64) (bool, bool, error) {
	k.once.Do(k.seal)
	return false, true, errors.New("stage dropped after sealing")
}

// Sealed while a save reads from an engine that has just dropped its copy: the
// order waits for the next try and is not given up.
func TestKeyOfASampledOrderKeepsItFromBeingLost(t *testing.T) {
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	h.mu.Lock()
	h.serviceStatus = http.StatusNotFound
	h.mu.Unlock()
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.plane.keys.PutKey(h.plane.cfg.ChainID, h.taskIDBytes, key); err != nil {
		t.Fatal(err)
	}
	h.generateAnyway(t)
	if err := h.await(t, 100*time.Millisecond); !errors.Is(err, worker.ErrMaterialNotSaved) || errors.Is(err, worker.ErrMaterialLost) {
		t.Fatalf("got %v, want ErrMaterialNotSaved", err)
	}
	h.worker.saves.saving.Wait()
	if record, err := h.worker.tasks.get(h.taskID); err != nil || record.MaterialLost {
		t.Fatalf("given up: %v, %v", record.MaterialLost, err)
	}
}

// generateAnyway records the task as a generation does; the service then answers
// nothing that is asked of it.
func (h *videoHarness) generateAnyway(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	status := h.serviceStatus
	h.serviceStatus = 0
	h.mu.Unlock()
	keeper := h.worker.videoKeeper.Swap(nil)
	h.generate(t)
	h.worker.videoKeeper.Store(keeper)
	h.mu.Lock()
	h.serviceStatus = status
	h.mu.Unlock()
}

// A slow save stops new orders while it runs, and the order still goes out.
func TestSlowSaveStopsNewOrders(t *testing.T) {
	old := slowMaterialSave
	slowMaterialSave = 20 * time.Millisecond
	t.Cleanup(func() { slowMaterialSave = old })
	h := savingHarness(t)
	t.Cleanup(h.worker.saves.saving.Wait)
	h.generateAnyway(t)
	keeper := *h.worker.videoKeeper.Load()
	slow := &slowKeeper{videoMaterialKeeper: keeper, release: make(chan struct{})}
	h.worker.setVideoMaterialKeeper(slow)
	_, _ = h.worker.saveMaterial(h.taskID)
	untilTrue(t, h.worker.saves.stopsOrders)
	if err := h.await(t, 20*time.Millisecond); !errors.Is(err, worker.ErrMaterialNotSaved) {
		t.Fatalf("got %v, want ErrMaterialNotSaved", err)
	}
	close(slow.release)
	if err := h.await(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

type slowKeeper struct {
	videoMaterialKeeper
	release chan struct{}
}

func (k *slowKeeper) parkVideo(ctx context.Context, id [32]byte, minHeight uint64) (bool, bool, error) {
	<-k.release
	return k.videoMaterialKeeper.parkVideo(ctx, id, minHeight)
}

func untilTrue(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not within 5 s")
		}
	}
}

// earlyRecord is an order of the kind that audit_material.save_at_delivery saves
// early: one staged by the resident worker.
func earlyRecord(t *testing.T, h *videoHarness) diffusionTaskRecord {
	t.Helper()
	h.worker.cfg.SaveAtDelivery = true
	h.generateAnyway(t)
	record, err := h.worker.tasks.get(h.taskID)
	if err != nil {
		t.Fatal(err)
	}
	record.MM7Loopback = true
	return record
}

// The order is saved beside its delivery, and noted with its height.
func TestEarlySaveKeepsTheMaterial(t *testing.T) {
	h := newVideoHarness(t, true, true)
	record := earlyRecord(t, h)
	h.worker.startMaterialSave(t.Context(), record)
	h.worker.saves.saving.Wait()
	if got, ok := h.plane.keys.ParkedTask(h.taskIDBytes); !ok || got.Height != 100 {
		t.Fatalf("saved %v, %+v", ok, got)
	}
	// What is kept after the draw finds it there and writes nothing.
	reads := h.readHits.Load()
	if err := h.plane.keepUnsampled(t.Context(), h.taskIDBytes); err != nil || h.readHits.Load() != reads {
		t.Fatalf("%v, %d reads more", err, h.readHits.Load()-reads)
	}
}

// An early save that fails is told and nothing else: orders are still taken, the
// material is not called lost, and it is kept after the draw.
func TestFailedEarlySaveChangesNothing(t *testing.T) {
	for _, why := range []string{"the disk", "the engine"} {
		h := newVideoHarness(t, true, true)
		record := earlyRecord(t, h)
		parked := filepath.Join(h.plane.cfg.DiskDir, "parked")
		if why == "the disk" {
			if err := os.WriteFile(parked, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			h.mu.Lock()
			h.serviceStatus = http.StatusNotFound
			h.mu.Unlock()
		}
		h.worker.startMaterialSave(t.Context(), record)
		h.worker.saves.saving.Wait()
		h.worker.retryMaterialSave(record)
		h.worker.saves.saving.Wait()
		if h.plane.AdmissionBrake().AdmissionBrakeActive() {
			t.Fatalf("%s: new orders are stopped", why)
		}
		if got, err := h.worker.tasks.get(h.taskID); err != nil || got.MaterialLost || h.plane.hasParked(h.taskIDBytes) {
			t.Fatalf("%s: lost %v, saved %v, %v", why, got.MaterialLost, h.plane.hasParked(h.taskIDBytes), err)
		}
		if why == "the disk" {
			if err := os.Remove(parked); err != nil {
				t.Fatal(err)
			}
		} else {
			h.mu.Lock()
			h.serviceStatus = 0
			h.mu.Unlock()
		}
		if err := h.plane.keepUnsampled(t.Context(), h.taskIDBytes); err != nil || !h.plane.hasParked(h.taskIDBytes) {
			t.Fatalf("%s: not kept after the draw: %v", why, err)
		}
	}
}

// On a disk that hangs, the delivery goes on and only a few bundles wait in memory.
func TestEarlySavesDoNotPileUp(t *testing.T) {
	h := newVideoHarness(t, true, true)
	record := earlyRecord(t, h)
	hung := &hungKeeper{videoMaterialKeeper: *h.worker.videoKeeper.Load(), release: make(chan struct{})}
	h.worker.setVideoMaterialKeeper(hung)
	for range earlySaves + 3 {
		h.worker.startMaterialSave(t.Context(), record)
	}
	untilTrue(t, func() bool { return hung.calls.Load() == earlySaves })
	close(hung.release)
	h.worker.saves.saving.Wait()
	if got := hung.calls.Load(); got != earlySaves {
		t.Fatalf("%d writes, want %d", got, earlySaves)
	}
}

type hungKeeper struct {
	videoMaterialKeeper
	release chan struct{}
	calls   atomic.Int64
}

func (k *hungKeeper) saveEarly(context.Context, [32]byte) error {
	k.calls.Add(1)
	<-k.release
	return nil
}

// An order sampled and sealed in the key directory while saveEarly runs emits
// no alarm when the engine has already deleted its staged copy.
func TestEarlySaveOfSampledOrderEmitsNoAlarm(t *testing.T) {
	h := newVideoHarness(t, true, true)
	var logBuf bytes.Buffer
	h.worker.log = slog.New(slog.NewTextHandler(&logBuf, nil))
	record := earlyRecord(t, h)
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := auditmaterial.Seal(h.plane.cfg.ChainID, h.taskIDBytes, key, []byte("sealed-sampled-bundle"))
	if err != nil {
		t.Fatal(err)
	}
	sealing := &earlySealRaceKeeper{
		videoMaterialKeeper: *h.worker.videoKeeper.Load(),
		seal: func() {
			if _, pErr := h.plane.keys.PreparePhase(h.plane.cfg.ChainID, h.taskIDBytes, "upload", key, env); pErr != nil {
				t.Error(pErr)
			}
		},
	}
	h.worker.setVideoMaterialKeeper(sealing)
	h.worker.startMaterialSave(t.Context(), record)
	h.worker.saves.saving.Wait()
	if strings.Contains(logBuf.String(), "ALARM") {
		t.Fatalf("unexpected alarm logged for sampled order: %s", logBuf.String())
	}
}

type earlySealRaceKeeper struct {
	videoMaterialKeeper
	seal func()
}

func (k *earlySealRaceKeeper) saveEarly(context.Context, [32]byte) error {
	k.seal()
	return errors.New("stage removed after OnMaterialSealed")
}

// Concurrent early save and post-draw keepUnsampled serialize on the task's
// parked lock so the engine's bundle is read and packed only once.
func TestConcurrentEarlySaveAndKeepUnsampledReadBundleOnce(t *testing.T) {
	h := newVideoHarness(t, true, true)
	record := earlyRecord(t, h)
	readsBefore := h.readHits.Load()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.worker.startMaterialSave(t.Context(), record)
		h.worker.saves.saving.Wait()
	}()
	go func() {
		defer wg.Done()
		if err := h.plane.keepUnsampled(t.Context(), h.taskIDBytes); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	// Each bundle build reads file, opening, and input once (3 hits).
	if got := h.readHits.Load() - readsBefore; got != 3 {
		t.Fatalf("expected single bundle read (3 file reads), got %d", got)
	}
	if !h.plane.hasParked(h.taskIDBytes) {
		t.Fatal("bundle not parked")
	}
}

// An early-saved bundle with Height 0 is kept before the draw by the task
// record, then raised to the draw height and dropped only after two unknown
// passes at or above that height (or when recheck_possible flips to false).
func TestEarlySavedZeroHeightBundleRetentionAndSweep(t *testing.T) {
	h := newVideoHarness(t, true, true)
	_ = earlyRecord(t, h)
	if err := h.plane.saveEarly(t.Context(), h.taskIDBytes); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.plane.keys.ParkedTask(h.taskIDBytes); !ok || got.Height != 0 {
		t.Fatalf("expected Height 0 right after ParkNow, got ok=%v %+v", ok, got)
	}
	// Chain does not know the task yet (absent in views -> ErrNotFound), and
	// Height is still 0, but holdsPreDrawTask keeps it across any number of sweeps.
	h.keeper.mu.Lock()
	delete(h.keeper.views, h.taskIDBytes)
	h.keeper.height = 120
	h.keeper.mu.Unlock()
	now := time.Now()
	for i := range 3 {
		h.plane.sweepParked(t.Context(), now.Add(time.Duration(i)*time.Hour))
		if !h.plane.hasParked(h.taskIDBytes) {
			t.Fatalf("bundle dropped before draw on sweep %d", i)
		}
	}
	// At the draw (height 150), unsampled keepUnsampled raises Height to 150
	// before the diffusion task record is removed.
	view := &taskv1.V1AuditMaterialViewV1{AuditKnown: true, DrawHeight: 150, Sampled: false, RecheckPossible: true}
	h.keeper.mu.Lock()
	h.keeper.views[h.taskIDBytes] = view
	h.keeper.mu.Unlock()
	if err := h.worker.keepUnsampled(t.Context(), h.taskIDBytes, view); err != nil {
		t.Fatal(err)
	}
	if err := h.worker.tasks.remove(h.taskID); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.plane.keys.ParkedTask(h.taskIDBytes); !ok || got.Height != 150 {
		t.Fatalf("expected Height 150 after draw, got ok=%v %+v", ok, got)
	}
	// A lagging chain node behind 150 returning NotFound must not count.
	h.keeper.mu.Lock()
	delete(h.keeper.views, h.taskIDBytes)
	h.keeper.height = 149
	h.keeper.mu.Unlock()
	h.plane.sweepParked(t.Context(), now.Add(4*time.Hour))
	h.plane.sweepParked(t.Context(), now.Add(5*time.Hour))
	if !h.plane.hasParked(h.taskIDBytes) {
		t.Fatal("bundle dropped by lagging chain node below draw height")
	}
	// Once chain height >= 150, first unknown pass marks absent; second removes it.
	h.keeper.mu.Lock()
	h.keeper.height = 150
	h.keeper.mu.Unlock()
	h.plane.sweepParked(t.Context(), now.Add(6*time.Hour))
	if !h.plane.hasParked(h.taskIDBytes) {
		t.Fatal("bundle dropped on first unknown pass")
	}
	h.plane.sweepParked(t.Context(), now.Add(7*time.Hour))
	if h.plane.hasParked(h.taskIDBytes) {
		t.Fatal("bundle still parked after second unknown pass at >= draw height")
	}
}

// failingKeeper's writes fail, once they are let go on.
type failingKeeper struct {
	videoMaterialKeeper
	release chan struct{}
}

func (k *failingKeeper) parkVideo(context.Context, [32]byte, uint64) (bool, bool, error) {
	<-k.release
	return false, false, errors.New("the disk takes no write")
}

// An order whose record is dropped while its save runs is owed nothing once the
// save has failed: after a test write orders are taken again, whether the
// record went before the save counted as slow or after.
func TestSaveOfADroppedRecordLeavesNothingOwed(t *testing.T) {
	for _, c := range []struct {
		dropped string
		slow    time.Duration
	}{
		{"before the save is slow", 500 * time.Millisecond},
		{"after the save is slow", 20 * time.Millisecond},
	} {
		t.Run(c.dropped, func(t *testing.T) {
			old := slowMaterialSave
			slowMaterialSave = c.slow
			t.Cleanup(func() { slowMaterialSave = old })
			h := savingHarness(t)
			t.Cleanup(h.worker.saves.saving.Wait)
			h.generateAnyway(t)
			keeper := *h.worker.videoKeeper.Load()
			failing := &failingKeeper{videoMaterialKeeper: keeper, release: make(chan struct{})}
			h.worker.setVideoMaterialKeeper(failing)
			if save, err := h.worker.saveMaterial(h.taskID); err != nil || save == nil {
				t.Fatalf("no save under way: %v", err)
			}
			if c.slow < 100*time.Millisecond {
				untilTrue(t, h.worker.saves.stopsOrders)
			} else if h.worker.saves.stopsOrders() {
				t.Log("the save counted as slow before the record was dropped")
			}
			record, err := h.worker.tasks.get(h.taskID)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.worker.forgetWithContext(t.Context(), record, "test"); err != nil {
				t.Fatal(err)
			}
			// The save is still under way and slow: orders stop for the disk's sake.
			untilTrue(t, h.worker.saves.stopsOrders)
			close(failing.release)
			h.worker.saves.saving.Wait()
			h.worker.setVideoMaterialKeeper(keeper)
			if h.worker.saves.isOwed(h.taskID) {
				t.Fatal("a save is owed for an order that has no record")
			}
			if err := h.await(t, time.Second); !errors.Is(err, worker.ErrMaterialLost) {
				t.Fatalf("got %v, want ErrMaterialLost: the order is not delivered", err)
			}
			if !h.worker.saves.stopsOrders() {
				t.Fatal("orders are taken before a test write")
			}
			if h.plane.probeDisk(); h.plane.AdmissionBrake().AdmissionBrakeActive() {
				t.Fatal("orders stay stopped for an order that has no record")
			}
		})
	}
}

// A save that keeps failing keeps orders stopped, through passes over the
// records and test writes, for as long as the order needs its material; once
// the material is on disk by another way, or is gone for good, the next pass
// settles it and a test write lets orders in.
func TestOwedSaveIsSettledOnceTheOrderNeedsNone(t *testing.T) {
	for _, why := range []string{"kept after the draw", "lost"} {
		t.Run(why, func(t *testing.T) {
			h := savingHarness(t)
			t.Cleanup(h.worker.saves.saving.Wait)
			h.generateAnyway(t)
			keeper := *h.worker.videoKeeper.Load()
			failing := &failingKeeper{videoMaterialKeeper: keeper, release: make(chan struct{})}
			close(failing.release)
			h.worker.setVideoMaterialKeeper(failing)
			if save, err := h.worker.saveMaterial(h.taskID); err != nil || save == nil {
				t.Fatalf("no save under way: %v", err)
			}
			h.worker.saves.saving.Wait()
			record, err := h.worker.tasks.get(h.taskID)
			if err != nil || record.MaterialLost {
				t.Fatalf("lost %v, %v", record.MaterialLost, err)
			}
			brake := h.plane.AdmissionBrake()
			for range 3 {
				h.worker.retryMaterialSave(record)
				h.worker.saves.saving.Wait()
				h.plane.probeDisk()
				if !h.worker.saves.isOwed(h.taskID) || !brake.AdmissionBrakeActive() {
					t.Fatal("orders are taken while a save is owed")
				}
			}
			if err := h.await(t, 50*time.Millisecond); !errors.Is(err, worker.ErrMaterialNotSaved) || errors.Is(err, worker.ErrMaterialLost) {
				t.Fatalf("got %v, want ErrMaterialNotSaved", err)
			}
			h.worker.saves.saving.Wait()
			if why == "lost" {
				h.worker.markMaterialLost(h.taskID)
			} else if err := h.plane.keepUnsampled(t.Context(), h.taskIDBytes); err != nil || !h.plane.hasParked(h.taskIDBytes) {
				t.Fatalf("not kept: %v", err)
			}
			if record, err = h.worker.tasks.get(h.taskID); err != nil || record.MaterialLost != (why == "lost") {
				t.Fatalf("lost %v, %v", record.MaterialLost, err)
			}
			h.worker.retryMaterialSave(record)
			h.worker.saves.saving.Wait()
			if h.worker.saves.isOwed(h.taskID) {
				t.Fatal("still owed")
			}
			if !h.worker.saves.stopsOrders() {
				t.Fatal("orders are taken before a test write")
			}
			if h.plane.probeDisk(); brake.AdmissionBrakeActive() {
				t.Fatal("orders stay stopped after the test write")
			}
		})
	}
}
