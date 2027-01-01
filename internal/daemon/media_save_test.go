package daemon

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/worker"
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
// directory: that is saved, and the engine, which has dropped its copy, is not
// needed.
func TestSampledMaterialIsNotLostWithTheEnginesCopy(t *testing.T) {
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
	if record, err := h.worker.tasks.get(h.taskID); err != nil || record.MaterialLost || !h.plane.hasParked(h.taskIDBytes) {
		t.Fatalf("lost %v, saved %v, %v", record.MaterialLost, h.plane.hasParked(h.taskIDBytes), err)
	}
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

// earlyRecord is an order of the kind that is saved early with the switch off: one
// staged by the resident worker.
func earlyRecord(t *testing.T, h *videoHarness) diffusionTaskRecord {
	t.Helper()
	h.generateAnyway(t)
	record, err := h.worker.tasks.get(h.taskID)
	if err != nil {
		t.Fatal(err)
	}
	record.MM7Loopback = true
	return record
}

// With the switch off the order is saved all the same, and noted with its height.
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
