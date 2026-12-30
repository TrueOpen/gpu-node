package auditmat

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"
)

// A parked bundle outlives a reboot and is not in memory; a write cut short leaves
// nothing, and a changed file does not open.
func TestParkedBundleOnDisk(t *testing.T) {
	r := newDiskRig(t)
	ks, id := r.open(), testTask(5)
	if err := ks.disk.park(Parked{TaskID: id, Builder: "b", Height: 7}, []byte("the bundle")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.root, parkedDir, parkedTmp+"x"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The key directory holds nothing, so only the parked bundle needs the master key.
	ks = r.reboot()
	if ks.Has(id) || ks.Usage().Bytes != 0 {
		t.Fatal("a parked bundle is in memory")
	}
	if tasks := ks.ParkedTasks(); len(tasks) != 1 || tasks[0] != id {
		t.Fatalf("parked %x", tasks)
	}
	if left, _ := filepath.Glob(filepath.Join(r.root, parkedDir, parkedTmp+"*")); len(left) != 0 {
		t.Fatalf("left over: %v", left)
	}
	if got, ok, err := ks.ParkedBundle(id); err != nil || !ok || string(got) != "the bundle" {
		t.Fatalf("%q %v %v", got, ok, err)
	}
	path := filepath.Join(ks.disk.parkedPath(id), parkedBundle)
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte("the bundle")) {
		t.Fatalf("on disk in the clear, or %v", err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := ks.ParkedBundle(id); ok || err == nil {
		t.Fatal("a changed bundle opens")
	}
	if err := ks.DropParked(id); err != nil || len(ks.ParkedTasks()) != 0 {
		t.Fatalf("not dropped: %v", err)
	}
}

// With parked bundles alone a missing master key is not replaced by a new one, which
// would leave them closed for good.
func TestParkedBundlesHoldTheMasterKey(t *testing.T) {
	r := newDiskRig(t)
	ks, id := r.open(), testTask(6)
	if err := ks.disk.park(Parked{TaskID: id}, []byte("the bundle")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(r.root, masterName)); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDiskCopy(DiskConfig{Dir: r.root, ChainID: testChain, Secret: &DiskSecret{Value: []byte(r.secret), Source: "test"}})
	if err == nil && d.aead != nil {
		t.Fatal("a new master key was made over parked bundles")
	}
}

// An order that was not sampled, whose sources are gone, is audited from its parked
// bundle when the chain samples it later.
func TestParkedTaskIsUploadedWhenItIsSampledLater(t *testing.T) {
	f := newFixture(t)
	r := newDiskRig(t)
	f.keys = r.open()
	f.svc.cfg.Keys = f.keys
	view := f.chain.views[f.task.TaskID]
	view.Sampled, view.RecheckPossible = false, true
	if err := f.svc.Park(t.Context(), f.task); err != nil {
		t.Fatal(err)
	}
	f.svc.source = failingSource{}
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, _ := f.builder.counts(); puts != 0 || len(f.keys.ParkedTasks()) != 1 {
		t.Fatalf("not sampled: puts=%d parked=%d", puts, len(f.keys.ParkedTasks()))
	}
	f.svc.Forget(f.task.TaskID)
	view.Sampled = true
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, confirms := f.builder.counts(); puts != 1 || confirms != 1 {
		t.Fatalf("puts=%d confirms=%d", puts, confirms)
	}
	_, key, env, ok, err := f.keys.PhaseMaterial(testChain, f.task.TaskID, PhaseKey(false, 0))
	if err != nil || !ok {
		t.Fatalf("material: %v %v", ok, err)
	}
	want, _ := auditmaterial.Pack(bundleFiles())
	if got, err := auditmaterial.Open(testChain, f.task.TaskID, key, env); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("another bundle was uploaded: %v", err)
	}
}

func TestParkNeedsADisk(t *testing.T) {
	f := newFixture(t)
	if err := f.svc.Park(t.Context(), f.task); !errors.Is(err, ErrNoDiskCopy) {
		t.Fatal(err)
	}
}

func TestNoteParkedHeightRaisesOnlyUpward(t *testing.T) {
	r := newDiskRig(t)
	ks, id := r.open(), testTask(7)
	if err := ks.disk.park(Parked{TaskID: id, Builder: "b", Height: 100}, []byte("the bundle")); err != nil {
		t.Fatal(err)
	}
	if err := ks.NoteParkedHeight(id, 80); err != nil {
		t.Fatal(err)
	}
	if got, ok := ks.ParkedTask(id); !ok || got.Height != 100 {
		t.Fatalf("lower height changed parked metadata: ok=%v %+v", ok, got)
	}
	if err := ks.NoteParkedHeight(id, 250); err != nil {
		t.Fatal(err)
	}
	ks = r.reboot()
	if got, ok := ks.ParkedTask(id); !ok || got.Height != 250 || got.Builder != "b" {
		t.Fatalf("raised height did not persist across reboot: ok=%v %+v", ok, got)
	}
	// Unknown task is a no-op.
	if err := ks.NoteParkedHeight(testTask(8), 300); err != nil {
		t.Fatalf("unknown task: %v", err)
	}
}

func TestDiskFreePrecheckBoundaryOnReserveAndBrake(t *testing.T) {
	const (
		floor      = uint64(20 << 30)
		orderBytes = int64(256 << 20)
	)
	r := newDiskRig(t)
	d, err := OpenDiskCopy(DiskConfig{
		Dir:          r.root,
		ChainID:      testChain,
		Secret:       &DiskSecret{Value: []byte(r.secret), Source: "test"},
		MinFreeBytes: floor,
	})
	if err != nil {
		t.Fatal(err)
	}
	var freeBytes uint64
	var freeErr error
	d.cfg.FreeSpace = func(string) (uint64, error) { return freeBytes, freeErr }

	ks, err := OpenKeyStoreWithDisk(r.ram, true, Limits{MaxBytes: 4 << 30, MaxTasks: 100}, d)
	if err != nil {
		t.Fatal(err)
	}
	d.flush()

	// Exactly at floor: brake engaged, Reserve refused.
	freeBytes = floor
	if !ks.DiskLow() {
		t.Fatal("DiskLow should be true when free == floor")
	}
	if err := ks.Reserve(testTask(1), orderBytes, 100); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Reserve at free==floor: %v, want ErrCapacity", err)
	}

	// Strictly above floor (free == floor + 1): brake off, but Reserve still needs > floor + orderBytes.
	freeBytes = floor + 1
	if ks.DiskLow() {
		t.Fatal("DiskLow should be false when free == floor + 1 and reserved == 0")
	}
	if err := ks.Reserve(testTask(1), orderBytes, 100); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Reserve at free==floor+1: %v, want ErrCapacity", err)
	}

	// Exactly at floor + orderBytes: Reserve still refused (must be strictly greater).
	freeBytes = floor + uint64(orderBytes)
	if err := ks.Reserve(testTask(1), orderBytes, 100); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Reserve at free==floor+orderBytes: %v, want ErrCapacity", err)
	}

	// Strictly above floor + orderBytes: Reserve succeeds, brake remains off.
	freeBytes = floor + uint64(orderBytes) + 1
	if err := ks.Reserve(testTask(1), orderBytes, 100); err != nil {
		t.Fatalf("Reserve at free==floor+orderBytes+1: %v", err)
	}
	if ks.DiskLow() {
		t.Fatal("DiskLow should be false when free == floor + reserved + 1")
	}
	// Second order needs > floor + 2*orderBytes, so it is refused.
	if err := ks.Reserve(testTask(2), orderBytes, 100); !errors.Is(err, ErrCapacity) {
		t.Fatalf("second Reserve: %v, want ErrCapacity", err)
	}

	// Free space drops to floor + reserved: brake engages until reservation is released.
	freeBytes = floor + uint64(orderBytes)
	if !ks.DiskLow() {
		t.Fatal("DiskLow should be true when free == floor + reserved")
	}
	if _, err := ks.Unreserve(testTask(1)); err != nil {
		t.Fatal(err)
	}
	if ks.DiskLow() {
		t.Fatal("DiskLow should clear once reservation is released and free > floor")
	}

	// statfs failure fails closed on both paths.
	freeErr = errors.New("statfs failed")
	if !ks.DiskLow() {
		t.Fatal("DiskLow should fail closed on statfs error")
	}
	if err := ks.Reserve(testTask(3), orderBytes, 100); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Reserve on statfs error: %v, want ErrCapacity", err)
	}
}
