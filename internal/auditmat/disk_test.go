package auditmat

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type diskRig struct {
	t         *testing.T
	root, ram string
	secret    string
}

func newDiskRig(t *testing.T) *diskRig {
	return &diskRig{t: t, root: filepath.Join(t.TempDir(), "disk"), ram: filepath.Join(t.TempDir(), "keys"), secret: "an operator's long secret"}
}

func (r *diskRig) open() *KeyStore {
	r.t.Helper()
	cfg := DiskConfig{Dir: r.root, ChainID: testChain}
	if r.secret != "" {
		cfg.Secret = &DiskSecret{Value: []byte(r.secret), Source: "test"}
	}
	d, err := OpenDiskCopy(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	ks, err := OpenKeyStoreWithDisk(r.ram, true, Limits{}, d)
	if err != nil {
		r.t.Fatal(err)
	}
	d.flush()
	r.t.Cleanup(d.flush) // the queued writes end before the directory is removed
	return ks
}

// reboot empties the key directory.
func (r *diskRig) reboot() *KeyStore {
	r.t.Helper()
	if err := os.RemoveAll(r.ram); err != nil {
		r.t.Fatal(err)
	}
	return r.open()
}

func (r *diskRig) prepare(ks *KeyStore, task [32]byte) (auditmaterial.Key, []byte) {
	r.t.Helper()
	key, err := auditmaterial.NewKey()
	if err != nil {
		r.t.Fatal(err)
	}
	envelope, err := auditmaterial.Seal(testChain, task, key, []byte("the material"))
	if err != nil {
		r.t.Fatal(err)
	}
	if err := ks.UpdateTaskState(task, func(s *TaskState) bool { s.SampledHeight = 9; return true }); err != nil {
		r.t.Fatal(err)
	}
	if _, err := ks.PreparePhase(testChain, task, "p", key, envelope); err != nil {
		r.t.Fatal(err)
	}
	return key, envelope
}

func (r *diskRig) holds(ks *KeyStore, task [32]byte, key auditmaterial.Key, envelope []byte) {
	r.t.Helper()
	_, k, e, ok, err := ks.PhaseMaterial(testChain, task, "p")
	if err != nil || !ok || !bytes.Equal(k.Bytes(), key.Bytes()) || !bytes.Equal(e, envelope) {
		r.t.Fatalf("material: ok=%v err=%v", ok, err)
	}
}

func TestMaterialSurvivesAReboot(t *testing.T) {
	r := newDiskRig(t)
	ks, task := r.open(), testTask(1)
	key, envelope := r.prepare(ks, task)
	fp := auditmaterial.Fingerprint(testChain, task, key)
	if err := ks.PutReceipt(task, fp, []byte("receipt")); err != nil {
		t.Fatal(err)
	}
	ks.disk.flush()
	// Nothing on disk gives the key away.
	_ = filepath.Walk(r.root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o", path, info.Mode().Perm())
		}
		raw, _ := os.ReadFile(path)
		if bytes.Contains(raw, key.Bytes()[:auditmaterial.KeySize]) || strings.HasSuffix(path, keySuffix) {
			t.Errorf("%s holds the plain key", path)
		}
		return nil
	})

	ks = r.reboot()
	r.holds(ks, task, key, envelope)
	if raw, ok, err := ks.Receipt(task, fp); err != nil || !ok || string(raw) != "receipt" {
		t.Fatalf("receipt %q %v %v", raw, ok, err)
	}
	if s, ok, err := ks.TaskState(task); err != nil || !ok || s.SampledHeight != 9 {
		t.Fatalf("state %+v %v %v", s, ok, err)
	}
	if ks.Usage().Bytes == 0 {
		t.Fatal("what was read back is not counted")
	}

	if err := ks.Destroy(task); err != nil {
		t.Fatal(err)
	}
	ks.disk.flush()
	if _, err := os.Stat(ks.disk.taskDir(task)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a concluded task stays on disk: %v", err)
	}
	if ks = r.reboot(); ks.Has(task) {
		t.Fatal("a concluded task came back")
	}
}

// The copy runs beside the store: it may find a key file that is created and
// not written yet. That is not the key, and must not take its place on disk.
func TestAHalfWrittenKeyIsNotCopied(t *testing.T) {
	r := newDiskRig(t)
	ks, task := r.open(), testTask(1)
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := ks.taskDir(task)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, fpName(auditmaterial.Fingerprint(testChain, task, key))+keySuffix)
	for _, part := range [][]byte{nil, key.Bytes()[:7]} {
		if err := os.WriteFile(path, part, 0o600); err != nil {
			t.Fatal(err)
		}
		ks.toDisk(task)
		ks.disk.flush()
		if len(ks.disk.failed) != 1 || !ks.disk.warned.IsZero() {
			t.Fatal("a key that is still being written is neither forgotten nor an alarm")
		}
	}
	ks.RetryDisk()
	ks.disk.flush()
	if ks.disk.warned.IsZero() {
		t.Fatal("no alarm for a key that stays damaged")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	envelope, err := auditmaterial.Seal(testChain, task, key, []byte("the material"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.PreparePhase(testChain, task, "p", key, envelope); err != nil {
		t.Fatal(err)
	}
	r.holds(r.reboot(), task, key, envelope)
}

// Without its secret the copy is neither used nor changed; the right secret
// opens it later.
func TestMaterialOnDiskWithoutItsSecret(t *testing.T) {
	r := newDiskRig(t)
	task, right := testTask(1), r.secret
	key, envelope := r.prepare(r.open(), task)
	for _, wrong := range []string{"some other long secret", ""} {
		r.secret = wrong
		ks := r.reboot()
		if _, _, _, ok, _ := ks.PhaseMaterial(testChain, task, "p"); ok || !ks.Unopened(task, "p") || !ks.Has(task) {
			t.Fatalf("secret %q: usable=%v unopened=%v tracked=%v", wrong, ok, ks.Unopened(task, "p"), ks.Has(task))
		}
		other := testTask(2)
		r.prepare(ks, other)
		ks.disk.flush()
		if _, err := os.Stat(ks.disk.taskDir(other)); err == nil {
			t.Fatal("written without the master key")
		}
	}
	r.secret = right
	ks := r.reboot()
	r.holds(ks, task, key, envelope)

	// Once nothing is left on disk, a new secret starts a new master key.
	if err := ks.Destroy(task); err != nil {
		t.Fatal(err)
	}
	ks.disk.flush()
	r.secret = "a new and equally long secret"
	key, envelope = r.prepare(r.reboot(), task)
	r.holds(r.reboot(), task, key, envelope)
}

func TestDamagedDiskCopy(t *testing.T) {
	r := newDiskRig(t)
	task := testTask(1)
	ks := r.open()
	key, _ := r.prepare(ks, task)
	sealed := filepath.Join(ks.disk.taskDir(task), fpName(auditmaterial.Fingerprint(testChain, task, key))+sealedSuffix)
	raw, err := os.ReadFile(sealed)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{"cut": raw[:len(raw)-5], "empty": nil, "changed": append(append([]byte(nil), raw[:len(raw)-1]...), raw[len(raw)-1]^1)} {
		if err := os.WriteFile(sealed, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok, err := r.reboot().PhaseMaterial(testChain, task, "p"); ok || err != nil {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}
	// The key of one task does not open as another's.
	d := ks.disk
	if _, err := d.openKey(testTask(2), fpName(auditmaterial.Fingerprint(testChain, task, key)), raw); err == nil {
		t.Fatal("a key opened for another task")
	}
}

// A disk that takes no writes leaves the node as it was without one.
func TestDiskFailureDoesNotStopTheMaterial(t *testing.T) {
	r := newDiskRig(t)
	ks, task := r.open(), testTask(1)
	if err := os.WriteFile(ks.disk.taskDir(task), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, envelope := r.prepare(ks, task)
	r.holds(ks, task, key, envelope)
	if ks.disk.warned.IsZero() {
		t.Fatal("no alarm")
	}

	// Nothing is written of the task again; the retry alone completes the copy.
	ks.RetryDisk()
	ks.disk.flush()
	if len(ks.disk.failed) != 1 {
		t.Fatal("given up while the disk still fails")
	}
	if err := os.Remove(ks.disk.taskDir(task)); err != nil {
		t.Fatal(err)
	}
	ks.RetryDisk()
	ks.disk.flush()
	if len(ks.disk.failed) != 0 {
		t.Fatal("still to be copied")
	}
	ks = r.reboot()
	r.holds(ks, task, key, envelope)

	// A copy that was to be written but whose task is over is not retried.
	other := testTask(2)
	if err := os.WriteFile(ks.disk.taskDir(other), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.prepare(ks, other)
	if err := ks.Destroy(other); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ks.disk.taskDir(other)); err != nil {
		t.Fatal(err)
	}
	ks.disk.flush()
	ks.RetryDisk()
	ks.disk.flush()
	if _, err := os.Stat(ks.disk.taskDir(other)); err == nil || len(ks.disk.failed) != 0 {
		t.Fatalf("a concluded task is on disk again: %v, %v", err, ks.disk.failed)
	}
}

// A removal that failed is still tried again after a late copy of the same task.
func TestAFailedRemovalIsNotForgotten(t *testing.T) {
	r := newDiskRig(t)
	ks, task := r.open(), testTask(1)
	r.prepare(ks, task)
	ks.disk.flush()
	dir := ks.disk.taskDir(task)
	if err := os.Rename(dir, dir+".kept"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ks.Destroy(task); err != nil {
		t.Fatal(err)
	}
	ks.toDisk(task)
	ks.disk.flush()
	if !ks.disk.failed[task] {
		t.Fatal("the removal is forgotten")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".kept", dir); err != nil {
		t.Fatal(err)
	}
	ks.RetryDisk()
	ks.disk.flush()
	if _, err := os.Stat(dir); !os.IsNotExist(err) || len(ks.disk.failed) != 0 {
		t.Fatalf("still on disk: %v, %v", err, ks.disk.failed)
	}
}

func TestOldMaterialLeavesTheDisk(t *testing.T) {
	r := newDiskRig(t)
	ks := r.open()
	r.prepare(ks, testTask(1))
	ks.disk.expire(time.Now().Add(DiskKeep - time.Hour))
	if len(ks.disk.tasks()) != 1 {
		t.Fatal("removed too early")
	}
	ks.disk.expire(time.Now().Add(DiskKeep + time.Hour))
	if len(ks.disk.tasks()) != 0 {
		t.Fatal("kept forever")
	}
}

func TestReadDiskSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	raw[31] = 'x'
	_ = os.WriteFile(path, append(raw, '\n'), 0o600)
	if s, err := ReadDiskSecret(path, "test"); err != nil || !bytes.Equal(s.Value, raw) {
		t.Fatalf("%v", err)
	}
	_ = os.WriteFile(path, []byte("short\n"), 0o600)
	if _, err := ReadDiskSecret(path, "test"); err == nil {
		t.Fatal("a short secret was taken")
	}
}

// After a reboot without the secret, the earlier commitment may still be locked
// by a Task Builder: another bundle is built only when the window is half over.
func TestUnopenedBundleIsNotReplacedAtOnce(t *testing.T) {
	f := newFixture(t).committed()
	m := func() *taskv1.MaterialLockState { return f.chain.views[f.task.TaskID].Material }
	phase := PhaseKey(false, 0)
	dir := f.keys.taskDir(f.task.TaskID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fpName(testTask(0x77))+phaseSuffix), []byte(phase), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok, _ := f.keys.PhaseMaterial(testChain, f.task.TaskID, phase); ok {
		t.Fatal("built another bundle at once")
	}
	f.chain.head += (m().DueHeight - f.chain.head) * 2 / 3
	_ = f.step()
	if _, _, _, ok, _ := f.keys.PhaseMaterial(testChain, f.task.TaskID, phase); !ok {
		t.Fatal("no bundle was built when nobody locked the earlier one")
	}
}
