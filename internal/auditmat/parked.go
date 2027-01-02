package auditmat

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"
)

// An order that was not sampled can still be audited while its earnings are not
// paid (V1AuditMaterialViewV1.recheck_possible). What its bundle is built from may
// not last that long: the staged files of an image, video or speech order are in
// the memory of the local worker. Such a bundle is parked: sealed on disk, beside
// the disk copy of the key directory and under the same master key, without a copy
// in memory, until the chain says that nobody can ask for it any more.

const (
	parkedDir    = "parked"
	parkedBundle = "bundle.enc"
	parkedKey    = "bundle" + sealedSuffix
	parkedMeta   = "parked.json"
	parkedTmp    = ".tmp-"
)

var (
	// ErrNoDiskCopy says that this node keeps nothing on disk, by its configuration
	// or because the master key does not open.
	ErrNoDiskCopy = errors.New("auditmat: no disk copy of the audit material")
	// ErrNotParked says that a bundle was there and could not be written.
	ErrNotParked = errors.New("auditmat: the bundle cannot be kept on disk")
	// ErrSourceLost is what a MaterialSource returns when what the bundle is built
	// from is gone or is not what the order recorded: it does not come back.
	ErrSourceLost = errors.New("auditmat: the sources of the bundle are gone")
)

// Parked describes one parked bundle.
type Parked struct {
	TaskID  [32]byte `json:"-"`
	Builder string   `json:"builder,omitempty"`
	Height  uint64   `json:"height"`
}

func (d *DiskCopy) parkedPath(taskID [32]byte) string {
	return filepath.Join(d.cfg.Dir, parkedDir, taskDirName(taskID))
}

func (d *DiskCopy) parkedTasks() [][32]byte {
	entries, err := os.ReadDir(filepath.Join(d.cfg.Dir, parkedDir))
	if err != nil {
		return nil
	}
	var out [][32]byte
	for _, e := range entries {
		if id, ok := parseTaskDir(e); ok {
			out = append(out, id)
		} else if strings.HasPrefix(e.Name(), parkedTmp) {
			_ = os.RemoveAll(filepath.Join(d.cfg.Dir, parkedDir, e.Name())) // a write cut short
		}
	}
	return out
}

// park seals packed under a key of its own. The files are written aside, at the
// same time, and moved into place together once all of them are on disk. It does
// not look at MinFreeBytes: the room of a taken order was checked when it was
// offered, and only a write that fails keeps its bundle off the disk.
func (d *DiskCopy) park(p Parked, packed []byte) error {
	return d.parkTimed(p, packed, &saveTimes{})
}

// saveTimes is how long each step of one save took. The files are written at the
// same time: write and sync are those of the bundle, the largest by far.
type saveTimes struct {
	read, pack, seal, write, sync, names time.Duration
}

// lap sets to to the time since at, and at to now.
func lap(at *time.Time, to *time.Duration) {
	now := time.Now()
	*to, *at = now.Sub(*at), now
}

func (d *DiskCopy) parkTimed(p Parked, packed []byte, t *saveTimes) error {
	at := time.Now()
	key, err := auditmaterial.NewKey()
	if err != nil {
		return err
	}
	defer key.Zero()
	envelope, err := auditmaterial.Seal(d.cfg.ChainID, p.TaskID, key, packed)
	if err != nil {
		return err
	}
	raw := key.Bytes()
	sealed, err := d.sealKey(p.TaskID, parkedDir, raw)
	auditmaterial.ZeroBytes(raw)
	if err != nil {
		return err
	}
	meta, err := json.Marshal(p)
	if err != nil {
		return err
	}
	lap(&at, &t.seal)
	to := d.parkedPath(p.TaskID)
	from := filepath.Join(filepath.Dir(to), parkedTmp+filepath.Base(to))
	if err := os.RemoveAll(from); err != nil {
		return err
	}
	parked := filepath.Dir(to)
	_, missing := os.Stat(parked)
	if err := os.MkdirAll(from, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(from)
	files := map[string][]byte{parkedBundle: envelope, parkedKey: sealed, parkedMeta: meta}
	written := make(chan error, len(files))
	for name, data := range files {
		go func() {
			write, sync, err := writeSynced(filepath.Join(from, name), data)
			if name == parkedBundle {
				t.write, t.sync = write, sync
			}
			written <- err
		}()
	}
	var errs []error
	for range files {
		errs = append(errs, <-written)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	at = time.Now()
	if err := syncDir(from); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if err := syncDir(parked); err != nil {
		return err
	}
	if missing != nil {
		err = syncDir(d.cfg.Dir)
	}
	lap(&at, &t.names)
	return err
}

// writeSynced writes a new file and returns once its content is on disk, with how
// long the write and the sync took. Its name is there when the directory is synced
// too. Every file of a parked bundle is written here.
func writeSynced(path string, data []byte) (write, sync time.Duration, err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, 0, err
	}
	at := time.Now()
	_, err = f.Write(data)
	lap(&at, &write)
	if err == nil {
		err = f.Sync()
		lap(&at, &sync)
	}
	return write, sync, errors.Join(err, f.Close())
}

// ProbeDisk writes, syncs and removes a small file on the disk of dir: beside dir
// when that is the same disk and can be written to, else in dir, where no task is
// named like it.
func ProbeDisk(dir string) error {
	const name = ".audit-material-probe"
	beside := filepath.Join(filepath.Dir(filepath.Clean(dir)), name)
	err := errors.New("another disk")
	if sameDevice(filepath.Dir(beside), dir) {
		err = probeFile(beside)
	}
	if err != nil {
		err = probeFile(filepath.Join(dir, name))
	}
	return err
}

func probeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	defer os.Remove(path)
	_, _, err := writeSynced(path, make([]byte, 64<<10))
	return err
}

// lockParked keeps others from changing the parked bundle of one task. The bundles
// of other tasks can be written meanwhile.
func (s *KeyStore) lockParked(taskID [32]byte) (unlock func()) {
	s.parkMu.RLock()
	s.parkingMu.Lock()
	for s.parking[taskID] != nil {
		other := s.parking[taskID]
		s.parkingMu.Unlock()
		<-other
		s.parkingMu.Lock()
	}
	if s.parking == nil {
		s.parking = map[[32]byte]chan struct{}{}
	}
	mine := make(chan struct{})
	s.parking[taskID] = mine
	s.parkingMu.Unlock()
	return func() {
		s.parkingMu.Lock()
		delete(s.parking, taskID)
		close(mine)
		s.parkingMu.Unlock()
		s.parkMu.RUnlock()
	}
}

// DiskStuck reports that a write of the disk copy takes longer than diskWait.
func (s *KeyStore) DiskStuck() bool {
	if s == nil || s.disk == nil {
		return false
	}
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	return s.disk.stuck
}

// orderRoom fails unless free disk space strictly exceeds MinFreeBytes plus
// reserved bytes.
func (d *DiskCopy) orderRoom(reserved uint64) error {
	least := d.cfg.MinFreeBytes
	if least == 0 {
		return nil
	}
	free, err := d.freeBytes()
	if err != nil {
		return err
	}
	if reserved > math.MaxUint64-least {
		return fmt.Errorf("%d bytes are free, floor %d plus reserved %d overflows", free, least, reserved)
	}
	if need := least + reserved; free <= need {
		return fmt.Errorf("%d bytes are free, more than %d (%d floor + %d reserved) must be free", free, need, least, reserved)
	}
	return nil
}

// DiskLow reports whether the disk copy is open with a free-space floor and
// free disk space does not exceed MinFreeBytes plus reserved bytes.
func (s *KeyStore) DiskLow() bool {
	if s == nil || !s.CanPark() || s.disk.cfg.MinFreeBytes == 0 {
		return false
	}
	s.mu.Lock()
	reserved := s.reserved
	s.mu.Unlock()
	if reserved < 0 {
		reserved = 0
	}
	return s.disk.orderRoom(uint64(reserved)) != nil
}

// CanPark reports whether this node keeps material on disk.
func (s *KeyStore) CanPark() bool { return s.disk != nil && s.disk.aead != nil }

// ParkedTask returns what is noted with a parked bundle.
func (s *KeyStore) ParkedTask(taskID [32]byte) (Parked, bool) {
	p := Parked{TaskID: taskID}
	if s.disk == nil {
		return p, false
	}
	raw, err := os.ReadFile(filepath.Join(s.disk.parkedPath(taskID), parkedMeta))
	if err != nil {
		return p, false
	}
	return p, json.Unmarshal(raw, &p) == nil
}

// ParkedTasks lists the tasks with a parked bundle.
func (s *KeyStore) ParkedTasks() [][32]byte {
	if s.disk == nil {
		return nil
	}
	s.parkMu.Lock()
	defer s.parkMu.Unlock()
	return s.disk.parkedTasks()
}

// ParkedBundle opens the parked bundle of a task; the caller zeroes it.
func (s *KeyStore) ParkedBundle(taskID [32]byte) ([]byte, bool, error) {
	if _, ok := s.ParkedTask(taskID); !ok {
		return nil, false, nil
	}
	dir := s.disk.parkedPath(taskID)
	sealed, err := os.ReadFile(filepath.Join(dir, parkedKey))
	if err != nil {
		return nil, false, err
	}
	raw, err := s.disk.openKey(taskID, parkedDir, sealed)
	if err != nil {
		return nil, false, err
	}
	key, err := auditmaterial.KeyFromBytes(raw)
	auditmaterial.ZeroBytes(raw)
	if err != nil {
		return nil, false, err
	}
	defer key.Zero()
	envelope, err := os.ReadFile(filepath.Join(dir, parkedBundle))
	if err != nil {
		return nil, false, err
	}
	packed, err := auditmaterial.Open(s.disk.cfg.ChainID, taskID, key, envelope)
	return packed, err == nil, err
}

// NoteParkedHeight raises the height stored with a parked bundle to at least
// height, so a chain node behind height cannot make a sweep treat the task as
// unknown. A task that is not parked is left as it is.
func (s *KeyStore) NoteParkedHeight(taskID [32]byte, height uint64) error {
	if s.disk == nil || height == 0 {
		return nil
	}
	defer s.lockParked(taskID)()
	path := filepath.Join(s.disk.parkedPath(taskID), parkedMeta)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var p Parked
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if height <= p.Height {
		return nil
	}
	p.Height = height
	updated, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return writeReplace(path, updated)
}

// DropParked removes a parked bundle; its sealed key is overwritten first.
func (s *KeyStore) DropParked(taskID [32]byte) error {
	if s.disk == nil {
		return nil
	}
	defer s.lockParked(taskID)()
	dir := s.disk.parkedPath(taskID)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_ = zeroFile(filepath.Join(dir, parkedKey))
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dir))
}

// Park seals the bundle of a task that was not sampled on disk, so that the sources
// it is built from can go. A task that is parked already is left as it is. The
// free-space floor stops new orders, not this: until it is parked, the bundle of a
// taken order may exist in memory alone and would not survive a reboot.
func (s *Service) Park(ctx context.Context, task TaskRef) error {
	return s.park(ctx, task, s.chain.Height)
}

// ParkNow is Park for an order just generated. It does not ask the chain for the
// height, which the delivery would wait for: the bundle is noted with height 0, and
// the caller raises it (NoteParkedHeight).
func (s *Service) ParkNow(ctx context.Context, task TaskRef) error {
	return s.park(ctx, task, func(context.Context) (uint64, error) { return 0, nil })
}

func (s *Service) park(ctx context.Context, task TaskRef, heightNow func(context.Context) (uint64, error)) error {
	keys := s.cfg.Keys
	if _, ok := keys.ParkedTask(task.TaskID); ok {
		return nil
	}
	if !keys.CanPark() {
		return ErrNoDiskCopy
	}
	defer keys.lockParked(task.TaskID)()
	if _, ok := keys.ParkedTask(task.TaskID); ok {
		return nil
	}
	height, err := heightNow(ctx)
	if err != nil {
		return err
	}
	var t saveTimes
	packed, err := s.plaintextTimed(ctx, task, &t)
	if err != nil {
		return err
	}
	defer auditmaterial.ZeroBytes(packed)
	if uint64(len(packed)) > MaxBundlePlainBytes {
		return fmt.Errorf("%w: the bundle exceeds %d bytes", ErrUnsupportedProfile, MaxBundlePlainBytes)
	}
	if err := keys.disk.parkTimed(Parked{TaskID: task.TaskID, Builder: task.Builder, Height: height}, packed, &t); err != nil {
		return fmt.Errorf("%w: task %s: %w", ErrNotParked, hex.EncodeToString(task.TaskID[:]), err)
	}
	s.cfg.Log.Info("audit material parked", "task", hex.EncodeToString(task.TaskID[:]), "bytes", len(packed),
		"read_ms", t.read.Milliseconds(), "pack_ms", t.pack.Milliseconds(), "seal_ms", t.seal.Milliseconds(),
		"write_ms", t.write.Milliseconds(), "sync_ms", t.sync.Milliseconds(), "names_ms", t.names.Milliseconds())
	return nil
}
