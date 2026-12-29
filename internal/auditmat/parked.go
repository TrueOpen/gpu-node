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

// park seals packed under a key of its own. The files are written aside and moved
// into place together.
func (d *DiskCopy) park(p Parked, packed []byte) error {
	if err := d.room(uint64(len(packed))); err != nil {
		return err
	}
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
	to := d.parkedPath(p.TaskID)
	from := filepath.Join(filepath.Dir(to), parkedTmp+filepath.Base(to))
	if err := os.RemoveAll(from); err != nil {
		return err
	}
	if err := os.MkdirAll(from, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(from)
	for name, data := range map[string][]byte{parkedBundle: envelope, parkedKey: sealed, parkedMeta: meta} {
		if err := writeReplace(filepath.Join(from, name), data); err != nil {
			return err
		}
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(to)); err != nil {
		return err
	}
	return syncDir(d.cfg.Dir)
}

// room fails when size more bytes would leave less than MinFreeBytes free.
func (d *DiskCopy) room(size uint64) error {
	least := d.cfg.MinFreeBytes
	if least == 0 {
		return nil
	}
	free, err := d.freeBytes()
	if err != nil {
		return err
	}
	if size > math.MaxUint64-least || free < least+size {
		return fmt.Errorf("%d bytes are free and %d must stay free", free, least)
	}
	return nil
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
	s.parkMu.Lock()
	defer s.parkMu.Unlock()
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
	s.parkMu.Lock()
	defer s.parkMu.Unlock()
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
// it is built from can go. A task that is parked already is left as it is.
func (s *Service) Park(ctx context.Context, task TaskRef) error {
	keys := s.cfg.Keys
	if _, ok := keys.ParkedTask(task.TaskID); ok {
		return nil
	}
	if !keys.CanPark() {
		return ErrNoDiskCopy
	}
	if err := keys.disk.room(0); err != nil { // before the sources are read
		return fmt.Errorf("%w: task %s: %w", ErrNotParked, hex.EncodeToString(task.TaskID[:]), err)
	}
	height, err := s.chain.Height(ctx)
	if err != nil {
		return err
	}
	packed, err := s.plaintext(ctx, task)
	if err != nil {
		return err
	}
	defer auditmaterial.ZeroBytes(packed)
	if uint64(len(packed)) > MaxBundlePlainBytes {
		return fmt.Errorf("%w: the bundle exceeds %d bytes", ErrUnsupportedProfile, MaxBundlePlainBytes)
	}
	keys.parkMu.Lock()
	defer keys.parkMu.Unlock()
	if _, ok := keys.ParkedTask(task.TaskID); ok {
		return nil
	}
	if err := keys.disk.park(Parked{TaskID: task.TaskID, Builder: task.Builder, Height: height}, packed); err != nil {
		return fmt.Errorf("%w: task %s: %w", ErrNotParked, hex.EncodeToString(task.TaskID[:]), err)
	}
	return nil
}
