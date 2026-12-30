package auditmat

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// The key directory is RAM: a reboot empties it. The chain never takes a second
// bundle for a task (material_lock_rule 1), so a Worker that alone holds a
// locked bundle and loses it is not paid. DiskCopy keeps a second copy of every
// task directory on disk until the audit concludes and reads it back at the
// start. The bundle is stored as it is, sealed; its key is sealed under a master
// key, which itself is stored sealed under a secret from outside the store.
//
// The disk never holds anything up: files are written by one goroutine, a new
// bundle waits diskWait for it at most, and a failure leaves the copy in RAM
// alone, as before, with an alarm. What failed is tried again by RetryDisk.

const (
	// DiskKeep is how long a task's files are kept when nothing else removes
	// them: beyond the longest audit.
	DiskKeep     = 48 * time.Hour
	diskWait     = 20 * time.Second
	diskWarn     = 10 * time.Minute
	diskQueue    = 4096
	masterName   = "master.json"
	sealedSuffix = ".key.sealed"
	keySuffix    = ".key"
	phaseSuffix  = ".phase"
)

var (
	errMasterKey = errors.New("the stored master key does not open with this secret")
	// errPartialKey: a key file is still being written, or is damaged.
	errPartialKey = errors.New("a key file does not hold the key it is named after")
)

// DiskSecret opens the master key. One without a Value is configured and could not
// be read.
type DiskSecret struct {
	Value []byte
	// Source names it in log lines; Path is its file, when it has one.
	Source, Path string
}

// DiskConfig locates the copy. Without a Secret, or with one that does not open
// the stored master key, nothing is written; what is there stays.
type DiskConfig struct {
	Dir     string
	ChainID string
	Secret  *DiskSecret
	// MinFreeBytes: no room is reserved for a new order when that would leave less
	// free on the disk. The material of orders already taken is written below it
	// too. 0: no limit.
	MinFreeBytes uint64
	// FreeSpace, when set (tests), is asked instead of the file system for the
	// free bytes of Dir.
	FreeSpace func(dir string) (uint64, error)
	Log       *slog.Logger
}

// DiskCopy is the disk side of a KeyStore.
type DiskCopy struct {
	cfg    DiskConfig
	aead   cipher.AEAD // nil: nothing is written
	keyID  [8]byte
	ram    string
	jobs   chan diskJob
	mu     sync.Mutex
	stuck  bool
	warned time.Time
	// failed are the tasks whose last job did not succeed, and whether that
	// job was a removal.
	failed map[[32]byte]bool
}

func (d *DiskCopy) freeBytes() (uint64, error) {
	if d.cfg.FreeSpace != nil {
		return d.cfg.FreeSpace(d.cfg.Dir)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(d.cfg.Dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("statfs %s: non-positive block size %d", d.cfg.Dir, st.Bsize)
	}
	bsize := uint64(st.Bsize)
	if bavail := uint64(st.Bavail); bavail > math.MaxUint64/bsize {
		return math.MaxUint64, nil
	} else {
		return bavail * bsize, nil
	}
}

type diskJob struct {
	task   [32]byte
	remove bool
	again  bool // from retry
	done   chan struct{}
}

type masterFile struct {
	Version uint32 `json:"version"`
	KeyID   []byte `json:"key_id"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Sealed  []byte `json:"sealed"`
}

// OpenDiskCopy opens the copy under cfg.Dir. It fails only when it cannot be
// used at all; the caller then runs without one.
func OpenDiskCopy(cfg DiskConfig) (*DiskCopy, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	d := &DiskCopy{cfg: cfg, jobs: make(chan diskJob, diskQueue), failed: map[[32]byte]bool{}}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	// Backup tools leave a directory with this tag out.
	_ = os.WriteFile(filepath.Join(cfg.Dir, "CACHEDIR.TAG"), []byte("Signature: 8a477f597d28d172789f06886806bc55\n"), 0o600)
	d.expire(time.Now())
	if cfg.Secret == nil {
		cfg.Log.Warn("audit material is kept in memory only: a reboot of this machine loses the pay of the sampled tasks whose bundle no Task Builder holds; set audit_material.disk_key_file",
			"dir", cfg.Dir)
		return d, nil
	}
	if sameDevice(cfg.Secret.Path, cfg.Dir) {
		cfg.Log.Warn("the secret of the audit material's disk copy is on the disk it protects: whoever takes the disk can read both",
			"source", cfg.Secret.Source, "path", cfg.Secret.Path)
	}
	master, err := d.master()
	if err != nil {
		cfg.Log.Error("ALARM: the audit material on disk cannot be opened and new material is kept in memory only; nothing on disk is changed",
			"source", cfg.Secret.Source, "error", err)
		return d, nil
	}
	defer auditmaterial.ZeroBytes(master)
	if d.aead, err = chacha20poly1305.NewX(master); err != nil {
		return nil, err
	}
	return d, nil
}

func sameDevice(a, b string) bool {
	if a == "" {
		return false
	}
	dev := func(path string) (uint64, bool) {
		info, err := os.Stat(path)
		if err != nil {
			return 0, false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return uint64(st.Dev), true
	}
	x, okX := dev(a)
	y, okY := dev(b)
	return okX && okY && x == y
}

// master opens the stored master key, or makes one when no task on disk was
// written under an earlier one.
func (d *DiskCopy) master() ([]byte, error) {
	if len(d.cfg.Secret.Value) == 0 {
		return nil, errors.New("the secret cannot be read")
	}
	path := filepath.Join(d.cfg.Dir, masterName)
	raw, err := os.ReadFile(path)
	if err == nil {
		var master []byte
		if master, err = d.openMaster(raw); err == nil {
			return master, nil
		}
		if d.holdsTasks() {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) || d.holdsTasks() {
		return nil, fmt.Errorf("master key: %w", err)
	}
	master := make([]byte, chacha20poly1305.KeySize)
	m := masterFile{Version: 1, KeyID: make([]byte, len(d.keyID)), Salt: make([]byte, 16), Nonce: make([]byte, chacha20poly1305.NonceSizeX)}
	for _, b := range [][]byte{master, m.KeyID, m.Salt, m.Nonce} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	wrap, err := d.wrapper(m.Salt)
	if err != nil {
		return nil, err
	}
	m.Sealed = wrap.Seal(nil, m.Nonce, master, d.masterAD(m.KeyID))
	if raw, err = json.Marshal(m); err != nil {
		return nil, err
	}
	if err := writeReplace(path, raw); err != nil {
		return nil, err
	}
	copy(d.keyID[:], m.KeyID)
	return master, nil
}

func (d *DiskCopy) holdsTasks() bool { return len(d.tasks()) != 0 || len(d.parkedTasks()) != 0 }

func (d *DiskCopy) openMaster(raw []byte) ([]byte, error) {
	var m masterFile
	if err := json.Unmarshal(raw, &m); err != nil || m.Version != 1 || len(m.KeyID) != len(d.keyID) || len(m.Nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("the master key file is damaged or of another version")
	}
	wrap, err := d.wrapper(m.Salt)
	if err != nil {
		return nil, err
	}
	master, err := wrap.Open(nil, m.Nonce, m.Sealed, d.masterAD(m.KeyID))
	if err != nil {
		return nil, errMasterKey
	}
	copy(d.keyID[:], m.KeyID)
	return master, nil
}

func (d *DiskCopy) masterAD(keyID []byte) []byte {
	return append([]byte("TRUEOPEN_AUDIT_DISK_MASTER_V1/"+d.cfg.ChainID+"/"), keyID...)
}

func (d *DiskCopy) wrapper(salt []byte) (cipher.AEAD, error) {
	k, err := scrypt.Key(d.cfg.Secret.Value, salt, 1<<15, 8, 1, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer auditmaterial.ZeroBytes(k)
	return chacha20poly1305.NewX(k)
}

func (d *DiskCopy) keyAD(taskID [32]byte, fp string) []byte {
	return append([]byte("TRUEOPEN_AUDIT_DISK_KEY_V1/"+d.cfg.ChainID+"/"+hex.EncodeToString(taskID[:])+"/"+fp+"/"), d.keyID[:]...)
}

func (d *DiskCopy) sealKey(taskID [32]byte, fp string, raw []byte) ([]byte, error) {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte(nil), d.keyID[:]...), nonce...)
	return d.aead.Seal(out, nonce, raw, d.keyAD(taskID, fp)), nil
}

func (d *DiskCopy) openKey(taskID [32]byte, fp string, raw []byte) ([]byte, error) {
	if d.aead == nil {
		return nil, errors.New("no master key")
	}
	head := len(d.keyID) + chacha20poly1305.NonceSizeX
	if len(raw) < head || !bytes.Equal(raw[:len(d.keyID)], d.keyID[:]) {
		return nil, errors.New("sealed under another master key")
	}
	return d.aead.Open(nil, raw[len(d.keyID):head], raw[head:], d.keyAD(taskID, fp))
}

func (d *DiskCopy) taskDir(taskID [32]byte) string {
	return filepath.Join(d.cfg.Dir, taskDirName(taskID))
}

func (d *DiskCopy) tasks() [][32]byte {
	entries, err := os.ReadDir(d.cfg.Dir)
	if err != nil {
		return nil
	}
	var out [][32]byte
	for _, e := range entries {
		if id, ok := parseTaskDir(e); ok {
			out = append(out, id)
		}
	}
	return out
}

// expire removes the tasks nothing was written of for DiskKeep.
func (d *DiskCopy) expire(now time.Time) {
	for _, id := range d.tasks() {
		var last time.Time
		files, _ := os.ReadDir(d.taskDir(id))
		for _, f := range files {
			if info, err := f.Info(); err == nil && info.ModTime().After(last) {
				last = info.ModTime()
			}
		}
		if now.Sub(last) > DiskKeep {
			_ = d.remove(id)
		}
	}
}

// restore puts back into the key directory what a reboot emptied, before the
// store reads it. A task whose material is there already is left as it is.
func (d *DiskCopy) restore(ram string) {
	d.ram = ram
	var restored, unopened int
	for _, id := range d.tasks() {
		dir := filepath.Join(ram, taskDirName(id))
		if hasFile(dir, keySuffix) {
			continue
		}
		n, closed, err := d.restoreTask(id, dir)
		if err != nil {
			d.cfg.Log.Error("audit material not read back from disk", "task", taskDirName(id), "error", err)
		}
		restored += n
		unopened += closed
	}
	if restored > 0 {
		d.cfg.Log.Info("audit material read back from disk", "bundles", restored)
	}
	if unopened > 0 {
		d.cfg.Log.Error("ALARM: audit material on disk cannot be opened without its master key: a task whose bundle the chain locked and no Task Builder holds is refunded and not paid",
			"bundles", unopened)
	}
	go d.run()
	// Whatever an earlier run did not get to disk.
	if entries, err := os.ReadDir(ram); err == nil {
		for _, e := range entries {
			if id, ok := parseTaskDir(e); ok {
				d.sync(id)
			}
		}
	}
}

func hasFile(dir, suffix string) bool {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), suffix) {
			return true
		}
	}
	return false
}

func (d *DiskCopy) restoreTask(id [32]byte, dir string) (restored, unopened int, err error) {
	from := d.taskDir(id)
	files, err := os.ReadDir(from)
	if err != nil {
		return 0, 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, 0, err
	}
	var errs []error
	put := func(name string, raw []byte) {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			return
		}
		errs = append(errs, writeReplace(path, raw))
	}
	for _, f := range files {
		name := f.Name()
		if strings.HasPrefix(name, ".") || !f.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(from, name))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		fp, sealed := strings.CutSuffix(name, sealedSuffix)
		if !sealed {
			put(name, raw)
			continue
		}
		key, err := d.openKey(id, fp, raw)
		if err != nil {
			unopened++
			continue
		}
		put(fp+keySuffix, key)
		auditmaterial.ZeroBytes(key)
		restored++
	}
	return restored, unopened, errors.Join(errs...)
}

// sync copies a task's files to disk in the background. The channel closes when
// they are there, or could not be written.
func (d *DiskCopy) sync(taskID [32]byte) <-chan struct{} {
	return d.queue(diskJob{task: taskID, done: make(chan struct{})})
}

func (d *DiskCopy) queue(j diskJob) <-chan struct{} {
	select {
	case d.jobs <- j:
	default:
		d.settle(j, false)
		d.alarm(errors.New("the disk does not keep up"))
		close(j.done)
	}
	return j.done
}

// settle notes whether a job is still to be done. A removal stays noted until
// it succeeds: a copy queued before it finds nothing left to copy, which says
// nothing about the files on disk.
func (d *DiskCopy) settle(j diskJob, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failed[j.task] && !j.remove {
		return
	}
	if ok {
		delete(d.failed, j.task)
	} else {
		d.failed[j.task] = j.remove
	}
}

// retry queues again what failed, unless the disk still has work.
func (d *DiskCopy) retry() {
	if len(d.jobs) > 0 {
		return
	}
	d.mu.Lock()
	jobs := make([]diskJob, 0, len(d.failed))
	for id, remove := range d.failed {
		jobs = append(jobs, diskJob{task: id, remove: remove, again: true, done: make(chan struct{})})
	}
	d.mu.Unlock()
	for _, j := range jobs {
		select {
		case d.jobs <- j:
		default:
			return // the next retry
		}
	}
}

// await waits for a new bundle's copy, unless the disk is known to hang.
func (d *DiskCopy) await(done <-chan struct{}) {
	d.mu.Lock()
	stuck := d.stuck
	d.mu.Unlock()
	if stuck {
		return
	}
	t := time.NewTimer(diskWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		d.mu.Lock()
		d.stuck = true
		d.mu.Unlock()
		d.alarm(fmt.Errorf("a write takes longer than %s", diskWait))
	}
}

func (d *DiskCopy) run() {
	for j := range d.jobs {
		var err error
		if j.remove {
			err = d.remove(j.task)
		} else if d.aead != nil {
			err = d.write(j.task)
		}
		d.settle(j, err == nil)
		// A key that was still being written is there at the retry.
		if err != nil && (j.again || !errors.Is(err, errPartialKey)) {
			d.alarm(err)
		}
		d.mu.Lock()
		d.stuck = false
		d.mu.Unlock()
		close(j.done)
	}
}

// write copies what the disk lacks. The phase marker goes last: a bundle
// without one is not used.
func (d *DiskCopy) write(id [32]byte) error {
	from, to := filepath.Join(d.ram, taskDirName(id)), d.taskDir(id)
	files, err := os.ReadDir(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil // concluded meanwhile
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	var last []string
	var partial error
	for _, f := range files {
		switch name := f.Name(); {
		case strings.HasPrefix(name, ".") || !f.Type().IsRegular():
		case strings.HasSuffix(name, phaseSuffix):
			last = append(last, name)
		default:
			if err := d.copyFile(id, from, to, name); errors.Is(err, errPartialKey) {
				partial = err
			} else if err != nil {
				return err
			}
		}
	}
	for _, name := range last {
		if err := d.copyFile(id, from, to, name); err != nil {
			return err
		}
	}
	return errors.Join(partial, syncDir(d.cfg.Dir))
}

func (d *DiskCopy) copyFile(id [32]byte, from, to, name string) error {
	fp, isKey := strings.CutSuffix(name, keySuffix)
	target := name
	if isKey {
		target = fp + sealedSuffix
	}
	path := filepath.Join(to, target)
	info, err := os.Stat(path)
	written := err == nil
	if written && (isKey || strings.HasSuffix(name, ".enc") || strings.HasSuffix(name, phaseSuffix)) && info.Size() > 0 {
		return nil // never changes under its name
	}
	raw, err := os.ReadFile(filepath.Join(from, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if isKey {
		if !d.isKey(id, fp, raw) {
			auditmaterial.ZeroBytes(raw)
			return errPartialKey
		}
		sealed, err := d.sealKey(id, fp, raw)
		auditmaterial.ZeroBytes(raw)
		if err != nil {
			return err
		}
		raw = sealed
	} else if written {
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, raw) {
			return nil
		}
	}
	return writeReplace(path, raw)
}

// isKey reports whether raw is the whole key with this fingerprint.
func (d *DiskCopy) isKey(id [32]byte, fp string, raw []byte) bool {
	key, err := auditmaterial.KeyFromBytes(raw)
	if err != nil {
		return false
	}
	defer key.Zero()
	return fpName(auditmaterial.Fingerprint(d.cfg.ChainID, id, key)) == fp
}

// remove deletes a task from the disk; its sealed keys are overwritten first.
func (d *DiskCopy) remove(id [32]byte) error {
	dir := d.taskDir(id)
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, f := range files {
		if strings.HasSuffix(f.Name(), sealedSuffix) {
			_ = zeroFile(filepath.Join(dir, f.Name()))
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return syncDir(d.cfg.Dir)
}

func (d *DiskCopy) alarm(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if time.Since(d.warned) < diskWarn {
		return
	}
	d.warned = time.Now()
	d.cfg.Log.Error("ALARM: the disk copy of the audit material is not complete; the node goes on with the copy in memory, which a reboot loses",
		"dir", d.cfg.Dir, "error", err)
}

// flush waits until everything queued so far was tried.
func (d *DiskCopy) flush() {
	<-d.queue(diskJob{done: make(chan struct{})})
}

// Unopened reports a bundle of this phase whose key could not be read back: the
// chain may still lock it.
func (s *KeyStore) Unopened(taskID [32]byte, phase string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.taskDir(taskID)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		fp, ok := strings.CutSuffix(e.Name(), phaseSuffix)
		if !ok {
			continue
		}
		if raw, err := os.ReadFile(filepath.Join(dir, e.Name())); err != nil || string(raw) != phase {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, fp+keySuffix)); errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// ReadDiskSecret reads a secret file: at least 16 bytes, without the line end.
func ReadDiskSecret(path, source string) (*DiskSecret, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimRight(raw, "\r\n")
	if len(raw) < 16 {
		return nil, fmt.Errorf("%s holds fewer than 16 bytes", path)
	}
	return &DiskSecret{Value: raw, Source: source, Path: path}, nil
}
