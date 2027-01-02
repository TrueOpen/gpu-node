package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/worker"
)

// With audit_material.save_at_delivery the audit material of an image or speech
// order is written to disk as soon as the file is generated, beside the upload, as
// that of a video order always is.
//
// With audit_material.save_before_delivery the Worker lets the end of the file and
// the receipt go only once it is there (worker.DiffusionMaterialSaver), and a disk
// that does not take it stops new orders. With save_at_delivery alone the write is
// early and no more: the delivery neither waits for it nor asks how it went, a failure is only
// told, and the material is kept after the draw as it always was. An ivc video
// order is parked within its generation then, as before. With neither, an image or
// speech order is written after its draw.

// slowMaterialSave is how long one save may take before new orders stop.
// materialSaveRetry spaces the tries after one that failed twice.
var (
	slowMaterialSave  = 5 * time.Second
	materialSaveRetry = time.Second
)

// materialSaveLimit bounds the reads of one try. A write cannot be interrupted.
const materialSaveLimit = 2 * time.Minute

// earlySaves bounds the early writes under way: on a disk that has stopped taking
// writes each would hold a bundle in memory.
const earlySaves = 4

// materialSave is one save under way; err is read after done is closed.
type materialSave struct {
	done chan struct{}
	err  error
}

// materialSaves are the saves under way and what they say about the disk.
type materialSaves struct {
	mu      sync.Mutex
	running map[string]*materialSave
	// owed are the orders whose save failed or is slow, until it succeeds or the
	// order needs none any more (materialSettled, settleClosed).
	owed map[string]struct{}
	// doubt is set by a failed or slow save or probe, and cleared by the next
	// probe that succeeds while nothing is owed.
	doubt bool
	// early has one entry for each early write under way.
	early chan struct{}
	// saving counts the goroutines (tests wait for them).
	saving sync.WaitGroup
}

// stopsOrders reports whether the disk cannot be relied on for another order.
func (s *materialSaves) stopsOrders() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doubt || len(s.owed) > 0
}

// quiet reports that no save is under way or owed; doubt is as the field says.
func (s *materialSaves) quiet() (quiet, doubt bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.running) == 0 && len(s.owed) == 0, s.doubt
}

// probed takes a probe's outcome and reports whether that changed doubt.
func (s *materialSaves) probed(ok bool) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok && (len(s.owed) > 0 || len(s.running) > 0) {
		return false
	}
	changed = s.doubt == ok
	s.doubt = !ok
	return changed
}

func (s *materialSaves) owe(taskID string) {
	if s.owed == nil {
		s.owed = map[string]struct{}{}
	}
	s.owed[taskID] = struct{}{}
	s.doubt = true
}

func (s *materialSaves) settled(taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.owed, taskID)
}

func (s *materialSaves) isOwed(taskID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, owed := s.owed[taskID]
	return owed
}

// settleClosed drops what is owed for an order whose record is gone: the order
// is closed, and no pass over the records would take its save up again. It is
// asked after the order is noted as owed, so that a record dropped at that
// moment (forgetWithContext removes the record first and settles after) leaves
// nothing behind either way.
func (d *DiffusionWorker) settleClosed(taskID string) bool {
	if _, err := d.tasks.get(taskID); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	d.saves.settled(taskID)
	return true
}

// materialSettled reports an order that no save is owed for any more: its
// material is on disk or sealed for its audit, is gone for good, or is of a kind
// this node keeps none of.
func (d *DiffusionWorker) materialSettled(record diffusionTaskRecord) bool {
	if record.MaterialLost || !d.savesMaterial(record) {
		return true
	}
	vk := d.videoMaterialKeeper()
	if vk == nil || !vk.diskConfigured() {
		return true
	}
	id, err := decodeHexHash32(normalTaskID(record.TaskID))
	return err == nil && (vk.hasParked(id) || vk.hasRetainedMaterial(id))
}

// under returns the save of a task that is under way, or nil.
func (s *materialSaves) under(taskID string) *materialSave {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[taskID]
}

// savesMaterial reports whether a task's material is saved before its file is
// delivered: every kind an audit can ask for. An entry that cannot be read says
// nothing, so it counts as one.
func (d *DiffusionWorker) savesMaterial(record diffusionTaskRecord) bool {
	if d.cfg.Service == nil && !record.MM7Loopback && !d.isMM7Loopback() {
		return false
	}
	entry, err := d.cfg.Registry.Entry(record.Model)
	return err != nil || diffusionAuditMaterialSupported(entry) == nil
}

func normalTaskID(taskID string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
}

// saveMaterial returns the save of a recorded task, starting one unless it runs
// already. nil means there is nothing to wait for: the material is on disk, or
// this node keeps none by its configuration.
func (d *DiffusionWorker) saveMaterial(taskID string) (*materialSave, error) {
	vk := d.videoMaterialKeeper()
	if vk == nil || !vk.diskConfigured() {
		return nil, nil
	}
	taskID = normalTaskID(taskID)
	id, err := decodeHexHash32(taskID)
	if err != nil {
		return nil, err
	}
	s := &d.saves
	if running := s.under(taskID); running != nil {
		return running, nil
	}
	// The disk and the key directory are read without the lock, which the check
	// before an order takes. An order already sampled has its envelope sealed in
	// the key directory, so a second copy in parked/ is not needed.
	if vk.hasParked(id) || vk.hasRetainedMaterial(id) {
		s.settled(taskID)
		return nil, nil
	}
	record, err := d.tasks.get(taskID)
	switch {
	case errors.Is(err, os.ErrNotExist):
		s.settled(taskID)
		return nil, fmt.Errorf("%w: the task has no record", worker.ErrMaterialLost)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", worker.ErrMaterialNotSaved, err)
	case record.MaterialLost:
		s.settled(taskID)
		return nil, worker.ErrMaterialLost
	case !d.savesMaterial(record):
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if running := s.running[taskID]; running != nil {
		return running, nil
	}
	save := &materialSave{done: make(chan struct{})}
	if s.running == nil {
		s.running = map[string]*materialSave{}
	}
	s.running[taskID] = save
	s.saving.Add(1)
	go func() {
		defer s.saving.Done()
		d.runMaterialSave(vk, id, taskID, save)
	}()
	return save, nil
}

func (d *DiffusionWorker) runMaterialSave(vk videoMaterialKeeper, id [32]byte, taskID string, save *materialSave) {
	s := &d.saves
	began := time.Now()
	slow := time.AfterFunc(slowMaterialSave, func() {
		s.mu.Lock()
		running := s.running[taskID] == save
		if running {
			s.owe(taskID)
		}
		s.mu.Unlock()
		if running && !d.settleClosed(taskID) {
			d.log.Error("ALARM: no new orders are taken: the audit material of an order is slow to reach the disk, and its file is not delivered before",
				"task_id", taskID, "waited", slowMaterialSave)
		}
	})
	defer slow.Stop()
	try := func() (bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), materialSaveLimit)
		defer cancel()
		_, lost, err := vk.parkVideo(ctx, id, 0)
		return lost, err
	}
	lost, err := try()
	if err != nil {
		lost, err = try()
	}
	sampled := vk.hasRetainedMaterial(id)
	if sampled {
		lost, err = false, nil
	} else if lost && d.holdsV1SealedMaterial(taskID) {
		// A key is in the key directory while its envelope is not written yet:
		// wait for the next try instead of calling the material lost.
		lost = false
		if err == nil {
			err = errors.New("sampled order envelope is not sealed yet")
		}
		err = fmt.Errorf("%w: %w", worker.ErrMaterialNotSaved, err)
	} else if lost {
		d.markMaterialLost(taskID)
		err = worker.ErrMaterialLost
	} else if err != nil {
		err = fmt.Errorf("%w: %w", worker.ErrMaterialNotSaved, err)
	}
	took := time.Since(began)
	s.mu.Lock()
	delete(s.running, taskID)
	if err == nil || lost {
		delete(s.owed, taskID)
	} else {
		s.owe(taskID)
	}
	save.err = err
	close(save.done)
	s.mu.Unlock()
	if err != nil && !lost {
		d.settleClosed(taskID)
	}
	if err != nil {
		d.log.Error("ALARM: the audit material of an order is not saved: its file and receipt are held back",
			"task_id", taskID, "lost", lost, "took_ms", took.Milliseconds(), "error", err)
		return
	}
	if sampled && !vk.hasParked(id) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), materialSaveLimit)
	defer cancel()
	d.materialSaved(ctx, vk, id, taskID, took)
}

// materialSaved notes the height of a bundle just saved. It is not on the way of the
// delivery: until the draw the task's record alone keeps the bundle
// (holdsPreDrawTask), and the draw raises its height again.
func (d *DiffusionWorker) materialSaved(ctx context.Context, vk videoMaterialKeeper, id [32]byte, taskID string, took time.Duration) {
	d.log.Info("audit material saved", "task_id", taskID, "took_ms", took.Milliseconds())
	if err := vk.noteHeight(ctx, id); err != nil {
		d.log.Warn("the height of saved audit material is not noted", "task_id", taskID, "error", err)
	}
}

// savesFirst reports audit_material.save_before_delivery.
func (d *DiffusionWorker) savesFirst() bool { return d != nil && d.cfg.SaveBeforeDelivery }

// startMaterialSave starts the save of an order just generated.
func (d *DiffusionWorker) startMaterialSave(ctx context.Context, record diffusionTaskRecord) {
	switch {
	case d.savesFirst():
		// AwaitMaterialSaved reports what goes wrong here.
		_, _ = d.saveMaterial(record.TaskID)
	case d.keepsVideo(record):
		d.parkVideoAtDelivery(ctx, record)
	case d.cfg.SaveAtDelivery:
		d.saveEarly(record)
	}
}

// saveEarly writes the material of an order beside its delivery, once.
func (d *DiffusionWorker) saveEarly(record diffusionTaskRecord) {
	vk := d.videoMaterialKeeper()
	taskID := normalTaskID(record.TaskID)
	id, err := decodeHexHash32(taskID)
	if err != nil || vk == nil || !vk.diskConfigured() || !d.savesMaterial(record) {
		return
	}
	if vk.hasParked(id) || vk.hasRetainedMaterial(id) {
		return
	}
	failed := func(err error) {
		d.log.Error("ALARM: the audit material of an order is not on disk before its draw; it is kept after the draw, and a restart until then loses it",
			"task_id", record.TaskID, "error", err)
	}
	select {
	case d.saves.early <- struct{}{}:
	default:
		failed(errors.New("the writes of earlier orders have not ended"))
		return
	}
	d.saves.saving.Add(1)
	go func() {
		defer d.saves.saving.Done()
		defer func() { <-d.saves.early }()
		if vk.hasParked(id) || vk.hasRetainedMaterial(id) {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), materialSaveLimit)
		defer cancel()
		began := time.Now()
		if err := vk.saveEarly(ctx, id); err != nil {
			if vk.hasParked(id) || vk.hasRetainedMaterial(id) || d.holdsV1SealedMaterial(taskID) {
				return
			}
			failed(err)
			return
		}
		d.materialSaved(ctx, vk, id, record.TaskID, time.Since(began))
	}()
}

// retryMaterialSave takes up again, on a pass over the records, what is owed,
// and what an earlier process left unsaved of an order staged in the engine's
// memory. Video has its own retry (retryVideoPark). What is owed for an order
// that needs no save any more is dropped here, for video too.
func (d *DiffusionWorker) retryMaterialSave(record diffusionTaskRecord) {
	if !d.savesFirst() {
		return
	}
	owed := d.saves.isOwed(record.TaskID)
	if owed && d.materialSettled(record) {
		d.saves.settled(record.TaskID)
		return
	}
	if record.MaterialLost || d.keepsVideo(record) {
		return
	}
	staged := record.MM7Loopback || d.isMM7Loopback()
	if !staged && !owed {
		return
	}
	if vk := d.videoMaterialKeeper(); vk != nil {
		if id, err := decodeHexHash32(normalTaskID(record.TaskID)); err == nil && vk.hasRetainedMaterial(id) {
			d.saves.settled(record.TaskID) // sampled: the key directory holds its sealed envelope
			return
		}
	}
	_, _ = d.saveMaterial(record.TaskID)
}

var _ worker.DiffusionMaterialSaver = diffusionGenerator{}

// SavesMaterialFirst implements worker.DiffusionMaterialSaver.
func (g diffusionGenerator) SavesMaterialFirst() bool { return g.d.savesFirst() }

// AwaitMaterialSaved implements worker.DiffusionMaterialSaver.
func (g diffusionGenerator) AwaitMaterialSaved(ctx context.Context, taskID string) error {
	for {
		save, err := g.d.saveMaterial(taskID)
		if save == nil {
			return err
		}
		select {
		case <-save.done:
			if save.err == nil || errors.Is(save.err, worker.ErrMaterialLost) {
				return save.err
			}
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", worker.ErrMaterialNotSaved, context.Cause(ctx))
		}
		select {
		case <-time.After(materialSaveRetry):
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", save.err, context.Cause(ctx))
		}
	}
}
