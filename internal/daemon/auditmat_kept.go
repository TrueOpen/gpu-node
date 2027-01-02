package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// The material of an order that is not sampled is kept until the chain says that no
// audit can ask for it any more (V1AuditMaterialViewV1.recheck_possible): the staged
// files of an image, video or speech order are parked on disk, sealed
// (auditmat/parked.go); the evidence files of a text order stay where they are, and
// the evidence cleanup asks AuditMaterialNeeded first.

const (
	parkedSweepEvery = 5 * time.Minute
	// parkedAskEvery is how often the chain is asked about one bundle it still needs,
	// parkedPerPass how many are asked about at a time. Ten minutes alongside
	// parkedSweepEvery (5m) ensures retired parked material is overwritten and
	// deleted within <= 15 minutes after recheck_possible flips to false while
	// bounding chain query load.
	parkedAskEvery      = 10 * time.Minute
	parkedPerPass       = 1000
	parkedErrorsPerPass = 5
	noDiskWarnEvery     = time.Hour
	// notKeptHold is how long one failure to keep material stops new orders; the
	// order is tried again on every pass of the diffusion worker.
	notKeptHold = 10 * time.Minute
)

// keepUnsampled keeps the material of an order the chain did not sample. An error
// says that it is not kept yet and its sources must stay: it is tried again. Only a
// bundle that cannot be written stops new orders.
func (p *AuditMaterialPlane) keepUnsampled(ctx context.Context, id [32]byte) error {
	err := p.svc.Park(withUnsampled(ctx), auditmat.TaskRef{TaskID: id, Builder: p.dispatchBuilder(ctx, id)})
	task := hex.EncodeToString(id[:])
	switch {
	case err == nil:
		p.notKeptAt.Store(0)
		return nil
	case errors.Is(err, auditmat.ErrNoDiskCopy) && !p.diskConfigured():
		p.noDiskMu.Lock()
		defer p.noDiskMu.Unlock()
		if time.Since(p.noDiskWarned) >= noDiskWarnEvery {
			p.noDiskWarned = time.Now()
			p.log.Error("ALARM: the material of orders that were not sampled is not kept: the chain can still audit them until they are paid, and refunds one without material; set audit_material.disk_key_file",
				"task", task)
		}
		return nil
	case errors.Is(err, auditmat.ErrUnsupportedProfile), errors.Is(err, auditmat.ErrSourceLost):
		p.log.Error("ALARM: the audit material of an order that was not sampled is lost: the order is refunded if the chain audits it", "task", task, "error", err)
		return nil
	case errors.Is(err, auditmat.ErrNotParked), errors.Is(err, auditmat.ErrNoDiskCopy):
		if !p.materialNotKept(p.notKeptAt.Swap(time.Now().UnixNano())) {
			p.log.Error("ALARM: no new orders are taken: the audit material of an order that was not sampled cannot be kept on disk", "task", task, "error", err)
		}
	}
	return fmt.Errorf("keep the audit material of an order that was not sampled: %w", err)
}

// diskConfigured reports a node that is meant to keep material on disk.
func (p *AuditMaterialPlane) diskConfigured() bool {
	return p.cfg.DiskDir != "" && p.cfg.DiskSecret != nil
}

// materialNotKept reports whether a failure at the given time still stops new orders.
func (*AuditMaterialPlane) materialNotKept(at int64) bool {
	return at != 0 && time.Since(time.Unix(0, at)) < notKeptHold
}

// videoMaterialKeeper is the AuditMaterialPlane surface DiffusionWorker uses to
// park orders on disk at delivery and raise their parked height to the
// draw height before releasing the engine's copy.
type videoMaterialKeeper interface {
	diskConfigured() bool
	hasParked(id [32]byte) bool
	hasRetainedMaterial(id [32]byte) bool
	parkVideo(ctx context.Context, id [32]byte, minHeight uint64) (parked, lost bool, err error)
	saveEarly(ctx context.Context, id [32]byte) error
	noteHeight(ctx context.Context, id [32]byte) error
	raiseHeight(id [32]byte, height uint64) error
}

// saveEarly parks an order's material before its draw. Nothing depends on it: a
// failure neither stops orders nor says that the material is lost, and the order is
// kept after the draw as if this had not been tried.
func (p *AuditMaterialPlane) saveEarly(ctx context.Context, id [32]byte) error {
	if p.keys.DiskLow() {
		return errors.New("the disk is low on space")
	}
	return p.svc.ParkNow(withUnsampled(ctx), auditmat.TaskRef{TaskID: id, Builder: p.dispatchBuilder(ctx, id)})
}

// noteHeight notes the chain's height with a parked bundle.
func (p *AuditMaterialPlane) noteHeight(ctx context.Context, id [32]byte) error {
	height, err := p.cfg.Keeper.CommittedHeight(ctx)
	if err != nil {
		return err
	}
	return p.keys.NoteParkedHeight(id, height)
}

func (p *AuditMaterialPlane) raiseHeight(id [32]byte, height uint64) error {
	return p.keys.NoteParkedHeight(id, height)
}

// sealed reports whether the key directory has a key of the task: it was sampled.
func (p *AuditMaterialPlane) sealed(id [32]byte) bool {
	fps, err := p.keys.Fingerprints(id)
	return err == nil && len(fps) > 0
}

func (p *AuditMaterialPlane) hasParked(id [32]byte) bool {
	if p == nil || p.keys == nil {
		return false
	}
	_, ok := p.keys.ParkedTask(id)
	return ok
}

func (p *AuditMaterialPlane) hasRetainedMaterial(id [32]byte) bool {
	if p == nil || p.keys == nil {
		return false
	}
	return p.keys.HasRetainedMaterial(p.cfg.ChainID, id)
}

// HoldsTask reports whether this plane currently retains any sampled audit key,
// active watch entry, or parked bundle for id. Background evidence cleanup
// treats held tasks as open (fail-closed).
func (p *AuditMaterialPlane) HoldsTask(id [32]byte) bool {
	if p == nil {
		return false
	}
	if p.watch != nil && p.watch.has(id) {
		return true
	}
	if p.keys == nil {
		return false
	}
	if p.keys.Has(id) || p.keys.HasReservation(id) {
		return true
	}
	_, parked := p.keys.ParkedTask(id)
	return parked
}

// HeldTaskIDs returns all task IDs currently held by this plane across active
// watch entries, sampled keys, parked bundles, and reservations.
func (p *AuditMaterialPlane) HeldTaskIDs() ([][32]byte, error) {
	if p == nil {
		return nil, nil
	}
	seen := map[[32]byte]struct{}{}
	add := func(id [32]byte) {
		seen[id] = struct{}{}
	}
	if p.watch != nil {
		for _, id := range p.watch.ids() {
			add(id)
		}
	}
	if p.keys != nil {
		tasks, err := p.keys.Tasks()
		if err != nil {
			return nil, err
		}
		for _, id := range tasks {
			add(id)
		}
		for _, id := range p.keys.ParkedTasks() {
			add(id)
		}
		for _, id := range p.keys.Reserved() {
			add(id)
		}
	}
	if len(seen) == 0 {
		return nil, nil
	}
	out := make([][32]byte, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	return out, nil
}

// parkVideo parks an order's audit material on disk, for any kind of order. With
// minHeight 0, on a node that saves before it delivers, it does not ask the chain
// for the height, which the caller notes later (ParkNow). Otherwise it
// raises the parked bundle's height to at least minHeight before the diffusion task
// record is dropped. The material of an order already sampled is taken from the key
// directory (Service.plaintext), not from the engine, which may have dropped it;
// while that directory has a key for the order, its material is never called lost.
// When no disk copy is configured it logs the rate-limited alarm and returns
// (false, false, nil) so the caller keeps the engine's copy until the order can no
// longer be rechecked.
func (p *AuditMaterialPlane) parkVideo(ctx context.Context, id [32]byte, minHeight uint64) (parked, lost bool, err error) {
	task := hex.EncodeToString(id[:])
	if !p.diskConfigured() {
		p.noDiskMu.Lock()
		defer p.noDiskMu.Unlock()
		if time.Since(p.noDiskWarned) >= noDiskWarnEvery {
			p.noDiskWarned = time.Now()
			p.log.Error("ALARM: the material of orders that were not sampled is not kept: the chain can still audit them until they are paid, and refunds one without material; set audit_material.disk_key_file",
				"task", task)
		}
		return false, false, nil
	}
	park := p.svc.Park
	if minHeight == 0 && p.cfg.Diffusion.savesFirst() {
		park = p.svc.ParkNow
	}
	err = park(withUnsampled(ctx), auditmat.TaskRef{TaskID: id, Builder: p.dispatchBuilder(ctx, id)})
	switch {
	case err == nil:
		p.notKeptAt.Store(0)
		if minHeight > 0 {
			if hErr := p.keys.NoteParkedHeight(id, minHeight); hErr != nil {
				return false, false, fmt.Errorf("raise parked height: %w", hErr)
			}
		}
		return true, false, nil
	case errors.Is(err, auditmat.ErrSourceLost) && p.sealed(id):
		// Sampled and sealed while this read its sources: the next try finds it.
	case errors.Is(err, auditmat.ErrUnsupportedProfile), errors.Is(err, auditmat.ErrSourceLost):
		p.log.Error("ALARM: the audit material of an order that was not sampled is lost: the order is refunded if the chain audits it", "task", task, "error", err)
		return false, true, nil
	case errors.Is(err, auditmat.ErrNotParked), errors.Is(err, auditmat.ErrNoDiskCopy):
		if !p.materialNotKept(p.notKeptAt.Swap(time.Now().UnixNano())) {
			p.log.Error("ALARM: no new orders are taken: the audit material of an order that was not sampled cannot be kept on disk", "task", task, "error", err)
		}
	}
	return false, false, fmt.Errorf("keep the audit material of an order: %w", err)
}

// keepsUnsampled reports whether this node keeps the material of every order it takes
// for as long as the chain can ask for it, unless the disk fails. Only pure text nodes
// (whose evidence is already on disk) and diffusion modes whose unsampled orders are
// parked on disk with a disk copy configured return true.
func (p *AuditMaterialPlane) keepsUnsampled() bool {
	return unsampledKept(p.cfg.Diffusion, p.diskConfigured())
}

// unsampledKept is the rule of keepsUnsampled. OwnMaterialEndpoint asks it too, so
// that `cortexctl join` publishes the version the node expects. d is nil on a pure
// text node.
func unsampledKept(d *DiffusionWorker, disk bool) bool {
	if d == nil {
		return true
	}
	return disk && (d.isMM7Loopback() || d.servesOnlyPersistedVideo())
}

// servesOnlyPersistedVideo reports whether this diffusion worker serves at least
// one V1-auditable video model through the ivc service and no other V1-auditable
// model whose material is not parked on disk.
func (d *DiffusionWorker) servesOnlyPersistedVideo() bool {
	if d == nil || d.cfg.Service == nil || d.isMM7Loopback() {
		return false
	}
	hasVideo := false
	for name := range d.cfg.Registry.Models {
		entry, err := d.cfg.Registry.Entry(name)
		if err != nil {
			return false
		}
		if diffusionAuditMaterialSupported(entry) != nil {
			continue
		}
		if !entry.IsVideo() {
			return false
		}
		hasVideo = true
	}
	return hasVideo
}

// holdsPreDrawTask reports whether this worker still holds an active (not
// pending-delete) diffusion task record for id. While it does, the order may
// not have been drawn yet and SweepParked must not drop its parked bundle on
// unknown chain answers. Read errors fail safe (true) so a transient filesystem
// error never drops material.
func (d *DiffusionWorker) holdsPreDrawTask(id [32]byte) bool {
	if d == nil {
		return false
	}
	rec, err := d.tasks.get(hex.EncodeToString(id[:]))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		return true
	}
	return !rec.PendingDelete
}

// servesVideo reports whether this node takes video orders whose material an audit
// can ask for.
func (d *DiffusionWorker) servesVideo() bool {
	if d == nil {
		return false
	}
	for name := range d.cfg.Registry.Models {
		if d.keepsVideo(diffusionTaskRecord{Model: name}) {
			return true
		}
	}
	return false
}

// keepsVideo reports whether a task is a video order of an engine reached through the
// ivc service, whose material an audit can ask for.
func (d *DiffusionWorker) keepsVideo(record diffusionTaskRecord) bool {
	if d == nil || d.cfg.Service == nil || record.MM7Loopback || d.isMM7Loopback() {
		return false
	}
	entry, err := d.cfg.Registry.Entry(record.Model)
	return err == nil && entry.IsVideo() && diffusionAuditMaterialSupported(entry) == nil
}

type unsampledKey struct{}

// withUnsampled marks a read of the staged files for an order that was not sampled:
// a failure is not the loss of a sampled order's material.
func withUnsampled(ctx context.Context) context.Context {
	return context.WithValue(ctx, unsampledKey{}, true)
}

// SweepParked removes the parked material nobody can ask for any more, at the start
// and every few minutes until ctx ends.
func (p *AuditMaterialPlane) SweepParked(ctx context.Context) error {
	ticker := time.NewTicker(parkedSweepEvery)
	defer ticker.Stop()
	for {
		p.sweepParked(ctx, time.Now())
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// parkedCheck is what is known of one parked bundle.
type parkedCheck struct {
	next time.Time
	// absent: the chain did not know the task when it was last asked.
	absent bool
}

// sweepParked asks the chain about the parked bundles that are due, the longest
// waiting first and a limited number a pass. A chain node can be behind, or be
// another one than last time: that it does not know a task counts only from the height
// the bundle was parked at, and when it says so in two passes.
func (p *AuditMaterialPlane) sweepParked(ctx context.Context, now time.Time) {
	seen := make(map[[32]byte]parkedCheck, len(p.parked))
	var due [][32]byte
	for _, id := range p.keys.ParkedTasks() {
		seen[id] = p.parked[id]
		if !now.Before(seen[id].next) {
			due = append(due, id)
		}
	}
	p.parked = seen
	if len(due) == 0 {
		return
	}
	slices.SortFunc(due, func(a, b [32]byte) int { return seen[a].next.Compare(seen[b].next) })
	height, err := p.cfg.Keeper.CommittedHeight(ctx)
	if err != nil {
		p.log.Warn("kept audit material: read the chain's height", "error", err)
		return
	}
	failed := 0
	for _, id := range due[:min(len(due), parkedPerPass)] {
		if ctx.Err() != nil {
			return
		}
		task := hex.EncodeToString(id[:])
		state, err := auditMaterialState(ctx, p.cfg.Keeper, id[:])
		if err != nil {
			p.log.Warn("kept audit material: ask the chain whether it is still needed", "task", task, "error", err)
			seen[id] = parkedCheck{next: now, absent: seen[id].absent} // after the others next time
			if failed++; failed == parkedErrorsPerPass {
				return
			}
			continue
		}
		check := parkedCheck{next: now.Add(parkedAskEvery)}
		if state == materialUnknown {
			parked, _ := p.keys.ParkedTask(id)
			if p.cfg.Diffusion.holdsPreDrawTask(id) {
				check = parkedCheck{next: now} // pre-draw: diffusion record is still held
			} else if height < parked.Height {
				check.next = now // the chain node is behind: this says nothing
			} else if !seen[id].absent {
				check = parkedCheck{next: now, absent: true}
			} else {
				state = materialNotNeeded
			}
		}
		if state == materialNotNeeded {
			if err := p.keys.DropParked(id); err != nil {
				p.log.Error("kept audit material not removed", "task", task, "error", err)
			} else {
				p.log.Info("kept audit material removed: the chain no longer needs it", "task", task, "height", height)
			}
		}
		if state == materialAudited && !p.watch.has(id) {
			p.takeSampled(ctx, id, height) // its event was missed
		}
		seen[id] = check
	}
}

// setMaterialKeeper lets the diffusion worker keep a staged order's material before
// it lets the stage go.
func (d *DiffusionWorker) setMaterialKeeper(keep func(context.Context, [32]byte) error) {
	if d != nil {
		d.keepMaterial.Store(&keep)
	}
}

// keepUnsampled keeps the material of an order that was not sampled and can still be
// audited. view is the chain's; an error says that the stage must stay.
func (d *DiffusionWorker) keepUnsampled(ctx context.Context, id [32]byte, view *taskv1.V1AuditMaterialViewV1) error {
	keep := d.keepMaterial.Load()
	if keep == nil || view.GetDrawHeight() == 0 || view.GetSampled() || !view.GetRecheckPossible() {
		return nil
	}
	if err := (*keep)(ctx, id); err != nil {
		return err
	}
	// Saved at delivery, before the draw: its record goes now.
	if vk := d.videoMaterialKeeper(); vk != nil {
		return vk.raiseHeight(id, view.GetDrawHeight())
	}
	return nil
}

func (d *DiffusionWorker) keepUnsampledTask(ctx context.Context, taskID string) error {
	chain, ok := d.cfg.Chain.(v1AuditMaterialChainReader)
	id, err := decodeHexHash32(taskID)
	if !ok || err != nil || d.keepMaterial.Load() == nil {
		return nil
	}
	view, err := chain.V1AuditMaterial(ctx, id[:])
	if errors.Is(err, chainclient.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return d.keepUnsampled(ctx, id, view)
}

type v1AuditMaterialViewer interface {
	V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
}

type materialState int

const (
	materialUnknown materialState = iota // the chain does not know the task's audit
	materialNotNeeded
	materialAuditable
	materialAudited
)

// auditMaterialState asks the chain whether an audit of the task runs or can still
// start.
func auditMaterialState(ctx context.Context, chain v1AuditMaterialViewer, taskID []byte) (materialState, error) {
	view, err := chain.V1AuditMaterial(ctx, taskID)
	switch {
	case errors.Is(err, chainclient.ErrNotFound):
		return materialUnknown, nil
	case err != nil:
		return materialUnknown, err
	case !view.GetAuditKnown():
		return materialUnknown, nil
	case view.GetSampled() && view.GetConclusion() == taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED:
		return materialAudited, nil
	case view.GetRecheckPossible():
		return materialAuditable, nil
	}
	return materialNotNeeded, nil
}

// AuditMaterialCleanupDecision describes the fail-closed V1 audit-material
// check for evidence cleanup.
type AuditMaterialCleanupDecision struct {
	// Needed is true whenever the task's evidence must stay on disk (an active
	// audit, recheck_possible=true, or an unconfirmed unknown answer under V1).
	Needed bool
	// RecheckClosed is true only when the chain authoritatively reported
	// AuditKnown=true, no open audit, and RecheckPossible=false.
	RecheckClosed bool
	// Unknown is true when the chain returned ErrNotFound or AuditKnown=false.
	Unknown bool
}

// EvaluateAuditMaterialForCleanup checks whether the chain's V1 audit view
// permits retiring local evidence for metadata.
//
// Fail-closed rules:
//   - Any chain read error returns an error so callers never delete on
//     unreadable chain state.
//   - AuditKnown=true with an open sampled audit or RecheckPossible=true
//     returns Needed=true.
//   - AuditKnown=true with no open audit and RecheckPossible=false returns
//     Needed=false, RecheckClosed=true.
//   - ErrNotFound or AuditKnown=false returns Unknown=true; callers running
//     background auto-cleanup require confirmation (e.g. two-pass absent check
//     past the retention height) before treating an unknown row as cleared.
func EvaluateAuditMaterialForCleanup(ctx context.Context, keeper any, metadata layout.Evidence) (AuditMaterialCleanupDecision, error) {
	chain, ok := keeper.(v1AuditMaterialViewer)
	if !ok {
		return AuditMaterialCleanupDecision{}, nil
	}
	id, err := decodeHexHash32(metadata.TaskID)
	if err != nil {
		return AuditMaterialCleanupDecision{}, nil
	}
	state, err := auditMaterialState(ctx, chain, id[:])
	if err != nil {
		return AuditMaterialCleanupDecision{Needed: true}, err
	}
	switch state {
	case materialAuditable, materialAudited:
		return AuditMaterialCleanupDecision{Needed: true}, nil
	case materialNotNeeded:
		return AuditMaterialCleanupDecision{Needed: false, RecheckClosed: true}, nil
	default:
		return AuditMaterialCleanupDecision{Unknown: true}, nil
	}
}

// AuditMaterialNeeded reports whether the evidence of a task this node worked must
// stay for an audit. keeper is the runtime's; one that cannot answer keeps nothing.
func AuditMaterialNeeded(ctx context.Context, keeper any, metadata layout.Evidence) (bool, error) {
	chain, ok := keeper.(v1AuditMaterialViewer)
	if !ok || metadata.Worked == nil {
		return false, nil
	}
	id, err := decodeHexHash32(metadata.TaskID)
	if err != nil {
		return false, nil
	}
	state, err := auditMaterialState(ctx, chain, id[:])
	return state == materialAuditable || state == materialAudited, err
}
