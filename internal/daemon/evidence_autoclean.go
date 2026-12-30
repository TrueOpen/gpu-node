package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

const (
	defaultAutoCleanupInterval  = 5 * time.Minute
	autoCleanupAlarmLogCooldown = 10 * time.Minute
)

// AutoCleanupSnapshot holds live counters and health telemetry for background
// automatic artifact cleanup.
type AutoCleanupSnapshot struct {
	Runs                uint64
	CleanedTasks        uint64
	RemovedTrash        uint64
	OrphansReaped       uint64
	Errors              uint64
	ConsecutiveFailures uint64
	LastSuccessUnix     int64
	RetainedBytes       uint64
}

// EvidenceAutoCleanerConfig configures the background zero-touch cleanup loop
// that retires verified task artifacts, sweeps expired trash, and reaps
// crash-orphaned files across evidence, diffusion openings, and verifier
// scratch directories.
type EvidenceAutoCleanerConfig struct {
	Root                   string
	Store                  *store.Store
	Keeper                 any
	AuditPlane             *AuditMaterialPlane
	Diffusion              *DiffusionWorker
	VerifierWorkDirs       []string
	VerifierMaterialDirs   []string
	ActiveVerifierTasks    func() map[string]bool
	RetentionPolicyVersion string
	MinimumRetentionBlocks uint64
	SweepGracePeriod       time.Duration
	Interval               time.Duration
	// V1Required forces two-pass absent confirmation whenever V1AuditMaterial
	// returns unknown/not-found. Automatically enabled when AuditPlane != nil.
	V1Required bool
	Now        func() time.Time
	Logger     *slog.Logger
}

// EvidenceAutoCleaner periodically retires verified evidence namespaces,
// drains trash past SweepGracePeriod, and reaps crash-orphaned directories.
type EvidenceAutoCleaner struct {
	cfg EvidenceAutoCleanerConfig
	log *slog.Logger
	now func() time.Time

	stepMu sync.Mutex
	// absentSeen records task hashes for which V1AuditMaterial returned
	// ErrNotFound/AuditKnown=false on a prior pass at or above the task's
	// retention height. Requiring two distinct passes guards against a
	// lagging chain node returning an early unknown answer.
	absentSeen map[codec.Hash]uint64

	alarmMu      sync.Mutex
	lastAlarmLog time.Time

	runs                atomic.Uint64
	cleanedTasks        atomic.Uint64
	removedTrash        atomic.Uint64
	orphansReaped       atomic.Uint64
	errCount            atomic.Uint64
	consecutiveFailures atomic.Uint64
	lastSuccessUnix     atomic.Int64
	retainedBytes       atomic.Uint64
}

// NewEvidenceAutoCleaner builds an EvidenceAutoCleaner. Returns an error only
// if mandatory root/store wiring is missing.
func NewEvidenceAutoCleaner(cfg EvidenceAutoCleanerConfig) (*EvidenceAutoCleaner, error) {
	if strings.TrimSpace(cfg.Root) == "" {
		return nil, errors.New("evidence auto-cleaner requires artifacts.root")
	}
	if cfg.Store == nil {
		return nil, errors.New("evidence auto-cleaner requires store")
	}
	if cfg.SweepGracePeriod < 0 {
		return nil, errors.New("evidence auto-cleaner sweep grace period must not be negative")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultAutoCleanupInterval
	}
	if cfg.AuditPlane != nil {
		cfg.V1Required = true
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &EvidenceAutoCleaner{
		cfg:        cfg,
		log:        log.With("component", "evidence_auto_cleanup"),
		now:        now,
		absentSeen: map[codec.Hash]uint64{},
	}, nil
}

// Snapshot returns current observability metrics without blocking Step.
func (c *EvidenceAutoCleaner) Snapshot() AutoCleanupSnapshot {
	if c == nil {
		return AutoCleanupSnapshot{}
	}
	return AutoCleanupSnapshot{
		Runs:                c.runs.Load(),
		CleanedTasks:        c.cleanedTasks.Load(),
		RemovedTrash:        c.removedTrash.Load(),
		OrphansReaped:       c.orphansReaped.Load(),
		Errors:              c.errCount.Load(),
		ConsecutiveFailures: c.consecutiveFailures.Load(),
		LastSuccessUnix:     c.lastSuccessUnix.Load(),
		RetainedBytes:       c.retainedBytes.Load(),
	}
}

// Run executes one immediate pass on startup (to recover crash-orphaned files
// and matured orders after restarts) and then runs every cfg.Interval until
// ctx ends. Never returns a transient step error so the daemon keeps running
// and retrying with structured error alarms.
func (c *EvidenceAutoCleaner) Run(ctx context.Context) error {
	c.runStep(ctx)
	ticker := time.NewTicker(c.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			c.runStep(ctx)
		}
	}
}

func (c *EvidenceAutoCleaner) runStep(ctx context.Context) {
	if err := c.Step(ctx); err != nil && ctx.Err() == nil {
		c.errCount.Add(1)
		fails := c.consecutiveFailures.Add(1)
		c.logFailureAlarm(fails, err)
	}
}

func (c *EvidenceAutoCleaner) logFailureAlarm(consecutive uint64, err error) {
	c.alarmMu.Lock()
	defer c.alarmMu.Unlock()
	now := c.now()
	if consecutive == 1 || now.Sub(c.lastAlarmLog) >= autoCleanupAlarmLogCooldown {
		c.lastAlarmLog = now
		c.log.Error("ALARM: automatic artifact cleanup pass failed; will retry on next interval",
			"consecutive_failures", consecutive,
			"error", err.Error(),
		)
	}
}

// StepResult reports the counts from one automatic cleanup pass.
type StepResult struct {
	Cleaned         int
	Trashed         int
	TrashRemoved    int
	OrphansTrashed  int
	StagingPruned   int
	OpeningsRemoved int
	VerifierRemoved int
	ChainReadable   bool
}

// Step executes one complete fail-closed automatic cleanup pass.
func (c *EvidenceAutoCleaner) Step(ctx context.Context) error {
	_, err := c.StepWithResult(ctx)
	return err
}

// StepWithResult executes one complete fail-closed automatic cleanup pass and
// returns detailed counters for testing and diagnostics.
func (c *EvidenceAutoCleaner) StepWithResult(ctx context.Context) (StepResult, error) {
	c.stepMu.Lock()
	defer c.stepMu.Unlock()

	c.runs.Add(1)
	var res StepResult
	var errs []error

	// 1. Reap crash-orphaned verifier scratch files (never touching active runs).
	if n, vErr := c.sweepVerifierScratch(); vErr != nil {
		errs = append(errs, fmt.Errorf("verifier scratch sweep: %w", vErr))
	} else {
		res.VerifierRemoved = n
		if n > 0 {
			c.orphansReaped.Add(uint64(n))
		}
	}

	// 2. Reap crash-orphaned diffusion opening files no longer backed by a task record.
	if c.cfg.Diffusion != nil {
		if n, oErr := c.cfg.Diffusion.SweepOrphanOpenings(); oErr != nil {
			errs = append(errs, fmt.Errorf("diffusion orphan openings sweep: %w", oErr))
		} else {
			res.OpeningsRemoved = n
			if n > 0 {
				c.orphansReaped.Add(uint64(n))
			}
		}
	}

	index := &evidence.LayoutStoreIndex{Store: c.cfg.Store}

	// 3. Determine authoritative conservative height. When the chain is
	//    unreadable, fail closed: skip retiring live tasks/, and still drain
	//    already-retired trash/ past SweepGracePeriod.
	height, chainOK, hErr := c.authoritativeHeight(ctx)
	res.ChainReadable = chainOK
	if hErr != nil {
		errs = append(errs, fmt.Errorf("read chain height (fail-closed, skipping live retirement): %w", hErr))
	}

	if chainOK && height > 0 {
		cleanupCfg := c.cleanupConfig(index, height)
		cleanRes, cErr := evidence.Cleanup(ctx, cleanupCfg)
		res.Cleaned = cleanRes.Cleaned
		res.Trashed = cleanRes.Trashed
		res.TrashRemoved += cleanRes.TrashRemoved
		if cleanRes.Cleaned > 0 {
			c.cleanedTasks.Add(uint64(cleanRes.Cleaned))
			c.log.Info("automatically retired verified task evidence",
				"cleaned", cleanRes.Cleaned,
				"trashed", cleanRes.Trashed,
				"height", height,
			)
		}
		if cleanRes.TrashRemoved > 0 {
			c.removedTrash.Add(uint64(cleanRes.TrashRemoved))
		}
		if cErr != nil {
			errs = append(errs, fmt.Errorf("evidence auto-cleanup: %w", cErr))
		}
	}

	// 4. Reconcile unindexed orphan directories and stale .staging trees under tasks/.
	orphanCfg := evidence.CleanupConfig{
		Root:              c.cfg.Root,
		Index:             index,
		SweepGracePeriod:  c.cfg.SweepGracePeriod,
		IsActiveNamespace: c.isActiveNamespace,
	}
	orphanRes, oErr := evidence.ReconcileOrphans(ctx, orphanCfg)
	res.OrphansTrashed = orphanRes.Trashed
	res.StagingPruned = orphanRes.StagingPruned
	if total := orphanRes.Trashed + orphanRes.StagingPruned; total > 0 {
		c.orphansReaped.Add(uint64(total))
		c.log.Info("reconciled orphan evidence artifacts",
			"orphans_trashed", orphanRes.Trashed,
			"staging_pruned", orphanRes.StagingPruned,
		)
	}
	if oErr != nil {
		errs = append(errs, fmt.Errorf("evidence orphan reconcile: %w", oErr))
	}

	// 5. Physically delete retired trash/ directories past SweepGracePeriod.
	sweepRes, sErr := evidence.Sweep(ctx, evidence.CleanupConfig{
		Root:             c.cfg.Root,
		Index:            index,
		SweepGracePeriod: c.cfg.SweepGracePeriod,
	})
	res.TrashRemoved += sweepRes.Removed
	if sweepRes.Removed > 0 {
		c.removedTrash.Add(uint64(sweepRes.Removed))
		c.log.Info("physically removed expired trash directories",
			"removed", sweepRes.Removed,
			"pending", sweepRes.Pending,
		)
	}
	if sErr != nil {
		errs = append(errs, fmt.Errorf("evidence trash sweep: %w", sErr))
	}

	// 6. Refresh retained bytes gauge and prune absentSeen for tasks already gone.
	if entries, lErr := index.ListEvidence(ctx); lErr == nil {
		var retained uint64
		stillIndexed := make(map[codec.Hash]bool, len(entries))
		for _, e := range entries {
			retained += e.Evidence.Size
			stillIndexed[codec.Hash(e.TaskHash)] = true
		}
		for h := range c.absentSeen {
			if !stillIndexed[h] {
				delete(c.absentSeen, h)
			}
		}
		c.retainedBytes.Store(retained)
	}

	if len(errs) == 0 {
		c.consecutiveFailures.Store(0)
		c.lastSuccessUnix.Store(c.now().UTC().Unix())
		return res, nil
	}
	return res, errors.Join(errs...)
}

func (c *EvidenceAutoCleaner) authoritativeHeight(ctx context.Context) (uint64, bool, error) {
	processed, err := c.cfg.Store.KeeperLastProcessedHeight(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("read keeper last processed height: %w", err)
	}
	height := processed
	if reader, ok := c.cfg.Keeper.(interface {
		CommittedHeight(context.Context) (uint64, error)
	}); ok && reader != nil {
		committed, cErr := reader.CommittedHeight(ctx)
		if cErr != nil {
			return 0, false, fmt.Errorf("read committed chain height: %w", cErr)
		}
		if committed == 0 {
			return 0, false, nil
		}
		if height == 0 || committed < height {
			height = committed
		}
	}
	if height == 0 {
		return 0, false, nil
	}
	return height, true, nil
}

func (c *EvidenceAutoCleaner) cleanupConfig(index *evidence.LayoutStoreIndex, height uint64) evidence.CleanupConfig {
	return evidence.CleanupConfig{
		Root:                   c.cfg.Root,
		Index:                  index,
		CurrentHeight:          height,
		RetentionPolicyVersion: c.cfg.RetentionPolicyVersion,
		MinimumRetentionBlocks: c.cfg.MinimumRetentionBlocks,
		SweepGracePeriod:       c.cfg.SweepGracePeriod,
		AutoConfirm:            true,
		ResolveOwner: func(ctx context.Context, taskHash codec.Hash) (codec.Hash, bool, error) {
			rec, ok, err := layout.DispatchScopeOwner(ctx, c.cfg.Store, layout.StoredHash(taskHash))
			if err != nil || !ok {
				return codec.Hash{}, false, err
			}
			return codec.Hash(rec.TaskHash), true, nil
		},
		TaskStatus: func(ctx context.Context, taskHash codec.Hash) (evidence.TaskCleanupStatus, error) {
			return c.evaluateTaskStatus(ctx, index, taskHash, height)
		},
	}
}

func (c *EvidenceAutoCleaner) evaluateTaskStatus(
	ctx context.Context,
	index *evidence.LayoutStoreIndex,
	taskHash codec.Hash,
	currentHeight uint64,
) (evidence.TaskCleanupStatus, error) {
	ownerHash := taskHash
	if rec, ok, err := layout.DispatchScopeOwner(ctx, c.cfg.Store, layout.StoredHash(taskHash)); err != nil {
		return evidence.TaskCleanupStatus{}, err
	} else if ok {
		ownerHash = codec.Hash(rec.TaskHash)
	}

	// Any active local task/infer/verify row means work is not finished (fail-closed).
	if active, err := c.hasActiveTaskRows(ctx, ownerHash); err != nil {
		return evidence.TaskCleanupStatus{}, err
	} else if active {
		return evidence.TaskCleanupStatus{TerminalOrSettled: false, OpenChallenge: true}, nil
	}

	metadata, err := index.Evidence(ctx, ownerHash)
	if err != nil {
		return evidence.TaskCleanupStatus{}, err
	}
	if !metadata.TerminalOrSettled {
		return evidence.TaskCleanupStatus{TerminalOrSettled: false, OpenChallenge: true}, nil
	}

	// Never retire evidence while AuditMaterialPlane holds sampled keys, watch
	// entries, or parked bundles for the task.
	if c.cfg.AuditPlane != nil && metadata.TaskID != "" {
		if id, decErr := decodeHexHash32(metadata.TaskID); decErr == nil && c.cfg.AuditPlane.HoldsTask(id) {
			return evidence.TaskCleanupStatus{TerminalOrSettled: true, OpenChallenge: true}, nil
		}
	}

	// Fail-closed V1 audit-material and recheck_possible check.
	decision, err := EvaluateAuditMaterialForCleanup(ctx, c.cfg.Keeper, metadata)
	if err != nil {
		return evidence.TaskCleanupStatus{}, err
	}
	if decision.Needed {
		delete(c.absentSeen, ownerHash)
		return evidence.TaskCleanupStatus{TerminalOrSettled: true, OpenChallenge: true}, nil
	}
	if decision.Unknown {
		_, hasV1Viewer := c.cfg.Keeper.(v1AuditMaterialViewer)
		if hasV1Viewer && (c.cfg.V1Required || metadata.Worked != nil) {
			// Require CleanupHeight to be recorded and matured, and require two
			// distinct passes at strictly increasing heights before treating an
			// unknown/compacted V1 row as cleared. Keep absentSeen until the
			// task leaves the index so Cleanup's post-plan recheck stays stable.
			if metadata.CleanupHeight == 0 || currentHeight < metadata.CleanupHeight {
				return evidence.TaskCleanupStatus{TerminalOrSettled: true, OpenChallenge: true}, nil
			}
			prevHeight, seen := c.absentSeen[ownerHash]
			if !seen || currentHeight <= prevHeight {
				if !seen {
					c.absentSeen[ownerHash] = currentHeight
				}
				return evidence.TaskCleanupStatus{TerminalOrSettled: true, OpenChallenge: true}, nil
			}
		}
	} else {
		delete(c.absentSeen, ownerHash)
	}

	openChallenge := false
	if reader, ok := c.cfg.Keeper.(interface {
		TaskChallengeSummary(context.Context, string, string) (chainclient.TaskChallengeSummarySnapshot, error)
	}); ok && reader != nil && metadata.SessionID != "" && metadata.TaskID != "" {
		summary, err := reader.TaskChallengeSummary(ctx, metadata.SessionID, metadata.TaskID)
		if err != nil {
			return evidence.TaskCleanupStatus{}, err
		}
		openChallenge = summary.OpenChallengeCount > 0
	}
	if !openChallenge {
		challenges, err := index.ListEvidenceChallenges(ctx, ownerHash)
		if err != nil {
			return evidence.TaskCleanupStatus{}, err
		}
		openChallenge = len(challenges) > 0
	}
	return evidence.TaskCleanupStatus{
		TerminalOrSettled: metadata.TerminalOrSettled,
		OpenChallenge:     openChallenge,
		RecheckClosed:     decision.RecheckClosed,
	}, nil
}

func (c *EvidenceAutoCleaner) hasActiveTaskRows(ctx context.Context, taskHash codec.Hash) (bool, error) {
	sh := layout.StoredHash(taskHash)
	if _, err := layout.GetTaskRecord(ctx, c.cfg.Store, sh); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return true, err
	}
	if _, err := layout.GetInferRecord(ctx, c.cfg.Store, sh); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return true, err
	}
	if _, err := layout.GetVerifyRecord(ctx, c.cfg.Store, sh); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return true, err
	}
	return false, nil
}

// isActiveNamespace checks whether an unindexed directory under tasks/<shard>/<hash>
// is still referenced by any live task, dispatch scope, or audit-material state.
// Errors fail closed (return true) so an unreadable store never drops live data.
func (c *EvidenceAutoCleaner) isActiveNamespace(ctx context.Context, taskHash codec.Hash) (bool, error) {
	if active, err := c.hasActiveTaskRows(ctx, taskHash); err != nil || active {
		return true, err
	}
	if rec, ok, err := layout.DispatchScopeOwner(ctx, c.cfg.Store, layout.StoredHash(taskHash)); err != nil {
		return true, err
	} else if ok {
		if active, aErr := c.hasActiveTaskRows(ctx, codec.Hash(rec.TaskHash)); aErr != nil || active {
			return true, aErr
		}
		if _, eErr := layout.GetEvidenceRecord(ctx, c.cfg.Store, rec.TaskHash); eErr == nil {
			// Owner evidence row still exists: leave the scope to Cleanup/dispatch GC.
			return true, nil
		} else if !errors.Is(eErr, store.ErrNotFound) {
			return true, eErr
		}
		if c.cfg.AuditPlane != nil {
			if c.cfg.AuditPlane.HoldsTask([32]byte(rec.TaskID)) {
				return true, nil
			}
		}
	}
	// Check if any retained dispatch ticket still points at this taskHash.
	if c.cfg.Store != nil {
		hasTicket, err := layout.TaskHashHasDispatchTicket(ctx, c.cfg.Store, layout.StoredHash(taskHash))
		if err != nil || hasTicket {
			return true, err
		}
	}
	if c.cfg.AuditPlane != nil {
		if c.cfg.AuditPlane.HoldsTask([32]byte(taskHash)) {
			return true, nil
		}
	}
	if c.cfg.Diffusion != nil {
		if c.cfg.Diffusion.HasTask(hex.EncodeToString(taskHash[:])) {
			return true, nil
		}
	}
	return false, nil
}

func (c *EvidenceAutoCleaner) sweepVerifierScratch() (int, error) {
	var active map[string]bool
	if c.cfg.ActiveVerifierTasks != nil {
		active = c.cfg.ActiveVerifierTasks()
	}
	total := 0
	var errs []error
	for _, dir := range c.cfg.VerifierWorkDirs {
		n, err := imgvid.CleanStaleWorkDir(dir, active)
		total += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	for _, dir := range c.cfg.VerifierMaterialDirs {
		n, err := (DiffusionPanelStore{Dir: dir}).CleanStaleMaterial(active)
		total += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}
