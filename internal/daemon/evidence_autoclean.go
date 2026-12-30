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
	defaultAutoCleanupInterval   = 5 * time.Minute
	defaultPeriodicScratchMinAge = 5 * time.Minute
	autoCleanupAlarmLogCooldown  = 10 * time.Minute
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
	Root                 string
	Store                *store.Store
	Keeper               any
	AuditPlane           *AuditMaterialPlane
	Diffusion            *DiffusionWorker
	VerifierWorkDirs     []string
	VerifierMaterialDirs []string
	// IsVerifierTaskActive reports whether a lowercase 64-hex task ID is
	// currently executing verification. Checked per entry after os.ReadDir.
	IsVerifierTaskActive func(taskID string) bool
	// ActiveVerifierTasks is an optional fallback snapshot provider used only
	// when IsVerifierTaskActive is nil; still re-queried per entry.
	ActiveVerifierTasks    func() map[string]bool
	RetentionPolicyVersion string
	MinimumRetentionBlocks uint64
	SweepGracePeriod       time.Duration
	// PeriodicScratchMinAge bounds how old a periodic verifier scratch or
	// diffusion opening/tmp file must be before a live sweep may remove it.
	// Defaults to max(SweepGracePeriod, 5m).
	PeriodicScratchMinAge time.Duration
	Interval              time.Duration
	// V1Required is retained for config compatibility; the two-pass absent
	// guard is always enforced whenever Keeper implements v1AuditMaterialViewer.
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

func (c *EvidenceAutoCleaner) periodicScratchMinAge() time.Duration {
	if c.cfg.PeriodicScratchMinAge > 0 {
		return c.cfg.PeriodicScratchMinAge
	}
	if c.cfg.SweepGracePeriod > defaultPeriodicScratchMinAge {
		return c.cfg.SweepGracePeriod
	}
	return defaultPeriodicScratchMinAge
}

// StepWithResult executes one complete fail-closed automatic cleanup pass and
// returns detailed counters for testing and diagnostics.
func (c *EvidenceAutoCleaner) StepWithResult(ctx context.Context) (StepResult, error) {
	c.stepMu.Lock()
	defer c.stepMu.Unlock()

	c.runs.Add(1)
	var res StepResult
	var errs []error
	scratchMinAge := c.periodicScratchMinAge()

	// 1. Reap crash-orphaned verifier scratch files (never touching active runs
	//    or fresh in-flight atomic *.tmp writes).
	if n, vErr := c.sweepVerifierScratch(scratchMinAge); vErr != nil {
		errs = append(errs, fmt.Errorf("verifier scratch sweep: %w", vErr))
	} else {
		res.VerifierRemoved = n
		if n > 0 {
			c.orphansReaped.Add(uint64(n))
		}
	}

	// 2. Reap crash-orphaned diffusion opening files no longer backed by a task record.
	if c.cfg.Diffusion != nil {
		if n, oErr := c.cfg.Diffusion.SweepOrphanOpenings(scratchMinAge); oErr != nil {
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
		scopeOwners, sErr := c.buildScopeOwnerMap(ctx, index)
		if sErr != nil {
			errs = append(errs, fmt.Errorf("build dispatch/evidence scope owner index: %w", sErr))
		} else {
			cleanupCfg := c.cleanupConfig(index, height, scopeOwners)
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
	}

	// 4. Reconcile unindexed orphan directories and stale .staging trees under tasks/.
	//    Build the active-namespace index once outside WithArtifactLock so the
	//    exclusive lock never runs Pebble prefix scans.
	activeSnap, snapErr := c.buildActiveNamespaceSnapshot(ctx, index)
	if snapErr != nil {
		errs = append(errs, fmt.Errorf("build active namespace snapshot (fail-closed, skipping orphan reconcile): %w", snapErr))
	} else {
		orphanCfg := evidence.CleanupConfig{
			Root:             c.cfg.Root,
			Index:            index,
			SweepGracePeriod: c.cfg.SweepGracePeriod,
			IsActiveNamespace: func(ctx context.Context, taskHash codec.Hash) (bool, error) {
				return c.isActiveNamespace(ctx, taskHash, activeSnap)
			},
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

// buildScopeOwnerMap resolves per-ticket child evidence scopes to their owning
// task hash from BOTH retained DispatchRecords and Evidence.Worked metadata.
// Including Evidence.Worked ensures child scopes are still retired even if
// dispatch_gc already deleted the DispatchRecord before evidence cleanup ran.
func (c *EvidenceAutoCleaner) buildScopeOwnerMap(ctx context.Context, index *evidence.LayoutStoreIndex) (map[codec.Hash]codec.Hash, error) {
	scopeOwners := map[codec.Hash]codec.Hash{}
	dispatchIdx, err := layout.BuildDispatchScopeIndex(ctx, c.cfg.Store)
	if err != nil {
		return nil, err
	}
	for scope, rec := range dispatchIdx.ByScope {
		scopeOwners[codec.Hash(scope)] = codec.Hash(rec.TaskHash)
	}
	entries, err := index.ListEvidence(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Evidence.Worked == nil || entry.Evidence.Worked.DispatchTicketHash.IsZero() {
			continue
		}
		scope := codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(entry.TaskHash), entry.Evidence.Worked.DispatchTicketHash))
		if _, exists := scopeOwners[scope]; !exists {
			scopeOwners[scope] = codec.Hash(entry.TaskHash)
		}
	}
	return scopeOwners, nil
}

type activeNamespaceSnapshot struct {
	activeHashes map[codec.Hash]bool
}

// buildActiveNamespaceSnapshot builds an O(1) lookup set of every taskHash and
// per-ticket child scope currently owned by any retained DispatchRecord,
// indexed owner Evidence row (for unindexed child scopes), AuditMaterialPlane
// held task ID, or DiffusionWorker persisted task ID. Runs outside
// WithArtifactLock so the exclusive artifact lock never executes prefix scans.
func (c *EvidenceAutoCleaner) buildActiveNamespaceSnapshot(ctx context.Context, index *evidence.LayoutStoreIndex) (*activeNamespaceSnapshot, error) {
	snap := &activeNamespaceSnapshot{
		activeHashes: map[codec.Hash]bool{},
	}
	dispatchIdx, err := layout.BuildDispatchScopeIndex(ctx, c.cfg.Store)
	if err != nil {
		return nil, err
	}
	for scope, rec := range dispatchIdx.ByScope {
		snap.activeHashes[codec.Hash(scope)] = true
		snap.activeHashes[codec.Hash(rec.TaskHash)] = true
	}

	heldTaskIDs := map[[32]byte]struct{}{}
	if c.cfg.AuditPlane != nil {
		ids, err := c.cfg.AuditPlane.HeldTaskIDs()
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			heldTaskIDs[id] = struct{}{}
		}
	}
	if c.cfg.Diffusion != nil {
		ids, err := c.cfg.Diffusion.HeldTaskIDs()
		if err != nil {
			return nil, err
		}
		for _, rawID := range ids {
			if id, decErr := decodeHexHash32(rawID); decErr == nil {
				heldTaskIDs[id] = struct{}{}
			}
		}
	}

	for id := range heldTaskIDs {
		snap.activeHashes[codec.Hash(id)] = true
		for _, rec := range dispatchIdx.ByTaskID[layout.StoredHash(id)] {
			snap.activeHashes[codec.Hash(rec.TaskHash)] = true
			snap.activeHashes[codec.Hash(layout.DispatchEvidenceScope(rec.TaskHash, rec.TicketHash))] = true
		}
		hexID := hex.EncodeToString(id[:])
		if taskHash, rec, err := layout.FindInferRecordByTaskID(ctx, c.cfg.Store, hexID); err == nil {
			snap.activeHashes[codec.Hash(taskHash)] = true
			if !rec.DispatchTicketHash.IsZero() {
				snap.activeHashes[codec.Hash(layout.DispatchEvidenceScope(taskHash, rec.DispatchTicketHash))] = true
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if taskHash, worked, err := layout.FindWorkedTask(ctx, c.cfg.Store, hexID); err == nil {
			snap.activeHashes[codec.Hash(taskHash)] = true
			if !worked.DispatchTicketHash.IsZero() {
				snap.activeHashes[codec.Hash(layout.DispatchEvidenceScope(taskHash, worked.DispatchTicketHash))] = true
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}

	entries, err := index.ListEvidence(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Evidence.Worked != nil && !entry.Evidence.Worked.DispatchTicketHash.IsZero() {
			scope := codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(entry.TaskHash), entry.Evidence.Worked.DispatchTicketHash))
			snap.activeHashes[scope] = true
		}
		if entry.Evidence.TaskID != "" {
			if id, decErr := decodeHexHash32(entry.Evidence.TaskID); decErr == nil {
				if _, held := heldTaskIDs[id]; held {
					snap.activeHashes[codec.Hash(entry.TaskHash)] = true
				}
			}
		}
	}
	return snap, nil
}

func (c *EvidenceAutoCleaner) authoritativeHeight(ctx context.Context) (uint64, bool, error) {
	if c.cfg.Keeper == nil {
		return 0, false, errors.New("keeper client is unavailable")
	}
	reader, ok := c.cfg.Keeper.(interface {
		CommittedHeight(context.Context) (uint64, error)
	})
	if !ok || reader == nil {
		return 0, false, errors.New("keeper client does not expose CommittedHeight")
	}
	processed, err := c.cfg.Store.KeeperLastProcessedHeight(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("read keeper last processed height: %w", err)
	}
	committed, cErr := reader.CommittedHeight(ctx)
	if cErr != nil {
		return 0, false, fmt.Errorf("read committed chain height: %w", cErr)
	}
	if processed == 0 || committed == 0 {
		return 0, false, nil
	}
	height := processed
	if committed < height {
		height = committed
	}
	return height, true, nil
}

func (c *EvidenceAutoCleaner) cleanupConfig(
	index *evidence.LayoutStoreIndex,
	height uint64,
	scopeOwners map[codec.Hash]codec.Hash,
) evidence.CleanupConfig {
	return evidence.CleanupConfig{
		Root:                   c.cfg.Root,
		Index:                  index,
		CurrentHeight:          height,
		RetentionPolicyVersion: c.cfg.RetentionPolicyVersion,
		MinimumRetentionBlocks: c.cfg.MinimumRetentionBlocks,
		SweepGracePeriod:       c.cfg.SweepGracePeriod,
		AutoConfirm:            true,
		ResolveOwner: func(_ context.Context, taskHash codec.Hash) (codec.Hash, bool, error) {
			if ownerHash, ok := scopeOwners[taskHash]; ok {
				return ownerHash, true, nil
			}
			return codec.Hash{}, false, nil
		},
		TaskStatus: func(ctx context.Context, taskHash codec.Hash) (evidence.TaskCleanupStatus, error) {
			return c.evaluateTaskStatus(ctx, index, taskHash, height, scopeOwners)
		},
	}
}

func (c *EvidenceAutoCleaner) evaluateTaskStatus(
	ctx context.Context,
	index *evidence.LayoutStoreIndex,
	taskHash codec.Hash,
	currentHeight uint64,
	scopeOwners map[codec.Hash]codec.Hash,
) (evidence.TaskCleanupStatus, error) {
	ownerHash := taskHash
	if resolved, ok := scopeOwners[taskHash]; ok {
		ownerHash = resolved
	}

	// Any active local task/infer/verify row means work is not finished (fail-closed).
	if active, err := c.hasActiveTaskRows(ctx, ownerHash); err != nil {
		return evidence.TaskCleanupStatus{}, err
	} else if active {
		return evidence.TaskCleanupStatus{TerminalOrSettled: false, OpenChallenge: true}, nil
	}

	metadata, err := index.Evidence(ctx, ownerHash)
	if errors.Is(err, store.ErrNotFound) && ownerHash != taskHash {
		// Owner row is already absent; fall back to the scope row itself so a
		// missing parent never aborts unrelated tasks in this cleanup pass.
		metadata, err = index.Evidence(ctx, taskHash)
		if errors.Is(err, store.ErrNotFound) {
			return evidence.TaskCleanupStatus{TerminalOrSettled: false, OpenChallenge: true}, nil
		}
	}
	if err != nil {
		return evidence.TaskCleanupStatus{}, err
	}
	if !metadata.TerminalOrSettled {
		return evidence.TaskCleanupStatus{TerminalOrSettled: false, OpenChallenge: true}, nil
	}

	// Never retire evidence while AuditMaterialPlane holds sampled keys, watch
	// entries, parked bundles, or reservations for the task.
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
		if _, hasV1Viewer := c.cfg.Keeper.(v1AuditMaterialViewer); hasV1Viewer {
			// Always require CleanupHeight to be recorded and matured, plus two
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
// Uses the prebuilt O(1) activeNamespaceSnapshot plus O(1) point lookups so no
// Pebble prefix scan ever runs under WithArtifactLock. Errors fail closed.
func (c *EvidenceAutoCleaner) isActiveNamespace(ctx context.Context, taskHash codec.Hash, snap *activeNamespaceSnapshot) (bool, error) {
	if snap != nil && snap.activeHashes[taskHash] {
		return true, nil
	}
	if active, err := c.hasActiveTaskRows(ctx, taskHash); err != nil || active {
		return true, err
	}
	return false, nil
}

func (c *EvidenceAutoCleaner) isVerifierTaskActive(taskID string) bool {
	if c.cfg.IsVerifierTaskActive != nil {
		return c.cfg.IsVerifierTaskActive(taskID)
	}
	if c.cfg.ActiveVerifierTasks != nil {
		if active := c.cfg.ActiveVerifierTasks(); active != nil {
			return active[strings.ToLower(strings.TrimSpace(taskID))]
		}
	}
	return false
}

func (c *EvidenceAutoCleaner) sweepVerifierScratch(minAge time.Duration) (int, error) {
	total := 0
	var errs []error
	for _, dir := range c.cfg.VerifierWorkDirs {
		n, err := imgvid.CleanStaleWorkDir(dir, c.isVerifierTaskActive, minAge)
		total += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	for _, dir := range c.cfg.VerifierMaterialDirs {
		n, err := (DiffusionPanelStore{Dir: dir}).CleanStaleMaterial(c.isVerifierTaskActive, minAge)
		total += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}
