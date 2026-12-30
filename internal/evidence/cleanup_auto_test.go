package evidence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

func TestAutoConfirmCleanupRetiresChildScopeBeforeOwnerAndLeavesZeroBytes(t *testing.T) {
	ctx := context.Background()
	root, index := newEvidenceFixture(t)
	evStore, err := NewStore(root, index)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	taskHash := codec.HashBytes([]byte("owner-task-1"))
	scopeHash := codec.HashBytes([]byte("ticket-scope-1"))
	if _, err := evStore.Write(ctx, WriteRequest{
		TaskHash:       taskHash,
		TaskID:         "task-1",
		Kind:           string(layout.ArtifactTaskInput),
		Data:           []byte("sensitive prompt input bytes"),
		FinalityHeight: 100,
		CleanupHeight:  160,
	}); err != nil {
		t.Fatalf("Write input: %v", err)
	}
	if _, err := evStore.Write(ctx, WriteRequest{
		TaskHash: scopeHash,
		TaskID:   "task-1",
		Kind:     string(layout.ArtifactWorkerOutput),
		Data:     []byte("sensitive generated output bytes"),
	}); err != nil {
		t.Fatalf("Write output in child scope: %v", err)
	}
	if err := layout.MergeEvidence(ctx, index.Store, layout.StoredHash(taskHash), layout.Evidence{
		TerminalOrSettled:    true,
		RetentionStartHeight: 100,
		CleanupHeight:        160,
	}); err != nil {
		t.Fatalf("MergeEvidence owner: %v", err)
	}

	resolveOwner := func(_ context.Context, h codec.Hash) (codec.Hash, bool, error) {
		if h == scopeHash {
			return taskHash, true, nil
		}
		return codec.Hash{}, false, nil
	}
	var order []codec.Hash
	taskStatus := func(ctx context.Context, h codec.Hash) (TaskCleanupStatus, error) {
		order = append(order, h)
		lookup := h
		if h == scopeHash {
			lookup = taskHash
		}
		meta, err := index.Evidence(ctx, lookup)
		if err != nil {
			return TaskCleanupStatus{}, err
		}
		return TaskCleanupStatus{TerminalOrSettled: meta.TerminalOrSettled, RecheckClosed: true}, nil
	}

	// Operator mode (AutoConfirm=false) must still require ConfirmDigest.
	if _, err := Cleanup(ctx, CleanupConfig{
		Root: root, Index: index, CurrentHeight: 200, MinimumRetentionBlocks: 60,
		ResolveOwner: resolveOwner, TaskStatus: taskStatus,
	}); !errors.Is(err, ErrCleanupDigestRequired) {
		t.Fatalf("expected ErrCleanupDigestRequired without AutoConfirm, got %v", err)
	}

	// AutoConfirm mode retires both child scope and owner without manual digest.
	order = nil
	res, err := Cleanup(ctx, CleanupConfig{
		Root:                   root,
		Index:                  index,
		CurrentHeight:          200,
		MinimumRetentionBlocks: 60,
		SweepGracePeriod:       0,
		AutoConfirm:            true,
		ResolveOwner:           resolveOwner,
		TaskStatus:             taskStatus,
	})
	if err != nil {
		t.Fatalf("auto Cleanup: %v", err)
	}
	if res.Cleaned != 2 || res.Trashed != 2 {
		t.Fatalf("res = %+v, want Cleaned=2 Trashed=2", res)
	}
	// Verify child scope was rechecked/cleaned before owner during execution.
	// The last two calls to taskStatus are the execution-phase rechecks.
	if n := len(order); n < 2 || order[n-2] != scopeHash || order[n-1] != taskHash {
		t.Fatalf("execution recheck order = %v, want child scope before owner", order)
	}
	if _, err := index.Evidence(ctx, taskHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("owner index still exists: %v", err)
	}
	if _, err := index.Evidence(ctx, scopeHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("scope index still exists: %v", err)
	}

	// Verify 0 files / 0 bytes remain under tasks/ and trash/.
	files, bytes := walkFiles(t, root)
	if files != 0 || bytes != 0 {
		t.Fatalf("residual files=%d bytes=%d under %s, want 0/0", files, bytes, root)
	}
}

func TestCleanupRecheckClosedPermitsZeroCleanupHeightOnlyWhenMatured(t *testing.T) {
	ctx := context.Background()
	root, index := newEvidenceFixture(t)
	evStore, err := NewStore(root, index)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	taskHash := codec.HashBytes([]byte("v1-missed-cleanup-due"))
	if _, err := evStore.Write(ctx, WriteRequest{
		TaskHash: taskHash,
		TaskID:   "v1-task",
		Kind:     string(layout.ArtifactTaskInput),
		Data:     []byte("prompt"),
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := layout.MergeEvidence(ctx, index.Store, layout.StoredHash(taskHash), layout.Evidence{
		TerminalOrSettled:    true,
		RetentionStartHeight: 100,
	}); err != nil {
		t.Fatalf("MergeEvidence: %v", err)
	}

	// Without RecheckClosed, zero CleanupHeight is refused.
	plan, err := PlanCleanup(ctx, CleanupConfig{
		Root: root, Index: index, CurrentHeight: 200, MinimumRetentionBlocks: 60,
		TaskStatus: func(context.Context, codec.Hash) (TaskCleanupStatus, error) {
			return TaskCleanupStatus{TerminalOrSettled: true, RecheckClosed: false}, nil
		},
	})
	if err != nil || len(plan.Items) != 0 {
		t.Fatalf("without RecheckClosed: items=%d err=%v, want 0/nil", len(plan.Items), err)
	}

	// With RecheckClosed but below MinimumRetentionBlocks (159 - 100 < 60), refused.
	plan, err = PlanCleanup(ctx, CleanupConfig{
		Root: root, Index: index, CurrentHeight: 159, MinimumRetentionBlocks: 60,
		TaskStatus: func(context.Context, codec.Hash) (TaskCleanupStatus, error) {
			return TaskCleanupStatus{TerminalOrSettled: true, RecheckClosed: true}, nil
		},
	})
	if err != nil || len(plan.Items) != 0 {
		t.Fatalf("before MinimumRetentionBlocks: items=%d err=%v, want 0/nil", len(plan.Items), err)
	}

	// With RecheckClosed and matured MinimumRetentionBlocks (160 - 100 >= 60), admitted.
	res, err := Cleanup(ctx, CleanupConfig{
		Root: root, Index: index, CurrentHeight: 160, MinimumRetentionBlocks: 60,
		AutoConfirm: true, SweepGracePeriod: 0,
		TaskStatus: func(context.Context, codec.Hash) (TaskCleanupStatus, error) {
			return TaskCleanupStatus{TerminalOrSettled: true, RecheckClosed: true}, nil
		},
	})
	if err != nil || res.Cleaned != 1 {
		t.Fatalf("matured RecheckClosed cleanup = %+v, err = %v", res, err)
	}
}

func TestReconcileOrphansReapsUnindexedAndStagingFailClosed(t *testing.T) {
	ctx := context.Background()
	root, index := newEvidenceFixture(t)
	evStore, err := NewStore(root, index)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	orphanHash := codec.HashBytes([]byte("orphan-unindexed"))
	activeOrphanHash := codec.HashBytes([]byte("active-unindexed"))
	errOrphanHash := codec.HashBytes([]byte("err-unindexed"))
	indexedHash := codec.HashBytes([]byte("indexed-with-staging"))

	// Create two unindexed task directories directly (simulating crash before index write).
	for _, h := range []codec.Hash{orphanHash, activeOrphanHash, errOrphanHash} {
		dir := filepath.Join(root, classRelDir(h, classInput))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "deadbeef"), []byte("prompt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Create an indexed task with a leftover .staging file.
	if _, err := evStore.Write(ctx, WriteRequest{
		TaskHash: indexedHash, TaskID: "idx", Kind: string(layout.ArtifactTaskInput), Data: []byte("kept"),
	}); err != nil {
		t.Fatal(err)
	}
	staleStage := filepath.Join(root, stagingRelDir(indexedHash, classInput))
	if err := os.MkdirAll(staleStage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleStage, ".part-crash"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Nil IsActiveNamespace is fail-closed (touches nothing).
	if res, err := ReconcileOrphans(ctx, CleanupConfig{Root: root, Index: index}); err != nil || res.Trashed != 0 || res.StagingPruned != 0 {
		t.Fatalf("nil IsActiveNamespace = %+v, %v", res, err)
	}

	res, err := ReconcileOrphans(ctx, CleanupConfig{
		Root:  root,
		Index: index,
		IsActiveNamespace: func(_ context.Context, h codec.Hash) (bool, error) {
			switch h {
			case activeOrphanHash:
				return true, nil
			case errOrphanHash:
				return false, errors.New("store read failure")
			default:
				return false, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("ReconcileOrphans: %v", err)
	}
	if res.Trashed != 1 || res.StagingPruned != 1 {
		t.Fatalf("res = %+v, want Trashed=1 StagingPruned=1", res)
	}
	// Active and error namespaces must stay untouched.
	if _, err := os.Stat(filepath.Join(root, taskRelDir(activeOrphanHash))); err != nil {
		t.Fatalf("active orphan was unexpectedly removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, taskRelDir(errOrphanHash))); err != nil {
		t.Fatalf("error-checked orphan was unexpectedly removed: %v", err)
	}
	// Stale staging gone, formal indexed input intact.
	if _, err := os.Stat(filepath.Join(root, taskRelDir(indexedHash), stagingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale staging still exists: %v", err)
	}
	if err := evStore.VerifyTaskObjects(ctx, indexedHash); err != nil {
		t.Fatalf("indexed formal object corrupted: %v", err)
	}
	// Sweep removes the trashed orphan completely.
	sw, err := Sweep(ctx, CleanupConfig{Root: root, Index: index, SweepGracePeriod: 0})
	if err != nil || sw.Removed != 1 {
		t.Fatalf("Sweep = %+v, %v", sw, err)
	}
}

func TestCleanupPostPlanRecheckEnforcesRecheckClosedForZeroCleanupHeight(t *testing.T) {
	ctx := context.Background()
	root, index := newEvidenceFixture(t)
	evStore, err := NewStore(root, index)
	if err != nil {
		t.Fatal(err)
	}
	taskHash := codec.HashBytes([]byte("recheck-flip-mid-cleanup"))
	if _, err := evStore.Write(ctx, WriteRequest{
		TaskHash: taskHash, TaskID: "v1-task", Kind: string(layout.ArtifactTaskInput), Data: []byte("prompt"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.MergeEvidence(ctx, index.Store, layout.StoredHash(taskHash), layout.Evidence{
		TerminalOrSettled:    true,
		RetentionStartHeight: 100,
		CleanupHeight:        0,
	}); err != nil {
		t.Fatal(err)
	}

	calls := 0
	res, err := Cleanup(ctx, CleanupConfig{
		Root: root, Index: index, CurrentHeight: 200, MinimumRetentionBlocks: 60,
		AutoConfirm: true, SweepGracePeriod: 0,
		TaskStatus: func(context.Context, codec.Hash) (TaskCleanupStatus, error) {
			calls++
			// Pass 1 (PlanCleanup): RecheckClosed=true; Pass 2 (Cleanup recheck): flips false.
			return TaskCleanupStatus{TerminalOrSettled: true, RecheckClosed: calls == 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if res.Cleaned != 0 || res.Trashed != 0 {
		t.Fatalf("post-plan recheck allowed deletion after RecheckClosed flipped false: %+v", res)
	}
	if err := evStore.VerifyTaskObjects(ctx, taskHash); err != nil {
		t.Fatalf("expected evidence intact after recheck flip: %v", err)
	}
}

func TestReconcileOrphansSkipsIsActiveForIndexedWithoutStaging(t *testing.T) {
	ctx := context.Background()
	root, index := newEvidenceFixture(t)
	evStore, err := NewStore(root, index)
	if err != nil {
		t.Fatal(err)
	}
	indexedHash := codec.HashBytes([]byte("indexed-clean-no-staging"))
	if _, err := evStore.Write(ctx, WriteRequest{
		TaskHash: indexedHash, TaskID: "idx-clean", Kind: string(layout.ArtifactTaskInput), Data: []byte("kept"),
	}); err != nil {
		t.Fatal(err)
	}
	// Remove the empty .staging parent left by Write so the directory is settled.
	if err := os.RemoveAll(filepath.Join(root, taskRelDir(indexedHash), stagingName)); err != nil {
		t.Fatal(err)
	}

	callbackCalls := 0
	res, err := ReconcileOrphans(ctx, CleanupConfig{
		Root:  root,
		Index: index,
		IsActiveNamespace: func(context.Context, codec.Hash) (bool, error) {
			callbackCalls++
			return false, nil
		},
	})
	if err != nil {
		t.Fatalf("ReconcileOrphans: %v", err)
	}
	if res.Scanned != 1 || res.Trashed != 0 || res.StagingPruned != 0 {
		t.Fatalf("unexpected res: %+v", res)
	}
	if callbackCalls != 0 {
		t.Fatalf("IsActiveNamespace called %d times for indexed dir without .staging, want 0", callbackCalls)
	}
}

type sharedLockSpyIndex struct {
	MetadataStore
	sharedLockCalls int
}

func (s *sharedLockSpyIndex) WithSharedArtifactLock(fn func() error) error {
	s.sharedLockCalls++
	return s.MetadataStore.WithSharedArtifactLock(fn)
}

func TestPublishBundleAcquiresSharedArtifactLock(t *testing.T) {
	ctx := context.Background()
	root, index := newEvidenceFixture(t)
	spy := &sharedLockSpyIndex{MetadataStore: index}
	evStore, err := NewStore(root, spy)
	if err != nil {
		t.Fatal(err)
	}
	taskHash := codec.HashBytes([]byte("bundle-lock-task"))
	req := BundleRequest{
		ID:        WorkerTokenBundle(taskHash),
		Manifest:  []byte(`{"v":1}`),
		Artifacts: [][]byte{[]byte("token-bytes")},
	}
	if _, err := evStore.PublishBundle(ctx, req); err != nil {
		t.Fatalf("PublishBundle: %v", err)
	}
	if spy.sharedLockCalls != 1 {
		t.Fatalf("WithSharedArtifactLock calls = %d, want 1", spy.sharedLockCalls)
	}
}

func walkFiles(t *testing.T, root string) (count int, totalBytes int64) {
	t.Helper()
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			count++
			totalBytes += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return count, totalBytes
}
