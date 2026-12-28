package evidence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// DropNamespace retires one evidence namespace no chain fact will ever
// reference: the per-ticket scope of a dispatch ticket that was never
// recorded (S6 GC). The directory moves to trash, then the index rows go, in
// that order under the artifact lock, as Cleanup does; the next Sweep
// reclaims the bytes. Idempotent. Task namespaces of recorded work keep the
// operator-confirmed Cleanup.
func (s *Store) DropNamespace(ctx context.Context, key codec.Hash) error {
	if s.index == nil {
		return fmt.Errorf("evidence metadata store is required")
	}
	return s.index.WithArtifactLock(func() error {
		if _, err := trashTaskDirectory(s.root, key); err != nil {
			return fmt.Errorf("trash evidence namespace %x: %w", key, err)
		}
		return s.index.CleanupEvidence(ctx, key)
	})
}

// HasNamespace reports whether key has a directory in the live tree.
func (s *Store) HasNamespace(key codec.Hash) (bool, error) {
	_, err := os.Lstat(filepath.Join(s.root, taskRelDir(key)))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// DropInput retires the namespace of a task of which this node holds the input
// and nothing else, and reports whether it did. Any other object, a retention
// height or a challenge on the namespace means that the task is known to have
// used it: it then stays for Cleanup.
func (s *Store) DropInput(ctx context.Context, key codec.Hash) (dropped bool, err error) {
	if s.index == nil {
		return false, fmt.Errorf("evidence metadata store is required")
	}
	err = s.index.WithArtifactLock(func() error {
		row, err := s.index.Evidence(ctx, key)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		for _, a := range row.Artifacts {
			if a.Kind != layout.ArtifactTaskInput {
				return nil
			}
		}
		if row.TerminalOrSettled || row.FinalityHeight != 0 || row.RetentionStartHeight != 0 || row.CleanupHeight != 0 {
			return nil
		}
		// Files that no row names: only an input written just before a crash.
		entries, err := os.ReadDir(filepath.Join(s.root, taskRelDir(key)))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, e := range entries {
			if e.Name() != string(classInput) && e.Name() != stagingName {
				return nil
			}
		}
		challenges, err := s.index.ListEvidenceChallenges(ctx, key)
		if err != nil {
			return err
		}
		if len(challenges) > 0 {
			return nil
		}
		if _, err := trashTaskDirectory(s.root, key); err != nil {
			return fmt.Errorf("trash input %x: %w", key, err)
		}
		dropped = true
		return s.index.CleanupEvidence(ctx, key)
	})
	return dropped && err == nil, err
}

// sweepTrashBatch bounds the directories deleted under one hold of the artifact
// lock.
const sweepTrashBatch = 16

// SweepTrash deletes the trashed directories older than grace, a few per hold
// of the artifact lock, so publications go on in between.
func (s *Store) SweepTrash(ctx context.Context, grace time.Duration) (removed int, err error) {
	if s.index == nil {
		return 0, fmt.Errorf("evidence metadata store is required")
	}
	for {
		r, err := Sweep(ctx, CleanupConfig{Root: s.root, Index: s.index, SweepGracePeriod: grace, maxRemove: sweepTrashBatch})
		removed += r.Removed
		if err != nil || r.Removed < sweepTrashBatch {
			return removed, err
		}
	}
}
