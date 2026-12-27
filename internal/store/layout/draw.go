package layout

import (
	"context"
	"errors"
	"fmt"

	"github.com/TrueOpen/cortex/internal/store"
)

// Draw checks, one row per recorded task still to be judged:
//
//	draw-case/<task_id> DrawCase
//
// A judged task has no row. A redelivered record event may open it again,
// which only repeats the check: the chain holds the challenges.
const drawCasePrefix = "draw-case/"

func drawCaseKey(taskID StoredHash) []byte { return join([]byte(drawCasePrefix), taskID[:]) }

// DrawCase is one recorded order whose draw this node checks.
type DrawCase struct {
	SchemaVersion   uint16     `json:"schema_version"`
	TaskID          StoredHash `json:"task_id"`
	SessionID       StoredHash `json:"session_id"`
	OrderSequence   uint64     `json:"order_sequence"`
	Builder         string     `json:"builder"`
	RecordHash      StoredHash `json:"record_hash"`
	RecordedHeight  uint64     `json:"recorded_height"`
	NextCheckHeight uint64     `json:"next_check_height"`
	// ChallengeID is the challenge this node submitted; zero before that.
	ChallengeID StoredHash `json:"challenge_id"`
	// RosterMissSince is the height of the first failed roster read.
	RosterMissSince uint64 `json:"roster_miss_since,omitempty"`
	Reported        bool   `json:"reported,omitempty"` // roster reported unavailable
}

// PutDrawCase stores c unless its task has a row.
func PutDrawCase(ctx context.Context, s *store.Store, c DrawCase) error {
	c.SchemaVersion = 1
	return s.ApplyBatch(ctx, func(b *store.Batch) error {
		var cur DrawCase
		if err := getBatchJSON(b, drawCaseKey(c.TaskID), &cur); err == nil || !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return putBatchJSON(b, drawCaseKey(c.TaskID), c)
	})
}

func GetDrawCase(ctx context.Context, s *store.Store, taskID StoredHash) (DrawCase, error) {
	var c DrawCase
	return c, getJSON(ctx, s, drawCaseKey(taskID), &c)
}

// UpdateDrawCase applies fn to the row of taskID; a row deleted meanwhile
// stays deleted.
func UpdateDrawCase(ctx context.Context, s *store.Store, taskID StoredHash, fn func(*DrawCase)) error {
	return s.ApplyBatch(ctx, func(b *store.Batch) error {
		var c DrawCase
		err := getBatchJSON(b, drawCaseKey(taskID), &c)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		fn(&c)
		return putBatchJSON(b, drawCaseKey(taskID), c)
	})
}

func DeleteDrawCase(ctx context.Context, s *store.Store, taskID StoredHash) error {
	return s.ApplyBatch(ctx, func(b *store.Batch) error { return b.Delete(drawCaseKey(taskID)) })
}

// DrawCases lists every row.
func DrawCases(ctx context.Context, s *store.Store) ([]DrawCase, error) {
	tasks, err := scanHashes(ctx, s, []byte(drawCasePrefix))
	if err != nil {
		return nil, err
	}
	out := make([]DrawCase, 0, len(tasks))
	for _, t := range tasks {
		c, err := GetDrawCase(ctx, s, t)
		if errors.Is(err, store.ErrNotFound) {
			continue // judged since the scan
		}
		if err != nil {
			return nil, fmt.Errorf("draw case %s: %w", t, err)
		}
		out = append(out, c)
	}
	return out, nil
}
