package layout

import (
	"context"
	"errors"
	"fmt"

	"github.com/TrueOpen/cortex/internal/store"
)

// Draw checks, one row per recorded task still to be judged, and what they sent:
//
//	draw-case/<task_id> DrawCase
//	draw-ledger         DrawLedger
//
// A judged task has no row. A redelivered record event may open it again,
// which only repeats the check: the chain holds the challenges.
const (
	drawCasePrefix = "draw-case/"
	drawLedgerKey  = "draw-ledger"
)

// DrawLedger bounds what draw checks may send, across restarts.
type DrawLedger struct {
	SchemaVersion uint16 `json:"schema_version"`
	Day           int64  `json:"day"` // days since the Unix epoch, UTC
	Sent          uint64 `json:"sent"`
	// StoppedUntil (Unix seconds): nothing is sent before it.
	StoppedUntil int64 `json:"stopped_until,omitempty"`
}

// UpdateDrawLedger applies fn to the ledger and returns the result.
func UpdateDrawLedger(ctx context.Context, s *store.Store, fn func(*DrawLedger)) (l DrawLedger, err error) {
	err = s.ApplyBatch(ctx, func(b *store.Batch) error {
		l = DrawLedger{}
		if err := getBatchJSON(b, []byte(drawLedgerKey), &l); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		fn(&l)
		l.SchemaVersion = 1
		return putBatchJSON(b, []byte(drawLedgerKey), l)
	})
	return l, err
}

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
	// Reports are the roster-unavailable reports known for this record, this
	// node's and others': at most one for each round.
	Reports []DrawReport `json:"reports,omitempty"`
	// Sent counts the transactions sent for this record, PaidRefusals those a
	// block refused, which cost their fee.
	Sent         uint32 `json:"sent,omitempty"`
	PaidRefusals uint32 `json:"paid_refusals,omitempty"`
}

// DrawReport is one roster-unavailable report. AnsweredHeight is the block that
// holds the Builder's answer with the roster, 0 while there is none.
type DrawReport struct {
	Round          uint32     `json:"round"`
	ID             StoredHash `json:"id"`
	AnsweredHeight uint64     `json:"answered_height,omitempty"`
}

// Report returns the report of round, if any.
func (c DrawCase) Report(round uint32) (DrawReport, bool) {
	for _, r := range c.Reports {
		if r.Round == round {
			return r, true
		}
	}
	return DrawReport{}, false
}

// AddReport records r unless its round has a report.
func (c *DrawCase) AddReport(r DrawReport) {
	if _, ok := c.Report(r.Round); !ok {
		c.Reports = append(c.Reports, r)
	}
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
